//! What OpenSSH's sshd answers, byte for byte where it matters, and whether
//! this server with [`Config::openssh_connection`] answers the same.
//!
//! Each probe is a connection that sends what a client would not, and writes
//! down what came back after each of its steps. `openssh_10.0p1.txt` holds
//! what the sshd of Debian 13 (package 1:10.0p1-7+deb13u4) answered; the
//! test runs the same probes against this server and compares. To record
//! anew, see [`record`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;

use super::openssh_tests::{kexinit_of, name_of};
use crate::tests::raw_no_crypto::encode_string;

mod client;
mod probes;
mod server;
mod show;

use client::{Client, Offer, Step};
use show::text;

const RECORDED: &str = include_str!("openssh_10.0p1.txt");

/// Probes this server answers differently, and why that stays.
const DIFFERENT: &[(&str, &str)] = &[
    (
        "compressed, large messages",
        "a message may not inflate to more than 256 KiB; sshd goes up to 128 MiB, \
         which is too much for what one packet costs the client",
    ),
    (
        "channel, input past a program's end",
        "the application grants window for input nobody reads as it comes, sshd \
         with whatever wakes it next",
    ),
    ("channel, in one piece, a PING and a fatal message", "each message is answered before the next is read"),
    ("channel, in one piece, a request and a disconnect", "each message is answered before the next is read"),
    ("channel, in one piece, a request and a fatal message", "each message is answered before the next is read"),
    ("channel, in one piece, close and a request", "each message is answered before the next is read"),
    ("channel, in one piece, close and data", "each message is answered before the next is read"),
    ("channel, in one piece, close and open", "each message is answered before the next is read"),
    ("channel, in one piece, close twice", "each message is answered before the next is read"),
    ("channel, in one piece, close, a global request and open", "each message is answered before the next is read"),
    ("channel, in one piece, open and a fatal message", "each message is answered before the next is read"),
];

/// How far a connection has come before a probe's first step.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Start {
    /// The server's identification came, the client's is the probe's.
    Connected,
    /// The server's KEXINIT came.
    Identified,
    /// The first key exchange is over.
    Keyed,
    /// `ssh-userauth` was accepted.
    Service,
    /// The client is logged in.
    LoggedIn,
}

struct Probe {
    name: String,
    offer: Offer,
    start: Start,
    steps: Vec<Step>,
}

impl Probe {
    /// What the server at `address` answers to each step. With what is
    /// `expected` of it, the probe need not wait for what does not come.
    async fn run(&self, address: SocketAddr, expected: Option<&Vec<String>>) -> Vec<String> {
        let mut client = Client::connect(address, self.offer.clone()).await;
        client.server_ident().await;
        let offer = &self.offer;
        if self.start != Start::Connected {
            let ident = [offer.ident, b"\r\n"].concat();
            client.until(&Step::Raw(ident), "KEXINIT").await;
        }
        if matches!(self.start, Start::Keyed | Start::Service | Start::LoggedIn) {
            let exchange = vec![offer.kexinit(), probes::ecdh_init()];
            client.until(&Step::Send(exchange), "NEWKEYS").await;
            let newkeys = Step::Send(vec![vec![21]]);
            if offer.kex.contains("ext-info-c") {
                client.until(&newkeys, "EXT_INFO").await;
            } else {
                client.step(&newkeys, Some(0), Duration::ZERO, Duration::ZERO).await;
            }
        }
        if matches!(self.start, Start::Service | Start::LoggedIn) {
            let service = probes::service(b"ssh-userauth");
            client.until(&Step::Send(vec![service]), "SERVICE_ACCEPT").await;
        }
        if self.start == Start::LoggedIn {
            let login = probes::password(b"probe", b"probe");
            client.until(&Step::Send(vec![login]), "USERAUTH_SUCCESS").await;
            client.until(&Step::Listen, "GLOBAL_REQUEST \"hostkeys-00@openssh.com\"").await;
        }

        let mut answers = Vec::new();
        for (index, step) in self.steps.iter().enumerate() {
            let count = expected.map(|lines| match lines.get(index) {
                Some(line) if line != "-" => line.split("; ").count(),
                _ => 0,
            });
            // The answer to an authentication request may take its time.
            let slow = match step {
                Step::Send(payloads) => payloads.iter().any(|payload| payload.first() == Some(&50)),
                Step::Built(_) => true,
                _ => false,
            };
            let (quiet, patience) = match (expected, slow) {
                (Some(_), _) => (Duration::from_millis(60), Duration::from_secs(10)),
                (None, true) => (Duration::from_millis(700), Duration::from_secs(5)),
                (None, false) => (Duration::from_millis(700), Duration::from_millis(700)),
            };
            let lines = client.step(step, count, quiet, patience).await;
            answers.push(if lines.is_empty() { "-".to_owned() } else { lines.join("; ") });
        }
        answers
    }
}

/// The transcripts of a recording by the names of their probes.
fn transcripts(recording: &str) -> BTreeMap<String, Vec<String>> {
    let mut transcripts = BTreeMap::new();
    let mut name = String::new();
    for line in recording.lines() {
        match line.strip_prefix("  ") {
            Some(answer) => {
                let answers: &mut Vec<String> = transcripts.get_mut(&name).unwrap();
                answers.push(answer.to_owned());
            }
            None => {
                name = line.to_owned();
                transcripts.insert(name.clone(), Vec::new());
            }
        }
    }
    transcripts
}

/// The probes the variable `PROBES` names by a part of their names, or all.
fn selected() -> Vec<Probe> {
    let wanted = std::env::var("PROBES").unwrap_or_default();
    let mut probes = probes::all();
    let names: BTreeSet<_> = probes.iter().map(|probe| &probe.name).collect();
    assert_eq!(names.len(), probes.len(), "two probes of one name");
    probes.retain(|probe| wanted.split(',').any(|part| probe.name.contains(part)));
    probes
}

/// Runs the probes against the sshd at `SSHD_ADDRESS` and writes down its
/// answers. It needs the account `probe` with the password `probe` and the
/// key of [`probes::authorized_key`], host keys of the three kinds in the
/// default order, `PerSourcePenalties no` and room for connections that do
/// not log in (`MaxStartups`), and otherwise Debian's configuration.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "records the answers of an sshd"]
async fn record() {
    let address: SocketAddr = std::env::var("SSHD_ADDRESS").unwrap().parse().unwrap();
    let mut recorded = transcripts(RECORDED);
    let probes = probes::all();
    recorded.retain(|name, _| probes.iter().any(|probe| probe.name == *name));
    let answers: Vec<_> = futures::stream::iter(selected())
        .map(|probe| async move { (probe.name.clone(), probe.run(address, None).await) })
        .buffer_unordered(32)
        .collect()
        .await;
    recorded.extend(answers);
    let mut recording = String::new();
    for (name, answers) in recorded {
        recording.push_str(&format!("{name}\n"));
        for answer in answers {
            recording.push_str(&format!("  {answer}\n"));
        }
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/server/sshd_transcripts/openssh_10.0p1.txt");
    std::fs::write(path, recording).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn this_server_answers_as_sshd() {
    let recorded = Arc::new(transcripts(RECORDED));
    let outcomes: Vec<_> = futures::stream::iter(selected())
        .map(|probe| {
            let recorded = recorded.clone();
            async move {
                let expected = recorded.get(&probe.name).cloned();
                let expected = expected.expect("a recording of the probe");
                let name = probe.name.clone();
                let address = server::start().await;
                let sshd = expected.clone();
                let run = async move { probe.run(address, Some(&sshd)).await };
                // A probe that fails its start panics in a task of its own.
                let run = tokio::time::timeout(Duration::from_secs(90), tokio::spawn(run));
                let answers = run.await.map(Result::unwrap_or_default).unwrap_or_default();
                (name, answers == expected, answers, expected)
            }
        })
        .buffer_unordered(256)
        .collect()
        .await;
    let mut wrong = String::new();
    let mut count = 0;
    for (name, same, answers, expected) in outcomes {
        let accepted = DIFFERENT.iter().any(|(different, _)| *different == name);
        if same == accepted {
            count += 1;
            wrong.push_str(&format!("{name}\n  here {answers:#?}\n  sshd {expected:#?}\n"));
        }
    }
    assert!(count == 0, "{count} probes differ, or no longer do:\n{wrong}");
}
