use super::WindowSizeRef;
use super::queue::{Closed, QueueSender};
use crate::ChannelMsg;

/// A handle to the [`super::Channel`]'s to be able to transmit messages
/// to it and update it's `window_size`.
#[derive(Debug)]
pub struct ChannelRef {
    pub(super) sender: QueueSender,
    pub(super) window_size: WindowSizeRef,
    /// Whether we closed the channel. It stays known until the peer closed
    /// it too, and whoever holds the [`super::Channel`] may have stopped
    /// reading it.
    pub(crate) closed: bool,
}

impl ChannelRef {
    pub fn new(sender: QueueSender) -> Self {
        Self {
            sender,
            window_size: WindowSizeRef::new(0),
            closed: false,
        }
    }

    /// Hand `message` to the [`super::Channel`], waiting for room in its
    /// buffer, or without waiting once we closed the channel: `message` is
    /// then lost where there is none.
    pub(crate) async fn send(&self, message: ChannelMsg) -> Result<(), Closed> {
        if !self.closed {
            return self.sender.send(message).await;
        }
        self.sender.try_send(message)
    }

    pub(crate) fn window_size(&self) -> &WindowSizeRef {
        &self.window_size
    }
}

impl std::ops::Deref for ChannelRef {
    type Target = QueueSender;

    fn deref(&self) -> &Self::Target {
        &self.sender
    }
}
