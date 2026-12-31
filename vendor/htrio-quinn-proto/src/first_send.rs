//! Optional accounting for data awaiting initial STREAM packetization.
use std::{fmt, sync::Arc};

/// A non-clonable admission charge. This is separate from the owner
/// retained for retransmission until acknowledgement. The callback
/// must neither block nor re-enter the connection.
#[doc(hidden)]
pub struct FirstSendCredit {
    bytes: usize,
    refund: Arc<dyn Fn(usize) + Send + Sync>,
}

impl FirstSendCredit {
    pub fn new(bytes: usize, refund: Arc<dyn Fn(usize) + Send + Sync>) -> Self {
        Self { bytes, refund }
    }

    pub(crate) fn retain(&mut self, accepted: usize) {
        let unused = self.bytes.saturating_sub(accepted);
        if unused != 0 {
            self.bytes -= unused;
            (self.refund)(unused);
        }
    }
}

impl fmt::Debug for FirstSendCredit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FirstSendCredit").field(&self.bytes).finish()
    }
}

impl Drop for FirstSendCredit {
    fn drop(&mut self) {
        if self.bytes != 0 {
            (self.refund)(self.bytes);
        }
    }
}
