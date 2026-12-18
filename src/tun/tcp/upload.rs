//! An in-order prefix that QUIC can keep through retransmissions. TCP gaps
//! stay in the normal ring. A block counts against the TUN budget until
//! transport flow control accepts all its bytes or the stream is dropped.
use super::stream::Budget;
use bytes::Bytes;
use std::{
    collections::VecDeque,
    io,
    sync::atomic::Ordering,
    task::{Poll, ready},
};

pub(super) const BLOCK: usize = 16 * 1024;

pub(super) struct Upload {
    sealed: VecDeque<Bytes>,
    tail: Vec<u8>,
    len: usize,
    budget: Budget,
}
impl Upload {
    pub fn new(budget: Budget) -> Self {
        Self {
            sealed: VecDeque::new(),
            tail: Vec::new(),
            len: 0,
            budget,
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    fn seal(&mut self) {
        if !self.tail.is_empty() {
            let mut data = std::mem::take(&mut self.tail);
            // Do not pin a whole retransmission block for a short request.
            if data.len() < BLOCK / 2 {
                data.shrink_to_fit();
            }
            self.sealed.push_back(Bytes::from(data));
        }
    }

    /// Return false before accepting anything if the ordinary queue is
    /// preferable. In particular, keep the small allocation path for DNS,
    /// handshakes and devices with less than one block of free space.
    pub fn push(&mut self, mut data: &[u8]) -> io::Result<bool> {
        if self.tail.is_empty() && data.len() < 1024 {
            return Ok(false);
        }
        let space = if self.tail.is_empty() {
            0
        } else {
            BLOCK - self.tail.len()
        };
        let charge = data.len().saturating_sub(space).div_ceil(BLOCK) * BLOCK;
        if charge != 0
            && self
                .budget
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                    free.checked_sub(charge)
                })
                .is_err()
        {
            return Ok(false);
        }
        let mut unused = charge;
        while !data.is_empty() {
            if self.tail.is_empty() {
                if self.tail.try_reserve_exact(BLOCK).is_err() {
                    self.budget.fetch_add(unused, Ordering::Relaxed);
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                unused -= BLOCK;
            }
            let n = data.len().min(BLOCK - self.tail.len());
            self.tail.extend_from_slice(&data[..n]);
            data = &data[n..];
            self.len += n;
            if self.tail.len() == BLOCK {
                self.seal();
            }
        }
        Ok(true)
    }
    /// Do not seal a short tail while an older block is still waiting for
    /// stream credit. On a partial write Quinn leaves the suffix at the front.
    pub fn write(
        &mut self,
        write: impl FnOnce(&mut Bytes) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if self.sealed.is_empty() {
            self.seal();
        }
        let Some(head) = self.sealed.front_mut() else {
            return Poll::Ready(Ok(0));
        };
        let before = head.len();
        let n = ready!(write(head))?;
        debug_assert_eq!(head.len() + n, before);
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        self.len -= n;
        if head.is_empty() {
            self.sealed.pop_front();
            self.budget.fetch_add(BLOCK, Ordering::Relaxed);
        }
        Poll::Ready(Ok(n))
    }
}
impl Drop for Upload {
    fn drop(&mut self) {
        let blocks = self.sealed.len() + usize::from(!self.tail.is_empty());
        self.budget.fetch_add(blocks * BLOCK, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, atomic::AtomicUsize};

    #[test]
    fn short_write_keeps_the_same_unsent_allocation_and_holds_credit() {
        let budget = Arc::new(AtomicUsize::new(BLOCK * 2));
        let mut u = Upload::new(budget.clone());
        let data: Vec<_> = (0..BLOCK + 1472).map(|p| (p % 251) as u8).collect();
        assert!(u.push(&data).unwrap());
        assert_eq!(budget.load(Ordering::Relaxed), 0);
        let ptr = u.sealed.front().unwrap().as_ptr();
        assert!(u.write(|_| Poll::Pending).is_pending());
        assert_eq!(u.len(), data.len());
        let mut sent = Bytes::new();
        let res = u.write(|chunk| {
            assert_eq!(ptr, chunk.as_ptr());
            sent = chunk.split_to(413);
            Poll::Ready(Ok(413))
        });
        assert!(matches!(res, Poll::Ready(Ok(413))));
        assert_eq!(sent.as_ptr(), ptr);
        assert_eq!(&sent[..], &data[..413]);
        assert_eq!(budget.load(Ordering::Relaxed), 0);
        assert_eq!(u.len(), data.len() - 413);
        let suffix = u.write(|chunk| {
            assert_eq!(chunk.as_ptr(), ptr.wrapping_add(413));
            assert_eq!(&chunk[..], &data[413..BLOCK]);
            Poll::Ready(Ok(std::mem::take(chunk).len()))
        });
        assert!(matches!(suffix,Poll::Ready(Ok(n)) if n==BLOCK-413));
        assert_eq!(budget.load(Ordering::Relaxed), BLOCK);
        assert_eq!(u.len(), 1472);
        // Both failure and zero progress leave the tail available for cleanup.
        assert!(matches!(
            u.write(|_| Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            u.write(|_| Poll::Ready(Ok(0))),
            Poll::Ready(Err(_))
        ));
        drop(u);
        assert_eq!(budget.load(Ordering::Relaxed), BLOCK * 2);
        assert_eq!(&sent[..], &data[..413]);
    }

    #[test]
    fn budget_fallback_does_not_consume_a_partial_packet() {
        let budget = Arc::new(AtomicUsize::new(BLOCK));
        let mut u = Upload::new(budget.clone());
        assert!(!u.push(&[0x01; 64]).unwrap());
        assert!(u.push(&vec![0x42; BLOCK - 1]).unwrap());
        assert!(!u.push(&[0x77; 32]).unwrap());
        assert_eq!(u.len(), BLOCK - 1);
        assert_eq!(u.tail.len(), BLOCK - 1);
        assert!(u.push(&[3]).unwrap());
        assert_eq!(u.sealed.front().unwrap()[BLOCK - 1], 3);
        assert!(!u.push(&[0; 1460]).unwrap());
        drop(u);
        assert_eq!(budget.load(Ordering::Relaxed), BLOCK);
    }
}
