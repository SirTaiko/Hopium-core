//! Buffered plaintext for REALITY. A batch starts only inside
//! process_new_packets, while the deframer allocation is stable.
//! The TLS state machine admits each authenticated record as usual.
use alloc::{boxed::Box, vec::Vec};
use core::ops::Range;
#[cfg(feature = "std")]
use std::io;

use super::ChunkVecBuffer;
use crate::msgs::base::Payload;
use crate::msgs::deframer::buffers::DeframerVecBuffer;

const MAX_RECORDS: usize = 8;

pub(crate) struct ReceivedPlaintext {
    // When present, captured records always precede the ordinary chunks.
    batch: Option<Box<RecordBatch>>,
    ordinary: ChunkVecBuffer,
}

#[derive(Default)]
struct RecordBatch {
    // Used only to translate borrowed plaintext into checked offsets. Never
    // dereference a stored address. Drop these bounds before moving the Vec.
    input: Option<Range<usize>>,
    offsets: [Range<usize>; MAX_RECORDS],
    pending: Range<usize>,
    bytes: usize,
    storage: Vec<u8>,
}

impl RecordBatch {
    fn capture(&mut self, data: &[u8]) -> bool {
        let Some(input) = &self.input else {
            return false;
        };
        let ptr = data.as_ptr_range();
        let start = ptr.start as usize;
        let end = ptr.end as usize;
        if data.is_empty()
            || self.pending.end == MAX_RECORDS
            || start < input.start
            || end > input.end
        {
            return false;
        }
        self.offsets[self.pending.end] = start - input.start..end - input.start;
        self.pending.end += 1;
        self.bytes += data.len();
        true
    }

    fn front(&self) -> Option<&[u8]> {
        if self.bytes == 0 {
            return None;
        }
        Some(&self.storage[self.offsets[self.pending.start].clone()])
    }

    fn consume(&mut self, n: usize) {
        let current = &mut self.offsets[self.pending.start];
        assert!(n <= current.len(), "illegal BufRead::consume usage");
        current.start += n;
        self.bytes -= n;
        if current.start == current.end {
            self.pending.start += 1;
        }
    }
}

impl ReceivedPlaintext {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            ordinary: ChunkVecBuffer::new(Some(limit)),
            batch: None,
        }
    }

    pub(crate) fn begin_batch(&mut self, wire: &[u8]) {
        if self.is_empty() {
            let batch = self.batch.get_or_insert_with(Box::default);
            let ptr = wire.as_ptr_range();
            batch.input = Some(ptr.start as usize..ptr.end as usize);
            batch.pending = 0..0;
        }
    }

    pub(crate) fn append(&mut self, data: Payload<'_>) {
        // Once any part of a flight is copied, append the rest to that
        // queue too. Small records can outnumber the fixed offset table.
        if self.ordinary.is_empty() {
            if let (Some(batch), Payload::Borrowed(bytes)) = (&mut self.batch, &data) {
                if batch.capture(bytes) {
                    return;
                }
            }
        }
        self.ordinary.append(data.into_vec());
    }

    pub(crate) fn finish_batch(&mut self, wire: &mut DeframerVecBuffer, used: usize) {
        if let Some(batch) = &mut self.batch {
            if batch.input.take().is_some() && batch.bytes != 0 {
                debug_assert!(batch.offsets[..batch.pending.end]
                    .iter()
                    .all(|range| range.end <= used));
                wire.handoff(&mut batch.storage, used);
                return;
            }
        }
        wire.discard(used);
    }

    pub(crate) fn len(&self) -> usize {
        self.ordinary.len() + self.batch.as_ref().map_or(0, |batch| batch.bytes)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ordinary.is_empty() && self.batch.as_ref().map_or(true, |batch| batch.bytes == 0)
    }

    // Only the unbuffered API uses these two methods. It never lends
    // an allocation, since its input buffer belongs to its caller.
    pub(crate) fn peek(&self) -> Option<&[u8]> {
        debug_assert!(self.batch.is_none());
        self.ordinary.peek()
    }

    pub(crate) fn pop(&mut self) -> Option<Vec<u8>> {
        debug_assert!(self.batch.is_none());
        self.ordinary.pop()
    }
}

#[cfg(feature = "std")]
impl ReceivedPlaintext {
    pub(crate) fn recycle(&mut self, input: &mut DeframerVecBuffer) {
        if let Some(batch) = &mut self.batch {
            if batch.bytes == 0 {
                input.recycle(&mut batch.storage);
            }
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        if self.batch.is_none() {
            return self.ordinary.is_full();
        }
        self.ordinary.limit.is_some_and(|limit| self.len() > limit)
    }

    pub(crate) fn chunk(&self) -> Option<&[u8]> {
        self.batch
            .as_ref()
            .and_then(|b| b.front())
            .or_else(|| self.ordinary.chunk())
    }

    pub(crate) fn consume_first_chunk(&mut self, used: usize) {
        if let Some(batch) = &mut self.batch {
            if batch.bytes != 0 {
                batch.consume(used);
                return;
            }
        }
        self.ordinary.consume_first_chunk(used);
    }

    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        if let Some(batch) = &mut self.batch {
            while done < buf.len() {
                let Some(chunk) = batch.front() else {
                    break;
                };
                let n = chunk.len().min(buf.len() - done);
                buf[done..done + n].copy_from_slice(&chunk[..n]);
                batch.consume(n);
                done += n;
            }
        }
        Ok(done + self.ordinary.read(&mut buf[done..])?)
    }

    #[cfg(read_buf)]
    pub(crate) fn read_buf(
        &mut self,
        mut cursor: core::io::BorrowedCursor<'_, u8>,
    ) -> io::Result<()> {
        if let Some(batch) = &mut self.batch {
            while cursor.capacity() > 0 {
                let Some(chunk) = batch.front() else {
                    break;
                };
                let n = cursor.capacity().min(chunk.len());
                cursor.append(&chunk[..n]);
                batch.consume(n);
            }
        }
        self.ordinary.read_buf(cursor)
    }
}
