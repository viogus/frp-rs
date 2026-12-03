// Copyright (c) 2019 Parity Technologies (UK) Ltd.
//
// Licensed under the Apache License, Version 2.0 or MIT license, at your option.
//
// A copy of the Apache License, Version 2.0 is included in the software as
// LICENSE-APACHE and a copy of the MIT license is included in the software
// as LICENSE-MIT. You may also obtain a copy of the Apache License, Version 2.0
// at https://www.apache.org/licenses/LICENSE-2.0 and a copy of the MIT license
// at https://opensource.org/licenses/MIT.

use std::{collections::VecDeque, io};

/// A sequence of [`Chunk`] values.
///
/// [`Chunks::len`] considers all [`Chunk`] elements and computes the total
/// result, i.e. the length of all bytes, by summing up the lengths of all
/// [`Chunk`] elements.
#[derive(Debug)]
pub(crate) struct Chunks {
    seq: VecDeque<Chunk>,
    len: usize,
}

impl Chunks {
    /// A new empty chunk list.
    pub(crate) fn new() -> Self {
        Chunks {
            seq: VecDeque::new(),
            len: 0,
        }
    }

    /// The total length of bytes yet-to-be-read in all `Chunk`s.
    pub(crate) fn len(&self) -> usize {
        self.len - self.seq.front().map(|c| c.offset()).unwrap_or(0)
    }

    /// Add another chunk of bytes to the end, coalescing small trailing writes
    /// into the existing tail chunk to prevent heap/VecDeque amplification on
    /// 1-byte or small-frame floods.
    pub(crate) fn push(&mut self, x: Vec<u8>) {
        const COALESCE_MAX_INPUT: usize = 4096;
        const COALESCE_MAX_CHUNK: usize = 16 * 1024;

        if x.is_empty() {
            return;
        }
        if x.len() <= COALESCE_MAX_INPUT {
            if let Some(tail) = self.seq.back_mut() {
                if tail.cursor.get_ref().len() + x.len() <= COALESCE_MAX_CHUNK {
                    tail.cursor.get_mut().extend_from_slice(&x);
                    self.len += x.len();
                    return;
                }
            }
        }
        self.len += x.len();
        self.seq.push_back(Chunk {
            cursor: io::Cursor::new(x),
        })
    }

    /// Remove and return the first chunk, shrinking oversized queue backing
    /// once drained.
    pub(crate) fn pop(&mut self) -> Option<Chunk> {
        let chunk = self.seq.pop_front();
        self.len -= chunk.as_ref().map(|c| c.len() + c.offset()).unwrap_or(0);
        if self.seq.is_empty() && self.seq.capacity() > 64 {
            self.seq.shrink_to(16);
        }
        chunk
    }

    /// Get a mutable reference to the first chunk.
    pub(crate) fn front_mut(&mut self) -> Option<&mut Chunk> {
        self.seq.front_mut()
    }
}

/// A `Chunk` wraps a `std::io::Cursor<Vec<u8>>`.
///
/// It provides a byte-slice view and a way to advance the cursor so the
/// vector can be consumed in steps.
#[derive(Debug)]
pub(crate) struct Chunk {
    cursor: io::Cursor<Vec<u8>>,
}

impl Chunk {
    /// Is this chunk empty?
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The remaining number of bytes in this `Chunk`.
    pub(crate) fn len(&self) -> usize {
        self.cursor.get_ref().len() - self.offset()
    }

    /// The sum of bytes that the cursor has been `advance`d over.
    pub(crate) fn offset(&self) -> usize {
        self.cursor.position() as usize
    }

    /// Move the cursor position by `amount` bytes.
    ///
    /// The `AsRef<[u8]>` impl of `Chunk` provides a byte-slice view
    /// from the current position to the end.
    pub(crate) fn advance(&mut self, amount: usize) {
        assert!({
            // the new position must not exceed the vector's length
            let pos = self.offset().checked_add(amount);
            let max = self.cursor.get_ref().len();
            pos.is_some() && pos <= Some(max)
        });

        self.cursor
            .set_position(self.cursor.position() + amount as u64);
    }

    /// Consume `self` and return the inner vector.
    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.cursor.into_inner()
    }
}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.cursor.get_ref()[self.offset()..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_small_frames_without_growing_queue() {
        let mut chunks = Chunks::new();
        for i in 0..1000u16 {
            chunks.push(vec![(i & 0xff) as u8]);
        }
        assert_eq!(chunks.seq.len(), 1);
        assert_eq!(chunks.len(), 1000);
        let chunk = chunks.pop().unwrap();
        assert_eq!(chunk.len(), 1000);
        assert_eq!(chunks.len(), 0);
    }

    #[test]
    fn coalescing_preserves_partial_read_offset_and_bounds() {
        let mut chunks = Chunks::new();
        chunks.push(vec![1; 1024]);
        chunks.front_mut().unwrap().advance(300);
        assert_eq!(chunks.len(), 724);

        // Appends multiple <=4096 chunks onto tail chunk (1024 + 14336 = 15360 <= 16 KiB).
        for _ in 0..4 {
            chunks.push(vec![2; 3584]);
        }
        assert_eq!(chunks.seq.len(), 1);
        assert_eq!(chunks.len(), 724 + 14336);
        assert_eq!(chunks.front_mut().unwrap().as_ref()[0], 1);
        assert_eq!(chunks.front_mut().unwrap().as_ref()[724], 2);

        // Next small push crosses 16 KiB limit -> opens a new chunk safely.
        chunks.push(vec![3; 2048]);
        assert_eq!(chunks.seq.len(), 2);
        assert_eq!(chunks.len(), 724 + 14336 + 2048);
    }

    #[test]
    fn pop_shrinks_oversized_empty_queue() {
        let mut chunks = Chunks::new();
        for _ in 0..100 {
            chunks.push(vec![0xaa; 5000]);
        }
        assert_eq!(chunks.seq.len(), 100);
        assert!(chunks.seq.capacity() >= 100);
        while chunks.pop().is_some() {}
        assert_eq!(chunks.len(), 0);
        assert!(chunks.seq.capacity() <= 64);
    }
}
