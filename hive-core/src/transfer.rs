//! Resumable chunked transfer geometry and bounded completion bitmap.

pub const MAX_CHUNK_COUNT: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    ZeroChunkSize,
    InvalidChunkIndex(u64),
    TooManyChunks(u64),
    Overflow,
}

#[derive(Debug, Clone)]
pub struct ChunkTracker {
    file_size: u64,
    chunk_size: u64,
    chunk_count: u64,
    completed: Vec<u64>,
    completed_count: u64,
    next_word_hint: usize,
}

impl ChunkTracker {
    pub fn new(file_size: u64, chunk_size: u64) -> Result<Self, TransferError> {
        if chunk_size == 0 {
            return Err(TransferError::ZeroChunkSize);
        }
        let chunk_count = if file_size == 0 {
            0
        } else {
            file_size
                .checked_sub(1)
                .ok_or(TransferError::Overflow)?
                .checked_div(chunk_size)
                .ok_or(TransferError::ZeroChunkSize)?
                .checked_add(1)
                .ok_or(TransferError::Overflow)?
        };
        if chunk_count > MAX_CHUNK_COUNT {
            return Err(TransferError::TooManyChunks(chunk_count));
        }
        let words = usize::try_from(chunk_count.div_ceil(64)).map_err(|_| TransferError::Overflow)?;
        Ok(Self {
            file_size,
            chunk_size,
            chunk_count,
            completed: vec![0u64; words],
            completed_count: 0,
            next_word_hint: 0,
        })
    }

    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    pub fn chunk_size(&self) -> u64 {
        self.chunk_size
    }

    pub fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    pub fn is_complete(&self) -> bool {
        self.completed_count == self.chunk_count
    }

    pub fn progress_ratio(&self) -> f64 {
        if self.chunk_count == 0 {
            1.0
        } else {
            self.completed_count as f64 / self.chunk_count as f64
        }
    }

    pub fn chunk_range(&self, index: u64) -> Result<(u64, u64), TransferError> {
        if index >= self.chunk_count {
            return Err(TransferError::InvalidChunkIndex(index));
        }
        let offset = index.checked_mul(self.chunk_size).ok_or(TransferError::Overflow)?;
        let len = (self.file_size - offset).min(self.chunk_size);
        Ok((offset, len))
    }

    pub fn mark_done(&mut self, index: u64) -> Result<bool, TransferError> {
        if index >= self.chunk_count {
            return Err(TransferError::InvalidChunkIndex(index));
        }
        let word = (index / 64) as usize;
        let bit = 1u64 << (index % 64);
        if self.completed[word] & bit != 0 {
            return Ok(false);
        }
        self.completed[word] |= bit;
        self.completed_count += 1;
        while self.next_word_hint < self.completed.len()
            && self.completed[self.next_word_hint] == u64::MAX
        {
            self.next_word_hint += 1;
        }
        Ok(true)
    }

    pub fn is_done(&self, index: u64) -> bool {
        if index >= self.chunk_count {
            return false;
        }
        let word = (index / 64) as usize;
        let bit = 1u64 << (index % 64);
        self.completed[word] & bit != 0
    }

    pub fn next_pending(&self, limit: usize) -> Vec<u64> {
        let mut out = Vec::new();
        if limit == 0 || self.is_complete() {
            return out;
        }
        for (offset, &word) in self.completed[self.next_word_hint..].iter().enumerate() {
            if word == u64::MAX {
                continue;
            }
            let w_idx = self.next_word_hint + offset;
            for bit_i in 0..64u64 {
                let idx = (w_idx as u64) * 64 + bit_i;
                if idx >= self.chunk_count {
                    return out;
                }
                if word & (1u64 << bit_i) == 0 {
                    out.push(idx);
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_geometry_resume_and_oom_cap() {
        let mut t = ChunkTracker::new(2_500_000, 1_048_576).unwrap();
        assert_eq!(t.chunk_count(), 3);
        assert_eq!(t.chunk_range(2).unwrap(), (2_097_152, 402_848));
        assert!(t.mark_done(0).unwrap());
        assert!(!t.mark_done(0).unwrap());
        assert_eq!(t.next_pending(5), vec![1, 2]);
        assert!(t.mark_done(1).unwrap());
        assert!(t.mark_done(2).unwrap());
        assert!(t.is_complete());
        assert_eq!(
            ChunkTracker::new(u64::MAX, 1).unwrap_err(),
            TransferError::TooManyChunks(u64::MAX)
        );
    }
}
