//! Streaming SSE frame observer and UTF-8 safe incremental SSE decoder.

#![forbid(unsafe_code)]

mod decoder;

pub use decoder::{SseDecoder, SseError, SseEvent, encode_sse_event, encode_sse_event_into};

#[cfg(kani)]
mod kani_scan {
    #[inline]
    pub(crate) fn find_byte(needle: u8, haystack: &[u8]) -> Option<usize> {
        let mut i = 0;
        while i < haystack.len() {
            if haystack[i] == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[inline]
    pub(crate) fn find_byte2(needle1: u8, needle2: u8, haystack: &[u8]) -> Option<usize> {
        let mut i = 0;
        while i < haystack.len() {
            let b = haystack[i];
            if b == needle1 || b == needle2 {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

#[cfg(not(kani))]
#[inline]
pub(crate) fn find_byte(needle: u8, haystack: &[u8]) -> Option<usize> {
    memchr::memchr(needle, haystack)
}

#[cfg(kani)]
pub(crate) use kani_scan::find_byte;

#[cfg(not(kani))]
#[inline]
pub(crate) fn find_byte2(needle1: u8, needle2: u8, haystack: &[u8]) -> Option<usize> {
    memchr::memchr2(needle1, needle2, haystack)
}

#[cfg(kani)]
pub(crate) use kani_scan::find_byte2;

/// Zero-retention, allocation-free SSE wire-frame boundary observer (ADR-002, I-01, I-07).
///
/// Counts nonempty SSE wire frames terminated by a blank line (`\n`, `\r`, or
/// `\r\n` line endings) across arbitrary chunk splits without retaining payload
/// bytes or decoding partial UTF-8 sequences.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameTap {
    in_frame: bool,
    line_has_bytes: bool,
    after_cr: bool,
}

impl FrameTap {
    /// Creates a fresh observer at the start of an SSE byte stream.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            in_frame: false,
            line_has_bytes: false,
            after_cr: false,
        }
    }

    /// Scans `chunk` for SSE line breaks using SIMD-accelerated `memchr2` and
    /// returns the number of nonempty frames completed within this chunk.
    pub fn observe(&mut self, mut chunk: &[u8]) -> usize {
        if chunk.is_empty() {
            return 0;
        }

        let mut frames = 0;

        while let Some(pos) = find_byte2(b'\r', b'\n', chunk) {
            let (prefix, rest) = chunk.split_at(pos);
            let Some((&delim, tail)) = rest.split_first() else {
                break;
            };
            if !prefix.is_empty() {
                self.in_frame = true;
                self.line_has_bytes = true;
                self.after_cr = false;
            }

            if delim == b'\n' && self.after_cr {
                self.after_cr = false;
            } else {
                if self.line_has_bytes {
                    self.line_has_bytes = false;
                } else if self.in_frame {
                    frames += 1;
                    self.in_frame = false;
                }
                self.after_cr = delim == b'\r';
            }

            chunk = tail;
        }

        if !chunk.is_empty() {
            self.in_frame = true;
            self.line_has_bytes = true;
            self.after_cr = false;
        }

        frames
    }
}

#[cfg(test)]
mod tests {
    use super::FrameTap;

    #[derive(Default)]
    struct NaiveFrameTap {
        in_frame: bool,
        line_has_bytes: bool,
        after_cr: bool,
    }

    impl NaiveFrameTap {
        fn observe(&mut self, chunk: &[u8]) -> usize {
            let mut frames = 0;
            for &byte in chunk {
                if byte == b'\n' && self.after_cr {
                    self.after_cr = false;
                } else if byte == b'\n' || byte == b'\r' {
                    if self.line_has_bytes {
                        self.line_has_bytes = false;
                    } else if self.in_frame {
                        frames += 1;
                        self.in_frame = false;
                    }
                    self.after_cr = byte == b'\r';
                } else {
                    self.in_frame = true;
                    self.line_has_bytes = true;
                    self.after_cr = false;
                }
            }
            frames
        }
    }

    #[test]
    fn empty_chunk_preserves_after_cr_across_split_crlf() {
        let mut tap = FrameTap::new();
        assert_eq!(tap.observe(b"data: a\r"), 0);
        assert_eq!(tap.observe(b""), 0);
        assert_eq!(tap.observe(b"\n"), 0);
        assert_eq!(tap.observe(b""), 0);
        assert_eq!(tap.observe(b"\n"), 1);
    }

    #[test]
    fn crlf_and_cr_termination_edge_cases() {
        // Single CRLF (contiguous or split) never terminates a frame.
        let mut tap = FrameTap::default();
        assert_eq!(tap.observe(b"data: a\r\n"), 0);
        let mut split = FrameTap::default();
        assert_eq!(split.observe(b"data: a\r"), 0);
        assert_eq!(split.observe(b"\n"), 0);

        // CRLF + CR ends a frame on the second CR; trailing LF + LF returns 0.
        let mut tap = FrameTap::default();
        assert_eq!(tap.observe(b"data: a\r\n\r"), 1);
        assert_eq!(tap.observe(b"\n\n"), 0);

        // CRLF + CRLF emits 1 on the second CR and 0 on the trailing LF.
        let mut tap = FrameTap::default();
        assert_eq!(tap.observe(b"data: a\r\n"), 0);
        assert_eq!(tap.observe(b"\r"), 1);
        assert_eq!(tap.observe(b"\n"), 0);

        // Bare CR + CR terminates a frame after a non-empty line.
        let mut tap = FrameTap::default();
        assert_eq!(tap.observe(b"data: a\r\r"), 1);
        assert_eq!(tap.observe(b"\n"), 0);
    }

    #[test]
    fn leading_blank_lines_never_emit_spurious_frames() {
        for seq in [
            b"\n\n".as_slice(),
            b"\r\n\r\n".as_slice(),
            b"\r\r\r".as_slice(),
            b"\n\r\n\r\n\n".as_slice(),
        ] {
            for split in 1..=seq.len() {
                let mut tap = FrameTap::new();
                let count: usize = seq.chunks(split).map(|c| tap.observe(c)).sum();
                assert_eq!(count, 0, "seq={seq:?}, split={split}");
            }
        }
    }

    #[test]
    fn all_chunk_splits_mixed_endings_utf8_and_interleaved_empty_chunks() {
        let wire = concat!(
            "\n\n\r\n\r\n",
            "event: delta\ndata: 🌊\n\n",
            "data: 中文\r\n\r\n",
            "data: bare-cr 🌊中文\r\r",
            "event: mix\r\ndata: ok\r\n\n",
            "data: trailing-partial 🌊中文"
        )
        .as_bytes();

        for split in 1..=wire.len() {
            let mut tap = FrameTap::new();
            let total: usize = wire.chunks(split).map(|c| tap.observe(c)).sum();
            assert_eq!(total, 4, "failed at split={split}");
        }

        // 1-byte chunks with interleaved empty chunks after every single byte.
        let mut tap = FrameTap::new();
        let mut total = tap.observe(b"");
        for byte in wire.chunks(1) {
            total += tap.observe(byte);
            total += tap.observe(b"");
        }
        assert_eq!(total, 4);
    }

    #[test]
    fn differential_oracle_matches_across_all_splits_and_empty_interleaving() {
        let sequences: &[&[u8]] = &[
            b"",
            b"\n",
            b"\r",
            b"\r\n",
            b"\n\n",
            b"\r\r",
            b"\r\n\r\n",
            b"\r\r\r\n\n",
            b"data: a\r\n",
            b"data: a\r\n\r\n",
            b"data: a\r\n\r\n\n",
            b"data: a\r\r",
            b"data: a\r\r\n",
            b"data: a\r\n\n",
            b"data: a\n\r\n",
            b"data: a\n\r",
            b"data: a\r\ndata: b\r\n\r\n",
            "event: x\rdata: 🌊\r\r\n\r\ndata: 中文\n\n\u{007f}tail".as_bytes(),
            b"a\rb\n\n",
            b"a\r\rb\r\n\r\nc\n\nd\r\n\ne\n\r\nf\n\rg\r\r\nh",
            b"\n\n\r\n\r\n: keepalive\n\n\xff\xfe\r\n\r\n",
        ];

        for &seq in sequences {
            if seq.is_empty() {
                assert_eq!(
                    FrameTap::new().observe(b""),
                    NaiveFrameTap::default().observe(b"")
                );
                continue;
            }
            for split in 1..=seq.len() {
                let mut fast = FrameTap::new();
                let mut naive = NaiveFrameTap::default();
                for chunk in seq.chunks(split) {
                    assert_eq!(
                        fast.observe(chunk),
                        naive.observe(chunk),
                        "mismatch on seq={seq:?}, split={split}, chunk={chunk:?}"
                    );
                    assert_eq!(
                        fast.observe(b""),
                        naive.observe(b""),
                        "empty-chunk mismatch on seq={seq:?}, split={split}"
                    );
                }
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::FrameTap;

    fn naive_observe(
        in_frame: &mut bool,
        line_has_bytes: &mut bool,
        after_cr: &mut bool,
        chunk: &[u8],
    ) -> usize {
        let mut frames = 0;
        for &byte in chunk {
            if byte == b'\n' && *after_cr {
                *after_cr = false;
            } else if byte == b'\n' || byte == b'\r' {
                if *line_has_bytes {
                    *line_has_bytes = false;
                } else if *in_frame {
                    frames += 1;
                    *in_frame = false;
                }
                *after_cr = byte == b'\r';
            } else {
                *in_frame = true;
                *line_has_bytes = true;
                *after_cr = false;
            }
        }
        frames
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_frame_tap_matches_naive_across_arbitrary_split() {
        let buf: [u8; 5] = kani::any();
        let len: usize = kani::any();
        let split: usize = kani::any();
        kani::assume(len <= buf.len());
        kani::assume(split <= len);
        // Restrict to the 4 equivalence classes of bytes observed by FrameTap
        // (`\r`, `\n`, and any non-delimiter byte) so CBMC proves all state
        // transitions exhaustively in seconds.
        for byte in &buf[..len] {
            kani::assume(*byte == b'\r' || *byte == b'\n' || *byte == b'a');
        }

        let mut fast = FrameTap::new();
        let (mut in_frame, mut line_has_bytes, mut after_cr) = (false, false, false);

        let first = &buf[..split];
        let second = &buf[split..len];

        assert_eq!(
            fast.observe(first),
            naive_observe(&mut in_frame, &mut line_has_bytes, &mut after_cr, first)
        );
        assert_eq!(
            fast.observe(second),
            naive_observe(&mut in_frame, &mut line_has_bytes, &mut after_cr, second)
        );
        assert_eq!(fast.in_frame, in_frame);
        assert_eq!(fast.line_has_bytes, line_has_bytes);
        assert_eq!(fast.after_cr, after_cr);
    }
}
