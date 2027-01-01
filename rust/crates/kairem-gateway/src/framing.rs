//! Ollama native streaming uses one JSON record per line, without SSE fields.
use kairem_ir::Dialect;
use kairem_sse::{FrameTap, SseDecoder, SseError, SseEvent};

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
}

#[cfg(not(kani))]
#[inline]
fn find_byte(needle: u8, haystack: &[u8]) -> Option<usize> {
    memchr::memchr(needle, haystack)
}

#[cfg(kani)]
use kani_scan::find_byte;

pub(crate) enum WireTap {
    Sse(FrameTap),
    Ndjson { nonempty: bool },
}

impl WireTap {
    pub fn new(dialect: Dialect) -> Self {
        match dialect {
            Dialect::Ollama => Self::Ndjson { nonempty: false },
            _ => Self::Sse(FrameTap::new()),
        }
    }

    pub fn observe(&mut self, bytes: &[u8]) -> usize {
        match self {
            Self::Sse(tap) => tap.observe(bytes),
            Self::Ndjson { nonempty } => {
                let mut lines = 0;
                let mut rest = bytes;
                while let Some(pos) = find_byte(b'\n', rest) {
                    let (line, tail) = rest.split_at(pos);
                    let Some((_, after_nl)) = tail.split_first() else {
                        break;
                    };
                    if *nonempty || line.iter().any(|b| !b.is_ascii_whitespace()) {
                        lines += 1;
                        *nonempty = false;
                    }
                    rest = after_nl;
                }
                if !*nonempty && rest.iter().any(|b| !b.is_ascii_whitespace()) {
                    *nonempty = true;
                }
                lines
            }
        }
    }
}

pub(crate) enum Decoder {
    Sse(SseDecoder),
    Ndjson(Vec<u8>),
}

impl Decoder {
    pub fn new(dialect: Dialect) -> Self {
        match dialect {
            Dialect::Ollama => Self::Ndjson(Vec::new()),
            _ => Self::Sse(SseDecoder::new()),
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, SseError> {
        match self {
            Self::Sse(decoder) => decoder.feed(bytes),
            Self::Ndjson(line) => {
                let mut frames = Vec::new();
                for part in bytes.split_inclusive(|&b| b == b'\n') {
                    let data = part.strip_suffix(b"\n").unwrap_or(part);
                    let limit = SseDecoder::DEFAULT_MAX_FRAME_BYTES;
                    if line.len().saturating_add(data.len()) > limit {
                        return Err(SseError::FrameTooLarge { limit });
                    }
                    line.extend_from_slice(data);
                    if part.ends_with(b"\n")
                        && let Some(frame) = take_line(line)?
                    {
                        frames.push(frame);
                    }
                }
                Ok(frames)
            }
        }
    }

    pub fn finish(&mut self) -> Result<Option<SseEvent>, SseError> {
        match self {
            Self::Sse(decoder) => decoder.finish(),
            Self::Ndjson(line) => take_line(line),
        }
    }
}

fn take_line(line: &mut Vec<u8>) -> Result<Option<SseEvent>, SseError> {
    let data = String::from_utf8(std::mem::take(line)).map_err(|_| SseError::InvalidUtf8)?;
    if data.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(SseEvent {
        data,
        event: None,
        id: None,
        retry: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::WireTap;
    use kairem_ir::Dialect;

    fn naive_ndjson_observe(nonempty: &mut bool, bytes: &[u8]) -> usize {
        let mut lines = 0;
        for &byte in bytes {
            if byte == b'\n' {
                lines += usize::from(std::mem::take(nonempty));
            } else if !byte.is_ascii_whitespace() {
                *nonempty = true;
            }
        }
        lines
    }

    #[test]
    fn simd_ndjson_tap_matches_naive_oracle_across_all_chunk_splits() {
        let streams: &[&[u8]] = &[
            b"",
            b"\n\n   \r\t\n",
            b"{\"a\":1}\n\n  \r\n{\"b\":2}\n   {\"c\":3}\r\n\t \n{\"tail\":4}",
            b"   \r{\"split\":true}\n{\"second\":2}\n\n",
        ];

        for &stream in streams {
            for chunk_size in 1..=stream.len().max(1) {
                let mut tap = WireTap::new(Dialect::Ollama);
                let mut naive_nonempty = false;
                for chunk in stream.chunks(chunk_size) {
                    assert_eq!(
                        tap.observe(chunk),
                        naive_ndjson_observe(&mut naive_nonempty, chunk),
                        "stream={stream:?} chunk_size={chunk_size}"
                    );
                    assert_eq!(tap.observe(b""), 0);
                }
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::WireTap;

    fn naive_ndjson(nonempty: &mut bool, bytes: &[u8]) -> usize {
        let mut lines = 0;
        for &byte in bytes {
            if byte == b'\n' {
                lines += usize::from(std::mem::take(nonempty));
            } else if !byte.is_ascii_whitespace() {
                *nonempty = true;
            }
        }
        lines
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ndjson_tap_matches_naive_across_arbitrary_split() {
        let buf: [u8; 4] = kani::any();
        let len: usize = kani::any();
        let split: usize = kani::any();
        let init_nonempty: bool = kani::any();
        kani::assume(len <= buf.len());
        kani::assume(split <= len);
        // Representative bytes covering all NDJSON tap equivalence classes:
        // LF delimiter, ASCII whitespace (space, tab, CR), non-whitespace ASCII,
        // and non-ASCII UTF-8 byte.
        for byte in &buf[..len] {
            kani::assume(matches!(*byte, b'\n' | b' ' | b'\t' | b'\r' | b'{' | 0x80));
        }

        let mut tap = WireTap::Ndjson {
            nonempty: init_nonempty,
        };
        let mut naive_nonempty = init_nonempty;

        let first = &buf[..split];
        let second = &buf[split..len];

        assert_eq!(tap.observe(first), naive_ndjson(&mut naive_nonempty, first));
        assert_eq!(
            tap.observe(second),
            naive_ndjson(&mut naive_nonempty, second)
        );
        assert!(matches!(tap, WireTap::Ndjson { nonempty } if nonempty == naive_nonempty));
    }
}
