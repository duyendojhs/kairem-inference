//! Ollama native streaming uses one JSON record per line, without SSE fields.
use kairem_ir::Dialect;
use kairem_sse::{FrameTap, SseDecoder, SseError, SseEvent};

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
                for &byte in bytes {
                    if byte == b'\n' {
                        lines += usize::from(std::mem::take(nonempty));
                    } else if !byte.is_ascii_whitespace() {
                        *nonempty = true;
                    }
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
