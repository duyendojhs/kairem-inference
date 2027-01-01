//! 1-byte chunk and split multi-byte UTF-8 safe WHATWG SSE decoder and encoder (I-07).

use std::fmt;

/// A decoded Server-Sent Event frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub retry: Option<u64>,
}

/// Failure modes for incremental SSE decoding and encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SseError {
    FrameTooLarge { limit: usize },
    InvalidUtf8,
    InvalidEventName,
}

impl fmt::Display for SseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { limit } => {
                write!(f, "SSE frame exceeds maximum size of {limit} bytes")
            }
            Self::InvalidUtf8 => f.write_str("SSE field contains invalid UTF-8"),
            Self::InvalidEventName => f.write_str("SSE event name cannot contain CR or LF"),
        }
    }
}

impl std::error::Error for SseError {}

#[derive(Default, Debug)]
struct FrameState {
    event: Option<String>,
    data: String,
    has_data: bool,
    id: Option<String>,
    retry: Option<u64>,
    frame_bytes: usize,
}

impl FrameState {
    fn process_line(&mut self, line: &[u8]) -> Result<(), SseError> {
        let (field, value) = match memchr::memchr(b':', line) {
            Some(0) => return Ok(()),
            Some(colon) => {
                let (field, rest) = line.split_at(colon);
                let raw = rest.strip_prefix(b":").unwrap_or(rest);
                (field, raw.strip_prefix(b" ").unwrap_or(raw))
            }
            None => (line, &[][..]),
        };

        match field {
            b"data" => {
                let text = std::str::from_utf8(value).map_err(|_| SseError::InvalidUtf8)?;
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(text);
                self.has_data = true;
            }
            b"event" => {
                let text = std::str::from_utf8(value).map_err(|_| SseError::InvalidUtf8)?;
                self.event = Some(text.to_owned());
            }
            b"id" => {
                let text = std::str::from_utf8(value).map_err(|_| SseError::InvalidUtf8)?;
                if !text.contains('\0') {
                    self.id = Some(text.to_owned());
                }
            }
            b"retry" => {
                let text = std::str::from_utf8(value).map_err(|_| SseError::InvalidUtf8)?;
                if text.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = text.parse::<u64>()
                {
                    self.retry = Some(ms);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self) -> Option<SseEvent> {
        self.frame_bytes = 0;
        let event = self.event.take();
        let id = self.id.take();
        let retry = self.retry.take();
        let data = std::mem::take(&mut self.data);
        let has_data = std::mem::replace(&mut self.has_data, false);
        if has_data {
            Some(SseEvent {
                event,
                data,
                id,
                retry,
            })
        } else {
            None
        }
    }
}

/// Incremental WHATWG-compliant SSE decoder safe across 1-byte chunks and split UTF-8 sequences.
#[derive(Debug)]
pub struct SseDecoder {
    max_frame_bytes: usize,
    line_buf: Vec<u8>,
    after_cr: bool,
    frame: FrameState,
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseDecoder {
    /// Default per-frame byte budget (1 MiB).
    pub const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024;

    /// Creates a decoder with [`Self::DEFAULT_MAX_FRAME_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_frame_bytes(Self::DEFAULT_MAX_FRAME_BYTES)
    }

    /// Creates a decoder enforcing a strict fail-closed `max_frame_bytes` limit.
    #[must_use]
    pub fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            line_buf: Vec::new(),
            after_cr: false,
            frame: FrameState::default(),
        }
    }

    /// Feeds an arbitrary byte chunk and returns all complete events produced.
    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<Vec<SseEvent>, SseError> {
        let mut events = Vec::new();

        while let Some(pos) = memchr::memchr2(b'\r', b'\n', chunk) {
            let (prefix, rest) = chunk.split_at(pos);
            let Some((&delim, tail)) = rest.split_first() else {
                break;
            };

            if !prefix.is_empty() {
                self.after_cr = false;
                self.push_line_bytes(prefix)?;
            }

            if delim == b'\n' && self.after_cr {
                self.after_cr = false;
            } else {
                if let Some(ev) = self.finish_line()? {
                    events.push(ev);
                }
                self.after_cr = delim == b'\r';
            }

            chunk = tail;
        }

        if !chunk.is_empty() {
            self.after_cr = false;
            self.push_line_bytes(chunk)?;
        }

        Ok(events)
    }

    /// Flushes any trailing line and pending event at stream EOF.
    pub fn finish(&mut self) -> Result<Option<SseEvent>, SseError> {
        self.after_cr = false;
        if !self.line_buf.is_empty() {
            let res = self.frame.process_line(&self.line_buf);
            self.line_buf.clear();
            res?;
        }
        Ok(self.frame.dispatch())
    }

    fn push_line_bytes(&mut self, bytes: &[u8]) -> Result<(), SseError> {
        let next = self.frame.frame_bytes.saturating_add(bytes.len());
        if next > self.max_frame_bytes {
            return Err(SseError::FrameTooLarge {
                limit: self.max_frame_bytes,
            });
        }
        self.frame.frame_bytes = next;
        self.line_buf.extend_from_slice(bytes);
        Ok(())
    }

    fn finish_line(&mut self) -> Result<Option<SseEvent>, SseError> {
        if self.line_buf.is_empty() {
            return Ok(self.frame.dispatch());
        }
        let res = self.frame.process_line(&self.line_buf);
        self.line_buf.clear();
        res?;
        Ok(None)
    }
}

/// Appends an encoded SSE event frame directly into `out` without allocating
/// an intermediate frame buffer.
///
/// Rejects event names containing CR (`\r`) or LF (`\n`) without modifying `out`,
/// and splits `data` across `\r\n`, `\n`, and bare `\r` so injected control lines
/// or bare CRs cannot leak into the emitted SSE wire frame.
pub fn encode_sse_event_into(
    out: &mut Vec<u8>,
    event: Option<&str>,
    data: &str,
) -> Result<(), SseError> {
    if let Some(name) = event
        && memchr::memchr2(b'\r', b'\n', name.as_bytes()).is_some()
    {
        return Err(SseError::InvalidEventName);
    }

    if let Some(name) = event {
        out.extend_from_slice(b"event: ");
        out.extend_from_slice(name.as_bytes());
        out.push(b'\n');
    }

    let mut rest = data.as_bytes();
    loop {
        out.extend_from_slice(b"data: ");
        match memchr::memchr2(b'\r', b'\n', rest) {
            Some(pos) => {
                let (line, rem) = rest.split_at(pos);
                out.extend_from_slice(line);
                out.push(b'\n');
                let Some((&delim, after_delim)) = rem.split_first() else {
                    break;
                };
                rest = if delim == b'\r' {
                    after_delim.strip_prefix(b"\n").unwrap_or(after_delim)
                } else {
                    after_delim
                };
            }
            None => {
                out.extend_from_slice(rest);
                out.push(b'\n');
                break;
            }
        }
    }
    out.push(b'\n');
    Ok(())
}

/// Encodes an SSE event frame with optional `event:` header and normalized `data:` lines.
///
/// Rejects event names containing CR (`\r`) or LF (`\n`) and splits `data` across
/// `\r\n`, `\n`, and bare `\r` so injected control lines or bare CRs cannot leak
/// into the emitted SSE wire frame.
pub fn encode_sse_event(event: Option<&str>, data: &str) -> Result<Vec<u8>, SseError> {
    let mut out = Vec::with_capacity(data.len());
    encode_sse_event_into(&mut out, event, data)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{SseDecoder, SseError, SseEvent, encode_sse_event, encode_sse_event_into};

    fn decode_all(wire: &[u8], chunk_size: usize) -> Vec<SseEvent> {
        let mut decoder = SseDecoder::default();
        let mut out = Vec::new();
        for chunk in wire.chunks(chunk_size) {
            out.extend(decoder.feed(chunk).expect("valid chunk"));
            out.extend(decoder.feed(b"").expect("empty chunk"));
        }
        if let Some(last) = decoder.finish().expect("finish") {
            out.push(last);
        }
        out
    }

    #[test]
    fn one_byte_chunks_split_multibyte_utf8_and_mixed_line_endings() {
        let wire = concat!(
            ": keepalive comment\n",
            "event: delta\r\n",
            "id: evt-1\r",
            "retry: 2500\n",
            "data: Tiếng Việt\r\n",
            "data: 中文 🌊\n",
            "\r\n",
            "data:  two leading spaces\r\r",
            "data:bare-no-space\n\n",
            "data: trailing-eof 🌊"
        )
        .as_bytes();

        let expected = vec![
            SseEvent {
                event: Some(String::from("delta")),
                data: String::from("Tiếng Việt\n中文 🌊"),
                id: Some(String::from("evt-1")),
                retry: Some(2500),
            },
            SseEvent {
                event: None,
                data: String::from(" two leading spaces"),
                id: None,
                retry: None,
            },
            SseEvent {
                event: None,
                data: String::from("bare-no-space"),
                id: None,
                retry: None,
            },
            SseEvent {
                event: None,
                data: String::from("trailing-eof 🌊"),
                id: None,
                retry: None,
            },
        ];

        for chunk_size in [1, 2, 3, 5, 7, wire.len()] {
            assert_eq!(
                decode_all(wire, chunk_size),
                expected,
                "failed at chunk_size={chunk_size}"
            );
        }
    }

    #[test]
    fn whatwg_field_rules_comments_unknowns_nul_id_and_retry_validation() {
        let wire = concat!(
            ": comment only\n\n",
            "event: orphan\n\n",
            "unknown: ignored\n",
            "id: good-id\n",
            "id: bad\0id\n",
            "retry: +100\n",
            "retry: 10ms\n",
            "retry: \n",
            "retry: 99999999999999999999999999\n",
            "retry: 42\n",
            "data\n",
            "data:\n",
            "\n"
        )
        .as_bytes();

        let events = decode_all(wire, 1);
        assert_eq!(
            events,
            vec![SseEvent {
                event: None,
                data: String::from("\n"),
                id: Some(String::from("good-id")),
                retry: Some(42),
            }]
        );
    }

    #[test]
    fn cr_followed_by_next_line_and_finish_without_blank_line() {
        // Non-empty prefix clears after_cr before a subsequent LF.
        let mut dec = SseDecoder::new();
        assert!(dec.feed(b"data: a\r").expect("a").is_empty());
        let events = dec.feed(b"data: b\n\n").expect("b");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "a\nb");

        // Split non-delimiter tail clears after_cr across chunk boundaries.
        let mut dec = SseDecoder::new();
        assert!(dec.feed(b"data: a\r").expect("a").is_empty());
        assert!(dec.feed(b"data: b").expect("b partial").is_empty());
        let events = dec.feed(b"\n\n").expect("end");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "a\nb");

        // finish() flushes pending frame without trailing blank line.
        let mut decoder = SseDecoder::new();
        assert!(decoder.feed(b"data: a\r").expect("a").is_empty());
        assert!(decoder.feed(b"data: b\n").expect("b").is_empty());
        let last = decoder.finish().expect("finish").expect("pending event");
        assert_eq!(last.data, "a\nb");
        assert_eq!(decoder.finish().expect("second finish"), None);
    }

    #[test]
    fn frame_too_large_is_fail_closed_for_single_and_multi_line_frames() {
        // Exact boundary passes; 1 byte over fails.
        let mut dec = SseDecoder::with_max_frame_bytes(10);
        let events = dec.feed(b"data: 1234\n\ndata: 5678\n\n").expect("fits");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].data, "1234");
        assert_eq!(events[1].data, "5678");

        // Single line without newline exceeding limit fails immediately.
        let mut dec = SseDecoder::with_max_frame_bytes(10);
        let err = dec.feed(b"data: 12345").expect_err("too large");
        assert_eq!(err, SseError::FrameTooLarge { limit: 10 });
        assert_eq!(
            err.to_string(),
            "SSE frame exceeds maximum size of 10 bytes"
        );

        // Multi-line frame exceeding combined limit fails.
        let mut dec = SseDecoder::with_max_frame_bytes(10);
        assert!(dec.feed(b"data: 1\n").expect("first line").is_empty());
        let err = dec.feed(b"data: 2\n").expect_err("combined exceeds 10");
        assert_eq!(err, SseError::FrameTooLarge { limit: 10 });
    }

    #[test]
    fn invalid_utf8_rejected_across_all_fields_and_at_eof() {
        for bad in [
            b"data: \xff\n\n".as_slice(),
            b"event: \xfe\ndata: ok\n\n".as_slice(),
            b"id: \x80\ndata: ok\n\n".as_slice(),
            b"retry: \xc0\xaf\ndata: ok\n\n".as_slice(),
        ] {
            let mut dec = SseDecoder::new();
            let err = dec.feed(bad).expect_err("invalid utf-8");
            assert_eq!(err, SseError::InvalidUtf8);
            assert_eq!(err.to_string(), "SSE field contains invalid UTF-8");
        }

        // Trailing partial line with invalid UTF-8 fails on finish().
        let mut dec = SseDecoder::new();
        assert!(dec.feed(b"data: \xf0\x9f").expect("buffered").is_empty());
        assert_eq!(
            dec.finish().expect_err("eof invalid"),
            SseError::InvalidUtf8
        );
    }

    #[test]
    fn encode_sse_event_round_trips_empty_single_and_multiline_payloads() {
        let cases = [
            (None, "", "data: \n\n", ""),
            (
                Some("message"),
                "hello",
                "event: message\ndata: hello\n\n",
                "hello",
            ),
            (
                Some("delta"),
                "Tiếng Việt\n中文\n🌊",
                "event: delta\ndata: Tiếng Việt\ndata: 中文\ndata: 🌊\n\n",
                "Tiếng Việt\n中文\n🌊",
            ),
            (None, "line1\n", "data: line1\ndata: \n\n", "line1\n"),
            (None, "line1\r\n", "data: line1\ndata: \n\n", "line1\n"),
            (None, "line1\r", "data: line1\ndata: \n\n", "line1\n"),
        ];

        for (event, data, expected_wire, expected_decoded) in cases {
            let encoded = encode_sse_event(event, data).expect("valid event");
            assert_eq!(encoded, expected_wire.as_bytes());
            assert!(!encoded.contains(&b'\r'));
            let decoded = decode_all(&encoded, 1);
            assert_eq!(
                decoded,
                vec![SseEvent {
                    event: event.map(str::to_owned),
                    data: expected_decoded.to_owned(),
                    id: None,
                    retry: None,
                }]
            );
        }
    }

    #[test]
    fn encode_sse_event_rejects_control_newlines_and_prevents_cr_injection() {
        for bad_event in ["bad\nevent", "bad\revent", "bad\r\nevent", "\n", "\r"] {
            let err = encode_sse_event(Some(bad_event), "ok").expect_err("reject CR/LF");
            assert_eq!(err, SseError::InvalidEventName);
            assert_eq!(err.to_string(), "SSE event name cannot contain CR or LF");
        }

        let hostile_data = "safe\r\nevent: hijacked\rid: spoofed\n\nretry: 1\r";
        let encoded = encode_sse_event(Some("delta"), hostile_data).expect("encode hostile data");
        assert!(
            !encoded.contains(&b'\r'),
            "emitted wire frame must never contain bare CR"
        );
        assert_eq!(
            encoded,
            b"event: delta\ndata: safe\ndata: event: hijacked\ndata: id: spoofed\ndata: \ndata: retry: 1\ndata: \n\n"
        );

        let decoded = decode_all(&encoded, 1);
        assert_eq!(
            decoded,
            vec![SseEvent {
                event: Some(String::from("delta")),
                data: String::from("safe\nevent: hijacked\nid: spoofed\n\nretry: 1\n"),
                id: None,
                retry: None,
            }]
        );
    }

    #[test]
    fn encode_sse_event_into_appends_and_leaves_buffer_untouched_on_error() {
        let mut buf = b"prefix\n".to_vec();
        assert_eq!(
            encode_sse_event_into(&mut buf, Some("bad\nevent"), "ignored"),
            Err(SseError::InvalidEventName)
        );
        assert_eq!(buf, b"prefix\n");

        encode_sse_event_into(&mut buf, Some("delta"), "a\r\nb").expect("first frame");
        encode_sse_event_into(&mut buf, None, "[DONE]").expect("second frame");
        assert_eq!(
            buf,
            b"prefix\nevent: delta\ndata: a\ndata: b\n\ndata: [DONE]\n\n"
        );
    }
}
