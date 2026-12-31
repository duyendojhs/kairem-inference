#![no_main]
#![forbid(unsafe_code)]

use kairem_sse::{SseDecoder, SseError, SseEvent};
use libfuzzer_sys::fuzz_target;

const MAX_FRAME_BYTES: usize = 4096;

fn decode_whole(data: &[u8]) -> Result<Vec<SseEvent>, SseError> {
    let mut decoder = SseDecoder::with_max_frame_bytes(MAX_FRAME_BYTES);
    let mut events = decoder.feed(data)?;
    if let Some(tail) = decoder.finish()? {
        events.push(tail);
    }
    Ok(events)
}

fn decode_bytewise(data: &[u8]) -> Result<Vec<SseEvent>, SseError> {
    let mut decoder = SseDecoder::with_max_frame_bytes(MAX_FRAME_BYTES);
    let mut events = decoder.feed(&[])?;
    for byte in data.chunks(1) {
        events.extend(decoder.feed(byte)?);
        events.extend(decoder.feed(&[])?);
    }
    if let Some(tail) = decoder.finish()? {
        events.push(tail);
    }
    Ok(events)
}

fuzz_target!(|data: &[u8]| {
    let whole = decode_whole(data);
    let bytewise = decode_bytewise(data);
    assert_eq!(whole, bytewise);
});
