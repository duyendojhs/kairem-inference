#![no_main]

use kairem_sse::FrameTap;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        let mut tap = FrameTap::new();
        assert_eq!(tap.observe(&[]), 0);
        return;
    }

    let split = usize::from(data[0] % 16) + 1;
    let wire = &data[1..];

    let mut whole = FrameTap::new();
    let whole_frames = whole.observe(wire);

    let mut chunked = FrameTap::new();
    let mut chunked_frames = chunked.observe(&[]);
    for chunk in wire.chunks(split) {
        chunked_frames += chunked.observe(chunk);
        chunked_frames += chunked.observe(&[]);
    }

    let mut bytewise = FrameTap::new();
    let mut bytewise_frames = 0usize;
    for byte in wire.chunks(1) {
        bytewise_frames += bytewise.observe(byte);
    }

    assert_eq!(whole_frames, chunked_frames);
    assert_eq!(whole, chunked);
    assert_eq!(whole_frames, bytewise_frames);
    assert_eq!(whole, bytewise);
});
