//! Offline adapter used by the official SDK compatibility tests.

#![forbid(unsafe_code)]

use kairem_gateway::pipeline::{GatewayRoute, StreamTranslator};
use kairem_ir::Dialect;
use std::io::{self, Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let route = match std::env::args().nth(1).as_deref() {
        Some("openai") => GatewayRoute::direct(Dialect::Anthropic, Dialect::OpenAi),
        Some("anthropic") => GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
        _ => return Err("expected target dialect".into()),
    };
    let mut translator = StreamTranslator::new(route);
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input)?;
    let mut output = io::stdout().lock();
    for byte in input.chunks(1) {
        output.write_all(&translator.feed(byte)?)?;
    }
    output.write_all(&translator.finish()?)?;
    Ok(())
}
