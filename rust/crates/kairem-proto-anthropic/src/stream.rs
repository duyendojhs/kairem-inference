use super::*;

type Frames = Vec<(Option<&'static str>, String)>;

#[derive(PartialEq)]
enum Block {
    Text,
    Thinking,
    Tool(usize),
}

fn merge_usage(prev: Usage, next: Usage) -> Usage {
    let pick = |new: u64, old: u64| if new == 0 { old } else { new };
    let prompt = pick(next.prompt_tokens, prev.prompt_tokens);
    let completion = pick(next.completion_tokens, prev.completion_tokens);
    let total = if prompt != 0 || completion != 0 {
        prompt.saturating_add(completion)
    } else {
        pick(next.total_tokens, prev.total_tokens)
    };
    Usage {
        prompt_tokens: prompt,
        completion_tokens: completion,
        total_tokens: total,
        reasoning_tokens: next.reasoning_tokens.or(prev.reasoning_tokens),
        cache_read_tokens: match next.cache_read_tokens {
            Some(value) if value != 0 => Some(value),
            _ => prev.cache_read_tokens.or(next.cache_read_tokens),
        },
    }
}

/// Per-response state for translating canonical deltas into Messages SSE.
#[derive(Default)]
pub struct MessageStream {
    started: bool,
    closed: bool,
    pending_start: Option<(String, String)>,
    index: usize,
    block: Option<Block>,
    reason: Option<FinishReason>,
    usage: Option<Usage>,
}

impl MessageStream {
    fn close_block(&mut self, out: &mut Frames) {
        if self.block.take().is_some() {
            out.push((
                Some("content_block_stop"),
                format!(r#"{{"type":"content_block_stop","index":{}}}"#, self.index),
            ));
            self.index += 1;
        }
    }

    fn ensure_block(&mut self, kind: Block, out: &mut Frames) {
        if self.block.as_ref() == Some(&kind) {
            return;
        }
        self.close_block(out);
        let content = match kind {
            Block::Text => r#"{"type":"text","text":""}"#,
            Block::Thinking => r#"{"type":"thinking","thinking":""}"#,
            Block::Tool(_) => unreachable!("tool starts carry their own metadata"),
        };
        self.block = Some(kind);
        out.push((
            Some("content_block_start"),
            format!(
                r#"{{"type":"content_block_start","index":{},"content_block":{content}}}"#,
                self.index
            ),
        ));
    }

    fn ensure_started(&mut self, out: &mut Frames) -> Result<(), CodecError> {
        if self.started {
            return Ok(());
        }
        let (id, model) = self.pending_start.take().unwrap_or_default();
        let start = StreamEvent::MessageStart { id, model };
        out.extend(AnthropicCodec::encode_at(
            &start,
            None,
            Some(self.usage.unwrap_or_default()),
        )?);
        self.started = true;
        Ok(())
    }

    pub fn push(&mut self, event: &StreamEvent) -> Result<Frames, CodecError> {
        if self.closed || (self.reason.is_some() && !matches!(event, StreamEvent::Usage { .. })) {
            return Err(CodecError::UnsupportedFeature("event after finish".into()));
        }
        let mut out = Vec::new();
        match event {
            StreamEvent::MessageStart { id, model } => {
                if self.started || self.pending_start.is_some() || self.usage.is_some() {
                    return Err(CodecError::UnsupportedFeature(
                        "duplicate message_start".into(),
                    ));
                }
                self.pending_start = Some((id.clone(), model.clone()));
                return Ok(out);
            }
            StreamEvent::Usage { usage } => {
                self.usage = Some(match self.usage {
                    Some(prev) => merge_usage(prev, *usage),
                    None => *usage,
                });
                return Ok(out);
            }
            _ => {}
        }
        self.ensure_started(&mut out)?;
        match event {
            StreamEvent::MessageStart { .. } | StreamEvent::Usage { .. } => unreachable!(),
            StreamEvent::TextDelta { .. } => self.ensure_block(Block::Text, &mut out),
            StreamEvent::ThinkingDelta { .. } => self.ensure_block(Block::Thinking, &mut out),
            StreamEvent::ToolCallStart { index, .. } => {
                self.close_block(&mut out);
                self.block = Some(Block::Tool(*index));
            }
            StreamEvent::ToolCallDelta { index, .. } => {
                if self.block != Some(Block::Tool(*index)) {
                    return Err(CodecError::UnsupportedFeature("inactive tool block".into()));
                }
            }
            StreamEvent::Done { finish_reason } => {
                self.close_block(&mut out);
                self.reason = Some(finish_reason.clone());
                return Ok(out);
            }
        }
        out.extend(AnthropicCodec::encode_at(event, Some(self.index), None)?);
        Ok(out)
    }

    /// OpenAI usage can arrive after the finish reason. Emit one combined
    /// message_delta at EOF, and never certify a truncated response as complete.
    pub fn finish(&mut self) -> Result<Frames, CodecError> {
        if self.closed {
            return Ok(Vec::new());
        }
        if !self.started && self.pending_start.is_none() && self.usage.is_none() {
            return Ok(Vec::new());
        }
        let reason = self
            .reason
            .clone()
            .ok_or(CodecError::MissingField("finish_reason"))?;
        let mut out = Vec::new();
        self.ensure_started(&mut out)?;
        let delta = AnthMessageDeltaSer {
            kind: "message_delta",
            delta: AnthMessageDeltaBodySer {
                stop_reason: Some(encode_stop_reason(&reason)),
            },
            usage: Some(AnthUsage::from_canonical(self.usage.unwrap_or_default())),
        };
        self.closed = true;
        out.push((
            Some("message_delta"),
            serde_json::to_string(&delta).map_err(json_err)?,
        ));
        out.push((Some("message_stop"), r#"{"type":"message_stop"}"#.into()));
        Ok(out)
    }
}
