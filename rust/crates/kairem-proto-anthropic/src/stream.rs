use super::*;

type Frames = Vec<(Option<&'static str>, String)>;

#[derive(PartialEq)]
enum Block {
    Text,
    Thinking,
    Tool(usize),
}

/// Per-response state for translating canonical deltas into Messages SSE.
#[derive(Default)]
pub struct MessageStream {
    started: bool,
    closed: bool,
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

    pub fn push(&mut self, event: &StreamEvent) -> Result<Frames, CodecError> {
        if self.closed || (self.reason.is_some() && !matches!(event, StreamEvent::Usage { .. })) {
            return Err(CodecError::UnsupportedFeature("event after finish".into()));
        }
        let mut out = Vec::new();
        if !self.started {
            self.started = true;
            if !matches!(event, StreamEvent::MessageStart { .. }) {
                out.extend(AnthropicCodec::encode_at(
                    &StreamEvent::MessageStart {
                        id: String::new(),
                        model: String::new(),
                    },
                    Some(0),
                )?);
            }
        } else if matches!(event, StreamEvent::MessageStart { .. }) {
            return Err(CodecError::UnsupportedFeature(
                "duplicate message_start".into(),
            ));
        }
        match event {
            StreamEvent::MessageStart { .. } => {}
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
            StreamEvent::Usage { usage } => {
                self.usage = Some(*usage);
                return Ok(out);
            }
            StreamEvent::Done { finish_reason } => {
                self.close_block(&mut out);
                self.reason = Some(finish_reason.clone());
                return Ok(out);
            }
        }
        out.extend(AnthropicCodec::encode_at(event, Some(self.index))?);
        Ok(out)
    }

    /// OpenAI usage can arrive after the finish reason. Emit one combined
    /// message_delta at EOF, and never certify a truncated response as complete.
    pub fn finish(&mut self) -> Result<Frames, CodecError> {
        if self.closed || !self.started {
            return Ok(Vec::new());
        }
        let reason = self
            .reason
            .as_ref()
            .ok_or(CodecError::MissingField("finish_reason"))?;
        let delta = AnthMessageDeltaSer {
            kind: "message_delta",
            delta: AnthMessageDeltaBodySer {
                stop_reason: Some(encode_stop_reason(reason)),
            },
            usage: Some(AnthUsage::from_canonical(self.usage.unwrap_or_default())),
        };
        self.closed = true;
        Ok(vec![
            (
                Some("message_delta"),
                serde_json::to_string(&delta).map_err(json_err)?,
            ),
            (Some("message_stop"), r#"{"type":"message_stop"}"#.into()),
        ])
    }
}
