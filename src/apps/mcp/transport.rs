//! stdio transport: newline-delimited JSON-RPC on stdin/stdout. Logs go to stderr only.

use std::io::{BufRead, Write};

use serde_json::Value;

use super::protocol::{RpcError, code, failure};
use super::server::McpServer;

/// Maximum accepted message size. Larger lines are discarded without buffering them.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

enum Line {
    Message(String),
    TooLong,
    Eof,
}

/// Read one `\n`-terminated line, never holding more than `MAX_MESSAGE_BYTES` in memory.
fn read_bounded_line(reader: &mut impl BufRead) -> std::io::Result<Line> {
    let mut buf: Vec<u8> = Vec::new();
    let mut overflow = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if buf.is_empty() && !overflow {
                Line::Eof
            } else if overflow {
                Line::TooLong
            } else {
                Line::Message(String::from_utf8_lossy(&buf).into_owned())
            });
        }
        let (chunk, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (available.get(..i).unwrap_or_default(), true),
            None => (available, false),
        };
        if !overflow {
            if buf.len() + chunk.len() > MAX_MESSAGE_BYTES {
                overflow = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let consumed = chunk.len() + usize::from(found_newline);
        reader.consume(consumed);
        if found_newline {
            return Ok(if overflow {
                Line::TooLong
            } else {
                match String::from_utf8(buf) {
                    Ok(s) => Line::Message(s),
                    Err(_) => Line::Message(String::from("\u{0}")), // forces a parse error
                }
            });
        }
    }
}

/// Serve until stdin closes.
pub fn serve(
    server: &mut McpServer,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> std::io::Result<()> {
    loop {
        let reply = match read_bounded_line(input)? {
            Line::Eof => return Ok(()),
            Line::TooLong => Some(
                failure(
                    &Value::Null,
                    &RpcError::new(code::INVALID_REQUEST, "Message too large"),
                )
                .to_string(),
            ),
            Line::Message(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    server.handle_message(trimmed)
                }
            }
        };
        if let Some(reply) = reply {
            output.write_all(reply.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}
