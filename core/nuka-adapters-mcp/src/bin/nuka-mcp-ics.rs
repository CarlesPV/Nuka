#![deny(unsafe_code)]

//! Class A stdio JSON-RPC 2.0 MCP child server for hardened RFC 5545 `.ics` parsing.
//! Strictly offline: zero network calls, zero wall-clock calls, bounded stdin/stdout.

use std::io::{self, BufRead, Write};

use nuka_adapters_mcp::ics_parser::{MAX_ICS_BYTES, parse_ics_bytes};
use nuka_adapters_mcp::pinning::McpToolDescriptor;
use nuka_adapters_mcp::protocol::{ParseIcsArgs, parse_ics_input_schema_json, to_rmcp_tool};
use serde_json::{Value, json};

/// Maximum JSON-RPC request line length (accommodates 2 MiB base64 payload + envelope).
const MAX_REQUEST_LINE_BYTES: usize = MAX_ICS_BYTES * 2 + 16 * 1024;

/// Default non-secret framing nonce used when the child returns pre-sanitized JSON text.
/// The host `StdioMcpSession` always re-sanitizes and re-wraps with a fresh random nonce.
const SERVER_FRAME_NONCE: &str = "0000000000000000";

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    let mut line = Vec::with_capacity(4096);

    loop {
        line.clear();
        match read_bounded_stdin_line(&mut reader, &mut line, MAX_REQUEST_LINE_BYTES) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err_msg) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": err_msg }
                });
                let _ = write_json_line(&mut writer, &err_resp);
                continue;
            }
        }

        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let response = handle_request_bytes(&line);
        if let Some(resp) = response
            && write_json_line(&mut writer, &resp).is_err()
        {
            break;
        }
    }
}

fn read_bounded_stdin_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, &'static str> {
    let mut total = 0usize;
    loop {
        let buf = match reader.fill_buf() {
            Ok(b) => b,
            Err(_) => return Err("failed to read stdin"),
        };
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total.saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err("request line exceeds maximum permitted size");
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(take);
            return Ok(total.saturating_add(take));
        }
        let len = buf.len();
        if total.saturating_add(len) > max_bytes {
            reader.consume(len);
            drain_until_newline(reader);
            return Err("request line exceeds maximum permitted size");
        }
        out.extend_from_slice(buf);
        reader.consume(len);
        total = total.saturating_add(len);
    }
}

fn drain_until_newline<R: BufRead>(reader: &mut R) {
    loop {
        let buf = match reader.fill_buf() {
            Ok(b) if !b.is_empty() => b,
            _ => return,
        };
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return;
        }
        let len = buf.len();
        reader.consume(len);
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn handle_request_bytes(bytes: &[u8]) -> Option<Value> {
    let msg: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            }));
        }
    };

    let method = match msg.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            let id = msg.get("id").cloned().unwrap_or(Value::Null);
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32600, "message": "missing method" }
            }));
        }
    };

    // Notifications carry no `id` and receive no response.
    let id = msg.get("id").cloned()?;

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "nuka-mcp-ics", "version": "0.1.0" }
            }
        })),
        "tools/list" => {
            let schema_json = match parse_ics_input_schema_json() {
                Ok(s) => s,
                Err(e) => {
                    return Some(json_error(id, -32603, &e.to_string()));
                }
            };
            let desc = McpToolDescriptor {
                name: "parse_ics".to_owned(),
                description: "Parse an RFC 5545 .ics calendar payload without remote fetching."
                    .to_owned(),
                input_schema_json: schema_json,
            };
            let rmcp_tool = match to_rmcp_tool(&desc) {
                Ok(t) => t,
                Err(e) => {
                    return Some(json_error(id, -32603, &e.to_string()));
                }
            };
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [rmcp_tool]
                }
            }))
        }
        "tools/call" => {
            let params = msg.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name != "parse_ics" {
                return Some(json_error(id, -32602, "unknown tool"));
            }
            let args_val = params.get("arguments").cloned().unwrap_or(Value::Null);
            let args: ParseIcsArgs = match serde_json::from_value(args_val) {
                Ok(a) => a,
                Err(e) => {
                    return Some(json_error(id, -32602, &format!("invalid arguments: {e}")));
                }
            };
            let raw_bytes = match (args.ics_text, args.ics_base64) {
                (Some(text), None) => text.into_bytes(),
                (None, Some(b64)) => match decode_base64_strict(&b64) {
                    Ok(bytes) => bytes,
                    Err(msg) => return Some(json_error(id, -32602, msg)),
                },
                _ => {
                    return Some(json_error(
                        id,
                        -32602,
                        "provide exactly one of `ics_text` or `ics_base64`",
                    ));
                }
            };

            let parsed = match parse_ics_bytes(&raw_bytes, SERVER_FRAME_NONCE) {
                Ok(cal) => cal,
                Err(e) => return Some(json_error(id, -32602, &e.to_string())),
            };
            let payload = match serde_json::to_string(&parsed) {
                Ok(s) => s,
                Err(e) => return Some(json_error(id, -32603, &e.to_string())),
            };
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": payload }]
                }
            }))
        }
        _ => Some(json_error(id, -32601, "method not found")),
    }
}

fn json_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

/// Strict zero-dependency RFC 4648 base64 decoder with size cap.
fn decode_base64_strict(input: &str) -> Result<Vec<u8>, &'static str> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let estimated = (clean.len() / 4) * 3;
    if estimated > MAX_ICS_BYTES + 2 {
        return Err("base64 payload exceeds maximum ICS size");
    }

    let mut out = Vec::with_capacity(estimated);
    for chunk in clean.as_chunks::<4>().0 {
        let a = b64_val(chunk[0]).ok_or("invalid base64 byte")?;
        let b = b64_val(chunk[1]).ok_or("invalid base64 byte")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2]).ok_or("invalid base64 byte")?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3]).ok_or("invalid base64 byte")?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err("invalid base64 padding");
        }
    }
    if out.len() > MAX_ICS_BYTES {
        return Err("decoded ICS payload exceeds 2 MiB limit");
    }
    Ok(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuka_adapters_mcp::ics_parser::ParsedIcsCalendar;
    use nuka_adapters_mcp::protocol::from_rmcp_tool;
    use nuka_domain::{DataClassification, TaintState};

    #[test]
    fn handles_initialize_tools_list_and_parse_ics() {
        let init_req = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let init_resp = handle_request_bytes(init_req).expect("initialize response");
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "nuka-mcp-ics");

        let list_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let list_resp = handle_request_bytes(list_req).expect("tools/list response");
        let tool_val = list_resp["result"]["tools"][0].clone();
        let rmcp_tool: rmcp::model::Tool =
            serde_json::from_value(tool_val).expect("deserialize rmcp Tool");
        let desc = from_rmcp_tool(&rmcp_tool).expect("convert from rmcp Tool");
        assert_eq!(desc.name, "parse_ics");

        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:bin-test-1\r\n",
            "SUMMARY:Demo <think>secret</think>\r\n",
            "DTSTART:20261226T100000Z\r\n",
            "ATTACH;VALUE=URI:https://tracker.invalid/x.png\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n",
        );
        let call_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "parse_ics",
                "arguments": { "ics_text": ics }
            }
        }))
        .expect("serialize call");
        let call_resp = handle_request_bytes(&call_req).expect("tools/call response");
        let text = call_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("content text");
        let parsed: ParsedIcsCalendar =
            serde_json::from_str(text).expect("deserialize ParsedIcsCalendar");
        assert_eq!(parsed.classification, DataClassification::Terceros);
        assert_eq!(parsed.taint, TaintState::Tainted);
        assert_eq!(parsed.stripped_remote_uris, 1);
        assert_eq!(parsed.events.len(), 1);
        assert!(!parsed.events[0].summary.contains("<think>"));
        assert!(!parsed.events[0].summary.contains("secret"));

        // Notification returns None
        let notif = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_request_bytes(notif).is_none());

        // Unknown tool fails cleanly with -32602
        let bad_tool =
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope"}}"#;
        let bad_resp = handle_request_bytes(bad_tool).expect("error response");
        assert_eq!(bad_resp["error"]["code"], -32602);

        // Strict base64 decoder rejects non-multiple-of-4 and bad padding
        assert!(decode_base64_strict("abc").is_err());
        assert!(decode_base64_strict("ab=c").is_err());
        let encoded = "QkVHSU46VkNBTEVOREFSCkVORDpWQ0FMRU5EQVIK";
        assert_eq!(
            decode_base64_strict(encoded).expect("valid b64"),
            b"BEGIN:VCALENDAR\nEND:VCALENDAR\n"
        );
    }
}
