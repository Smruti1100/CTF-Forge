use forge_core::{buffered, Field, Output, Params, Session, Tool, ToolInfo};
use serde_json::Value;

use crate::codec::decode;

/// Shows the header and claims of a JSON Web Token.
pub struct Jwt;

impl Tool for Jwt {
    fn info(&self) -> ToolInfo {
        ToolInfo { id: "jwt", name: "JWT inspect", description: "Decodes header and payload; does not verify the signature", params: &[] }
    }
    fn start(&self, _: &Params) -> Result<Box<dyn Session>, String> {
        Ok(buffered(|input| {
            let token = String::from_utf8_lossy(&input).trim().to_string();
            if token.is_empty() {
                return Ok(Output { data: Some(Vec::new()), ..Output::default() });
            }
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() != 3 {
                return Err("A JWT has three parts separated by dots".into());
            }
            let json = |part: &str| -> Result<Value, String> {
                serde_json::from_slice(&decode("base64url", part.as_bytes())?).map_err(|e| format!("Not JSON: {e}"))
            };
            let (header, payload) = (json(parts[0])?, json(parts[1])?);
            let alg = header.get("alg").and_then(Value::as_str).unwrap_or("missing").to_string();
            let text = format!("HEADER\n{header:#}\n\nPAYLOAD\n{payload:#}\n");
            Ok(Output {
                report: vec![
                    Field::new("Algorithm", alg),
                    Field::new("Signature", if parts[2].is_empty() { "empty (unsigned)" } else { "present, not verified" }),
                ],
                data: Some(payload.to_string().into_bytes()),
                text: Some(text),
            })
        }))
    }
}
