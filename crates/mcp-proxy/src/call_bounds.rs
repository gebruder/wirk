//! How long a tool call at an MCP server may wait for the server, and
//! how long it may hold it: `mcp-proxy.json` in the data directory.
//!
//! Each server of each agent takes one call at a time. A call that finds
//! its server held by another waits at most `call_wait_secs` and is then
//! refused, with an `McpCallRefused` row. A call that has the server waits
//! at most `call_timeout_secs` for each answer and is then ended as a hung
//! call is: it fails with the server's timeout.

use std::path::Path;
use std::time::Duration;

/// The file, in the data directory.
pub const FILE: &str = "mcp-proxy.json";

/// The keys read; any other is named in a warning and ignored.
const KEYS: [&str; 2] = ["call_wait_secs", "call_timeout_secs"];

/// The most either bound may be set to.
const MAX_SECS: u64 = 3600;

/// The agent gives up on a proxy request after this long, whatever the
/// proxy does: a wait and a timeout that add up to more than it are named
/// in a warning.
pub const AGENT_RPC_SECS: u64 = 60;

/// The bounds on one call at a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallBounds {
    /// How long a call waits for a server another call holds.
    pub wait: Duration,
    /// How long a call holding a server waits for each answer.
    pub hold: Duration,
}

impl Default for CallBounds {
    fn default() -> Self {
        Self {
            wait: Duration::from_secs(20),
            hold: crate::mcp_transport::DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Read the bounds from `mcp-proxy.json` in `data_dir`. No file is the
/// defaults. A file that does not parse, or a value that is not a whole
/// number of seconds from 1 to 3600, is an error naming the file and the
/// key, and the proxy does not start on it.
pub fn load(data_dir: &Path) -> Result<CallBounds, String> {
    let path = data_dir.join(FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(CallBounds::default()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn parse(text: &str) -> Result<CallBounds, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "not a JSON object".to_string())?;
    for key in object.keys().filter(|k| !KEYS.contains(&k.as_str())) {
        tracing::warn!("{FILE}: unknown key {key:?} ignored");
    }
    let secs = |key: &str, default: Duration| -> Result<Duration, String> {
        match object.get(key) {
            None => Ok(default),
            Some(v) => match v.as_u64() {
                Some(n) if (1..=MAX_SECS).contains(&n) => Ok(Duration::from_secs(n)),
                _ => Err(format!(
                    "{key} is {v}; it must be a whole number of seconds from 1 to {MAX_SECS}"
                )),
            },
        }
    };
    let defaults = CallBounds::default();
    let bounds = CallBounds {
        wait: secs("call_wait_secs", defaults.wait)?,
        hold: secs("call_timeout_secs", defaults.hold)?,
    };
    if (bounds.wait + bounds.hold).as_secs() >= AGENT_RPC_SECS {
        tracing::warn!(
            "{FILE}: call_wait_secs and call_timeout_secs add up to {}s; an agent gives up on \
             a call after {AGENT_RPC_SECS}s, before the proxy does",
            (bounds.wait + bounds.hold).as_secs()
        );
    }
    Ok(bounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No file, or no key, is the defaults: a wait of 20 seconds and a
    /// timeout of 30.
    #[cfg_attr(miri, ignore = "creates a temporary directory; miri cannot")]
    #[test]
    fn the_bounds_default_to_a_20s_wait_and_a_30s_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let defaults = CallBounds {
            wait: Duration::from_secs(20),
            hold: Duration::from_secs(30),
        };
        assert_eq!(load(tmp.path()), Ok(defaults));
        assert_eq!(parse("{}"), Ok(defaults));
    }

    /// Each key sets its bound; an unknown key is ignored.
    #[test]
    fn each_key_sets_its_bound() {
        assert_eq!(
            parse(r#"{"call_wait_secs": 5, "call_timeout_secs": 45, "other": 1}"#),
            Ok(CallBounds {
                wait: Duration::from_secs(5),
                hold: Duration::from_secs(45),
            })
        );
    }

    /// A value that is not a whole number of seconds from 1 to 3600, or
    /// a file that is not a JSON object, is refused with the key or the
    /// fault named.
    #[cfg_attr(miri, ignore = "creates a temporary directory; miri cannot")]
    #[test]
    fn a_bound_out_of_range_is_refused() {
        for (text, named) in [
            (r#"{"call_wait_secs": 0}"#, "call_wait_secs"),
            (r#"{"call_timeout_secs": 3601}"#, "call_timeout_secs"),
            (r#"{"call_timeout_secs": "30"}"#, "call_timeout_secs"),
            (r#"{"call_wait_secs": 1.5}"#, "call_wait_secs"),
            ("[]", "not a JSON object"),
            ("{", "not JSON"),
        ] {
            let err = parse(text).unwrap_err();
            assert!(err.contains(named), "{text}: {err}");
        }
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(FILE), r#"{"call_wait_secs": 0}"#).unwrap();
        assert!(load(tmp.path()).unwrap_err().contains(FILE));
    }
}
