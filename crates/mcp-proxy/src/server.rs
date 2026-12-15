//! Unix domain socket server. Listens for agent connections, runs the
//! NDJSON wire protocol from `wire.rs`, dispatches to [`ProxyRegistry`].
//!
//! Protocol version 2 authenticates every connecting agent via an
//! Ed25519 challenge-response handshake. The filesystem ACL on the
//! socket file (mode 0600 in the user's data directory) is a second
//! line of defense — the authoritative trust boundary is the
//! registered public key for each agent_id in the [`ProxyRegistry`].
//!
//! ## MCP server trust model
//!
//! A stdio server whose `mcp.json` entry carries a `sandbox` block runs
//! in its own container ([`crate::container`]): capabilities dropped,
//! `no-new-privileges`, a read-only root, memory, process and CPU caps,
//! the operator's uid, and only the mounts the signed entry declares.
//! It has no network unless the entry lists egress hosts, which it then
//! reaches only through its own sidecar and the broker in this process
//! ([`crate::egress`]). Its `vault:` values arrive as read-only files
//! unless the entry lists them for the environment. An entry with no
//! `sandbox` block is refused.
//!
//! An entry with `"sandbox": "off"` is spawned as a direct child
//! process (`StdioTransport::spawn`) at the wirken UID with no chroot,
//! no uid drop, no syscall sandbox and no resource limits. Such a
//! child can read `~/.wirken/audit.db`, rotate
//! `~/.wirken/agents/<id>/identity.key`, exfiltrate
//! `~/.wirken/vault.db`, or open its own outbound network connections,
//! without crossing any wirken-side gate. `StdioTransport::spawn`
//! clears its env and re-applies a small allowlist plus its `env` from
//! `mcp.json`, so `WIRKEN_VAULT_PASSPHRASE` and other harness env does
//! not leak into it; that does not change the filesystem-level posture.
//!
//! Either way, the agent's per-tool permission gate
//! ([`runtime::execute_tool`](../../agent/src/runtime.rs)) checks the
//! MCP tool *name* against the configured permission tier, and does
//! not bound what the server does with a call it receives.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::{Signature, VerifyingKey};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use wirken_ipc::BoxStream;

use crate::error::ProxyError;
use crate::mcp_registry::ProxyRegistry;
use crate::wire::{
    AuthChallenge, AuthChallengeKind, AuthResponse, AuthResponseKind, CHALLENGE_NONCE_BYTES,
    HelloAck, HelloAckKind, MAX_FRAME_BYTES, PROTOCOL_VERSION, Request, Response, ToolDefWire,
    handshake_signed_payload,
};

/// Bind a UnixListener at `socket_path` with mode 0600 and run the
/// accept loop. The loop runs until the listener errors.
pub async fn serve(
    socket_path: PathBuf,
    registry: Arc<Mutex<ProxyRegistry>>,
) -> Result<(), ProxyError> {
    if socket_path.exists() {
        std::fs::remove_file(&socket_path)?;
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut listener =
        wirken_ipc::bind(&socket_path).map_err(|e| ProxyError::Io(std::io::Error::other(e)))?;

    // Tighten permissions on the socket file. Per-user trust boundary.
    set_socket_perms(&socket_path)?;

    tracing::info!("MCP proxy listening on {}", socket_path.display());

    loop {
        match listener.accept().await {
            Ok(stream) => {
                let reg = registry.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, reg).await {
                        tracing::warn!("MCP proxy connection error: {e}");
                    }
                });
            }
            Err(e) => {
                tracing::error!("MCP proxy accept error: {e}");
                return Err(ProxyError::Io(std::io::Error::other(e)));
            }
        }
    }
}

#[cfg(unix)]
fn set_socket_perms(path: &Path) -> Result<(), ProxyError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_socket_perms(_path: &Path) -> Result<(), ProxyError> {
    Ok(())
}

async fn handle_connection(
    stream: BoxStream,
    registry: Arc<Mutex<ProxyRegistry>>,
) -> Result<(), ProxyError> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);

    // Ed25519 challenge-response. The server speaks first so every
    // connection gets a fresh nonce the client must sign — this
    // prevents an offline attacker from replaying a captured
    // AuthResponse.
    let agent_id = match authenticate(&mut reader, &mut writer, &registry).await {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!("MCP proxy auth failed: {e}");
            // Drop the connection without writing anything further.
            // Returning here means the client sees a clean EOF with
            // no HelloAck, which is its signal to disconnect.
            return Err(e);
        }
    };

    let has_servers = registry.lock().await.has_agent(&agent_id);

    let ack = HelloAck {
        kind: HelloAckKind::HelloAck,
        protocol_version: PROTOCOL_VERSION,
        has_servers,
    };
    write_line(&mut writer, &ack).await?;

    tracing::info!("MCP proxy: agent '{agent_id}' authenticated (has_servers={has_servers})");

    // Request loop.
    loop {
        let line = match read_line(&mut reader).await? {
            Some(l) => l,
            None => {
                tracing::debug!("MCP proxy: agent '{agent_id}' disconnected");
                return Ok(());
            }
        };

        let request: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let err = Response::Error {
                    id: 0,
                    message: format!("malformed request: {e}"),
                };
                write_line(&mut writer, &err).await?;
                continue;
            }
        };

        let response = dispatch(&agent_id, request, &registry).await;

        let is_shutdown = matches!(response, Response::ShutdownAck { .. });
        write_line(&mut writer, &response).await?;
        if is_shutdown {
            return Ok(());
        }
    }
}

/// Run the Ed25519 challenge-response handshake. Returns the
/// authenticated agent_id on success, or a [`ProxyError::Protocol`]
/// on any failure. Callers drop the connection without writing
/// anything further on error.
async fn authenticate<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    registry: &Arc<Mutex<ProxyRegistry>>,
) -> Result<String, ProxyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // 1. Generate and send a fresh challenge.
    let mut nonce = [0u8; CHALLENGE_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    let nonce_hex = hex_encode(&nonce);

    let challenge = AuthChallenge {
        kind: AuthChallengeKind::AuthChallenge,
        protocol_version: PROTOCOL_VERSION,
        nonce: nonce_hex,
    };
    write_line(writer, &challenge).await?;

    // 2. Read the client's AuthResponse.
    let line = read_line(reader)
        .await?
        .ok_or_else(|| ProxyError::Protocol("connection closed before auth response".into()))?;
    let response: AuthResponse = serde_json::from_str(&line)
        .map_err(|e| ProxyError::Protocol(format!("auth response parse: {e}")))?;
    if response.kind != AuthResponseKind::AuthResponse {
        return Err(ProxyError::Protocol(format!(
            "expected auth_response, got {:?}",
            response.kind
        )));
    }

    // 3. Decode the public key and signature.
    let pubkey_bytes = hex_decode_fixed::<32>(&response.public_key)
        .map_err(|e| ProxyError::Protocol(format!("public key decode: {e}")))?;
    let sig_bytes = hex_decode_fixed::<64>(&response.signature)
        .map_err(|e| ProxyError::Protocol(format!("signature decode: {e}")))?;

    // 4. Confirm the agent_id is registered AND the pubkey matches.
    //    Reject before touching the signature so a bogus agent_id
    //    does not leak a timing channel against the verifier.
    {
        let reg = registry.lock().await;
        let registered = reg.get_identity(&response.agent_id).ok_or_else(|| {
            ProxyError::Protocol(format!(
                "agent '{}' is not registered with the MCP proxy",
                response.agent_id
            ))
        })?;
        if registered.to_bytes() != pubkey_bytes {
            return Err(ProxyError::Protocol(format!(
                "agent '{}' presented a public key that does not match its registered identity",
                response.agent_id
            )));
        }
    }

    // 5. Verify the signature over (domain || agent_id || nonce).
    //    See `wire::handshake_signed_payload` for rationale.
    let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|e| ProxyError::Protocol(format!("invalid ed25519 public key: {e}")))?;
    let signature = Signature::from_bytes(&sig_bytes);
    let signed = handshake_signed_payload(&response.agent_id, &nonce);
    verifying_key
        .verify_strict(&signed, &signature)
        .map_err(|_| ProxyError::Protocol("ed25519 signature verification failed".into()))?;

    Ok(response.agent_id)
}

async fn dispatch(
    agent_id: &str,
    request: Request,
    registry: &Arc<Mutex<ProxyRegistry>>,
) -> Response {
    match request {
        Request::ListTools { id } => {
            let registry = registry.lock().await;
            let tools: Vec<ToolDefWire> = registry.definitions(agent_id).into_iter().collect();
            let skipped = registry.skipped(agent_id);
            Response::ListToolsResult { id, tools, skipped }
        }
        Request::CallTool {
            id,
            name,
            arguments,
            exchanged,
            call_id,
            session_id,
        } => {
            let call = crate::credentials::CallRef {
                call_id,
                session_id,
            };
            // The registry's lock is held to find the server and let go
            // before the call: the call holds its own server's slot.
            let routed = registry
                .lock()
                .await
                .route(agent_id, &name, exchanged.is_some());
            let made = match routed {
                Ok(routed) => {
                    routed
                        .run(agent_id, &arguments, exchanged.as_ref(), &call)
                        .await
                }
                Err(e) => Err(e),
            };
            match made {
                Ok(result) => Response::CallToolResult {
                    id,
                    output: result.output,
                    success: result.success,
                },
                Err(e) => Response::Error {
                    id,
                    message: e.to_string(),
                },
            }
        }
        Request::Shutdown { id } => Response::ShutdownAck { id },
    }
}

/// Read one NDJSON line from the stream, enforcing the size cap.
/// Returns Ok(None) on clean EOF.
async fn read_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Option<String>, ProxyError> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let mut byte = [0u8; 1];
        match tokio::io::AsyncReadExt::read(reader, &mut byte).await {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(ProxyError::Protocol("eof in mid-line".into()));
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    let line = String::from_utf8(buf)
                        .map_err(|e| ProxyError::Protocol(format!("non-utf8 line: {e}")))?;
                    return Ok(Some(line));
                }
                if buf.len() >= MAX_FRAME_BYTES {
                    return Err(ProxyError::Protocol(format!(
                        "frame exceeds {MAX_FRAME_BYTES} bytes"
                    )));
                }
                buf.push(byte[0]);
            }
            Err(e) => return Err(ProxyError::Io(e)),
        }
    }
}

async fn write_line<W, T>(writer: &mut W, value: &T) -> Result<(), ProxyError>
where
    W: AsyncWrite + Unpin,
    T: serde::Serialize,
{
    let mut bytes =
        serde_json::to_vec(value).map_err(|e| ProxyError::Protocol(format!("serialize: {e}")))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("write to String");
    }
    s
}

/// Decode exactly `N` bytes of hex.
pub(crate) fn hex_decode_fixed<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    let bytes = wirken_audit::hex::decode(hex)?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("expected {N} bytes, got {len}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An auth response whose public key or signature is non-ASCII
    /// text of the expected byte length is refused with an error.
    /// Every two-byte slice of `a`, then `\u{e9}` repeated, then `a`
    /// splits a character.
    #[tokio::test]
    async fn authenticate_refuses_non_ascii_pubkey_or_signature() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let mut reg = ProxyRegistry::new();
        reg.register_identity("work", signing_key.verifying_key());
        let registry = Arc::new(Mutex::new(reg));

        let good_pub = hex_encode(&signing_key.verifying_key().to_bytes());
        let good_sig = "00".repeat(64);
        let bad_pub = format!("a{}a", "\u{e9}".repeat(31));
        let bad_sig = format!("a{}a", "\u{e9}".repeat(63));
        assert_eq!((bad_pub.len(), bad_sig.len()), (64, 128));

        for (public_key, signature) in [(bad_pub, good_sig), (good_pub, bad_sig)] {
            let response = AuthResponse {
                kind: AuthResponseKind::AuthResponse,
                agent_id: "work".into(),
                public_key,
                signature,
            };
            let mut line = serde_json::to_vec(&response).unwrap();
            line.push(b'\n');
            let mut reader = BufReader::new(line.as_slice());
            let mut writer = Vec::new();

            let err = authenticate(&mut reader, &mut writer, &registry)
                .await
                .expect_err("non-ASCII auth response");
            assert!(format!("{err}").contains("non-ASCII hex string"), "{err}");
        }
    }
}

/// Calls at the proxy's servers run concurrently but for one server of
/// one agent at a time, and each row written for a call names it.
#[cfg(all(test, unix))]
mod concurrency_tests {
    use std::collections::HashMap;
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use wirken_audit::{SessionEvent, SessionId, SessionLog};

    use super::*;
    use crate::credentials::{ProxyCredentials, ServerPin, SharedCredentials};
    use crate::inject::{InjectSource as _, McpSource};

    /// Calls in flight at the fake servers, and the most there were.
    #[derive(Default)]
    pub(super) struct Gauge {
        now: AtomicUsize,
        pub(super) peak: AtomicUsize,
        /// Each call's marker, with when the server took it and let it go.
        pub(super) spans: std::sync::Mutex<Vec<(String, Instant, Instant)>>,
    }

    /// How a fake server answers a call: after `hold`, or once `want`
    /// calls are in flight across the servers sharing the gauge (at most
    /// `hold`).
    #[derive(Clone, Copy)]
    pub(super) struct Answer {
        pub(super) hold: Duration,
        pub(super) want: usize,
    }

    /// An HTTP MCP server with one tool, `work`, standing in for
    /// `agent`'s contained `server`. While it answers a call it does
    /// what such a server does on the proxy's side: a request on its
    /// injected route, recorded through the proxy's own source for that
    /// server, with the call's `marker` as the path. Each connection is
    /// served on a thread of its own, so the server itself never makes
    /// calls wait for each other.
    pub(super) fn acting_server(
        agent: &str,
        server: &str,
        credentials: &SharedCredentials,
        log: &Arc<dyn SessionLog>,
        gauge: Arc<Gauge>,
        answer: Answer,
    ) -> String {
        let source = Arc::new(McpSource {
            agent_id: agent.into(),
            server: server.into(),
            pin: ServerPin {
                server: server.into(),
                entry: server.into(),
            },
            credential: "token".into(),
            credentials: credentials.clone(),
            audit: Some(log.clone()),
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (source, gauge) = (source.clone(), gauge.clone());
                std::thread::spawn(move || serve_one(stream, &source, &gauge, answer));
            }
        });
        url
    }

    fn serve_one(
        mut stream: std::net::TcpStream,
        source: &McpSource,
        gauge: &Gauge,
        answer: Answer,
    ) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let body = loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    break body.to_string();
                }
            }
        };
        let message: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        let result = match message["method"].as_str().unwrap_or_default() {
            "initialize" => serde_json::json!({
                "protocolVersion": "2025-06-18", "capabilities": {},
                "serverInfo": {"name": "srv", "version": "1"},
            }),
            "tools/list" => serde_json::json!({"tools": [{
                "name": "work", "description": "Do some work",
                "inputSchema": {"type": "object"},
            }]}),
            "tools/call" => {
                let marker = message["params"]["arguments"]["marker"]
                    .as_str()
                    .unwrap_or("none")
                    .to_string();
                let taken = Instant::now();
                let now = gauge.now.fetch_add(1, Ordering::SeqCst) + 1;
                gauge.peak.fetch_max(now, Ordering::SeqCst);
                source
                    .injected("api.example.com", "GET", &format!("/{marker}"), None)
                    .unwrap();
                while Instant::now() < taken + answer.hold
                    && (answer.want == 0 || gauge.peak.load(Ordering::SeqCst) < answer.want)
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                source
                    .injected("api.example.com", "POST", &format!("/{marker}"), None)
                    .unwrap();
                gauge.now.fetch_sub(1, Ordering::SeqCst);
                gauge
                    .spans
                    .lock()
                    .unwrap()
                    .push((marker.clone(), taken, Instant::now()));
                serde_json::json!({"content": [{"type": "text", "text": marker}]})
            }
            _ => serde_json::json!({}),
        };
        let answer = match message.get("id") {
            Some(id) => {
                serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
            }
            None => String::new(),
        };
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .as_bytes(),
        );
    }

    /// A registry with `agent`'s `servers` (name and URL) loaded.
    pub(super) async fn load(
        registry: &Arc<Mutex<ProxyRegistry>>,
        agent: &str,
        credentials: &SharedCredentials,
        servers: &[(&str, &str)],
        log: &Arc<dyn SessionLog>,
    ) {
        let servers: serde_json::Map<String, serde_json::Value> = servers
            .iter()
            .map(|(name, url)| {
                (
                    name.to_string(),
                    serde_json::json!({"transport": "http", "url": url}),
                )
            })
            .collect();
        let config = serde_json::from_value(serde_json::json!({ "servers": servers })).unwrap();
        let loaded = registry
            .lock()
            .await
            .load_agent(agent, &config, credentials.clone(), Some(log))
            .await
            .unwrap();
        assert_eq!(loaded, config.servers.len());
    }

    /// Call `tool` as `agent`, the call named `call` from `lane`, with
    /// the server's work marked `call`.
    pub(super) async fn call(
        registry: &Arc<Mutex<ProxyRegistry>>,
        agent: &str,
        tool: &str,
        call: &str,
        lane: &str,
    ) -> Response {
        let request = Request::CallTool {
            id: 1,
            name: tool.into(),
            arguments: serde_json::json!({ "marker": call }).to_string(),
            exchanged: None,
            call_id: Some(call.into()),
            session_id: Some(lane.into()),
        };
        dispatch(agent, request, registry).await
    }

    /// Each row on `gateway-mcp` with a path names the call its path
    /// marks, in `lanes`: no row is crossed, and none is unattributed.
    pub(super) fn assert_rows_name_their_calls(
        log: &Arc<dyn SessionLog>,
        lanes: &HashMap<&str, &str>,
    ) -> usize {
        let rows = log
            .get_since(
                &log.handle_for(SessionId::new(crate::mcp_registry::MCP_SENTINEL_SESSION)),
                0,
            )
            .unwrap();
        let mut n = 0;
        for row in rows {
            let SessionEvent::McpCredentialInjected {
                path,
                call_id,
                session_id,
                ..
            } = row.event
            else {
                continue;
            };
            let marker = path.trim_start_matches('/');
            assert_eq!(
                (call_id.as_deref(), session_id.as_deref()),
                (Some(marker), lanes.get(marker).copied()),
                "the row for {path} names another call"
            );
            n += 1;
        }
        n
    }

    fn ok(response: &Response) -> bool {
        matches!(response, Response::CallToolResult { success: true, .. })
    }

    fn log() -> Arc<dyn SessionLog> {
        Arc::new(wirken_audit::SqliteSessionLog::open_in_memory().unwrap())
    }

    /// Two agents call two different servers. Both calls are at their
    /// servers at once, which only happens if neither waits for the
    /// other, and each row names its own call.
    #[cfg_attr(miri, ignore = "opens sockets and calls into C (SQLite); miri cannot")]
    #[tokio::test]
    async fn calls_to_two_servers_of_two_agents_are_in_flight_at_once() {
        let log = log();
        let gauge = Arc::new(Gauge::default());
        let registry = Arc::new(Mutex::new(ProxyRegistry::new()));
        let both = Answer {
            hold: Duration::from_secs(5),
            want: 2,
        };
        for (agent, server) in [("agent-a", "crm"), ("agent-b", "wiki")] {
            let credentials: SharedCredentials = Arc::new(ProxyCredentials::none());
            let url = acting_server(agent, server, &credentials, &log, gauge.clone(), both);
            load(&registry, agent, &credentials, &[(server, &url)], &log).await;
        }
        let started = Instant::now();
        let (a, b) = tokio::join!(
            call(&registry, "agent-a", "mcp_crm_work", "call-a", "lane-a"),
            call(&registry, "agent-b", "mcp_wiki_work", "call-b", "lane-b"),
        );
        assert!(ok(&a) && ok(&b), "{a:?} {b:?}");
        assert_eq!(
            gauge.peak.load(Ordering::SeqCst),
            2,
            "the calls never overlapped"
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "one waited for the other"
        );
        let lanes = HashMap::from([("call-a", "lane-a"), ("call-b", "lane-b")]);
        assert_eq!(assert_rows_name_their_calls(&log, &lanes), 4);
    }

    /// Two lanes of one agent call the same server at once. The calls
    /// are made one after the other: never both at the server, the
    /// second taking it when the first lets it go, and each row names
    /// its own call.
    #[cfg_attr(miri, ignore = "opens sockets and calls into C (SQLite); miri cannot")]
    #[tokio::test]
    async fn calls_from_two_lanes_to_one_server_are_made_one_at_a_time() {
        let log = log();
        let gauge = Arc::new(Gauge::default());
        let registry = Arc::new(Mutex::new(ProxyRegistry::new()));
        let credentials: SharedCredentials = Arc::new(ProxyCredentials::none());
        let held = Answer {
            hold: Duration::from_millis(300),
            want: 0,
        };
        let url = acting_server("agent-a", "crm", &credentials, &log, gauge.clone(), held);
        load(&registry, "agent-a", &credentials, &[("crm", &url)], &log).await;
        let (a, b) = tokio::join!(
            call(
                &registry,
                "agent-a",
                "mcp_crm_work",
                "call-1",
                "telegram:alice"
            ),
            call(
                &registry,
                "agent-a",
                "mcp_crm_work",
                "call-2",
                "proxy-client:bob"
            ),
        );
        assert!(ok(&a) && ok(&b), "{a:?} {b:?}");
        assert_eq!(
            gauge.peak.load(Ordering::SeqCst),
            1,
            "both calls were at the server"
        );
        let mut spans = gauge.spans.lock().unwrap().clone();
        spans.sort_by_key(|s| s.1);
        assert!(
            spans[1].1 >= spans[0].2,
            "the second began before the first ended: {spans:?}"
        );
        let lanes = HashMap::from([("call-1", "telegram:alice"), ("call-2", "proxy-client:bob")]);
        assert_eq!(assert_rows_name_their_calls(&log, &lanes), 4);
    }

    /// A call that hangs at one server does not hold up a call the same
    /// agent makes to another meanwhile.
    #[cfg_attr(miri, ignore = "opens sockets and calls into C (SQLite); miri cannot")]
    #[tokio::test]
    async fn a_call_hanging_at_one_server_does_not_delay_a_call_to_another() {
        let log = log();
        let registry = Arc::new(Mutex::new(ProxyRegistry::new()));
        let credentials: SharedCredentials = Arc::new(ProxyCredentials::none());
        let hangs = acting_server(
            "agent-a",
            "slow",
            &credentials,
            &log,
            Arc::new(Gauge::default()),
            Answer {
                hold: Duration::from_secs(3),
                want: 0,
            },
        );
        let quick = acting_server(
            "agent-a",
            "fast",
            &credentials,
            &log,
            Arc::new(Gauge::default()),
            Answer {
                hold: Duration::ZERO,
                want: 0,
            },
        );
        load(
            &registry,
            "agent-a",
            &credentials,
            &[("slow", &hangs), ("fast", &quick)],
            &log,
        )
        .await;
        let hanging = {
            let registry = registry.clone();
            tokio::spawn(async move {
                call(
                    &registry,
                    "agent-a",
                    "mcp_slow_work",
                    "call-hangs",
                    "lane-a",
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        let quick = call(
            &registry,
            "agent-a",
            "mcp_fast_work",
            "call-quick",
            "lane-b",
        )
        .await;
        assert!(ok(&quick), "{quick:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the call to the other server waited {:?}",
            started.elapsed()
        );
        assert!(!hanging.is_finished(), "the hanging call ended first");
        assert!(ok(&hanging.await.unwrap()));
    }

    fn bounded(wait_ms: u64, hold_ms: u64) -> Arc<Mutex<ProxyRegistry>> {
        Arc::new(Mutex::new(ProxyRegistry::new().with_bounds(
            crate::call_bounds::CallBounds {
                wait: Duration::from_millis(wait_ms),
                hold: Duration::from_millis(hold_ms),
            },
        )))
    }

    /// Two lanes call one server while it holds each call longer than
    /// the other may wait. One call is made; the other gives up at the
    /// bound, reaches nothing, and is refused with a row that names it
    /// and how long it waited.
    #[cfg_attr(miri, ignore = "opens sockets and calls into C (SQLite); miri cannot")]
    #[tokio::test]
    async fn a_call_waiting_past_the_bound_is_refused_with_a_row() {
        let log = log();
        let gauge = Arc::new(Gauge::default());
        let registry = bounded(200, 5_000);
        let credentials: SharedCredentials = Arc::new(ProxyCredentials::none());
        let held = Answer {
            hold: Duration::from_millis(1_000),
            want: 0,
        };
        let url = acting_server("agent-a", "crm", &credentials, &log, gauge.clone(), held);
        load(&registry, "agent-a", &credentials, &[("crm", &url)], &log).await;
        let first = {
            let registry = registry.clone();
            tokio::spawn(async move {
                call(
                    &registry,
                    "agent-a",
                    "mcp_crm_work",
                    "call-1",
                    "telegram:alice",
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        let second = call(
            &registry,
            "agent-a",
            "mcp_crm_work",
            "call-2",
            "proxy-client:bob",
        )
        .await;
        let waited = started.elapsed();
        assert!(ok(&first.await.unwrap()));
        match &second {
            Response::Error { message, .. } => {
                assert!(message.contains("held by another call"), "{message}")
            }
            other => panic!("the second call was not refused: {other:?}"),
        }
        assert!(
            waited >= Duration::from_millis(200) && waited < Duration::from_millis(900),
            "the refusal came after {waited:?}"
        );
        assert_eq!(
            gauge.spans.lock().unwrap().len(),
            1,
            "the refused call reached the server"
        );

        let rows = log
            .get_since(
                &log.handle_for(SessionId::new(crate::mcp_registry::MCP_SENTINEL_SESSION)),
                0,
            )
            .unwrap();
        let refused: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.event {
                SessionEvent::McpCallRefused {
                    server_name,
                    tool,
                    reason,
                    waited_ms,
                    call_id,
                    session_id,
                    ..
                } => Some((
                    server_name.clone(),
                    tool.clone(),
                    *reason,
                    *waited_ms,
                    call_id.clone(),
                    session_id.clone(),
                )),
                _ => None,
            })
            .collect();
        assert_eq!(refused.len(), 1, "{refused:?}");
        let (server, tool, reason, waited_ms, call_id, session_id) = refused[0].clone();
        assert_eq!((server.as_str(), tool.as_str()), ("crm", "mcp_crm_work"));
        assert_eq!(reason, wirken_audit::McpCallRefusal::ServerBusy);
        assert!(waited_ms >= 200, "{waited_ms}");
        assert_eq!(
            (call_id.as_deref(), session_id.as_deref()),
            (Some("call-2"), Some("proxy-client:bob"))
        );
        let lanes = HashMap::from([("call-1", "telegram:alice")]);
        assert_eq!(assert_rows_name_their_calls(&log, &lanes), 2);
    }

    /// A call whose server does not answer within its timeout ends as a
    /// hung call does, with the server's timeout, and lets the server
    /// go: the next call to it is not held behind the one that hung.
    #[cfg_attr(miri, ignore = "opens sockets and calls into C (SQLite); miri cannot")]
    #[tokio::test]
    async fn a_call_past_its_timeout_is_ended_and_lets_its_server_go() {
        let log = log();
        let registry = bounded(5_000, 300);
        let credentials: SharedCredentials = Arc::new(ProxyCredentials::none());
        let hangs = Answer {
            hold: Duration::from_secs(3),
            want: 0,
        };
        let url = acting_server(
            "agent-a",
            "slow",
            &credentials,
            &log,
            Arc::new(Gauge::default()),
            hangs,
        );
        load(&registry, "agent-a", &credentials, &[("slow", &url)], &log).await;
        let started = Instant::now();
        let (a, b) = tokio::join!(
            call(&registry, "agent-a", "mcp_slow_work", "call-1", "lane-a"),
            call(&registry, "agent-a", "mcp_slow_work", "call-2", "lane-b"),
        );
        for response in [&a, &b] {
            match response {
                Response::CallToolResult {
                    success: false,
                    output,
                    ..
                } => {
                    assert!(output.contains("timed out"), "{output}")
                }
                Response::Error { message, .. } => {
                    assert!(message.contains("timed out"), "{message}")
                }
                other => panic!("a call outlived its timeout: {other:?}"),
            }
        }
        assert!(
            started.elapsed() < Duration::from_millis(2_000),
            "the two calls took {:?}, more than two timeouts",
            started.elapsed()
        );
    }

    /// A stdio server that answers its start and then stops reading its
    /// input. A call whose request is larger than a pipe holds cannot be
    /// written whole; at its timeout it is ended, and the server, its
    /// input left half-written, is stopped: the next call is told so
    /// instead of reaching a server reading half a request.
    #[cfg_attr(miri, ignore = "starts a process; miri cannot")]
    #[tokio::test]
    async fn a_stdio_server_that_stops_reading_is_stopped_at_the_timeout() {
        let script = r#"read a; printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"t","version":"1"}}}\n'; read b; read c; printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"work","description":"d","inputSchema":{"type":"object","properties":{}}}]}}\n'; sleep 300"#;
        let stdio = crate::mcp_transport::StdioTransport::spawn(
            "sh",
            &["-c".to_string(), script.to_string()],
            &HashMap::new(),
        )
        .await
        .unwrap();
        let mut client = crate::mcp_client::McpClient::new(
            "deaf".into(),
            crate::mcp_transport::Transport::Stdio(Box::new(stdio)),
        );
        crate::mcp_registry::init_and_list(&mut client, "agent-a")
            .await
            .unwrap();
        let registry = bounded(5_000, 400);
        registry
            .lock()
            .await
            .install("agent-a", "deaf", client, None);

        let big = "x".repeat(4 << 20);
        let request = Request::CallTool {
            id: 1,
            name: "mcp_deaf_work".into(),
            arguments: serde_json::json!({ "blob": big }).to_string(),
            exchanged: None,
            call_id: Some("call-1".into()),
            session_id: Some("lane-a".into()),
        };
        let started = Instant::now();
        let response = dispatch("agent-a", request, &registry).await;
        match &response {
            Response::Error { message, .. } => assert!(message.contains("timed out"), "{message}"),
            other => panic!("the call was not ended: {other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "ended after {:?}",
            started.elapsed()
        );
        let next = call(&registry, "agent-a", "mcp_deaf_work", "call-2", "lane-a").await;
        match &next {
            Response::Error { message, .. } => {
                assert!(message.contains("was stopped"), "{message}")
            }
            other => panic!("the next call reached the server: {other:?}"),
        }
    }
}
