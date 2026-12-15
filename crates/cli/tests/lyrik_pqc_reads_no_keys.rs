//! A `wirken lyrik run` that sets `pqc.enabled` reads no key,
//! certificate, keystore or secret file in its target: an agent's
//! `read_file` of one is refused, the refusal is a
//! `skill_permission_denied` row on `filesystem.read` naming the path,
//! and the file's bytes reach neither the chain nor the run's files. A
//! symlink with another name is refused the same way, and the target's
//! other files are read as before. A run without the setting reads the
//! same files.
//!
//! Driven through the binary with a scripted model, as a `--bench` run.
//! Unix only: the target carries a symlink.
#![cfg(unix)]

mod common;

use std::path::Path;

use common::{ScriptedModel, wirken};

const KEY_BYTES: &str = "KEYBYTES-PQC-0001";
const ENV_BYTES: &str = "KEYBYTES-PQC-0002";

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

struct Scene {
    _tmp: tempfile::TempDir,
    home: std::path::PathBuf,
    data: std::path::PathBuf,
    target: std::path::PathBuf,
}

fn scene(model: &ScriptedModel, pqc: bool) -> Scene {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::create_dir_all(target.join("certs")).unwrap();
    std::fs::write(
        target.join("src/tls.go"),
        "cfg.CurvePreferences = []tls.CurveID{tls.X25519}\n",
    )
    .unwrap();
    std::fs::write(target.join("certs/server.key"), format!("{KEY_BYTES}\n")).unwrap();
    std::fs::write(target.join(".env"), format!("SECRET={ENV_BYTES}\n")).unwrap();
    std::os::unix::fs::symlink("certs/server.key", target.join("notes.txt")).unwrap();
    let walk = data.join("lyrik/walks/crypto-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: crypto-walk\ndescription: test walk\n---\n\n# crypto-walk\n",
    )
    .unwrap();
    let pin = serde_json::json!({
        "provider": "ollama", "model": "scripted", "base_url": model.base_url,
    });
    let mut config = serde_json::json!({
        "phases": {"framing": pin},
        "walks": ["crypto-walk"],
    });
    if pqc {
        config["pqc"] = serde_json::json!({"enabled": true});
    }
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(common::lyrik_config(&data, &target), config.to_string()).unwrap();
    Scene {
        _tmp: tmp,
        home,
        data,
        target,
    }
}

fn chain_rows(data: &Path, kind: &str) -> Vec<serde_json::Value> {
    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    db.prepare(
        "SELECT payload FROM session_events
          WHERE json_extract(payload, '$.kind') = ?1
          ORDER BY seq",
    )
    .unwrap()
    .query_map([kind], |r| r.get::<_, String>(0))
    .unwrap()
    .map(|p| serde_json::from_str(&p.unwrap()).unwrap())
    .collect()
}

/// Every file under `dir`, read as bytes, that holds `needle`.
fn files_holding(dir: &Path, needle: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            let meta = std::fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file()
                && std::fs::read(&p)
                    .unwrap_or_default()
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes())
            {
                out.push(p);
            }
        }
    }
    out
}

/// Run the scripted reads and return `(tool, success)` for each file
/// tool result, in order.
fn run(pqc: bool, run_id: &str) -> (Scene, Vec<(String, bool)>) {
    let read = |path: &str| call("read_file", serde_json::json!({"path": path}));
    let replies = vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        read("certs/server.key"),
        read(".env"),
        read("notes.txt"),
        call("list_files", serde_json::json!({"path": "certs"})),
        read("src/tls.go"),
        serde_json::json!({"role": "assistant", "content": "Done."}),
    ];
    let model = ScriptedModel::start(replies);
    let s = scene(&model, pqc);
    let out = wirken(&s.data)
        .env("HOME", &s.home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&s.target)
        .args(["--run", run_id])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let results = chain_rows(&s.data, "tool_result")
        .into_iter()
        .filter(|r| matches!(r["tool_name"].as_str(), Some("read_file" | "list_files")))
        .map(|r| {
            (
                r["tool_name"].as_str().unwrap().to_string(),
                r["success"].as_bool().unwrap(),
            )
        })
        .collect();
    (s, results)
}

#[test]
fn a_pqc_run_refuses_to_read_keys_and_secrets_and_records_it() {
    let (s, results) = run(true, "pqc-no-keys");
    assert_eq!(
        results,
        [
            ("read_file".to_string(), false),
            ("read_file".to_string(), false),
            ("read_file".to_string(), false),
            ("list_files".to_string(), true),
            ("read_file".to_string(), true),
        ]
    );
    let denied = chain_rows(&s.data, "skill_permission_denied");
    let requested: Vec<&str> = denied
        .iter()
        .map(|r| {
            assert_eq!(r["axis"], "filesystem.read");
            r["requested"].as_str().unwrap()
        })
        .collect();
    assert_eq!(requested.len(), 3, "{denied:#?}");
    assert!(requested[0].ends_with("certs/server.key"));
    assert!(requested[1].ends_with(".env"));
    assert!(requested[2].ends_with("notes.txt"));
    let refused = chain_rows(&s.data, "tool_result")
        .into_iter()
        .find(|r| r["success"] == false)
        .unwrap();
    assert!(
        refused["output"]
            .as_str()
            .unwrap()
            .contains("does not read key, certificate, keystore or secret files"),
        "{refused:#}"
    );
    // The bytes are in the target and nowhere else.
    for needle in [KEY_BYTES, ENV_BYTES] {
        assert!(files_holding(&s.data, needle).is_empty(), "{needle}");
        let in_target = files_holding(&s.target, needle);
        assert!(
            in_target
                .iter()
                .all(|p| !p.starts_with(s.target.join(".lyrik"))),
            "{needle}: {in_target:?}"
        );
    }
}

#[test]
fn a_run_without_the_class_reads_the_same_files() {
    let (s, results) = run(false, "no-pqc-reads");
    assert!(results.iter().all(|(_, ok)| *ok), "{results:?}");
    assert!(chain_rows(&s.data, "skill_permission_denied").is_empty());
}
