//! A pqc run that asked for the Semgrep prescreen, where the pinned
//! Semgrep is installed but cannot run (as 1.95.0 cannot under Python
//! 3.14), goes on without seeds and says so: a line in its output and
//! `scanner_unavailable` in `findings.json`, with the reason and the
//! error's last line, and no path of the host.
//!
//! Driven through the binary with a scripted model and a `semgrep` on
//! PATH that fails as that one does.
#![cfg(unix)]
mod common;

use std::os::unix::fs::PermissionsExt;

use common::{ScriptedModel, wirken};

const RUN: &str = "no-prescreen";

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

#[test]
fn a_pqc_run_whose_semgrep_cannot_run_says_the_prescreen_did_not_run() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target, bin) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
        tmp.path().join("bin"),
    );
    for dir in [&home, &bin, &target.join("src")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    // The pinned semgrep under a Python it cannot import on: `--version`
    // writes a traceback that names the host's paths, and exits 1.
    let semgrep = bin.join("semgrep");
    std::fs::write(
        &semgrep,
        "#!/bin/sh\n\
         echo 'Traceback (most recent call last):' >&2\n\
         echo '  File \"/home/someone/venv/lib/python3.14/site-packages/semgrep/main.py\", line 1' >&2\n\
         echo 'TypeError: Metaclasses with custom tp_new are not supported.' >&2\n\
         exit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&semgrep, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::write(target.join("src/kex.c"), "int kex(void) { return 0; }\n").unwrap();
    let model = ScriptedModel::start(vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        call(
            "write_file",
            serde_json::json!({
                "path": format!(".lyrik/state/runs/{RUN}/staging/no-findings.json"),
                "content": serde_json::json!({
                    "framings_checked": ["pqc"],
                    "files_read": ["src/kex.c"],
                })
                .to_string(),
            }),
        ),
        serde_json::json!({"role": "assistant", "content": "Nothing found."}),
    ]);
    let pin = serde_json::json!({
        "provider": "ollama", "model": "scripted", "base_url": model.base_url, "temperature": 0.0,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(&data, &target),
        serde_json::json!({
            "bench_mode": true,
            "scope": {"include": ["src/**/*"], "exclude": []},
            "phases": {"framing": pin},
            "scanner": {"semgrep": {"enabled": true}},
            "pqc": {"enabled": true},
        })
        .to_string(),
    )
    .unwrap();

    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = wirken(&data)
        .env("HOME", &home)
        .env("PATH", path)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", RUN])
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{report}");
    let why = "semgrep did not run (exit 1): TypeError: Metaclasses with custom tp_new are not \
               supported.";
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!(
            "semgrep prescreen did not run: {why}; the run goes on without seeds"
        )),
        "{report}"
    );

    let text =
        std::fs::read_to_string(target.join(format!(".lyrik/state/runs/{RUN}/findings.json")))
            .unwrap();
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        body["scanner_unavailable"],
        serde_json::json!({"tool": "semgrep", "reason": "invocation_failed", "why": why}),
        "{body}"
    );
    assert!(
        !text.contains("/home/someone"),
        "a host path reached findings.json"
    );
}
