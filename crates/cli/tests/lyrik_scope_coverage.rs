//! A run scoped to files tracks which lines of them each walk's
//! `read_file` calls showed. A walk whose turn ends with scoped lines
//! unread is sent those lines and reads on within its tool rounds, and
//! `findings.json` records per scoped file what was read.
//!
//! Driven through the binary with a scripted model.

mod common;

use std::path::Path;

use common::{ScriptedModel, wirken};

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

fn done() -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": "Done."})
}

struct Ran {
    findings: serde_json::Value,
    model: ScriptedModel,
    report: String,
}

/// One walk over a 300-line `src/big.c`, `include` as the run config's
/// `scope.include`.
fn run(run: &str, include: serde_json::Value, replies: Vec<serde_json::Value>) -> Ran {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    let walk = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n",
    )
    .unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    let big: String = (1..=300).map(|i| format!("int line_{i};\n")).collect();
    std::fs::write(target.join("src/big.c"), big).unwrap();
    let model = ScriptedModel::start(replies);
    let pin = serde_json::json!({
        "provider": "ollama", "model": "scripted", "base_url": model.base_url,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(&data, &target),
        serde_json::json!({
            "phases": {"framing": pin},
            "walks": ["sink-walk"],
            "scope": {"include": include},
        })
        .to_string(),
    )
    .unwrap();
    let out = wirken(&data)
        .env("HOME", &home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", run])
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{report}");
    let findings = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(&target).join(format!(".lyrik/state/runs/{run}/findings.json")),
        )
        .unwrap(),
    )
    .unwrap();
    Ran {
        findings,
        model,
        report,
    }
}

/// The user-turn text of each request the model received.
fn user_prompts(model: &ScriptedModel) -> Vec<String> {
    model
        .received()
        .into_iter()
        .filter_map(|r| {
            r.body["messages"]
                .as_array()?
                .iter()
                .rev()
                .find(|m| m["role"] == "user")
                .and_then(|m| m["content"].as_str().map(str::to_string))
        })
        .collect()
}

#[test]
fn a_walk_is_sent_the_scoped_lines_it_did_not_read() {
    let ran = run(
        "scoped",
        serde_json::json!(["src/big.c"]),
        vec![
            call("probe_ping", serde_json::json!({"marker": "ok"})),
            // The walk reads the first hundred lines and ends.
            call(
                "read_file",
                serde_json::json!({"path": "src/big.c", "offset": 1, "limit": 100}),
            ),
            done(),
            // Sent the rest, it reads them, as strings, the way models do.
            call(
                "read_file",
                serde_json::json!({"path": "./src/big.c", "offset": "101", "limit": "200"}),
            ),
            done(),
        ],
    );
    let prompts = user_prompts(&ran.model);
    let sent = prompts
        .iter()
        .find(|p| p.contains("have not covered these lines"))
        .unwrap_or_else(|| panic!("no coverage turn in {prompts:#?}\n{}", ran.report));
    assert!(
        sent.contains("`src/big.c` lines 101-300 (200 lines)"),
        "{sent}"
    );

    let summary = &ran.findings["walk_summary"][0];
    assert_eq!(summary["coverage_continuations"], 1, "{summary}");
    let cov = &ran.findings["scope_coverage"];
    assert_eq!(cov.as_array().unwrap().len(), 1, "{cov}");
    assert_eq!(cov[0]["file"], "src/big.c");
    assert_eq!(cov[0]["lines"], 300);
    assert_eq!(cov[0]["lines_read_by_any_walk"], 300, "{cov}");
    assert_eq!(
        cov[0]["unread_by_every_walk"],
        serde_json::json!([]),
        "{cov}"
    );
    assert_eq!(cov[0]["walks"][0]["walk"], "sink-walk");
    assert_eq!(
        cov[0]["walks"][0]["read"],
        serde_json::json!([[1, 300]]),
        "{cov}"
    );
    assert!(
        ran.report
            .contains("scope coverage: src/big.c (300 lines): 300 read by some walk"),
        "{}",
        ran.report
    );
}

/// A walk that does not read what it was sent is not asked again, and
/// the lines it left are recorded as unread.
#[test]
fn unread_lines_are_recorded_when_the_walk_does_not_read_them() {
    let ran = run(
        "scoped-unread",
        serde_json::json!(["src/big.c"]),
        vec![
            call("probe_ping", serde_json::json!({"marker": "ok"})),
            call(
                "read_file",
                serde_json::json!({"path": "src/big.c", "offset": 1, "limit": 50}),
            ),
            done(),
            done(),
        ],
    );
    let prompts = user_prompts(&ran.model);
    assert_eq!(
        prompts
            .iter()
            .filter(|p| p.contains("have not covered these lines"))
            .count(),
        1,
        "{prompts:#?}"
    );
    let cov = &ran.findings["scope_coverage"][0];
    assert_eq!(cov["lines_read_by_any_walk"], 50, "{cov}");
    assert_eq!(
        cov["unread_by_every_walk"],
        serde_json::json!([[51, 300]]),
        "{cov}"
    );
}

/// A run whose `scope.include` names no file, only patterns, tracks
/// nothing and sends no coverage turn.
#[test]
fn a_run_scoped_by_pattern_only_tracks_nothing() {
    let ran = run(
        "unscoped",
        serde_json::json!(["src/**"]),
        vec![
            call("probe_ping", serde_json::json!({"marker": "ok"})),
            call(
                "read_file",
                serde_json::json!({"path": "src/big.c", "offset": 1, "limit": 10}),
            ),
            done(),
        ],
    );
    assert!(
        ran.findings.get("scope_coverage").is_none(),
        "{}",
        ran.findings
    );
    assert_eq!(ran.findings["walk_summary"][0]["coverage_continuations"], 0);
    assert!(
        !user_prompts(&ran.model)
            .iter()
            .any(|p| p.contains("have not covered")),
        "{}",
        ran.report
    );
}
