//! `wirken lyrik rejudge`: decide a stored run again with this binary, from
//! what the run recorded and nothing else. No model is called and no command
//! is run: the confirmations, the executed-evidence check of each
//! reproduction, the variant arm with its poisoned-copy check, the
//! functionality arm and every fix record's arms and verdict are read off the
//! stored `findings.json`, the fix directories and their `observed.json`.
//! One JSON line per finding or record and stage, in a stable order, for a
//! regression harness to compare across builds.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::lyrik_fix::{self, Confirmed, FixInputs, FixOutcome, JudgeInput, TreeRecord};
use super::lyrik_fix_arms::{self as arms, Layout, Observed};

/// Every `exec` result the run's fix directories kept, in order, once each.
fn stored_observed(run_dir: &Path) -> Vec<Observed> {
    let mut by_seq: BTreeMap<usize, Observed> = BTreeMap::new();
    let Ok(dirs) = std::fs::read_dir(run_dir.join("staging/fix")) else {
        return Vec::new();
    };
    for d in dirs.filter_map(|e| e.ok()) {
        let Ok(text) = std::fs::read_to_string(d.path().join("observed.json")) else {
            continue;
        };
        let Ok(rows) = serde_json::from_str::<Vec<Observed>>(&text) else {
            continue;
        };
        for o in rows {
            by_seq.entry(o.seq).or_insert(o);
        }
    }
    by_seq.into_values().collect()
}

fn line(finding: &str, stage: &str, value: impl Into<String>) {
    println!(
        "{}",
        json!({ "finding": finding, "stage": stage, "value": value.into() })
    );
}

fn arms_word(out: &FixOutcome) -> String {
    let order = [
        "reproduction",
        "variant",
        "root_cause",
        "relocation",
        "functionality",
    ];
    order
        .iter()
        .map(
            |name| match out.arms.iter().find(|a| a.arm == *name).map(|a| a.state) {
                Some(arms::ArmState::Pass) => 'P',
                Some(arms::ArmState::Fail) => 'F',
                Some(arms::ArmState::Inconclusive) => 'I',
                Some(arms::ArmState::NotRun) => 'N',
                None => '-',
            },
        )
        .collect()
}

/// The finding as the fix step went on with it: its reproduction the one
/// the record names, the one it replaced among the others.
fn as_fixed(c: &Confirmed, record: &Value) -> Confirmed {
    let command = record
        .pointer("/artifacts/reproduction_command")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    match lyrik_fix::reproduction_candidates(c)
        .into_iter()
        .find(|(r, _)| r.command.trim() == command)
    {
        Some((r, _)) => lyrik_fix::with_reproduction(c.clone(), &r),
        None => c.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn judge_dir(
    run_dir: &Path,
    run_id: &str,
    target: &Path,
    rel_dir: &str,
    c: &Confirmed,
    record: &Value,
    observed: &[Observed],
    inputs: &FixInputs,
    revision: &str,
) -> FixOutcome {
    let agents: Vec<lyrik_fix::AgentRounds> = record
        .get("agents")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| lyrik_fix::AgentRounds {
                    step: x
                        .get("step")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                    rounds: x.get("rounds").and_then(Value::as_u64).unwrap_or(0) as usize,
                    round_limit: x.get("round_limit").and_then(Value::as_u64).unwrap_or(0) as usize,
                    incomplete: x
                        .get("incomplete")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default();
    let origin_ran = record
        .pointer("/root_cause_claim/evidence_state")
        .and_then(Value::as_str)
        == Some("confirmed_by_executed_poc");
    lyrik_fix::judge(&JudgeInput {
        run_dir,
        rel_dir,
        run_id,
        confirmed: c,
        revision,
        observed,
        target,
        tree: &TreeRecord::Unchanged,
        agents: &agents,
        fix_model: record
            .get("fix_model")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        inputs,
        changes: &Default::default(),
        origin_ran,
        variant_cap: arms::VARIANT_CAP_DEFAULT,
    })
}

fn report(id: &str, round: &str, out: &FixOutcome) {
    let key = format!("{id} [{round}]");
    let count = |o: &str| out.variants.iter().filter(|v| v.outcome == o).count();
    line(
        &key,
        "variant_qualification",
        format!(
            "qualified {} unqualified {} held {} open {} over_cap {}",
            out.variants
                .iter()
                .filter(|v| v.outcome != "unqualified")
                .count(),
            count("unqualified"),
            count("held"),
            count("open"),
            count("over_cap"),
        ),
    );
    for v in &out.variants {
        let reason = v
            .reason
            .as_deref()
            .map(|r| format!(": {r}"))
            .unwrap_or_default();
        // A revision made before variants stopped being copied into it
        // lists the first round's too: its own copies are told apart.
        let home = if v.command.contains("-revision/variants/") {
            "revision:"
        } else {
            ""
        };
        line(
            &key,
            &format!("variant {home}{}", v.id),
            format!("{} (execution {:?}){reason}", v.outcome, v.execution).to_lowercase(),
        );
    }
    let f = out.arms.iter().find(|a| a.arm == "functionality");
    let tests = &out.target_tests;
    line(
        &key,
        "functionality",
        format!(
            "{:?}; tests ran {} regressions {}{}",
            f.map(|a| a.state),
            tests.ran.len(),
            tests.regressions.len(),
            tests
                .not_run
                .as_deref()
                .map(|r| format!("; not run: {r}"))
                .unwrap_or_default()
        )
        .to_lowercase(),
    );
    line(&key, "arms", arms_word(out));
    let mut labels: Vec<&str> = out.labels.to_vec();
    labels.sort_unstable();
    line(
        &key,
        "verdict",
        format!(
            "{} [{}]",
            serde_json::to_value(out.verdict)
                .unwrap_or_default()
                .as_str()
                .unwrap_or("?"),
            labels.join(",")
        ),
    );
}

/// Decide the stored run at `run_dir` (`<target>/.lyrik/state/runs/<run>`)
/// again and print the stage lines.
pub fn run(run_dir: &Path) -> Result<()> {
    let run_dir = run_dir
        .canonicalize()
        .with_context(|| format!("open {}", run_dir.display()))?;
    let run_id = run_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let target = run_dir
        .ancestors()
        .nth(4)
        .context("a run directory sits at <target>/.lyrik/state/runs/<run>")?
        .to_path_buf();
    let findings_path = run_dir.join("findings.json");
    let body: Value = serde_json::from_str(
        &std::fs::read_to_string(&findings_path)
            .with_context(|| format!("read {}", findings_path.display()))?,
    )
    .with_context(|| format!("parse {}", findings_path.display()))?;
    let revision = body
        .get("target_sha")
        .and_then(Value::as_str)
        .unwrap_or("HEAD")
        .to_string();
    let observed = stored_observed(&run_dir);
    let log = arms::Log(&observed);
    let confirmed = lyrik_fix::confirmed_findings(&body);
    let inputs = FixInputs {
        dir: run_dir.clone(),
        config_sha256: String::new(),
        functionality: Default::default(),
        patches: Default::default(),
        reproductions: Default::default(),
        tree: Ok(String::new()),
        opt_outs: Vec::new(),
        run: true,
    };
    // Each finding: whether a reproduction confirms it, and the executed
    // evidence for the one the fix step would go on with.
    let mut ids: Vec<&str> = body
        .get("findings")
        .and_then(Value::as_array)
        .map(|f| {
            f.iter()
                .filter_map(|x| x.get("stable_id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    ids.sort_unstable();
    for id in ids {
        let Some(c) = confirmed.iter().find(|c| c.stable_id == id) else {
            line(id, "confirmation", "no agreed reproduction at its site");
            continue;
        };
        line(
            id,
            "confirmation",
            format!("confirmed by {}", c.reproduction.stable_id),
        );
        let rel_dir = format!("staging/fix/{}", lyrik_fix::slug(id));
        let mut chosen = None;
        let mut any_checked = false;
        for (r, source) in lyrik_fix::reproduction_candidates(c) {
            let layout = Layout::for_reproduction(&run_id, &rel_dir, &r.command);
            let e = arms::execution_of(&log, &layout, &r.command);
            if e != arms::Execution::Unchecked {
                any_checked = true;
            }
            if e != arms::Execution::StaticCheck {
                chosen = Some((source, e));
                break;
            }
        }
        line(
            id,
            "reproduction_execution",
            match (chosen, any_checked) {
                (_, false) => {
                    "unchecked: no stored baseline and poisoned run of a reproduction".to_string()
                }
                (Some((source, e)), true) => format!("{source} {e:?}").to_lowercase(),
                (None, true) => "every reproduction a static check: unconfirmed".to_string(),
            },
        );
    }
    // Each fix record, its first round and its revision.
    let records = body
        .get("fixes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for record in &records {
        let Some(id) = record.get("stable_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(c) = confirmed.iter().find(|c| c.stable_id == id) else {
            line(
                id,
                "fix",
                "not replayed: the finding is not confirmed from the stored records",
            );
            continue;
        };
        let c = as_fixed(c, record);
        let dir = record
            .get("dir")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let first = record
            .pointer("/revision/first/dir")
            .and_then(Value::as_str)
            .unwrap_or(dir);
        let out = judge_dir(
            &run_dir, &run_id, &target, first, &c, record, &observed, &inputs, &revision,
        );
        report(id, "first", &out);
        if first != dir {
            let out = judge_dir(
                &run_dir, &run_id, &target, dir, &c, record, &observed, &inputs, &revision,
            );
            report(id, "revision", &out);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    /// A stored run with no fix step is read without error, and a run
    /// directory not under `<target>/.lyrik/state/runs/` is refused.
    #[test]
    fn a_stored_run_is_decided_again_from_its_records() {
        let t = tempdir().unwrap();
        let dir = t.path().join("target/.lyrik/state/runs/r1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("findings.json"),
            r#"{"target_sha":"abc","findings":[{"stable_id":"auth::a.php:9"}],"reproductions":[]}"#,
        )
        .unwrap();
        assert!(run_dir_target(&dir).is_some());
        run(&dir).unwrap();
        assert!(super::run(&t.path().join("missing")).is_err());
    }

    fn run_dir_target(p: &Path) -> Option<std::path::PathBuf> {
        p.canonicalize()
            .ok()?
            .ancestors()
            .nth(4)
            .map(Path::to_path_buf)
    }
}
