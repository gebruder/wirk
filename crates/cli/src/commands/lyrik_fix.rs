//! The defender-mode fix step.
//!
//! In defender mode, after the findings are aggregated, each confirmed
//! finding gets a candidate fix and a set of arms that check it.
//! Confirmed means kept by the brocard gate and backed by a
//! reproduction the fresh-context replay agreed with, a walk's or the
//! runner's own executed reproduction on the full build, so there is a
//! command that shows the defect.
//!
//! Three agents run per finding, each with a fresh context, and none of
//! them decides anything. Before any of them runs, the runner makes the
//! root-cause analysis (the origin, the walks' reasoning, the evidence
//! behind it) and hands it to the `fix` agent, which writes `fix.patch`
//! at that origin, or says why it cannot change, for the
//! invariant the finding names, unless a patch was supplied for the
//! finding under `.lyrik/fix-patches/`, and runs the reproduction in
//! two copies of the scanned revision. The runner then runs, itself,
//! every other confirmed reproduction of the same finding in both
//! copies: another deployment or another caller is a variant no agent
//! has to think of. The `fix-attack` agent writes proofs of concept
//! for other paths to the same sink or invariant, one directory each,
//! and the runner runs any it wrote and did not get to run. The
//! `fix-recheck` agent re-walks the code
//! reachable from the patched functions, runs the project's tests and
//! a benign-input differential, and lists the same pattern elsewhere.
//!
//! The runner composes every command the arms rest on, and judges from
//! the `exec` results the session log recorded for exactly those
//! commands. What an agent says it saw is not read. The arms and their
//! states are in [`super::lyrik_fix_arms`].
//!
//! A fix no arm failed, whose reproduction and variant arms both
//! passed, is a `candidate_fix`: never "fixed", never "verified". Each record lists
//! every arm, its state and whether it rests on executed commands or a
//! model's reading. A failed arm rejects the fix, and the rejection is
//! written to `rejections.jsonl` with the arm and the reason. A fix a
//! variant got through is revised once: the fix agent is shown the
//! variant and writes one revised patch, which every arm judges again.
//! There is no further round.
//!
//! Nothing is written into the target tree. Every command goes through
//! the same `exec` gate as a walk's: the operator is asked before each
//! one, an approval is a one-shot bypass that stores nothing, and a
//! refused command is an arm not run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::lyrik_fix_arms::{
    self as arms, ArmResult, ArmState, ClassOpenSites, FunctionalityConfig, Layout, Locality,
    Observed, RootCauseClaim, UntestedPath,
};
use super::lyrik_replay::{ReproductionOutcome, ReproductionRecord};

/// The command words the fix step runs through `exec`, besides each
/// finding's reproduction, variant, test, coverage and fuzz commands.
pub const FIX_EXEC_COMMANDS: &[&str] = &["mkdir", "git archive", "tar", "cp", "git apply", "diff"];

/// The same, in a run whose copies the runner makes on the host: no
/// command reads the repository.
pub const FIX_EXEC_COMMANDS_HOST_COPIES: &[&str] =
    &["test", "mkdir", "cp", "git apply", "sha256sum"];

/// The staged skills of the fix step, in the order they run.
pub const FIX_SKILLS: [&str; 3] = ["fix", "fix-attack", "fix-recheck"];

/// Where an operator puts a patch to be checked in place of Lyrik's
/// own, relative to the target's inputs directory
/// ([`target_inputs_dir`]): `<slug>.patch` per finding.
pub const SUPPLIED_PATCH_DIR: &str = "fix-patches";

/// Where an operator puts a reproduction for a finding, relative to
/// the target's inputs directory: `<slug>.sh` or `<slug>.py`, under
/// the same rules as a supplied patch. Read once at run start; what is
/// there later is only compared.
pub const SUPPLIED_REPRODUCTION_DIR: &str = "fix-reproductions";

/// The run's configuration, in the target's inputs directory.
pub const CONFIG_FILE: &str = "config.json";

/// Where the operator's inputs for `target` live: the run's
/// `config.json`, and the patches and reproductions it supplies. Under
/// the data directory, keyed by the target's canonical path, so no run
/// can write them, and nothing the assessed tree holds is read as the
/// operator's: the target's own `.lyrik/` is where a run writes its
/// outputs, and nothing read from there decides a verdict or a command.
pub fn target_inputs_dir(data_dir: &Path, target: &Path) -> Result<std::path::PathBuf> {
    let canonical = std::fs::canonicalize(target)
        .with_context(|| format!("resolve target {}", target.display()))?;
    let key: String = sha256_hex(canonical.to_string_lossy().as_bytes())
        .chars()
        .take(32)
        .collect();
    Ok(data_dir.join("lyrik").join("targets").join(key))
}

/// A finding the fix step takes on, with the reproduction that confirms it.
#[derive(Debug, Clone, PartialEq)]
pub struct Confirmed {
    pub stable_id: String,
    pub finding: Value,
    pub reproduction: ReproductionRecord,
    /// The finding's other reproductions the replay agreed with, each
    /// by a different command: other deployments, other callers. The
    /// runner runs each as a variant.
    pub others: Vec<ReproductionRecord>,
    /// The runner builds the copies on the host and commands never see
    /// `.git`: set for every finding of a run whose sandbox hides it.
    pub host_copies: bool,
}

/// A finding's executed reproduction as the fix step's reproduction: the
/// runner's own harness, which reproduced the finding under a sanitizer
/// and whose replay in a fresh container agreed, run through its rerun
/// script, which rebuilds it from the copy it runs in. Only a full-build
/// harness has one.
fn runner_reproduction(
    finding: &Value,
    stable_id: &str,
    revision: &str,
) -> Option<ReproductionRecord> {
    let e = finding.get("executed_reproduction")?;
    if e.get("status")?.as_str()? != "reproduced" || e.get("replay")?.as_str()? != "agreed" {
        return None;
    }
    let command = e.get("rerun")?.as_str()?.trim().to_string();
    let kind = e
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("a sanitizer report");
    let location = e
        .get("location")
        .and_then(Value::as_str)
        .unwrap_or("the cited code");
    Some(ReproductionRecord {
        stable_id: stable_id.to_string(),
        harness: command.strip_prefix("sh ").map(str::to_string),
        command,
        expected: format!(
            "the runner's harness, rebuilt from the cited file as this copy has it, reports \
             {kind} at {location} and exits non-zero"
        ),
        observed: format!("{kind} at {location}"),
        outcome: ReproductionOutcome::Reproduced,
        code_revision: revision.to_string(),
    })
}

/// The kept findings backed by a reproduction the replay agreed with,
/// in `findings.json` order: a walk's reproduction, or the runner's own
/// executed reproduction. The first agreeing walk reproduction per
/// finding is the one the arms run, else the runner's; with both, the
/// runner's is run as a variant.
pub fn confirmed_findings(body: &Value) -> Vec<Confirmed> {
    let revision = body
        .get("target_sha")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let empty = Vec::new();
    let reproductions = body
        .get("reproductions")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let findings = body
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let ids: Vec<&str> = findings
        .iter()
        .filter_map(|f| f.get("stable_id").and_then(Value::as_str))
        .collect();
    findings
        .iter()
        .filter_map(|f| {
            let stable_id = f.get("stable_id")?.as_str()?.to_string();
            let mut agreed = reproductions.iter().filter_map(|r| {
                if attached_to(r.get("stable_id")?.as_str()?, &ids) != Some(stable_id.as_str()) {
                    return None;
                }
                if !r.get("agreement")?.as_bool()? {
                    return None;
                }
                let record: ReproductionRecord = serde_json::from_value(r.clone()).ok()?;
                (record.outcome == ReproductionOutcome::Reproduced).then_some(record)
            });
            let runner = (!revision.is_empty())
                .then(|| runner_reproduction(f, &stable_id, &revision))
                .flatten();
            let (repro, runner) = match agreed.next() {
                Some(walk) => (walk, runner),
                None => (runner?, None),
            };
            let mut others: Vec<ReproductionRecord> = runner.into_iter().collect();
            for record in agreed {
                let command = record.command.trim();
                if command != repro.command.trim()
                    && !others.iter().any(|o| o.command.trim() == command)
                {
                    others.push(record);
                }
            }
            Some(Confirmed {
                stable_id,
                finding: f.clone(),
                reproduction: repro,
                others,
                host_copies: false,
            })
        })
        .collect()
}

/// The site a stable id names: its `file:line`, after the class.
fn site_of(stable_id: &str) -> &str {
    stable_id
        .split_once("::")
        .map_or(stable_id, |(_, site)| site)
}

/// The finding a reproduction confirms, of `findings` (their stable ids):
/// the one at the reproduction's file and line, the class deciding where
/// two findings share the site. A reproduction whose class matches none of
/// several findings at its site is attached to none.
pub fn attached_to<'a>(reproduction: &str, findings: &[&'a str]) -> Option<&'a str> {
    let at: Vec<&'a str> = findings
        .iter()
        .copied()
        .filter(|f| site_of(f) == site_of(reproduction))
        .collect();
    match at.as_slice() {
        [one] => Some(one),
        _ => at.iter().copied().find(|f| *f == reproduction),
    }
}

/// Which reproduction confirmed a finding, as the finding records it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfirmedBy {
    /// The reproduction's own id, which may name the site with another
    /// class.
    pub reproduction: String,
    pub command: String,
    /// `walk` or `runner`.
    pub source: &'static str,
}

/// Write onto each finding in `findings.json` the reproduction that
/// confirmed it for the fix step.
pub fn record_confirmed_by(dest: &Path, confirmed: &[(String, ConfirmedBy)]) -> Result<()> {
    if confirmed.is_empty() {
        return Ok(());
    }
    let body = std::fs::read_to_string(dest).with_context(|| format!("read {}", dest.display()))?;
    let mut body: Value =
        serde_json::from_str(&body).with_context(|| format!("parse {}", dest.display()))?;
    if let Some(findings) = body.get_mut("findings").and_then(Value::as_array_mut) {
        for f in findings {
            let id = f
                .get("stable_id")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some((_, by)) = confirmed.iter().find(|(s, _)| Some(s) == id.as_ref()) {
                f["confirmed_by"] = serde_json::to_value(by)?;
            }
        }
    }
    super::lyrik_disk::write_record(dest, serde_json::to_string_pretty(&body)?)
        .with_context(|| format!("write {}", dest.display()))
}

/// The finding's other confirmed reproductions as variants. The list
/// is fixed by `findings.json` before any fix agent runs.
pub fn carried_variants(confirmed: &Confirmed, run_id: &str) -> Vec<arms::VariantSpec> {
    let staging = format!(".lyrik/state/runs/{run_id}/staging/");
    confirmed
        .others
        .iter()
        .enumerate()
        .map(|(i, record)| {
            // `<walk>/<script>` when the command names a walk's harness.
            let name = record
                .command
                .split(&staging)
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .map(|path| path.replacen("/harness/", "/", 1))
                .unwrap_or_else(|| format!("{}", i + 1));
            arms::VariantSpec {
                id: format!("reproduction:{name}"),
                source: arms::VariantSource::Reproduction,
                path: record.expected.chars().take(240).collect(),
                command: record.command.trim().to_string(),
            }
        })
        .collect()
}

/// Every variant of a fix directory: the finding's other confirmed
/// reproductions, the first round's scripts under `variants/` (for a
/// revision, run from where they were written: the frozen first set and
/// the bypass attempts against the first patch), then the directory's
/// own.
pub fn fix_variant_specs(
    confirmed: &Confirmed,
    run_id: &str,
    run_dir: &Path,
    rel_dir: &str,
    observed: &[Observed],
) -> Vec<arms::VariantSpec> {
    let mut specs = carried_variants(confirmed, run_id);
    if let Some(first) = first_round_dir(rel_dir) {
        specs.extend(arms::registered_variants(
            &run_dir.join(first),
            &layout_for(confirmed, run_id, first),
            observed,
        ));
    }
    specs.extend(arms::registered_variants(
        &run_dir.join(rel_dir),
        &layout_for(confirmed, run_id, rel_dir),
        observed,
    ));
    specs
}

/// The fix directory a variant of `rel_dir` was written in: the first
/// round's for a revision's run of the first set.
pub fn spec_home<'a>(rel_dir: &'a str, spec: &arms::VariantSpec) -> &'a str {
    match first_round_dir(rel_dir) {
        Some(first) if spec.command.contains(&format!("/{first}/variants/")) => first,
        _ => rel_dir,
    }
}

/// The layout for a finding: its copies carry the harness of every
/// walk the reproduction or a carried variant names.
pub fn layout_for(confirmed: &Confirmed, run_id: &str, rel_dir: &str) -> Layout {
    layout_commands(confirmed, run_id, rel_dir).with_host_copies(confirmed.host_copies)
}

fn layout_commands(confirmed: &Confirmed, run_id: &str, rel_dir: &str) -> Layout {
    Layout::for_commands(
        run_id,
        rel_dir,
        std::iter::once(confirmed.reproduction.command.as_str())
            .chain(confirmed.others.iter().map(|o| o.command.as_str())),
    )
}

/// A directory name for a finding: its stable id with every byte
/// outside `[A-Za-z0-9._-]` replaced by `-`, runs collapsed.
pub fn slug(stable_id: &str) -> String {
    let mut out = String::with_capacity(stable_id.len());
    let mut last_dash = false;
    for c in stable_id.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The reproduction and variant arms passed, no arm failed, and the
    /// patch, the run inputs and the target tree are as they were. The
    /// other three arms' states are on the record; this is not a claim
    /// that they passed.
    CandidateFix,
    /// An arm failed.
    Rejected,
    /// No arm failed, and the reproduction arm or the variant arm did
    /// not pass, or the patch, an input or the target tree changed:
    /// nothing shows the patch stops the defect by more than one path.
    Inconclusive,
}

/// The label a fix carries when it is not rejected.
pub const CANDIDATE_LABEL: &str = "candidate fix";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchSource {
    /// Written by the fix agent in this run.
    Generated,
    /// Supplied under [`SUPPLIED_PATCH_DIR`]: a maintainer's, an
    /// upstream fix, any other. Where it came from earns it nothing.
    Supplied,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PatchInfo {
    /// The patch, relative to the run directory.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub files: Vec<String>,
    /// Test files the patch edits. Any makes the suite unusable as a
    /// functionality check.
    pub test_files: Vec<String>,
    /// Dependency manifests the patch edits, for a reviewer to confirm
    /// each added package is the one intended.
    pub dependency_manifests: Vec<String>,
}

/// Paths, relative to the run directory, a maintainer needs to re-run
/// what the arms ran.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Artifacts {
    pub apply_script: String,
    /// The reproduction command, as the walk recorded it.
    pub reproduction_command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reproduction_harness: Option<String>,
    /// The variants: an agent's proof of concept as a path, another
    /// reproduction as its command.
    pub variants: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attack: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recheck: Option<String>,
    /// Every command the arms read, with its exit status and output.
    pub observed: String,
}

/// One finding's fix record, as `findings.json` carries it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FixOutcome {
    pub stable_id: String,
    /// The fix directory, relative to the run directory.
    pub dir: String,
    pub verdict: Verdict,
    /// On a `candidate_fix` only, and never without the arm tally:
    /// `candidate fix: 3 of 5 arms passed, 2 inconclusive, 0 not_run`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// How many arms ended in each state.
    pub arm_tally: ArmTally,
    /// Each arm that did not run, and why: a `candidate_fix` passed
    /// every arm that ran, and these are the ones that did not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_run: Vec<NotRunArm>,
    /// `supplied` for a patch read from the run's inputs, `generated`
    /// for one the fix agent wrote.
    pub patch_source: PatchSource,
    /// The run inputs the arms rested on, as read at run start.
    pub inputs: InputDigests,
    /// Why the verdict is not `candidate_fix`.
    pub reasons: Vec<String>,
    /// `symptom_patch`, `symptom_patch_claimed`,
    /// `asserted_only_root_cause`, `in_band_root_cause`,
    /// `root_cause_suspect`, `functionality_unverified`,
    /// `patch_text_rejected`, `patch_text_inconclusive`.
    pub labels: Vec<&'static str>,
    pub arms: Vec<ArmResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_locality: Option<Locality>,
    /// Variants by different paths the variant arm required.
    pub variant_minimum: usize,
    /// The root-cause analysis the fix agent was given before it wrote
    /// the patch: the origin, the walks' reasoning, the evidence.
    pub root_cause_brief: arms::RootCauseBrief,
    /// Why the fix agent left the origin as it is, when it said so, with
    /// each place it cites checked against the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_kept: Option<arms::OriginKept>,
    pub root_cause_claim: RootCauseClaim,
    /// Every variant on record and what its runs showed.
    pub variants: Vec<arms::VariantResult>,
    /// Set when the reproduction no longer shows the defect and a
    /// variant still does: the patch closes one path and leaves the
    /// ones named here open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial: Option<Partial>,
    /// Variants still open in the patched copy because their script
    /// sets a setting the run's configuration declares an explicit
    /// opt-out of the control. They do not fail the variant arm.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_by_configuration: Vec<OpenByConfiguration>,
    /// Paths to the same sink or invariant with no variant that held.
    pub untested_paths: Vec<UntestedPath>,
    pub class_open_sites: ClassOpenSites,
    pub patch: PatchInfo,
    /// The model that produced the patch, or that ran the arms on a
    /// supplied one.
    pub fix_model: String,
    /// Whether the tracked files of the target changed during the run.
    pub target_tree: TreeRecord,
    /// The fix step's agents: how many tool rounds each used, its
    /// limit, and whether it was stopped at the limit.
    pub agents: Vec<AgentRounds>,
    pub artifacts: Artifacts,
    /// What the diff itself shows, read by the runner with no model and
    /// no run: a basis of its own, apart from the arms. `rejected`
    /// rejects the fix and `inconclusive` holds it short of
    /// `candidate_fix`, whatever the arms show.
    pub patch_text: super::lyrik_patch_text::PatchText,
    /// For a `pqc` finding: what its compat checks showed, and whether
    /// the patch puts P-384 into a key exchange list, with the
    /// statement that it is a stopgap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc: Option<PqcFix>,
    /// Set when this record is a revision's: the first patch's record,
    /// and the variants that still showed the defect with it in, as the
    /// fix agent was shown them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<Revision>,
    /// The target's own tests on a baseline build and a patched build,
    /// as the functionality arm read them.
    pub target_tests: super::lyrik_target_tests::TargetTests,
    /// Commands the runner composed for this fix that were refused before
    /// they ran, each with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub runner_refused: Vec<arms::RefusedCommand>,
}

/// The one revision round: what the first patch's arms showed, and the
/// variants that got through it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Revision {
    pub first: FirstRound,
    pub shown: Vec<ShownVariant>,
    /// Set when the first patch was sent back under the origin rule.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub origin_rule: bool,
}

/// The first patch's record, before the revision.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FirstRound {
    pub dir: String,
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub arm_tally: ArmTally,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_run: Vec<NotRunArm>,
    pub arms: Vec<ArmResult>,
    pub reasons: Vec<String>,
    pub labels: Vec<&'static str>,
    pub patch: PatchInfo,
}

/// A variant that showed the defect in the patched copy, as the fix
/// agent is shown it for the revision.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShownVariant {
    pub id: String,
    /// The route it takes, in its author's words.
    pub path: String,
    /// The command, from the project root.
    pub command: String,
    /// `open` (shown in both copies) or `introduced` (shown in the
    /// patched copy only).
    pub outcome: &'static str,
    /// The tail of what it printed in the patched copy.
    pub patched_output: String,
}

/// The target files a finding's variants are run with poisoned: the
/// cited file, the origin, and every file the patch touches.
pub fn poison_files(confirmed: &Confirmed, shape: &arms::PatchShape) -> Vec<String> {
    let mut out: Vec<String> = ["location", "origin"]
        .iter()
        .filter_map(|k| arms::site(&confirmed.finding, k).map(|s| s.file))
        .collect();
    for f in &shape.files {
        if !out.contains(f) {
            out.push(f.clone());
        }
    }
    out
}

/// A finding's cited files, its location's and its origin's: each gets a
/// copy of its own with only it poisoned for the variants.
pub fn cited_files(confirmed: &Confirmed) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in ["location", "origin"]
        .iter()
        .filter_map(|k| arms::site(&confirmed.finding, k).map(|s| s.file))
    {
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}

/// How many more times the variant agent is asked for variants when fewer
/// than the patch requires have run in both copies.
pub const MORE_VARIANT_ASKS: usize = 2;

/// The memory-safety reading for a finding's variants, when its class is
/// one: read against the run's shared baseline copy.
pub fn memory_rule(confirmed: &Confirmed, run_dir: &Path) -> Option<arms::MemoryRule> {
    arms::MemoryRule::for_finding(
        &confirmed.finding,
        &confirmed.stable_id,
        &run_dir.join("staging/fix/_shared/baseline"),
    )
}

/// The variants of a fix directory that qualified on the baseline and
/// count, at most `cap`, by id.
pub fn qualified_variants(
    observed: &[Observed],
    confirmed: &Confirmed,
    run_id: &str,
    run_dir: &Path,
    rel_dir: &str,
    cap: usize,
) -> Vec<String> {
    let specs = fix_variant_specs(confirmed, run_id, run_dir, rel_dir, observed);
    let own = layout_for(confirmed, run_id, rel_dir);
    let first = first_round_dir(rel_dir).map(|d| layout_for(confirmed, run_id, d));
    let layouts: Vec<&Layout> = std::iter::once(&own).chain(first.as_ref()).collect();
    let memory = memory_rule(confirmed, run_dir);
    arms::counted(&arms::Log(observed), &layouts, &specs, cap, memory.as_ref())
        .into_iter()
        .map(|v| v.id.clone())
        .collect()
}

/// Why a patch fails the origin rule, as its record and the rejection log
/// say it.
pub fn origin_rule_reason(origin: &arms::Site) -> String {
    format!(
        "origin rule: the patch does not touch the origin {}:{} it was given, and no \
         origin.json gives a checked reason why the origin cannot change",
        origin.file, origin.line_start
    )
}

/// What the variant agent is told when it is asked again: how many of the
/// variants the patch requires have run, which, and to write more.
pub fn more_variants_note(ran: &[String], minimum: usize) -> String {
    format!(
        "\n\nMore variants. {} of the {minimum} variants needed have qualified on the \
         baseline{}. Write further proofs of concept, each by a route none of those takes, \
         under `variants/` with new names, until {minimum} have qualified. A route you cannot \
         find a proof for, say so in `attack.json`.",
        ran.len(),
        if ran.is_empty() {
            String::new()
        } else {
            format!(": {}", ran.join(", "))
        }
    )
}

/// The fix directory of a finding's revision, beside its own: a sibling,
/// so its patched copy sits as deep as the shared baseline.
pub fn revision_dir(rel_dir: &str) -> String {
    format!("{rel_dir}-revision")
}

/// The first round's fix directory of a revision's, where the frozen
/// first set was written and qualified. `None` for a first round.
pub fn first_round_dir(rel_dir: &str) -> Option<&str> {
    rel_dir.strip_suffix("-revision")
}

/// The most of a variant's patched-copy output the fix agent is shown.
const SHOWN_OUTPUT_BYTES: usize = 2_000;

/// The variants on record for a finding's fix directory that showed the
/// defect in the patched copy: open, or introduced by the patch. A
/// variant open only by an operator's declared opt-out is not one.
#[allow(clippy::too_many_arguments)]
pub fn shown_variants(
    observed: &[Observed],
    confirmed: &Confirmed,
    run_id: &str,
    run_dir: &Path,
    rel_dir: &str,
    target: &Path,
    opt_outs: &[String],
    cap: usize,
) -> Vec<ShownVariant> {
    let layout = layout_for(confirmed, run_id, rel_dir);
    let log = arms::Log(observed);
    let specs = fix_variant_specs(confirmed, run_id, run_dir, rel_dir, observed);
    let first_dir = first_round_dir(rel_dir).unwrap_or(rel_dir);
    let first = layout_for(confirmed, run_id, first_dir);
    let (_, _, results) = arms::variant_arm_in(
        &log,
        &layout,
        &specs,
        Ok(None),
        &[confirmed.reproduction.command.trim()],
        &arms::VariantRules {
            minimum: 0,
            cap,
            opt_out: &|spec| opt_out_set(spec, opt_outs, target, run_dir, spec_home(rel_dir, spec)),
            patched_run: &|c, contract| arms::patched_poc(&log, &layout, c, contract),
            execution: &|spec| arms::execution_in(&log, &[&layout, &first], &spec.command),
            phase: &|spec| arms::phase_of(&run_dir.join(first_dir), &first, spec),
            memory: memory_rule(confirmed, run_dir).as_ref(),
            patch_in: &|seq| arms::patch_in_at(&log, &layout, seq),
        },
    );
    results
        .into_iter()
        .filter(|v| v.outcome == "open")
        .map(|v| {
            let output = match log.run(&layout.in_copy("patched", &v.command)) {
                arms::Run::Done { output, .. } => output,
                _ => String::new(),
            };
            let mut start = output.len().saturating_sub(SHOWN_OUTPUT_BYTES);
            while !output.is_char_boundary(start) {
                start += 1;
            }
            ShownVariant {
                id: v.id,
                path: v.path,
                command: v.command,
                outcome: v.outcome,
                patched_output: output.get(start..).unwrap_or_default().to_string(),
            }
        })
        .collect()
}

/// Make the revision's fix directory: the apply script and the first
/// round's attack list. The first round's variants run against the
/// revised patch from where they were written, so each keeps the
/// baseline and poisoned runs it qualified on.
pub fn prepare_revision(run_dir: &Path, rel_dir: &str) -> Result<String> {
    let rel = revision_dir(rel_dir);
    let (from, to) = (run_dir.join(rel_dir), run_dir.join(&rel));
    if to.exists() {
        std::fs::remove_dir_all(&to).with_context(|| format!("clear {}", to.display()))?;
    }
    std::fs::create_dir_all(&to).with_context(|| format!("create {}", to.display()))?;
    write_apply_script(&to)?;
    if from.join("attack.json").is_file() {
        std::fs::copy(from.join("attack.json"), to.join("attack.json"))
            .with_context(|| format!("copy attack.json into {}", to.display()))?;
    }
    Ok(rel)
}

/// The revision's record: the second patch's arms, with the first
/// patch's record and the variants that got through it.
pub fn with_revision(
    mut second: FixOutcome,
    first: &FixOutcome,
    shown: Vec<ShownVariant>,
) -> FixOutcome {
    let origin_rule = first.labels.contains(&"origin_not_addressed");
    second.revision = Some(Revision {
        first: FirstRound {
            dir: first.dir.clone(),
            verdict: first.verdict,
            label: first.label.clone(),
            arm_tally: first.arm_tally,
            not_run: first.not_run.clone(),
            arms: first.arms.clone(),
            reasons: first.reasons.clone(),
            labels: first.labels.clone(),
            patch: first.patch.clone(),
        },
        shown,
        origin_rule,
    });
    second
}

/// The `pqc` part of a fix record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PqcFix {
    pub compat: Vec<arms::CompatResult>,
    /// Set when the patch's added lines name P-384 in a key exchange
    /// list: the class's preferred classical fallback, which is a
    /// stopgap and not a destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopgap: Option<&'static str>,
}

/// The paths a partial fix leaves open.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Partial {
    pub open_paths: Vec<OpenPath>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OpenByConfiguration {
    pub id: String,
    pub path: String,
    pub command: String,
    /// The declared opt-out the variant's script sets.
    pub setting: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OpenPath {
    pub id: String,
    pub path: String,
    pub command: String,
}

/// Whether the target's tracked files changed between run start and
/// the end of the fix step, read from two fingerprints of them.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TreeRecord {
    Unchanged,
    Changed,
    /// It could not be told, and why.
    Unknown {
        reason: String,
    },
}

impl TreeRecord {
    /// From the fingerprint taken at run start and the one taken now.
    pub fn of(before: &Result<String, String>, after: &Result<String, String>) -> Self {
        match (before, after) {
            (Ok(a), Ok(b)) if a == b => TreeRecord::Unchanged,
            (Ok(_), Ok(_)) => TreeRecord::Changed,
            (Err(e), _) | (_, Err(e)) => TreeRecord::Unknown { reason: e.clone() },
        }
    }
}

/// One fix-step agent's use of its tool rounds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentRounds {
    /// `fix`, `fix-attack` or `fix-recheck`.
    pub step: String,
    /// Model calls the agent made.
    pub rounds: usize,
    pub round_limit: usize,
    /// True when the agent was stopped at the limit, not finished.
    pub incomplete: bool,
}

impl AgentRounds {
    fn note(&self) -> String {
        format!(
            "the {} agent was stopped at its limit of {} tool rounds before it finished",
            self.step, self.round_limit
        )
    }
}

/// One combined record: the patches of several findings applied to
/// one copy and checked together. Written when findings of a run share
/// an origin or an invariant and each one's own patch was rejected as
/// partial: each closes the path its finding reproduced and leaves
/// another open, and the question is what the patches do as a set.
/// The runner makes the copy, applies the patches and runs every
/// command; no agent takes part and no patch is written or merged.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CombinedOutcome {
    /// The member findings, by stable id.
    pub members: Vec<String>,
    /// What the members share: an origin or an invariant.
    pub shared: String,
    /// The combined directory, relative to the run directory.
    pub dir: String,
    pub verdict: Verdict,
    /// On a `candidate_fix` only, with the arm tally.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Each arm that did not run, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_run: Vec<NotRunArm>,
    pub arm_tally: ArmTally,
    pub reasons: Vec<String>,
    /// Whether every member patch applied to the one copy, in order.
    pub patches_apply_together: bool,
    /// `reproduction`, `variant` and `functionality`. There is no
    /// re-walk of a union, so no `root_cause` and no `relocation`.
    pub arms: Vec<ArmResult>,
    pub variants: Vec<arms::VariantResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial: Option<Partial>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_by_configuration: Vec<OpenByConfiguration>,
    /// The member patches, relative to the run directory, in the order
    /// they were applied.
    pub patches: Vec<String>,
    pub target_tree: TreeRecord,
}

/// One member of a combined record.
pub struct CombinedMember<'a> {
    pub confirmed: &'a Confirmed,
    /// Its fix directory, relative to the run directory.
    pub rel_dir: &'a str,
}

fn squeeze(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Where a finding's violation starts, as a key two findings can share:
/// the origin's file with its function, or its line when it names none.
fn origin_key(finding: &Value) -> Option<String> {
    let origin = finding.get("origin")?;
    let file = origin.get("file")?.as_str()?.trim();
    let part = origin
        .get("function")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|f| !f.is_empty())
        .map(str::to_string)
        .or_else(|| {
            origin
                .get("line_start")
                .and_then(Value::as_u64)
                .map(|n| n.to_string())
        })?;
    (!file.is_empty()).then(|| format!("{file}:{part}"))
}

fn invariant_key(finding: &Value) -> Option<String> {
    finding
        .get("invariant")
        .and_then(Value::as_str)
        .map(squeeze)
        .filter(|s| !s.is_empty())
}

/// The findings to check together: among those whose own fix was
/// rejected as partial, each set of two or more connected by a shared
/// origin or a shared invariant, with what they share. Indexes are
/// into `members`.
pub fn combined_groups(members: &[(&Confirmed, &FixOutcome)]) -> Vec<(Vec<usize>, String)> {
    let partial: Vec<usize> = (0..members.len())
        .filter(|i| members[*i].1.partial.is_some())
        .collect();
    let shares = |a: usize, b: usize| -> Option<String> {
        let (fa, fb) = (&members[a].0.finding, &members[b].0.finding);
        match (origin_key(fa), origin_key(fb)) {
            (Some(x), Some(y)) if x == y => return Some(format!("origin {x}")),
            _ => {}
        }
        match (invariant_key(fa), invariant_key(fb)) {
            (Some(x), Some(y)) if x == y => Some("the same invariant".to_string()),
            _ => None,
        }
    };
    let mut groups: Vec<(Vec<usize>, String)> = Vec::new();
    let mut placed = vec![false; members.len()];
    for &start in &partial {
        if placed[start] {
            continue;
        }
        let mut group = vec![start];
        let mut shared: Option<String> = None;
        placed[start] = true;
        let mut i = 0;
        while i < group.len() {
            for &other in &partial {
                if !placed[other]
                    && let Some(why) = shares(group[i], other)
                {
                    placed[other] = true;
                    group.push(other);
                    shared.get_or_insert(why);
                }
            }
            i += 1;
        }
        if let (true, Some(shared)) = (group.len() > 1, shared) {
            group.sort_unstable();
            groups.push((group, shared));
        }
    }
    groups
}

/// The layout of a combined record: its one patched copy carries the
/// harness of every walk any member's reproductions name.
pub fn combined_layout(members: &[CombinedMember], run_id: &str, rel_dir: &str) -> Layout {
    let host_copies = members.iter().any(|m| m.confirmed.host_copies);
    combined_commands(members, run_id, rel_dir).with_host_copies(host_copies)
}

fn combined_commands(members: &[CombinedMember], run_id: &str, rel_dir: &str) -> Layout {
    Layout::for_commands(
        run_id,
        rel_dir,
        members.iter().flat_map(|m| {
            std::iter::once(m.confirmed.reproduction.command.as_str())
                .chain(m.confirmed.others.iter().map(|o| o.command.as_str()))
        }),
    )
}

/// A variant of a combined record with the member it came from.
pub struct CombinedVariant {
    pub spec: arms::VariantSpec,
    /// The member's fix directory, and the variant's id there.
    pub member_dir: String,
    pub member_id: String,
}

/// Every variant the members have on record, once each by command: the
/// members' other confirmed reproductions and the scripts their variant
/// agents wrote. A member's own reproduction is not a variant here; the
/// combined reproduction arm reads it.
pub fn combined_variants(
    members: &[CombinedMember],
    run_dir: &Path,
    run_id: &str,
    observed: &[Observed],
) -> Vec<CombinedVariant> {
    let mut out: Vec<CombinedVariant> = Vec::new();
    for m in members {
        let specs = fix_variant_specs(m.confirmed, run_id, run_dir, m.rel_dir, observed);
        for spec in specs {
            let is_reproduction = members
                .iter()
                .any(|x| x.confirmed.reproduction.command.trim() == spec.command.trim());
            if is_reproduction || out.iter().any(|v| v.spec.command == spec.command) {
                continue;
            }
            let member_id = spec.id.clone();
            let id = match spec.source {
                arms::VariantSource::Agent => {
                    format!("{}/{}", slug(&m.confirmed.stable_id), spec.id)
                }
                arms::VariantSource::Reproduction => spec.id.clone(),
            };
            let member_dir = spec_home(m.rel_dir, &spec).to_string();
            out.push(CombinedVariant {
                spec: arms::VariantSpec { id, ..spec },
                member_dir,
                member_id,
            });
        }
    }
    out
}

/// The commands of a combined record the runner composes itself, in
/// the order it runs them: make the copies, apply each member patch,
/// then every member reproduction, every other confirmed reproduction
/// and the test command, in the baseline and in the combined copy.
/// The first value is how many of them set the copy up. Scripts the
/// variant agents wrote are not here; each is asked on its own.
pub fn combined_plan(
    members: &[CombinedMember],
    run_id: &str,
    layout: &Layout,
    revision: &str,
    functionality: &FunctionalityConfig,
    variants: &[CombinedVariant],
) -> (usize, Vec<String>) {
    let mut out = vec![
        layout.extract_baseline(revision),
        layout.ensure_patched(revision),
    ];
    out.extend(layout.carry_into("baseline"));
    out.extend(layout.carry_into("patched"));
    for m in members {
        out.push(arms::apply_member(
            layout,
            &Layout::new(run_id, m.rel_dir).dir,
        ));
    }
    let setup = out.len();
    for m in members {
        let command = m.confirmed.reproduction.command.trim();
        out.push(layout.in_copy("baseline", command));
        out.push(layout.in_copy("patched", command));
    }
    for v in variants
        .iter()
        .filter(|v| v.spec.source == arms::VariantSource::Reproduction)
    {
        out.push(layout.in_copy("baseline", &v.spec.command));
        out.push(layout.in_copy("patched", &v.spec.command));
    }
    if let Some(test) = &functionality.test_command {
        out.push(layout.in_copy("baseline", test));
        out.push(layout.in_copy("patched", test));
    }
    let mut seen = BTreeSet::new();
    out.retain(|c| seen.insert(c.trim().to_string()));
    (setup.min(out.len()), out)
}

/// What [`judge_combined`] reads.
pub struct CombinedInput<'a> {
    pub run_dir: &'a Path,
    pub rel_dir: &'a str,
    pub run_id: &'a str,
    pub members: &'a [CombinedMember<'a>],
    pub shared: &'a str,
    pub observed: &'a [Observed],
    pub target: &'a Path,
    pub tree: &'a TreeRecord,
    pub inputs: &'a FixInputs,
    /// The most variants any member's own patch required.
    pub variant_minimum: usize,
    /// The cap on qualified variants that count.
    pub variant_cap: usize,
}

/// Judge a combined record from the runs on the log.
pub fn judge_combined(input: &CombinedInput) -> CombinedOutcome {
    let layout = combined_layout(input.members, input.run_id, input.rel_dir);
    let log = arms::Log(input.observed);
    let mut reasons = Vec::new();
    // Each member patch has to have gone into the one copy.
    let mut applied = true;
    for m in input.members {
        let dir = Layout::new(input.run_id, m.rel_dir).dir;
        match log.run(&arms::apply_member(&layout, &dir)) {
            arms::Run::Done { success: true, .. } => {}
            arms::Run::Done { .. } => {
                applied = false;
                reasons.push(format!(
                    "the member patches do not apply together: the patch of {} does not apply \
                     on top of the ones before it",
                    m.confirmed.stable_id
                ));
                break;
            }
            _ => {
                applied = false;
                reasons.push(format!(
                    "the patch of {} was not applied to the combined copy",
                    m.confirmed.stable_id
                ));
                break;
            }
        }
    }
    let variants = combined_variants(input.members, input.run_dir, input.run_id, input.observed);
    let specs: Vec<arms::VariantSpec> = variants.iter().map(|v| v.spec.clone()).collect();
    let reproductions: Vec<(&str, &str)> = input
        .members
        .iter()
        .map(|m| {
            (
                m.confirmed.stable_id.as_str(),
                m.confirmed.reproduction.command.trim(),
            )
        })
        .collect();
    let (arms_list, results) = if applied {
        let reproduction = arms::combined_reproduction_arm(&log, &layout, &reproductions);
        let commands: Vec<&str> = reproductions.iter().map(|(_, c)| *c).collect();
        let member_of = |spec: &arms::VariantSpec| {
            let v = variants.iter().find(|v| v.spec.command == spec.command)?;
            let m = input.members.iter().find(|m| {
                m.rel_dir == v.member_dir || first_round_dir(m.rel_dir) == Some(&v.member_dir)
            })?;
            Some((v, m))
        };
        let (variant, _, results) = arms::variant_arm_in(
            &log,
            &layout,
            &specs,
            Ok(None),
            &commands,
            &arms::VariantRules {
                minimum: input.variant_minimum,
                cap: input.variant_cap,
                opt_out: &|spec| {
                    let (v, _) = member_of(spec)?;
                    opt_out_set(
                        &arms::VariantSpec {
                            id: v.member_id.clone(),
                            ..spec.clone()
                        },
                        &input.inputs.opt_outs,
                        input.target,
                        input.run_dir,
                        &v.member_dir,
                    )
                },
                // The combined copy only ever holds the patches.
                patched_run: &|command, contract| arms::poc_under(&log.run(command), contract),
                // Whether a variant runs the target's code was shown where
                // its member qualified it.
                execution: &|spec| {
                    let Some((_, m)) = member_of(spec) else {
                        return arms::Execution::Unchecked;
                    };
                    let own = layout_for(m.confirmed, input.run_id, m.rel_dir);
                    let first = first_round_dir(m.rel_dir)
                        .map(|d| layout_for(m.confirmed, input.run_id, d));
                    let layouts: Vec<&Layout> =
                        std::iter::once(&own).chain(first.as_ref()).collect();
                    arms::execution_in(&log, &layouts, &spec.command)
                },
                phase: &|spec| {
                    let Some((v, m)) = member_of(spec) else {
                        return arms::Phase::AfterPatch;
                    };
                    let first = first_round_dir(m.rel_dir).unwrap_or(m.rel_dir);
                    arms::phase_of(
                        &input.run_dir.join(first),
                        &layout_for(m.confirmed, input.run_id, first),
                        &arms::VariantSpec {
                            id: v.member_id.clone(),
                            ..spec.clone()
                        },
                    )
                },
                memory: input
                    .members
                    .iter()
                    .find_map(|m| memory_rule(m.confirmed, input.run_dir))
                    .as_ref(),
                // The combined copy only ever holds the patches.
                patch_in: &|_| true,
            },
        );
        let functionality = arms::combined_functionality_arm(
            &log,
            &layout,
            input.inputs.functionality.test_command.as_deref(),
        );
        (vec![reproduction, variant, functionality], results)
    } else {
        (Vec::new(), Vec::new())
    };
    match input.tree {
        TreeRecord::Unchanged => {}
        TreeRecord::Changed => {
            reasons.push("the target tree changed during the fix step".to_string())
        }
        TreeRecord::Unknown { reason } => reasons.push(format!(
            "whether the target tree changed during the run is unknown: {reason}"
        )),
    }
    let passed = |arm: &str| {
        arms_list
            .iter()
            .any(|a| a.arm == arm && a.state == ArmState::Pass)
    };
    let open_paths: Vec<OpenPath> = results
        .iter()
        .filter(|v| v.outcome == "open")
        .map(|v| OpenPath {
            id: v.id.clone(),
            path: v.path.clone(),
            command: v.command.clone(),
        })
        .collect();
    let partial =
        (passed("reproduction") && !open_paths.is_empty()).then_some(Partial { open_paths });
    if let Some(p) = &partial {
        reasons.insert(
            0,
            format!(
                "partial fix: no member's reproduction shows the defect with the patches \
                 together and {} other path(s) still do: {}",
                p.open_paths.len(),
                p.open_paths
                    .iter()
                    .map(|o| o.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    let arm_tally = ArmTally::of(&arms_list);
    let failed: Vec<&ArmResult> = arms_list
        .iter()
        .filter(|a| a.state == ArmState::Fail)
        .collect();
    let verdict = if !failed.is_empty() {
        for a in &failed {
            reasons.push(format!("{} arm failed: {}", a.arm, a.reasons.join("; ")));
        }
        Verdict::Rejected
    } else if !applied || !passed("reproduction") || !passed("variant") || !reasons.is_empty() {
        if applied && !passed("reproduction") {
            reasons.push("the reproduction arm did not pass".to_string());
        }
        if applied && !passed("variant") {
            reasons.push("the variant arm did not pass".to_string());
        }
        Verdict::Inconclusive
    } else {
        Verdict::CandidateFix
    };
    CombinedOutcome {
        members: input
            .members
            .iter()
            .map(|m| m.confirmed.stable_id.clone())
            .collect(),
        shared: input.shared.to_string(),
        dir: input.rel_dir.to_string(),
        verdict,
        label: (verdict == Verdict::CandidateFix)
            .then(|| candidate_label(&arm_tally, &not_run_arms(&arms_list))),
        not_run: not_run_arms(&arms_list),
        arm_tally,
        reasons,
        patches_apply_together: applied,
        open_by_configuration: results
            .iter()
            .filter_map(|v| {
                Some(OpenByConfiguration {
                    id: v.id.clone(),
                    path: v.path.clone(),
                    command: v.command.clone(),
                    setting: v.opt_out.clone()?,
                })
            })
            .collect(),
        arms: arms_list,
        variants: results,
        partial,
        patches: input
            .members
            .iter()
            .map(|m| format!("{}/fix.patch", m.rel_dir))
            .collect(),
        target_tree: input.tree.clone(),
    }
}

/// The tool rounds a fix-step agent gets when the operator sets none.
pub const FIX_TOOL_ROUNDS_DEFAULT: usize = 60;

// More than a turn gets anywhere else: these agents read a codebase,
// write a patch or several scripts, and run them.
const _: () = assert!(FIX_TOOL_ROUNDS_DEFAULT > wirken_agent::runtime::MAX_TOOL_ROUNDS);

/// How many of a fix's arms ended in each state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct ArmTally {
    pub pass: usize,
    pub fail: usize,
    pub inconclusive: usize,
    pub not_run: usize,
}

impl ArmTally {
    pub fn of(arms_list: &[ArmResult]) -> Self {
        let mut t = Self::default();
        for a in arms_list {
            match a.state {
                ArmState::Pass => t.pass += 1,
                ArmState::Fail => t.fail += 1,
                ArmState::Inconclusive => t.inconclusive += 1,
                ArmState::NotRun => t.not_run += 1,
            }
        }
        t
    }

    fn total(&self) -> usize {
        self.pass + self.fail + self.inconclusive + self.not_run
    }
}

/// The candidate label. There is no form of it without the tally, and
/// none that leaves out an arm that did not run: each is named, with
/// why.
pub fn candidate_label(tally: &ArmTally, not_run: &[NotRunArm]) -> String {
    let mut label = format!(
        "{CANDIDATE_LABEL}: {} of {} arms passed, {} inconclusive, {} not_run",
        tally.pass,
        tally.total(),
        tally.inconclusive,
        tally.not_run
    );
    if !not_run.is_empty() {
        let named: Vec<String> = not_run
            .iter()
            .map(|a| {
                if a.reasons.is_empty() {
                    a.arm.to_string()
                } else {
                    format!("{} ({})", a.arm, a.reasons.join("; "))
                }
            })
            .collect();
        label.push_str(&format!("; not run: {}", named.join(", ")));
    }
    label
}

/// An arm that did not run, and why: on every record that has one.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NotRunArm {
    pub arm: &'static str,
    pub reasons: Vec<String>,
}

/// The arms of `arms_list` that did not run.
pub fn not_run_arms(arms_list: &[ArmResult]) -> Vec<NotRunArm> {
    arms_list
        .iter()
        .filter(|a| a.state == ArmState::NotRun)
        .map(|a| NotRunArm {
            arm: a.arm,
            reasons: a.reasons.clone(),
        })
        .collect()
}

/// The digests of the run inputs a fix record rested on.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InputDigests {
    /// `.lyrik/config.json` as read at run start.
    pub config_sha256: String,
    /// The supplied patch as read at run start, when one was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplied_patch_sha256: Option<String>,
    /// The supplied reproduction as read at run start, when the arms
    /// ran on one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplied_reproduction_sha256: Option<String>,
}

/// A reproduction supplied for a finding, as read at run start.
#[derive(Debug, Clone, PartialEq)]
pub struct SuppliedReproduction {
    pub bytes: Vec<u8>,
    pub sha256: String,
    /// `sh` for a `.sh` file, `python3` for a `.py` file.
    pub interpreter: &'static str,
    /// `sh` or `py`.
    pub extension: &'static str,
}

/// What the runner observed when it ran a supplied reproduction on the
/// baseline copy. A supplied script is a claim until then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppliedStatus {
    /// It printed the marker and exited non-zero: the defect shows.
    Confirmed,
    /// It printed the marker and exited zero.
    NotShown,
    /// It was not run, was refused, timed out, or never reached its
    /// assertion.
    Inconclusive,
}

/// One supplied reproduction on the run's record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SuppliedReproductionRecord {
    pub stable_id: String,
    /// The script as read at run start.
    pub sha256: String,
    /// The command the runner composed for it, from the project root.
    pub command: String,
    pub status: SuppliedStatus,
    /// Why it is not `confirmed`, when it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The status of a supplied reproduction from the run the log holds
/// for it on the baseline copy. With no run there is no confirmation.
pub fn supplied_status(run: &arms::Run) -> (SuppliedStatus, Option<String>) {
    match arms::poc(run) {
        arms::Poc::Shown => (SuppliedStatus::Confirmed, None),
        arms::Poc::NotShown => (
            SuppliedStatus::NotShown,
            Some("it reached its assertion and exited zero in the baseline copy".to_string()),
        ),
        arms::Poc::Inconclusive(why) | arms::Poc::NotRun(why) => {
            (SuppliedStatus::Inconclusive, Some(why))
        }
        arms::Poc::Refused => (
            SuppliedStatus::Inconclusive,
            Some("it reached its attack and the target refused it in the baseline copy".into()),
        ),
    }
}

/// Where the runner puts a supplied reproduction for a finding, and
/// the command that runs it from the project root.
pub fn supplied_reproduction_paths(
    run_id: &str,
    rel_dir: &str,
    script: &SuppliedReproduction,
) -> (String, String) {
    let rel = format!("{rel_dir}/supplied/reproduction.{}", script.extension);
    let command = format!("{} .lyrik/state/runs/{run_id}/{rel}", script.interpreter);
    (rel, command)
}

/// The finding `stable_id` names as a confirmed finding whose
/// reproduction is the supplied script, observed to show the defect.
/// Reproductions the walks confirmed for the same finding become its
/// variants.
pub fn confirm_with_supplied(
    body: &Value,
    walk_confirmed: Option<&Confirmed>,
    stable_id: &str,
    command: &str,
    revision: &str,
) -> Option<Confirmed> {
    let finding = body
        .get("findings")?
        .as_array()?
        .iter()
        .find(|f| f.get("stable_id").and_then(Value::as_str) == Some(stable_id))?
        .clone();
    let reproduction: ReproductionRecord = serde_json::from_value(serde_json::json!({
        "stable_id": stable_id,
        "command": command,
        "expected": "supplied by the operator: prints the marker and exits non-zero when the defect shows",
        "observed": "the runner ran it in the baseline copy: the marker, then a non-zero exit",
        "outcome": "reproduced",
        "code_revision": revision,
    }))
    .ok()?;
    let mut others = Vec::new();
    if let Some(c) = walk_confirmed {
        others.push(c.reproduction.clone());
        others.extend(c.others.iter().cloned());
    }
    Some(Confirmed {
        stable_id: stable_id.to_string(),
        finding,
        reproduction,
        others,
        host_copies: false,
    })
}

fn read_supplied_reproductions(inputs: &Path) -> BTreeMap<String, SuppliedReproduction> {
    let dir = inputs.join(SUPPLIED_REPRODUCTION_DIR);
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    let mut paths: Vec<std::path::PathBuf> =
        entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        // A regular file only: a link could point anywhere.
        let regular = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let (slug, interpreter, extension) = if let Some(s) = name.strip_suffix(".sh") {
            (s, "sh", "sh")
        } else if let Some(s) = name.strip_suffix(".py") {
            (s, "python3", "py")
        } else {
            continue;
        };
        if let (true, Ok(bytes)) = (regular, std::fs::read(&path)) {
            // With both a .sh and a .py for one finding, the .py, read
            // first, stands.
            out.entry(slug.to_string()).or_insert(SuppliedReproduction {
                sha256: sha256_hex(&bytes),
                bytes,
                interpreter,
                extension,
            });
        }
    }
    out
}

/// A patch supplied for a finding, as read at run start.
#[derive(Debug, Clone, PartialEq)]
pub struct SuppliedPatch {
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// The inputs the fix step takes from the operator: the functionality
/// commands in the run's `config.json`, and the patches and
/// reproductions under [`SUPPLIED_PATCH_DIR`] and
/// [`SUPPLIED_REPRODUCTION_DIR`], all in the target's inputs directory
/// ([`target_inputs_dir`]). They are read once, at run start, before
/// any agent runs, and nothing reads them again except to see whether
/// they changed.
#[derive(Debug, Clone, PartialEq)]
pub struct FixInputs {
    /// The target's inputs directory they were read from.
    pub dir: std::path::PathBuf,
    pub config_sha256: String,
    pub functionality: FunctionalityConfig,
    /// By slug.
    pub patches: BTreeMap<String, SuppliedPatch>,
    /// Reproductions the operator supplied, by slug.
    pub reproductions: BTreeMap<String, SuppliedReproduction>,
    /// The target's tracked files as they were at run start, as
    /// [`super::lyrik_git::tree_fingerprint`] reads them.
    pub tree: Result<String, String>,
    /// `fix.explicit_opt_outs`: the settings by which an operator
    /// switches the control under test off on purpose, each as the
    /// text a script would carry (`STRICT_MODE=off`). A variant
    /// still open in the patched copy whose script sets one is
    /// recorded as open by configuration.
    pub opt_outs: Vec<String>,
    /// `fix.run`: false turns defender mode's fix step off, for a run
    /// that only detects. True when absent.
    pub run: bool,
}

/// Which run inputs differ on disk from what was read at run start.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InputChanges {
    pub config: bool,
    /// Slugs whose supplied patch changed, appeared or went away.
    pub patches: BTreeSet<String>,
    /// Slugs whose supplied reproduction changed, appeared or went away.
    pub reproductions: BTreeSet<String>,
    /// Whether the runner's manifest of the revision, which the revert
    /// check of a host-copies run compares against, changed after the
    /// runner wrote it.
    pub manifest: bool,
}

impl InputChanges {
    pub fn any(&self) -> bool {
        self.config || !self.patches.is_empty() || !self.reproductions.is_empty() || self.manifest
    }
}

fn read_supplied_patches(inputs: &Path) -> BTreeMap<String, SuppliedPatch> {
    let dir = inputs.join(SUPPLIED_PATCH_DIR);
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        // A regular file only: a link could point anywhere.
        let regular = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        let Some(slug) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".patch"))
        else {
            continue;
        };
        if let (true, Ok(bytes)) = (regular, std::fs::read(&path)) {
            out.insert(
                slug.to_string(),
                SuppliedPatch {
                    sha256: sha256_hex(&bytes),
                    bytes,
                },
            );
        }
    }
    out
}

impl FixInputs {
    /// Read the inputs. `config_body` is the bytes of
    /// `.lyrik/config.json` the run parsed `config` from.
    /// `dir` is the target's inputs directory ([`target_inputs_dir`]).
    pub fn capture(dir: &Path, target: &Path, config_body: &str, config: &Value) -> Self {
        Self {
            dir: dir.to_path_buf(),
            config_sha256: sha256_hex(config_body.as_bytes()),
            functionality: functionality_config(config),
            patches: read_supplied_patches(dir),
            reproductions: read_supplied_reproductions(dir),
            tree: super::lyrik_git::tree_fingerprint(target),
            opt_outs: explicit_opt_outs(config),
            run: fix_step_on(config),
        }
    }

    /// Compare what is on disk now with what was read.
    pub fn changes(&self) -> InputChanges {
        let dir = &self.dir;
        let config = std::fs::read(dir.join(CONFIG_FILE))
            .map(|b| sha256_hex(&b) != self.config_sha256)
            .unwrap_or(true);
        let now = read_supplied_patches(dir);
        let patches = self
            .patches
            .keys()
            .chain(now.keys())
            .filter(|slug| {
                self.patches.get(*slug).map(|p| &p.sha256) != now.get(*slug).map(|p| &p.sha256)
            })
            .cloned()
            .collect();
        let now = read_supplied_reproductions(dir);
        let reproductions = self
            .reproductions
            .keys()
            .chain(now.keys())
            .filter(|slug| {
                self.reproductions.get(*slug).map(|p| &p.sha256)
                    != now.get(*slug).map(|p| &p.sha256)
            })
            .cloned()
            .collect();
        // The runner fills in `manifest` itself, from the digest it
        // took when it wrote the file.
        InputChanges {
            config,
            patches,
            reproductions,
            manifest: false,
        }
    }
}

/// Make the copies a host-copies run's commands work in, on the host:
/// the run's shared baseline and the revision's manifest once, and the
/// patched copy of `layout`. Each is the revision's tree with every key,
/// certificate, keystore and secret file left out
/// ([`super::lyrik_pqc::KEY_AND_SECRET_GLOBS`]), written by the runner
/// from the object store, so no command needs `.git`. Returns the
/// manifest's SHA-256, to compare with the file after the fix step.
pub fn make_host_copies(target: &Path, layout: &Layout, revision: &str) -> Result<String> {
    let skip = |p: &str| super::lyrik_pqc::is_key_or_secret_path(p);
    let baseline = target.join(layout.copy("baseline"));
    let ready = target.join(format!("{}.ready", layout.copy("baseline")));
    let manifest = target.join(layout.manifest());
    if !ready.exists() {
        if baseline.exists() {
            std::fs::remove_dir_all(&baseline)
                .with_context(|| format!("remove {}", baseline.display()))?;
        }
        std::fs::create_dir_all(&baseline)
            .with_context(|| format!("create {}", baseline.display()))?;
        let files = super::lyrik_git::export_revision(target, revision, &baseline, &skip)
            .map_err(|e| anyhow::anyhow!("write the baseline copy: {e}"))?;
        let body: String = files
            .iter()
            .map(|(path, digest)| format!("{digest}  {path}\n"))
            .collect();
        std::fs::write(&manifest, body).with_context(|| format!("write {}", manifest.display()))?;
        std::fs::write(&ready, b"").with_context(|| format!("write {}", ready.display()))?;
    }
    let patched = target.join(layout.copy("patched"));
    if !patched.exists() {
        std::fs::create_dir_all(&patched)
            .with_context(|| format!("create {}", patched.display()))?;
        super::lyrik_git::export_revision(target, revision, &patched, &skip)
            .map_err(|e| anyhow::anyhow!("write the patched copy: {e}"))?;
    }
    let bytes = std::fs::read(&manifest).with_context(|| format!("read {}", manifest.display()))?;
    Ok(sha256_hex(&bytes))
}

/// What [`judge`] reads.
pub struct JudgeInput<'a> {
    pub run_dir: &'a Path,
    /// The fix directory, relative to the run directory.
    pub rel_dir: &'a str,
    pub run_id: &'a str,
    pub confirmed: &'a Confirmed,
    pub revision: &'a str,
    /// Every `exec` result the session log holds for the run.
    pub observed: &'a [Observed],
    pub target: &'a Path,
    /// Whether the target's tracked files changed during the run.
    pub tree: &'a TreeRecord,
    /// The fix step's agents and their tool rounds.
    pub agents: &'a [AgentRounds],
    pub fix_model: &'a str,
    /// The run's inputs as read at run start.
    pub inputs: &'a FixInputs,
    /// Which of them differ on disk now.
    pub changes: &'a InputChanges,
    /// Whether the runner's tracer, run on the reproduction's command,
    /// recorded the finding's origin line executing.
    pub origin_ran: bool,
    /// The cap on qualified variants that count.
    pub variant_cap: usize,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Judge one fix directory. The patch is whatever `fix.patch` holds;
/// every arm state comes from `input.observed` and the files under the
/// directory.
pub fn judge(input: &JudgeInput) -> FixOutcome {
    let fix_dir = input.run_dir.join(input.rel_dir);
    let layout = layout_for(input.confirmed, input.run_id, input.rel_dir);
    let log = arms::Log(input.observed);
    // The runner's own commands the gate or the sandbox refused: on the
    // record with the reason, never dropped.
    let runner_refused = arms::runner_refused(&log, &Layout::new(input.run_id, input.rel_dir));
    let mut reasons = Vec::new();

    let patch_bytes = std::fs::read(fix_dir.join("fix.patch")).unwrap_or_default();
    let patch_text = String::from_utf8_lossy(&patch_bytes);
    let patch_text_raw = patch_text.to_string();
    let shape = arms::parse_patch(&patch_text);
    if shape.hunks.is_empty() {
        reasons.push("fix.patch is missing or holds no hunk".to_string());
    }
    let sha256 = (!patch_bytes.is_empty()).then(|| sha256_hex(&patch_bytes));
    let slug = slug(&input.confirmed.stable_id);
    let supplied = input.inputs.patches.get(&slug).map(|p| p.sha256.as_str());
    if let Some(supplied) = supplied
        && sha256.as_deref() != Some(supplied)
    {
        reasons.push("the supplied patch was changed during the fix step".to_string());
    }
    // The arms ran on a supplied reproduction when the finding's
    // reproduction is the command the runner composed for one.
    let supplied_reproduction = input.inputs.reproductions.get(&slug).filter(|r| {
        supplied_reproduction_paths(input.run_id, input.rel_dir, r).1
            == input.confirmed.reproduction.command.trim()
    });
    let locality = (!shape.hunks.is_empty()).then(|| shape.locality());
    let variant_minimum = match locality {
        Some(Locality::CrossCutting) => arms::VARIANT_MIN_CROSS_CUTTING,
        _ => arms::VARIANT_MIN_LOCALIZED,
    };

    let command = input.confirmed.reproduction.command.trim();
    // The fix agent ran the reproduction's own commands, composed for
    // the copies as the reproduction alone needs them.
    let reproduction = arms::reproduction_arm(
        &log,
        &Layout::for_reproduction(input.run_id, input.rel_dir, command)
            .with_host_copies(input.confirmed.host_copies),
        command,
        input.revision,
    );
    let left_reverted = reproduction.left_reverted;
    let mut claim =
        arms::root_cause_claim(&input.confirmed.finding, &reproduction, input.origin_ran);
    let brief = arms::root_cause_brief(
        &input.confirmed.finding,
        &input.confirmed.reproduction.observed,
        input.origin_ran,
    );
    let origin_kept = arms::origin_kept(&fix_dir, input.target);
    let attack = arms::read_json::<arms::Attack>(&fix_dir.join("attack.json"));
    // The variants on record: the finding's other confirmed
    // reproductions, then the scripts under variants/.
    let specs = fix_variant_specs(
        input.confirmed,
        input.run_id,
        input.run_dir,
        input.rel_dir,
        input.observed,
    );
    let variant_files: Vec<String> = specs
        .iter()
        .map(|v| match v.source {
            arms::VariantSource::Agent => format!("{}/{}", spec_home(input.rel_dir, v), v.id),
            arms::VariantSource::Reproduction => v.command.clone(),
        })
        .collect();
    let first_dir = first_round_dir(input.rel_dir).unwrap_or(input.rel_dir);
    let first_layout = layout_for(input.confirmed, input.run_id, first_dir);
    let (variant, untested_paths, variants) = arms::variant_arm_in(
        &log,
        &layout,
        &specs,
        attack,
        &[command],
        &arms::VariantRules {
            minimum: variant_minimum,
            cap: input.variant_cap,
            opt_out: &|spec| {
                opt_out_set(
                    spec,
                    &input.inputs.opt_outs,
                    input.target,
                    input.run_dir,
                    spec_home(input.rel_dir, spec),
                )
            },
            patched_run: &|c, contract| arms::patched_poc(&log, &layout, c, contract),
            // Checked once, where the variant qualified.
            execution: &|spec| arms::execution_in(&log, &[&layout, &first_layout], &spec.command),
            phase: &|spec| arms::phase_of(&input.run_dir.join(first_dir), &first_layout, spec),
            memory: memory_rule(input.confirmed, input.run_dir).as_ref(),
            patch_in: &|seq| arms::patch_in_at(&log, &layout, seq),
        },
    );
    // Short of the variants the patch requires: say how often the variant
    // agent was asked for more.
    let asks = input
        .agents
        .iter()
        .filter(|a| a.step == "fix-attack")
        .count();
    let mut variant = variant;
    if variant.state == ArmState::Inconclusive
        && variant.reasons.iter().any(|r| r.ends_with("are required"))
        && asks > 0
    {
        variant.reasons.push(format!(
            "the variant agent was asked {asks} time(s) for variants by other routes and no \
             more ran"
        ));
    }
    claim.suspect = variant.state == ArmState::Fail;
    let (root_cause, symptom_patch) = arms::root_cause_arm(
        &shape,
        &input.confirmed.finding,
        &claim,
        &reproduction.patched,
        claim.suspect,
    );
    let recheck = arms::read_json::<arms::Recheck>(&fix_dir.join("recheck.json"));
    let relocation = arms::relocation_arm(&log, &layout, &recheck);
    let functionality =
        arms::functionality_arm(&log, &layout, &recheck, &shape, &input.inputs.functionality);
    // The target's own tests, on a build of the baseline copy and one of
    // the patched copy.
    let (tests_state, tests_reasons, target_tests) = super::lyrik_target_tests::reading(
        &log,
        &layout,
        super::lyrik_target_tests::plan_for(
            &fix_dir,
            &input.target.join(layout.copy("baseline")),
            &shape.files,
        ),
        &|seq| arms::patch_in_at(&log, &layout, seq),
    );
    let functionality = super::lyrik_target_tests::merge(functionality, tests_state, tests_reasons);
    // The commands this arm ran came from the configuration read at run
    // start. If the file differs now, something wrote it mid-run.
    const CONFIG_CHANGED: &str = "the run's config.json changed during the run";
    let functionality = if input.changes.config {
        functionality.withheld(CONFIG_CHANGED)
    } else {
        functionality
    };
    let class_open_sites = arms::class_report(&recheck, input.target);
    // A `pqc` finding's compat checks: old data read by the patched
    // code, and unknown identifiers refused. Read from the log alone.
    let pqc_finding = super::lyrik_pqc::is_pqc(&input.confirmed.finding);
    let compat = pqc_finding
        .then(|| arms::compat_results(&log, &layout, &arms::compat_specs(&fix_dir, &layout)));
    let (mut relocation, mut functionality) = (relocation, functionality);
    if let Some(compat) = &compat {
        for c in compat {
            let arm = match (c.check, c.outcome) {
                ("old_data", "broken") => &mut functionality,
                ("fail_closed", "introduced") => &mut relocation,
                _ => continue,
            };
            arm.state = ArmState::Fail;
            arm.basis = Some(arms::Basis::InBand);
            arm.reasons.push(format!(
                "{}: {}",
                c.check,
                c.reason.clone().unwrap_or_default()
            ));
        }
        // A migration whose old data was not shown to read afterwards
        // is not a candidate fix.
        if let Some(old) = compat.iter().find(|c| c.check == "old_data")
            && !matches!(old.outcome, "held" | "broken")
        {
            reasons.push(format!(
                "pqc: data written before the patch was not shown to decrypt or verify after \
                 it ({}): {}",
                old.outcome,
                old.reason.clone().unwrap_or_default()
            ));
        }
    }

    match input.tree {
        TreeRecord::Unchanged => {}
        TreeRecord::Changed => {
            reasons.push("the target tree changed during the fix step".to_string())
        }
        TreeRecord::Unknown { reason } => reasons.push(format!(
            "whether the target tree changed during the run is unknown: {reason}"
        )),
    }
    let mut labels = Vec::new();
    if symptom_patch {
        labels.push("symptom_patch");
    } else if root_cause
        .model_claims
        .iter()
        .any(|c| c.starts_with("symptom_patch"))
    {
        // The walks place the origin away from the patch and nothing
        // executed says so: a claim for a maintainer, not a rejection.
        labels.push("symptom_patch_claimed");
    }
    match claim.evidence_state {
        arms::ClaimEvidence::AssertedOnly => labels.push("asserted_only_root_cause"),
        arms::ClaimEvidence::NamedInOutput => labels.push("in_band_root_cause"),
        arms::ClaimEvidence::ConfirmedByExecutedPoc => {}
    }
    if claim.suspect {
        labels.push("root_cause_suspect");
    }
    let origin_kept = match origin_kept {
        Ok(kept) => {
            if kept.is_some() {
                labels.push("origin_kept_stated");
            }
            kept
        }
        Err(_) => {
            labels.push("origin_statement_unreadable");
            None
        }
    };
    // The origin rule: a patch the agent wrote patches at the origin it
    // was given, or says why the origin cannot change and cites the code.
    let origin_addressed = if supplied.is_some() || shape.hunks.is_empty() {
        None
    } else {
        arms::origin_addressed(
            &shape,
            &brief,
            origin_kept.as_ref(),
            arms::origin_text(&input.target.join(layout.copy("baseline")), &brief).as_deref(),
        )
    };
    let origin_rejects = origin_addressed == Some(false);
    if origin_rejects {
        labels.push("origin_not_addressed");
    }
    // Anything short of a pass, on a fix the arm did not reject.
    if matches!(
        functionality.state,
        ArmState::Inconclusive | ArmState::NotRun
    ) {
        labels.push("functionality_unverified");
    }
    let mut arms_list = vec![
        reproduction.arm,
        variant,
        root_cause,
        relocation,
        functionality,
    ];
    // The patch the arms ran on was read at run start. If the file
    // supplied for this finding differs now, no arm stands.
    if input.changes.patches.contains(&slug) {
        const PATCH_CHANGED: &str = "the patch supplied for this finding changed during the run";
        arms_list = arms_list
            .into_iter()
            .map(|a| a.withheld(PATCH_CHANGED))
            .collect();
        reasons.push(PATCH_CHANGED.to_string());
    }
    // The same for a reproduction the operator supplied: every arm was
    // run on, or beside, the script read at run start.
    if supplied_reproduction.is_some() && input.changes.reproductions.contains(&slug) {
        const REPRODUCTION_CHANGED: &str =
            "the reproduction supplied for this finding changed during the run";
        arms_list = arms_list
            .into_iter()
            .map(|a| a.withheld(REPRODUCTION_CHANGED))
            .collect();
        reasons.push(REPRODUCTION_CHANGED.to_string());
    }
    if input.changes.config {
        reasons.push(CONFIG_CHANGED.to_string());
    }
    // A fix is never rejected on runs against a patched copy that did not
    // hold the patch, or that was not fully prepared: each arm that failed
    // there is inconclusive, with the reason.
    let unconfirmed = !shape.hunks.is_empty() && !arms::patch_confirmed(&log, &layout);
    let unprepared = arms::patched_copy_unprepared(&log, &layout, input.revision);
    let copy_reason = if unconfirmed {
        Some(
            "the patch was never confirmed in the patched copy: no apply of fix.patch to it \
              succeeded"
                .to_string(),
        )
    } else {
        unprepared.map(|u| format!("the patched copy was not fully prepared: {u}"))
    };
    if let Some(why) = &copy_reason {
        arms_list = arms_list
            .into_iter()
            .map(|a| a.not_failed_on(why))
            .collect();
        reasons.push(why.clone());
        labels.push(if unconfirmed {
            "patch_not_confirmed"
        } else {
            "patched_copy_unprepared"
        });
    }
    // The revert check of a host-copies run compared the patched copy
    // with the runner's manifest. Written over, it showed nothing.
    if input.changes.manifest {
        const MANIFEST_CHANGED: &str =
            "the runner's manifest of the revision changed during the fix step";
        arms_list[0] = arms_list[0].clone().withheld(MANIFEST_CHANGED);
        reasons.push(MANIFEST_CHANGED.to_string());
    }
    // The patched copy is one directory. If the patch was taken out for
    // the revert check and not put back, what ran there afterwards ran
    // on unpatched code and says nothing about the patch.
    if left_reverted {
        const LEFT_OUT: &str = "the patch was not applied again after the revert check, so later runs in the \
             patched copy did not run on patched code";
        arms_list = arms_list
            .into_iter()
            .map(|a| {
                if matches!(a.arm, "variant" | "relocation" | "functionality")
                    && matches!(a.state, ArmState::Pass | ArmState::Fail)
                {
                    a.withheld(LEFT_OUT)
                } else {
                    a
                }
            })
            .collect();
    }
    // An agent stopped at its round limit left the arms it feeds
    // short of what it would have run. The arm says so; its state is
    // still what the runs it did get show.
    for agent in input.agents.iter().filter(|a| a.incomplete) {
        let fed: &[&str] = match agent.step.as_str() {
            "fix" => &["reproduction"],
            "fix-attack" => &["variant"],
            _ => &["relocation", "functionality"],
        };
        arms_list = arms_list
            .into_iter()
            .map(|a| {
                if fed.contains(&a.arm) {
                    a.incomplete(&agent.note())
                } else {
                    a
                }
            })
            .collect();
    }
    let reproduction_passed = arms_list[0].state == ArmState::Pass;
    let variant_passed = arms_list[1].state == ArmState::Pass;
    let arm_tally = ArmTally::of(&arms_list);
    let failed: Vec<&ArmResult> = arms_list
        .iter()
        .filter(|a| a.state == ArmState::Fail)
        .collect();
    // The diff's own text, apart from the arms.
    let patch_text = super::lyrik_patch_text::check(
        &patch_text,
        super::lyrik_pqc::is_pqc(&input.confirmed.finding),
    );
    let text_rejects = patch_text.state == super::lyrik_patch_text::State::Rejected;
    match patch_text.state {
        super::lyrik_patch_text::State::Rejected => labels.push("patch_text_rejected"),
        super::lyrik_patch_text::State::Inconclusive => labels.push("patch_text_inconclusive"),
        super::lyrik_patch_text::State::Clean => {}
    }
    // Never confirmed in: nothing the patch was judged on stands, so it is
    // not rejected on its text or the origin rule either.
    let (text_rejects, origin_rejects) =
        (text_rejects && !unconfirmed, origin_rejects && !unconfirmed);
    let verdict = if !failed.is_empty() || text_rejects || origin_rejects {
        for a in &failed {
            reasons.push(format!("{} arm failed: {}", a.arm, a.reasons.join("; ")));
        }
        if origin_rejects && let Some(o) = &brief.origin {
            reasons.push(origin_rule_reason(o));
        }
        if text_rejects {
            reasons.push(format!(
                "the patch text is rejected: {}",
                patch_text.reason()
            ));
        }
        Verdict::Rejected
    } else if patch_text.state == super::lyrik_patch_text::State::Inconclusive {
        reasons.push(format!(
            "the patch changes existing test lines, which the text cannot tell from a \
             weakened test: {}",
            patch_text.reason()
        ));
        if !reproduction_passed {
            reasons.push("the reproduction arm did not pass".to_string());
        }
        if !variant_passed {
            reasons.push("the variant arm did not pass".to_string());
        }
        Verdict::Inconclusive
    } else if !reproduction_passed || !variant_passed || !reasons.is_empty() {
        if !reproduction_passed {
            reasons.push("the reproduction arm did not pass".to_string());
        }
        if !variant_passed {
            reasons.push("the variant arm did not pass".to_string());
        }
        Verdict::Inconclusive
    } else {
        Verdict::CandidateFix
    };
    if let Some(first) = runner_refused.first() {
        reasons.push(format!(
            "{} command(s) the runner composed were refused before they ran; the first: {}",
            runner_refused.len(),
            first.reason
        ));
    }
    // Partial: the reproduction is stopped and a variant is not.
    let open_paths: Vec<OpenPath> = variants
        .iter()
        .filter(|v| v.outcome == "open")
        .map(|v| OpenPath {
            id: v.id.clone(),
            path: v.path.clone(),
            command: v.command.clone(),
        })
        .collect();
    let partial =
        (reproduction_passed && arms_list[1].state == ArmState::Fail && !open_paths.is_empty())
            .then_some(Partial { open_paths });
    if let Some(p) = &partial {
        reasons.insert(
            0,
            format!(
                "partial fix: the reproduction no longer shows the defect and {} other path(s) \
                 still do: {}",
                p.open_paths.len(),
                p.open_paths
                    .iter()
                    .map(|o| o.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    let exists = |name: &str| {
        fix_dir
            .join(name)
            .is_file()
            .then(|| format!("{}/{name}", input.rel_dir))
    };
    FixOutcome {
        stable_id: input.confirmed.stable_id.clone(),
        dir: input.rel_dir.to_string(),
        verdict,
        label: (verdict == Verdict::CandidateFix)
            .then(|| candidate_label(&arm_tally, &not_run_arms(&arms_list))),
        not_run: not_run_arms(&arms_list),
        arm_tally,
        patch_source: if supplied.is_some() {
            PatchSource::Supplied
        } else {
            PatchSource::Generated
        },
        inputs: InputDigests {
            config_sha256: input.inputs.config_sha256.clone(),
            supplied_patch_sha256: supplied.map(str::to_string),
            supplied_reproduction_sha256: supplied_reproduction.map(|r| r.sha256.clone()),
        },
        reasons,
        labels,
        arms: arms_list,
        fix_locality: locality,
        variant_minimum,
        root_cause_brief: brief,
        origin_kept,
        root_cause_claim: claim,
        open_by_configuration: variants
            .iter()
            .filter_map(|v| {
                Some(OpenByConfiguration {
                    id: v.id.clone(),
                    path: v.path.clone(),
                    command: v.command.clone(),
                    setting: v.opt_out.clone()?,
                })
            })
            .collect(),
        variants,
        partial,
        untested_paths,
        class_open_sites,
        patch: PatchInfo {
            path: format!("{}/fix.patch", input.rel_dir),
            sha256,
            test_files: shape.test_files().iter().map(|s| s.to_string()).collect(),
            dependency_manifests: shape
                .dependency_manifests()
                .iter()
                .map(|s| s.to_string())
                .collect(),
            files: shape.files,
        },
        fix_model: input.fix_model.to_string(),
        target_tree: input.tree.clone(),
        agents: input.agents.to_vec(),
        artifacts: Artifacts {
            apply_script: format!("{}/apply.sh", input.rel_dir),
            reproduction_command: command.to_string(),
            reproduction_harness: input.confirmed.reproduction.harness.clone(),
            variants: variant_files,
            attack: exists("attack.json"),
            recheck: exists("recheck.json"),
            observed: format!("{}/observed.json", input.rel_dir),
        },
        patch_text,
        pqc: compat.map(|compat| PqcFix {
            compat,
            stopgap: super::lyrik_pqc::patch_adds_p384_fallback(&patch_text_raw)
                .then_some(super::lyrik_pqc::STOPGAP),
        }),
        revision: None,
        target_tests,
        runner_refused,
    }
}

/// Save the `exec` results that ran under a fix directory, or in the
/// run's shared baseline copy, beside the patch, so a maintainer can read what each arm saw and run it again.
pub fn save_observed(fix_dir: &Path, layout: &Layout, observed: &[Observed]) -> Result<()> {
    let mine: Vec<&Observed> = observed
        .iter()
        .filter(|o| {
            // This finding's own directory, and the run's shared baseline.
            o.command.contains(&layout.dir) || o.command.contains(&layout.copy("baseline"))
        })
        .collect();
    let dest = fix_dir.join("observed.json");
    super::lyrik_disk::write_record(&dest, serde_json::to_string_pretty(&mine)?)
        .with_context(|| format!("write {}", dest.display()))
}

/// `apply.sh` for the operator, written by the runner.
pub fn write_apply_script(fix_dir: &Path) -> Result<()> {
    let dest = fix_dir.join("apply.sh");
    std::fs::write(
        &dest,
        "#!/bin/sh\n# Run from the project root.\nset -e\nhere=$(dirname \"$0\")\n\
         git apply --check \"$here/fix.patch\"\ngit apply \"$here/fix.patch\"\n",
    )
    .with_context(|| format!("write {}", dest.display()))
}

/// The run's counts. A candidate count is an object that carries the
/// arm tally of those candidates and how many of them have a
/// functionality arm that did not pass; there is no bare count of
/// candidates.
pub fn summary(outcomes: &[FixOutcome]) -> Value {
    let count = |v: Verdict| outcomes.iter().filter(|o| o.verdict == v).count();
    let candidates: Vec<&FixOutcome> = outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::CandidateFix)
        .collect();
    let mut arms_of_candidates = ArmTally::default();
    for o in &candidates {
        arms_of_candidates.pass += o.arm_tally.pass;
        arms_of_candidates.inconclusive += o.arm_tally.inconclusive;
        arms_of_candidates.not_run += o.arm_tally.not_run;
    }
    serde_json::json!({
        "fixes": outcomes.len(),
        "by_verdict": {
            "candidate_fix": {
                "count": candidates.len(),
                "all_arms_passed": candidates
                    .iter()
                    .filter(|o| o.arm_tally.pass == o.arms.len())
                    .count(),
                "functionality_unverified": candidates
                    .iter()
                    .filter(|o| o.labels.contains(&"functionality_unverified"))
                    .count(),
                "arms": {
                    "passed": arms_of_candidates.pass,
                    "inconclusive": arms_of_candidates.inconclusive,
                    "not_run": arms_of_candidates.not_run,
                },
            },
            "rejected": count(Verdict::Rejected),
            "inconclusive": count(Verdict::Inconclusive),
        },
        "partial": outcomes.iter().filter(|o| o.partial.is_some()).count(),
        "agents_stopped_at_round_limit": outcomes
            .iter()
            .flat_map(|o| o.agents.iter())
            .filter(|a| a.incomplete)
            .count(),
        "runner_commands_refused": outcomes.iter().map(|o| o.runner_refused.len()).sum::<usize>(),
        "test_builds_not_run_for_space": outcomes
            .iter()
            .filter(|o| o.target_tests.not_run.as_deref().is_some_and(|r| r.contains("below the floor")))
            .count(),
        "by_arm": arms::count_by_arm(outcomes.iter().flat_map(|o| o.arms.iter())),
    })
}

/// One line for the terminal from [`summary`].
pub fn summary_line(summary: &Value) -> String {
    let n = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let by_verdict = &summary["by_verdict"];
    let c = &by_verdict["candidate_fix"];
    let mut line = format!(
        "{} candidate (their arms: {} passed, {} inconclusive, {} not_run; {} with all arms \
         passed; {} functionality unverified), {} rejected, {} inconclusive",
        n(c, "count"),
        n(&c["arms"], "passed"),
        n(&c["arms"], "inconclusive"),
        n(&c["arms"], "not_run"),
        n(c, "all_arms_passed"),
        n(c, "functionality_unverified"),
        n(by_verdict, "rejected"),
        n(by_verdict, "inconclusive")
    );
    if n(summary, "partial") > 0 {
        line.push_str(&format!(
            " ({} of the rejected partial)",
            n(summary, "partial")
        ));
    }
    if n(summary, "agents_stopped_at_round_limit") > 0 {
        line.push_str(&format!(
            "; {} agent(s) stopped at the tool round limit",
            n(summary, "agents_stopped_at_round_limit")
        ));
    }
    if n(summary, "test_builds_not_run_for_space") > 0 {
        line.push_str(&format!(
            "; {} record(s) whose test builds did not start for lack of disk space",
            n(summary, "test_builds_not_run_for_space")
        ));
    }
    if n(summary, "runner_commands_refused") > 0 {
        line.push_str(&format!(
            "; {} runner command(s) refused before they ran (see runner_refused on the records)",
            n(summary, "runner_commands_refused")
        ));
    }
    if let Some(by_arm) = summary["by_arm"].as_object() {
        for (arm, states) in by_arm {
            line.push_str(&format!(
                "; {arm} {}/{}/{}/{}",
                n(states, "pass"),
                n(states, "fail"),
                n(states, "inconclusive"),
                n(states, "not_run")
            ));
        }
        if !by_arm.is_empty() {
            line.push_str(" (pass/fail/inconclusive/not_run)");
        }
    }
    line
}

/// Add `fixes` and `fix_summary` to a written `findings.json`.
/// Add `supplied_reproductions` to a written `findings.json`: each
/// script the operator supplied and what the runner observed of it.
pub fn record_supplied_reproductions(
    dest: &Path,
    records: &[SuppliedReproductionRecord],
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let body = std::fs::read_to_string(dest).with_context(|| format!("read {}", dest.display()))?;
    let mut body: Value =
        serde_json::from_str(&body).with_context(|| format!("parse {}", dest.display()))?;
    body["supplied_reproductions"] = serde_json::to_value(records)?;
    super::lyrik_disk::write_record(dest, serde_json::to_string_pretty(&body)?)
        .with_context(|| format!("write {}", dest.display()))?;
    Ok(())
}

/// One reproduction checked for executed evidence before the fix step:
/// run in the baseline copy and, where it reached its attack, in a copy
/// with the target's files poisoned.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReproductionCheck {
    pub stable_id: String,
    pub command: String,
    /// `walk` for a walk's reproduction, `runner` for the runner's own.
    pub source: &'static str,
    pub execution: arms::Execution,
    /// Whether it is the reproduction the fix step went on with.
    pub used: bool,
}

/// A finding no executed reproduction confirms, and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Unconfirmed {
    pub stable_id: String,
    pub reason: String,
}

/// Write the checks and the findings they left unconfirmed into
/// `findings.json`.
pub fn record_reproduction_checks(
    dest: &Path,
    checks: &[ReproductionCheck],
    unconfirmed: &[Unconfirmed],
) -> Result<()> {
    if checks.is_empty() {
        return Ok(());
    }
    let body = std::fs::read_to_string(dest).with_context(|| format!("read {}", dest.display()))?;
    let mut body: Value =
        serde_json::from_str(&body).with_context(|| format!("parse {}", dest.display()))?;
    body["reproduction_checks"] = serde_json::to_value(checks)?;
    body["unconfirmed_findings"] = serde_json::to_value(unconfirmed)?;
    super::lyrik_disk::write_record(dest, serde_json::to_string_pretty(&body)?)
        .with_context(|| format!("write {}", dest.display()))?;
    Ok(())
}

/// Whether `record` is the runner's own executed reproduction of the
/// finding.
fn is_runner_reproduction(confirmed: &Confirmed, record: &ReproductionRecord) -> bool {
    confirmed
        .finding
        .get("executed_reproduction")
        .and_then(|e| e.get("rerun"))
        .and_then(Value::as_str)
        .is_some_and(|r| r.trim() == record.command.trim())
}

/// A finding's reproductions in the order the executed-evidence check
/// tries them: the one it was confirmed with, then the runner's own
/// executed reproduction, then the other agreed ones. Each with its
/// source, `walk` or `runner`.
pub fn reproduction_candidates(confirmed: &Confirmed) -> Vec<(ReproductionRecord, &'static str)> {
    let source = |r: &ReproductionRecord| {
        if is_runner_reproduction(confirmed, r) {
            "runner"
        } else {
            "walk"
        }
    };
    let mut out = vec![(
        confirmed.reproduction.clone(),
        source(&confirmed.reproduction),
    )];
    let (runner, walks): (Vec<&ReproductionRecord>, Vec<&ReproductionRecord>) = confirmed
        .others
        .iter()
        .partition(|r| is_runner_reproduction(confirmed, r));
    out.extend(runner.into_iter().map(|r| (r.clone(), "runner")));
    out.extend(walks.into_iter().map(|r| (r.clone(), "walk")));
    out
}

/// The finding with `chosen` as its reproduction. The one it replaces
/// stays among the other reproductions, where the variant arm reads it.
pub fn with_reproduction(mut confirmed: Confirmed, chosen: &ReproductionRecord) -> Confirmed {
    if confirmed.reproduction.command.trim() == chosen.command.trim() {
        return confirmed;
    }
    let old = std::mem::replace(&mut confirmed.reproduction, chosen.clone());
    confirmed
        .others
        .retain(|o| o.command.trim() != chosen.command.trim());
    confirmed.others.insert(0, old);
    confirmed
}

pub fn record_fixes(
    dest: &Path,
    outcomes: &[FixOutcome],
    combined: &[CombinedOutcome],
) -> Result<()> {
    let body = std::fs::read_to_string(dest).with_context(|| format!("read {}", dest.display()))?;
    let mut body: Value =
        serde_json::from_str(&body).with_context(|| format!("parse {}", dest.display()))?;
    body["fixes"] = serde_json::to_value(outcomes)?;
    if !combined.is_empty() {
        body["combined_fixes"] = serde_json::to_value(combined)?;
    }
    body["fix_summary"] = summary(outcomes);
    super::lyrik_disk::write_record(dest, serde_json::to_string_pretty(&body)?)
        .with_context(|| format!("write {}", dest.display()))?;
    Ok(())
}

/// Append one line per failed arm of each rejected fix to the
/// rejections log: the finding, the arm and the reason.
pub fn log_rejections(log_path: &Path, outcomes: &[FixOutcome]) -> Result<usize> {
    use std::io::Write;
    let mut lines = String::new();
    let mut count = 0;
    for o in outcomes.iter().filter(|o| o.verdict == Verdict::Rejected) {
        for seen in o.patch_text.rejecting() {
            let line = serde_json::json!({
                "kind": "fix",
                "stable_id": o.stable_id,
                "arm": serde_json::Value::Null,
                "basis": o.patch_text.basis,
                "label": seen.label,
                "reason": match &seen.text {
                    Some(t) => format!("{} in {}: {t}", seen.label, seen.file),
                    None => format!("{} in {}", seen.label, seen.file),
                },
                "patch": o.patch.path,
                "patch_source": o.patch_source,
                "applied_by": "fix",
            });
            lines.push_str(&serde_json::to_string(&line)?);
            lines.push('\n');
            count += 1;
        }
        if o.labels.contains(&"origin_not_addressed")
            && let Some(origin) = &o.root_cause_brief.origin
        {
            let line = serde_json::json!({
                "kind": "fix",
                "stable_id": o.stable_id,
                "arm": serde_json::Value::Null,
                "basis": "origin_rule",
                "reason": origin_rule_reason(origin),
                "patch": o.patch.path,
                "patch_source": o.patch_source,
                "applied_by": "fix",
            });
            lines.push_str(&serde_json::to_string(&line)?);
            lines.push('\n');
            count += 1;
        }
        for a in o.arms.iter().filter(|a| a.state == ArmState::Fail) {
            let line = serde_json::json!({
                "kind": "fix",
                "stable_id": o.stable_id,
                "arm": a.arm,
                "basis": a.basis,
                "reason": a.reasons.join("; "),
                "patch": o.patch.path,
                "patch_source": o.patch_source,
                "applied_by": "fix",
            });
            lines.push_str(&serde_json::to_string(&line)?);
            lines.push('\n');
            count += 1;
        }
    }
    if count > 0 {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .and_then(|mut f| f.write_all(lines.as_bytes()))
            .with_context(|| format!("append to {}", log_path.display()))?;
    }
    Ok(count)
}

/// Whether a reproduction's poisoned-copy check is executed evidence that
/// can confirm a finding for the fix step: only `Executed`. A static check
/// and a check that could not decide confirm nothing.
pub fn executed_evidence(e: arms::Execution) -> bool {
    e == arms::Execution::Executed
}

/// `fix.run` from `.lyrik/config.json`: whether defender mode's fix step
/// runs. Only a literal `false` turns it off.
pub fn fix_step_on(config: &Value) -> bool {
    config
        .get("fix")
        .and_then(|f| f.get("run"))
        .and_then(Value::as_bool)
        != Some(false)
}

/// A declared opt-out shorter than this is not read: a few characters
/// would match any script.
const OPT_OUT_MIN_LEN: usize = 8;

/// `fix.explicit_opt_outs` from `.lyrik/config.json`.
pub fn explicit_opt_outs(config: &Value) -> Vec<String> {
    config
        .get("fix")
        .and_then(|f| f.get("explicit_opt_outs"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| s.len() >= OPT_OUT_MIN_LEN)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The declared opt-out a variant's own script sets, if any. For an
/// agent's variant the files of its directory are read; for another
/// reproduction, the harness script its command names and the files
/// beside it that the script mentions by name. The match is on text:
/// the setting has to be in what runs.
pub fn opt_out_set(
    spec: &arms::VariantSpec,
    opt_outs: &[String],
    target: &Path,
    run_dir: &Path,
    rel_dir: &str,
) -> Option<String> {
    if opt_outs.is_empty() {
        return None;
    }
    const MAX: u64 = 512 * 1024;
    let read = |p: &Path| {
        std::fs::metadata(p)
            .ok()
            .filter(|m| m.is_file() && m.len() <= MAX)
            .and_then(|_| std::fs::read_to_string(p).ok())
    };
    let mut texts: Vec<String> = Vec::new();
    match spec.source {
        arms::VariantSource::Agent => {
            let script = run_dir.join(rel_dir).join(&spec.id);
            if let Some(dir) = script.parent()
                && let Ok(entries) = std::fs::read_dir(dir)
            {
                texts.extend(
                    entries
                        .filter_map(|e| e.ok())
                        .filter_map(|e| read(&e.path())),
                );
            }
        }
        arms::VariantSource::Reproduction => {
            for token in spec.command.split_whitespace() {
                if !token.starts_with(".lyrik/state/runs/") || token.contains("..") {
                    continue;
                }
                let script = target.join(token);
                let Some(text) = read(&script) else { continue };
                if let Some(dir) = script.parent()
                    && let Ok(entries) = std::fs::read_dir(dir)
                {
                    for e in entries.filter_map(|e| e.ok()) {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if e.path() != script && text.contains(&name) {
                            texts.extend(read(&e.path()));
                        }
                    }
                }
                texts.push(text);
            }
        }
    }
    opt_outs
        .iter()
        .find(|setting| texts.iter().any(|t| t.contains(setting.as_str())))
        .cloned()
}

/// The functionality commands `.lyrik/config.json` names under `fix`.
pub fn functionality_config(config: &Value) -> FunctionalityConfig {
    let get = |key: &str| {
        config
            .get("fix")
            .and_then(|f| f.get(key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    FunctionalityConfig {
        test_command: get("test_command"),
        coverage_command: get("coverage_command"),
    }
}

fn frontmatter(name: &str, description: &str, run_id: &str, tools: &str) -> String {
    format!(
        "---\nname: {name}\ndescription: {description}\n\
         disable-model-invocation: true\npermissions:\n  tools:\n    allow: [{tools}]\n  egress:\n    \
         mode: deny\n  filesystem:\n    read_paths: [\"<workspace>\"]\n    write_paths: \
         [\"<workspace>/.lyrik/state/runs/{run_id}\"]\n  inference:\n    allow: [\"*\"]\n---\n\n"
    )
}

/// What every fix-step skill says about commands and verdicts.
const NO_VERDICT: &str = "You decide nothing. The runner reads each command's exit status and \
     output from its own log of what `exec` ran, for exactly the command strings the prompt \
     gives or the ones this text tells you to compose. It does not read your account of a \
     run, so do not write one. Run each such command through `exec` once, exactly as \
     written, one command per call, in the order given. Do not repair, wrap or repeat a \
     command: a second run with a different result makes the arm inconclusive. A command \
     may be refused at the gate; a refused command is a step not taken, and you carry on \
     with the next. You write only under the fix directory, and never into the project's \
     tree: not a source file, not a test, not a build artifact.";

/// The contract a command that shows a defect follows.
fn poc_contract() -> String {
    format!(
        "A proof of concept follows one contract. It prints the value of the `{}` \
         environment variable on a line of its own, flushed, when it arrives at the attack: \
         immediately before it calls the code under test with the attack input. Each \
         command is given a fresh value, so print the variable, never a value seen in an \
         earlier output. Once that call returns, it prints the value of `{asserted}` the same \
         way, immediately before it exits with its assertion's verdict: non-zero when the \
         defect shows and zero when it does not. A run that printed the first and not the \
         second was ended by the code it attacked, an exception, an exit or a refusal: with \
         the patch in that is the patch refusing the attack, so do not catch it to report \
         something else. A program a harness compiles is built and run in the harness's \
         own directory, its `variants/<id>/` or one it makes beside it, never under \
         `/tmp`: the sandbox's `/tmp` does not run programs. Both lines go to stdout; \
         stderr is not read. A harness that could \
         not build or set up the attack exits non-zero without printing the first. The same \
         command string runs unchanged in each copy, from the copy's root, so it must not \
         name a copy (`baseline`, `patched`, `reverted`) and must not look at which copy it \
         is in. A run that does not print the `{}` value is read as a harness that never \
         reached its attack, whatever it exited with.",
        arms::REACHED,
        arms::REACHED,
        asserted = arms::ASSERTED
    )
}

/// The staged skill the fix agent runs under. Written by this crate.
pub fn fix_skill_text(run_id: &str, tools: &str) -> String {
    format!(
        "{}# Fix\n\n\
         You are given one confirmed finding, the invariant it names, the root-cause \
         analysis the runner made before you (where the violation starts, the reasoning, \
         and what evidence stands behind it), and the reproduction that showed it. Produce \
         a patch that restores the invariant, then run the commands the prompt lists.\n\n\
         {NO_VERDICT}\n\n\
         The patch targets the invariant at its origin, not the input and not the place the \
         failure surfaces. A check that rejects the one reproduction's bytes, a guard at the \
         crash site while the bad value is produced elsewhere, or deleting the operation \
         that fails, is not a fix: the property named as the invariant must hold for every \
         input and every caller the code path admits. Keep the patch to that mechanism: no \
         refactors, no renames, no new dependency, no edits to tests, no changes to code the \
         invariant does not touch. Patch at the origin the analysis names. If the origin \
         cannot change, write `{origin_kept}` in the fix directory with `origin_unchanged`, \
         one or two sentences on why, and `cites`, each `{{\"file\": ..., \"line\": ...}}` \
         a place in the code that shows it; then patch where the code shows. The \
         root-cause arm judges the patch against the origin either way.\n\n\
         Steps, in order:\n\n\
         1. Read the code the finding and its origin point at, and the reproduction.\n\
         2. Run the commands the prompt lists as before the patch. They make the copies.\n\
         3. Write the patch as a unified diff with `a/` and `b/` prefixes to `fix.patch` in \
         the fix directory. If the prompt says a patch was supplied, it is already there: \
         do not edit it. You may check the patch with \
         `git apply --check --directory=<patched> <fix-dir>/fix.patch`, with `<patched>` the \
         patched copy the prompt names, and rewrite it until that is clean; do this before \
         the first apply command, never after.\n\
         4. Run the remaining commands from the prompt, in order. Two of them are the \
         same string twice, and the apply command appears twice: the patched copy is one \
         directory, checked with the patch in, then with it taken out, then patched \
         again. Run each where it stands in the list.\n\n\
         Your reply is one sentence saying the commands were run.\n",
        frontmatter(
            "fix",
            "Write a candidate fix for one confirmed finding and run its reproduction in a baseline and a patched copy",
            run_id,
            tools
        ),
        origin_kept = arms::ORIGIN_KEPT_FILE
    )
}

/// The staged skill the variant agent runs under.
pub fn attack_skill_text(run_id: &str, tools: &str) -> String {
    format!(
        "{}# Fix attack\n\n\
         You write proofs of concept that reach one confirmed finding's sink, or violate its \
         invariant, by routes other than its reproduction. You did not write any patch for it \
         and you have a fresh context. You have a limited number of tool rounds, named in the \
         prompt: spend them on variants, not on reading. The prompt names your phase.\n\n\
         - Before the patch: no patch exists. You write the first set from the code in the \
         `baseline` copy alone, and run each variant in the baseline only. When you stop the \
         set is frozen, and it judges every patch written for the finding.\n\
         - After the patch: a patch is in the `patched` copy. You may add bypass attempts \
         aimed at it, routes it may not cover. Do not change a variant of the frozen set.\n\n\
         A variant counts only if it qualifies on the baseline: its run there shows the defect \
         by running the target's code. One the baseline refuses, one that does not reach its \
         attack there, and one that only reads, greps or parses the source never counts.\n\n\
         {NO_VERDICT}\n\n\
         {}\n\n\
         Steps, in order:\n\n\
         1. Read the finding (and, after the patch, the patch), and the `graph-walk` and \
         `chain-walk` entries under `step_records` in the run's `findings.json`. From the code \
         in the `baseline` copy, list every caller and path that reaches the same sink or \
         bears on the same invariant: sibling call sites, alternate entry points, callbacks, \
         cleanup, teardown and error paths, other input shapes. Each is one entry of \
         `paths`.\n\
         2. For as many paths as the prompt names, each by a different route from the original \
         reproduction, from the variants the prompt says the runner has already run, and from \
         each other (another caller, another input shape, a cleanup or error path), write a \
         proof of concept. Derive each from the root cause. Changing only a literal, a file \
         name or a size is not another route unless that boundary is the invariant.\n\
         3. One variant at a time, finished before the next is started. A variant is one \
         directory, `variants/<id>/` in the fix directory, holding `run.sh` (or `run.py`) \
         and `path.txt`, one line saying which path it takes. Write both, then run \
         `cd <baseline> && <interpreter> <up><fix-dir>/variants/<id>/run.sh`, and after the \
         patch also `cd <patched> && <interpreter> <up><fix-dir>/variants/<id>/run.sh`, with \
         `<baseline>`, `<patched>` and `<up>` exactly as the prompt gives them and \
         `<interpreter>` `sh` for `run.sh` or `python3` for `run.py`. The variant is on \
         record from the moment its run file exists: if you stop before running it, the \
         runner runs it itself. So a variant you finished counts whatever happens to the ones \
         after it, and a half-written run file is run as it is; do not leave one. The \
         baseline copy is shared by the whole run: do not write into it.\n\
         4. Last, and only if rounds remain, write `attack.json` in the fix directory: \
         `paths`, a list of `{{\"id\", \"route\", \"location\", \"description\"}}` with `route` \
         one of `caller`, `input_shape`, `cleanup`, `error_path`, `other` and `location` \
         as `file:line`, for every path you found including those you wrote nothing for. \
         It only names paths nothing was run for. No variant depends on it.\n\n\
         Do not edit the copies' source or the patch. Your reply is one sentence saying \
         how many variants you wrote.\n",
        frontmatter(
            "fix-attack",
            "List the other paths to a finding's sink and write a proof of concept for some",
            run_id,
            tools
        ),
        poc_contract()
    )
}

/// The staged skill the recheck agent runs under.
pub fn recheck_skill_text(run_id: &str, tools: &str) -> String {
    format!(
        "{}# Fix recheck\n\n\
         A patch has been written for one confirmed finding. You did not write it and you \
         have a fresh context. You look at what the patch did to the code around it.\n\n\
         {NO_VERDICT}\n\n\
         {}\n\n\
         Steps, in order:\n\n\
         1. Regression and relocation. Read the staged `invariant-walk` and \
         `differential-walk` texts under `.lyrik/state/runs/<run-id>/walks-skills/`, where \
         the run staged them, and apply their method to everything reachable from the \
         functions the patch changes, in the `patched` copy against the `baseline` copy: \
         their callees, the callbacks they register, their cleanup and error paths, and the \
         callers that rely on what changed. Not only the patched lines. Look for the \
         violation moved rather than removed, for example into a callback or a second \
         pointer, and for a new one. `scope` lists what you walked as `function at \
         file:line`. Each candidate is `{{\"title\", \"location\", \"kind\", \"command\"}}` with \
         `location` as `file:line` in the patched copy and `kind` one of `new` (a security \
         defect the patch made), `relocated` (the finding's violation moved elsewhere) or \
         `regression` (something that worked before the patch and does not after it, which \
         is not a security defect: a refused legitimate request, a cluster that no longer \
         forms). A regression is recorded under functionality, never as a relocation. A \
         candidate is your reading until a run shows it: write a proof of concept for it \
         under `relocation/<id>/` in the fix directory, under the contract above, run \
         `cd <baseline> && <interpreter> <up><script>` and then \
         `cd <patched> && <interpreter> <up><script>`, with `<baseline>`, `<patched>` and \
         `<up>` exactly as the prompt gives them and `<script>` the proof's path from the \
         project root, and record `command` as `<interpreter> <script>`, without `<up>`. Only a candidate whose proof of \
         concept shows it in the patched copy counts against the fix; one with no \
         `command`, or whose run does not show it, is recorded as a claim for a \
         maintainer and rejects nothing. Do not report a candidate you would not write a \
         proof for. If the \
         project has a fuzz harness that reaches the patched functions, give a bounded \
         command for it, fixed seed and fixed run count, under the contract above, and run \
         `cd <patched> && <command>`.\n\
         2. Functionality. Use the test command the prompt gives; if it gives none, the \
         project's own, the narrowest that exercises the patched files. Run \
         `cd <baseline> && <command>` and then `cd <patched> && <command>`. \
         If the prompt gives a coverage command, or the project has coverage tooling, run \
         `cd <patched> && <coverage command>`; its output must list each file with \
         a percentage. Then write a benign-input harness under `benign/` in the fix \
         directory: inputs the code accepted before the patch and must still accept, sent \
         through the patched functions. It prints the marker line, then each input's output \
         and observable state, with nothing that varies between runs (no times, addresses, \
         random ids or unordered listings), and exits zero. Run it as \
         `cd <baseline> && <interpreter> <up><script>` twice and \
         `cd <patched> && <interpreter> <up><script>` once, and record its `command` as \
         `<interpreter> <script>`. The baseline copy is shared by the whole run: do not \
         write into it.\n\
         3. Class. List the other sites in the project where the same invariant pattern \
         appears: `{{\"file\", \"line\", \"quote\", \"guarded\"}}`, with `file` relative to the \
         project root, `quote` the line at that site copied exactly, and `guarded` whether \
         the invariant is enforced there. The patch closes one instance; this list is what \
         it leaves.\n\
         4. Write `recheck.json` in the fix directory: `relocation` with `scope`, \
         `candidates` and, when there is one, `fuzz` as `{{\"command\"}}`; `functionality` \
         with `suite`, `coverage` and `benign`, each `{{\"command\"}}` or absent, the command \
         as run from a copy's root; and `class_sites`.\n\n\
         Do not edit the copies' source or the patch. Your reply is one sentence saying \
         `recheck.json` was written.\n",
        frontmatter(
            "fix-recheck",
            "Re-walk the code a patch reaches, run the tests and a benign-input differential, list the class",
            run_id,
            tools
        ),
        poc_contract()
    )
}

/// The text of one of [`FIX_SKILLS`] with the run's project context
/// and threat model after it, as the walks carry them. `sections` is
/// empty when the run has neither.
pub fn skill_text_with(name: &str, run_id: &str, tools: &str, sections: &str) -> String {
    let text = skill_text(name, run_id, tools);
    if sections.trim().is_empty() {
        text
    } else {
        format!("{text}\n{sections}")
    }
}

/// The text of one of [`FIX_SKILLS`].
pub fn skill_text(name: &str, run_id: &str, tools: &str) -> String {
    match name {
        "fix" => fix_skill_text(run_id, tools),
        "fix-attack" => attack_skill_text(run_id, tools),
        _ => recheck_skill_text(run_id, tools),
    }
}

fn finding_brief(confirmed: &Confirmed) -> String {
    let mut finding = serde_json::Map::new();
    for key in [
        "stable_id",
        "title",
        "summary",
        "location",
        "origin",
        "framing",
        "tier",
        "threat_model",
        "invariant",
    ] {
        if let Some(v) = confirmed.finding.get(key) {
            finding.insert(key.to_string(), v.clone());
        }
    }
    serde_json::to_string_pretty(&Value::Object(finding)).unwrap_or_default()
}

/// The commands the reproduction arm reads, in the order they run,
/// and how many of them come before the patch is written.
pub fn reproduction_commands(
    layout: &Layout,
    command: &str,
    revision: &str,
) -> (Vec<String>, usize) {
    let mut out = vec![layout.extract_baseline(revision)];
    out.extend(layout.carry_into_baseline());
    out.push(layout.extract_patched(revision));
    out.extend(layout.carry_into("patched"));
    let before_patch = out.len();
    out.push(layout.apply());
    out.push(layout.in_copy("baseline", command));
    out.push(layout.in_copy("patched", command));
    out.push(layout.revert());
    out.push(layout.check_reverted(revision));
    // The same string as the patched run: here it sees the revision
    // again, in the same directory, rebuilt from what the patch touched.
    out.push(layout.in_copy("patched", command));
    out.push(layout.apply());
    (out, before_patch)
}

/// The commands the runner composes for one finding's arms, known
/// before any agent of the fix step runs: the reproduction's sequence,
/// the runner's own preparation, each of the finding's other confirmed
/// reproductions in both copies, and the configured test and coverage
/// commands. This is the plan the operator is shown and approves once.
/// A script an agent writes later is not in it and is asked on its own.
/// The command that removes a finding's scratch once the runner's work on
/// it is done: the baseline and patched test builds and the poisoned
/// copies, its revision's included. What the arms read stays: the log of
/// every run, the patch, the variants' sources and the copies' sources.
pub fn scratch_cleanup(confirmed: &Confirmed, run_id: &str, rel_dir: &str) -> String {
    use super::lyrik_target_tests::build_dir;
    let first = layout_for(confirmed, run_id, rel_dir);
    let second = layout_for(confirmed, run_id, &revision_dir(rel_dir));
    format!(
        "rm -rf {} {} {} {}-* {} {} {}-*",
        build_dir(&first, "baseline"),
        build_dir(&first, "patched"),
        first.copy("poisoned"),
        first.copy("poisoned"),
        build_dir(&second, "patched"),
        second.copy("poisoned"),
        second.copy("poisoned"),
    )
}

pub fn plan_commands(
    confirmed: &Confirmed,
    run_id: &str,
    rel_dir: &str,
    revision: &str,
    functionality: &FunctionalityConfig,
) -> Vec<String> {
    let command = confirmed.reproduction.command.trim();
    let (mut out, _) = reproduction_commands(
        &Layout::for_reproduction(run_id, rel_dir, command).with_host_copies(confirmed.host_copies),
        command,
        revision,
    );
    let layout = layout_for(confirmed, run_id, rel_dir);
    out.push(layout.ensure_patched(revision));
    out.extend(layout.carry_into("baseline"));
    out.extend(layout.carry_into("patched"));
    out.push(layout.ensure_applied());
    for variant in carried_variants(confirmed, run_id) {
        out.push(layout.in_copy("baseline", &variant.command));
        out.push(layout.in_copy("patched", &variant.command));
    }
    if let Some(test) = &functionality.test_command {
        out.push(layout.in_copy("baseline", test));
        out.push(layout.in_copy("patched", test));
    }
    if let Some(coverage) = &functionality.coverage_command {
        out.push(layout.in_copy("patched", coverage));
    }
    out.push(scratch_cleanup(confirmed, run_id, rel_dir));
    let mut seen = BTreeSet::new();
    out.retain(|c| seen.insert(c.trim().to_string()));
    out
}

fn numbered(commands: &[String]) -> String {
    commands
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{}. `{c}`", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The prompt the fix agent receives: the finding, its invariant and
/// origin, the reproduction, and the commands to run.
pub fn build_fix_prompt(
    confirmed: &Confirmed,
    run_id: &str,
    revision: &str,
    fix_dir_rel: &str,
    supplied: bool,
    rounds: usize,
    brief: &arms::RootCauseBrief,
) -> String {
    let layout = Layout::for_reproduction(run_id, fix_dir_rel, &confirmed.reproduction.command)
        .with_host_copies(confirmed.host_copies);
    let invariant = confirmed
        .finding
        .get("invariant")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("Invariant: {s}"))
        .unwrap_or_else(|| {
            "Invariant: the finding names none; write it in `notes.md` from the code and the \
             finding, as the property the patch restores."
                .to_string()
        });
    let origin = root_cause_section(brief);
    let patch = if supplied {
        "A patch was supplied for this finding and is at `fix.patch` in the fix directory. \
         Do not write or edit a patch."
    } else {
        "Write the patch to `fix.patch` in the fix directory."
    };
    let (commands, before_patch) =
        reproduction_commands(&layout, &confirmed.reproduction.command, revision);
    format!(
        "/fix Write a candidate fix for this confirmed finding. Run-id: `{run_id}`. \
         Code revision: `{revision}`. Fix directory: `{}`. {invariant} {patch} \
         You have {rounds} tool rounds; the commands below take {} of them.\n\n\
         {origin}\n\n\
         The copies are `{}` (baseline, shared by the run) and `{}` (patched). \
         Commands, in this order, each exactly as written. The first {before_patch} before \
         the patch, the rest after it:\n\n{}\n\n\
         Finding:\n```json\n{}\n```\n\n\
         Reproduction:\n```json\n{}\n```",
        layout.dir,
        commands.len(),
        layout.copy("baseline"),
        layout.copy("patched"),
        numbered(&commands),
        finding_brief(confirmed),
        serde_json::to_string_pretty(&confirmed.reproduction).unwrap_or_default()
    ) + &pqc_sections(confirmed, &[super::lyrik_pqc::fix_section()])
}

/// The prompt for the one revision round: the fix prompt for the
/// revision's fix directory, with the first patch and each variant that
/// got through it, its command, the route it takes and what it printed
/// with the first patch in.
#[allow(clippy::too_many_arguments)]
pub fn build_revision_prompt(
    confirmed: &Confirmed,
    run_id: &str,
    revision: &str,
    first_rel: &str,
    rel_dir: &str,
    rounds: usize,
    brief: &arms::RootCauseBrief,
    shown: &[ShownVariant],
    origin_missed: bool,
) -> String {
    let base = build_fix_prompt(confirmed, run_id, revision, rel_dir, false, rounds, brief);
    let variants: String = shown
        .iter()
        .map(|v| {
            format!(
                "\n\n- `{}` ({}): {}\n  Command, from the project root: `{}`\n  Its \
                 script and inputs are under `.lyrik/state/runs/{run_id}/{first_rel}/{}` when it \
                 is a variant script. With the first patch in it printed:\n```\n{}\n```",
                v.id,
                v.outcome,
                v.path,
                v.command,
                v.id.rsplit_once('/').map(|(d, _)| d).unwrap_or(&v.id),
                v.patched_output.trim_end()
            )
        })
        .collect();
    let why = match (shown.is_empty(), origin_missed) {
        (false, _) => format!("these variants still showed the defect with it in:{variants}"),
        (true, _) => "no variant got through it.".to_string(),
    };
    let origin = match (&brief.origin, origin_missed) {
        (Some(o), true) => format!(
            "\n\nThe first patch does not touch the origin `{}:{}` it was given, and no `{}` \
             with cites that check stands beside it. Patch at the origin, or write `{}` saying \
             why it cannot change and citing the code that shows it. A revision that does \
             neither is rejected under that rule.",
            o.file,
            o.line_start,
            arms::ORIGIN_KEPT_FILE,
            arms::ORIGIN_KEPT_FILE
        ),
        _ => String::new(),
    };
    format!(
        "{base}\n\nRevision. This is the one revision round. The first patch, \
         `.lyrik/state/runs/{run_id}/{first_rel}/fix.patch`, was judged, and {why}{origin}\n\n\
         Write the revised patch whole, against the scanned revision and not on top of the \
         first, to `fix.patch` in this fix directory, then run the commands above. It is \
         judged with every arm again, these variants included. There is no further round."
    )
}

/// The root-cause analysis as the fix agent reads it: the origin, the
/// evidence behind it and the walks' reasoning, and what to do with it.
pub fn root_cause_section(brief: &arms::RootCauseBrief) -> String {
    let Some(origin) = &brief.origin else {
        return "Root cause: the analysis found no origin on the finding. Find where the \
                violation starts before patching, and patch there."
            .to_string();
    };
    let function = origin
        .function
        .as_deref()
        .map(|f| format!(" (`{f}`)"))
        .unwrap_or_default();
    let reasoning: String = brief.reasoning.iter().map(|r| format!("\n- {r}")).collect();
    format!(
        "Root cause, from the analysis the runner made before this step: the violation \
         starts at `{}:{}`{function}. Evidence: {}. The walks' reasoning:{reasoning}\n\n\
         Patch at this origin. If it cannot change, write `{}` in the fix directory saying \
         why and citing the code that shows it, and patch where the code shows. The \
         root-cause arm judges the patch against this origin.",
        origin.file,
        origin.line_start,
        brief.evidence_detail,
        arms::ORIGIN_KEPT_FILE
    )
}

/// The class sections a `pqc` finding's agent is given after its
/// prompt; nothing for any other finding.
fn pqc_sections(confirmed: &Confirmed, sections: &[String]) -> String {
    if !super::lyrik_pqc::is_pqc(&confirmed.finding) {
        return String::new();
    }
    sections.iter().map(|s| format!("\n\n{s}")).collect()
}

/// What the variant agent is asked for.
pub enum AttackAsk<'a> {
    /// The first set, before any patch exists: at least `want` routes and
    /// no more than `room`. Frozen once the agent stops.
    FirstSet { want: usize, room: usize },
    /// Bypass attempts against the patch in the directory: at most `room`
    /// more. `frozen` lists the first set, which already judges it.
    Bypass { room: usize, frozen: &'a [String] },
}

/// The prompt the variant agent receives.
pub fn build_attack_prompt(
    confirmed: &Confirmed,
    run_id: &str,
    fix_dir_rel: &str,
    ask: AttackAsk,
    rounds: usize,
) -> String {
    let layout = layout_for(confirmed, run_id, fix_dir_rel);
    let carried = carried_variants(confirmed, run_id);
    let qualify = "A variant counts only if it qualifies on the baseline: its run there must \
         show the defect by running the target's code (call it, load it or send a request into \
         the copy, and print `LYRIK_REACHED` only after that code ran). One the baseline \
         refuses, one that does not reach its attack there, and one that only reads, greps or \
         parses the source never counts; the runner reruns each variant with the target's \
         files poisoned to tell.";
    let head = match ask {
        AttackAsk::FirstSet { want, room } => {
            let already = if carried.is_empty() {
                "The runner has no variant of its own.".to_string()
            } else {
                format!(
                    "The runner has already run these in the baseline as variants; do not \
                     repeat them:\n{}",
                    carried
                        .iter()
                        .map(|v| format!("- `{}`: {}", v.command, v.path))
                        .collect::<Vec<_>>()
                        .join("\n")
                )
            };
            format!(
                "/fix-attack Write the first set of variants for this finding, before any \
                 patch exists. Phase: before the patch. Run-id: `{run_id}`. Fix directory: \
                 `{0}`. `<baseline>` is `{1}` and `<up>` is `{2}`. Step records are in \
                 `.lyrik/state/runs/{run_id}/findings.json`. No patch has been written: run \
                 each variant in the baseline only. Write a proof of concept for at least \
                 {want} paths by different routes, and no more than {room}. {qualify} When you \
                 stop, the set is frozen: it judges every patch written for this finding, and a \
                 variant whose run file changes afterwards no longer counts.\n\n{already}",
                layout.dir,
                layout.copy("baseline"),
                layout.up()
            )
        }
        AttackAsk::Bypass { room, frozen } => format!(
            "/fix-attack Try to get past this patch. Phase: after the patch. Run-id: \
             `{run_id}`. Fix directory: `{0}`. The patch is `{0}/fix.patch`, applied in \
             `<patched>`. `<baseline>` is `{1}`, `<patched>` is `{2}`, and `<up>` is `{3}`. \
             Step records are in `.lyrik/state/runs/{run_id}/findings.json`. The first set, \
             frozen before the patch was written, already judges it; do not change it:\n{4}\n\n\
             Write bypass attempts: at most {room} more variants, each by a route the patch \
             may not cover, under `variants/` with new names. {qualify} Run each in the \
             baseline, then in the patched copy.",
            layout.dir,
            layout.copy("baseline"),
            layout.copy("patched"),
            layout.up(),
            if frozen.is_empty() {
                "- none".to_string()
            } else {
                frozen
                    .iter()
                    .map(|f| format!("- `{f}`"))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        ),
    };
    format!(
        "{head}\n\nThe original reproduction's command is `{0}`; a variant is not that command. \
         You have {rounds} tool rounds.\n\nFinding:\n```json\n{1}\n```",
        confirmed.reproduction.command,
        finding_brief(confirmed),
    ) + &pqc_sections(
        confirmed,
        &[
            super::lyrik_pqc::fix_section(),
            super::lyrik_pqc::compat_section(&layout.dir),
        ],
    )
}

/// The prompt the recheck agent receives.
pub fn build_recheck_prompt(
    confirmed: &Confirmed,
    run_id: &str,
    fix_dir_rel: &str,
    functionality: &FunctionalityConfig,
    benign_required: bool,
    rounds: usize,
) -> String {
    let layout = layout_for(confirmed, run_id, fix_dir_rel);
    let named = |what: &str, cmd: &Option<String>| match cmd {
        Some(c) => format!("The {what} command is `{c}`; use it as given."),
        None => format!("The run's configuration names no {what} command."),
    };
    let benign = if benign_required {
        "The patch is cross-cutting: the benign-input differential is required."
    } else {
        ""
    };
    format!(
        "/fix-recheck Recheck the code around this patched finding. Run-id: `{run_id}`. Fix \
         directory: `{0}`. The patch is `{0}/fix.patch`. `<baseline>` is `{4}`, \
         `<patched>` is `{5}`, and `<up>` is `{6}`. {1} {2} {benign} You have {rounds} tool \
         rounds: run the functionality commands first, then the re-walk.\n\n\
         Finding:\n```json\n{3}\n```",
        layout.dir,
        named("test", &functionality.test_command),
        named("coverage", &functionality.coverage_command),
        finding_brief(confirmed),
        layout.copy("baseline"),
        layout.copy("patched"),
        layout.up()
    ) + &pqc_sections(
        confirmed,
        &[
            super::lyrik_pqc::fix_section(),
            super::lyrik_pqc::benign_section().to_string(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const REV: &str = "abc";
    const RUN: &str = "sample/run-001";
    const REL: &str = "staging/fix/auth-src-a.rs-10";
    const REPRO: &str = "python3 .lyrik/state/runs/sample/run-001/staging/fuzz-walk/harness/p.py";

    fn body() -> Value {
        serde_json::json!({
            "findings": [
                {"stable_id": "auth::src/a.rs:10", "title": "t", "summary": "s",
                 "location": {"file": "src/a.rs", "line_start": 10},
                 "origin": {"file": "src/len.rs", "line_start": 4, "function": "decode_len"},
                 "invariant": "len is bounded"},
                {"stable_id": "auth::src/b.rs:5", "title": "u", "summary": "v",
                 "location": {"file": "src/b.rs", "line_start": 5}}
            ],
            "reproductions": [
                {"walk": "fuzz-walk", "file": "repro-001.json", "stable_id": "auth::src/a.rs:10",
                 "command": REPRO, "expected": "fails", "observed": "failed",
                 "outcome": "reproduced", "code_revision": "abc",
                 "replay": {"command_run": REPRO, "observed": "failed", "outcome": "reproduced"},
                 "agreement": true},
                {"walk": "fuzz-walk", "file": "repro-002.json", "stable_id": "auth::src/b.rs:5",
                 "command": "cargo test -p x two", "expected": "fails", "observed": "failed",
                 "outcome": "reproduced", "code_revision": "abc",
                 "replay": {"command_run": "cargo test -p x two", "observed": "passed", "outcome": "not_reproduced"},
                 "agreement": false}
            ]
        })
    }

    const ORIGIN_PATCH: &str = "--- a/src/len.rs\n+++ b/src/len.rs\n\
        @@ -2,5 +2,7 @@ fn decode_len(b: &[u8]) {\n ctx\n+check\n ctx\n";
    const SINK_PATCH: &str = "--- a/src/a.rs\n+++ b/src/a.rs\n\
        @@ -8,5 +8,7 @@ fn read(b: &[u8]) {\n ctx\n+guard\n ctx\n";

    fn shown() -> String {
        format!("{}\npanic in decode_len at src/len.rs:4", arms::REACHED)
    }

    fn clean() -> String {
        format!("{}\nok", arms::REACHED)
    }

    /// A run directory holding `patch`, and the observed runs of a
    /// reproduction that shows the defect, stops, and shows it again.
    struct Case {
        tmp: tempfile::TempDir,
        observed: Vec<Observed>,
        confirmed: Confirmed,
    }

    impl Case {
        fn new(patch: &str) -> Self {
            let tmp = tempdir().unwrap();
            let dir = tmp.path().join(REL);
            std::fs::create_dir_all(dir.join("variants")).unwrap();
            if !patch.is_empty() {
                std::fs::write(dir.join("fix.patch"), patch).unwrap();
            }
            let confirmed = confirmed_findings(&body()).remove(0);
            let layout = Layout::for_reproduction(RUN, REL, REPRO);
            let mut case = Self {
                tmp,
                observed: Vec::new(),
                confirmed,
            };
            // The patched copy runs the reproduction twice: with the
            // patch in, where the defect is gone, and with it taken
            // out, where it is back.
            let mut patched_runs = 0;
            for c in reproduction_commands(&layout, REPRO, REV).0 {
                let (ok, out) = if c == layout.in_copy("patched", REPRO) {
                    patched_runs += 1;
                    if patched_runs == 1 {
                        (true, clean())
                    } else {
                        (false, shown())
                    }
                } else if c.ends_with("p.py") {
                    (false, shown())
                } else {
                    (true, "(no output)".to_string())
                };
                case.add(c, ok, &out);
            }
            case
        }

        fn add(&mut self, command: String, success: bool, output: &str) {
            let twin = super::arms::tests::poisoned_twin(
                &Layout::for_reproduction(RUN, REL, REPRO),
                &command,
            );
            self.observed.push(Observed {
                seq: self.observed.len(),
                command,
                success,
                output: output.to_string(),
                ran: true,
                timed_out: false,
                reached: super::arms::tests::fixture_reached(output),
                asserted: false,
                by_runner: false,
                report: None,
            });
            if let Some(t) = twin {
                let seq = self.observed.len();
                self.observed.push(Observed { seq, ..t });
            }
        }

        /// Two variants by different paths; the second holds or not.
        fn with_variants(mut self, second_shown_on_patched: bool) -> Self {
            let layout = Layout::for_reproduction(RUN, REL, REPRO);
            let dir = self.tmp.path().join(REL);
            for (id, path, patched_shown) in
                [("v1", "p1", false), ("v2", "p2", second_shown_on_patched)]
            {
                std::fs::create_dir_all(dir.join(format!("variants/{id}"))).unwrap();
                std::fs::write(dir.join(format!("variants/{id}/run.py")), "x").unwrap();
                std::fs::write(dir.join(format!("variants/{id}/path.txt")), path).unwrap();
                let cmd = format!("python3 {}/variants/{id}/run.py", layout.dir);
                self.add(layout.in_copy("baseline", &cmd), false, &shown());
                let out = if patched_shown { shown() } else { clean() };
                self.add(layout.in_copy("patched", &cmd), !patched_shown, &out);
            }
            std::fs::write(
                dir.join("attack.json"),
                r#"{"paths":[{"id":"p1","route":"caller","location":"src/c.rs:3"},
                             {"id":"p2","route":"error_path","location":"src/d.rs:9"},
                             {"id":"p3","route":"cleanup","location":"src/e.rs:2"}]}"#,
            )
            .unwrap();
            self
        }

        fn judge(&self) -> FixOutcome {
            self.judge_with(false, None)
        }

        /// The fix agent says why the origin cannot change, citing a line
        /// the target holds: the origin rule is met without touching it.
        fn kept_origin(self) -> Self {
            let root = self.tmp.path();
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::write(root.join("src/len.rs"), "a\nb\nc\nd\ne\n").unwrap();
            std::fs::write(
                root.join(REL).join(arms::ORIGIN_KEPT_FILE),
                r#"{"origin_unchanged": "decode_len is shared", "cites": [{"file": "src/len.rs", "line": 4}]}"#,
            )
            .unwrap();
            self
        }

        /// `supplied` is the patch read at run start for this finding.
        fn judge_with(&self, target_modified: bool, supplied: Option<&str>) -> FixOutcome {
            self.judge_changed(target_modified, supplied, &InputChanges::default())
        }

        fn judge_changed(
            &self,
            target_modified: bool,
            supplied: Option<&str>,
            changes: &InputChanges,
        ) -> FixOutcome {
            judge(&JudgeInput {
                run_dir: self.tmp.path(),
                rel_dir: REL,
                run_id: RUN,
                confirmed: &self.confirmed,
                revision: REV,
                observed: &self.observed,
                target: self.tmp.path(),
                tree: &if target_modified {
                    TreeRecord::Changed
                } else {
                    TreeRecord::Unchanged
                },
                agents: &[],
                fix_model: "some-model",
                inputs: &inputs(supplied),
                changes,
                origin_ran: false,
                variant_cap: arms::VARIANT_CAP_DEFAULT,
            })
        }
    }

    /// Run inputs holding, at most, a patch supplied for the one finding.
    fn inputs(supplied: Option<&str>) -> FixInputs {
        FixInputs {
            dir: std::path::PathBuf::new(),
            config_sha256: sha256_hex(b"{}"),
            functionality: FunctionalityConfig::default(),
            patches: supplied
                .map(|text| {
                    (
                        slug("auth::src/a.rs:10"),
                        SuppliedPatch {
                            bytes: text.as_bytes().to_vec(),
                            sha256: sha256_hex(text.as_bytes()),
                        },
                    )
                })
                .into_iter()
                .collect(),
            tree: Ok("fingerprint".to_string()),
            opt_outs: Vec::new(),
            run: true,
            reproductions: BTreeMap::new(),
        }
    }

    fn arm<'a>(out: &'a FixOutcome, name: &str) -> &'a ArmResult {
        out.arms.iter().find(|a| a.arm == name).unwrap()
    }

    #[test]
    fn only_a_kept_finding_with_an_agreed_reproduction_is_confirmed() {
        let c = confirmed_findings(&body());
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].stable_id, "auth::src/a.rs:10");
        assert_eq!(c[0].reproduction.command, REPRO);
    }

    #[test]
    fn slugs_keep_only_safe_bytes() {
        assert_eq!(slug("auth::src/a.rs:10"), "auth-src-a.rs-10");
        assert_eq!(slug("::/x//"), "x");
    }

    #[test]
    fn a_fix_no_arm_failed_is_a_candidate_fix_with_every_arm_listed() {
        let out = Case::new(ORIGIN_PATCH).with_variants(false).judge();
        assert_eq!(out.verdict, Verdict::CandidateFix, "{:?}", out.reasons);
        // The label never stands without the tally, nor without the arms
        // that did not run, each with why.
        let label = out.label.as_deref().unwrap();
        assert!(
            label.starts_with(
                "candidate fix: 3 of 5 arms passed, 0 inconclusive, 2 not_run; not run: "
            ),
            "{label}"
        );
        assert!(label.contains("relocation ("), "{label}");
        assert!(
            label.contains("functionality (no test suite ran"),
            "{label}"
        );
        let not_run: Vec<&str> = out.not_run.iter().map(|a| a.arm).collect();
        assert_eq!(not_run, ["relocation", "functionality"]);
        assert!(out.not_run[1].reasons[0].starts_with("no test suite ran"));
        assert_eq!(
            out.arm_tally,
            ArmTally {
                pass: 3,
                fail: 0,
                inconclusive: 0,
                not_run: 2
            }
        );
        // The functionality arm did not run: unverified, and labelled.
        assert!(out.labels.contains(&"functionality_unverified"));
        assert_eq!(out.inputs.config_sha256, sha256_hex(b"{}"));
        assert_eq!(out.inputs.supplied_patch_sha256, None);
        let names: Vec<&str> = out.arms.iter().map(|a| a.arm).collect();
        assert_eq!(
            names,
            [
                "reproduction",
                "variant",
                "root_cause",
                "relocation",
                "functionality"
            ]
        );
        assert_eq!(arm(&out, "reproduction").state, ArmState::Pass);
        assert_eq!(arm(&out, "variant").state, ArmState::Pass);
        // The baseline output names the origin: the claim is confirmed.
        assert_eq!(arm(&out, "root_cause").state, ArmState::Pass);
        // Arms that did not run are listed as such, not as passes.
        assert_eq!(arm(&out, "relocation").state, ArmState::NotRun);
        assert_eq!(arm(&out, "functionality").state, ArmState::NotRun);
        assert_eq!(out.fix_locality, Some(Locality::Localized));
        assert_eq!(out.variant_minimum, 2);
        assert_eq!(out.untested_paths.len(), 1);
        assert_eq!(out.untested_paths[0].id, "p3");
        assert!(!out.class_open_sites.listed);
        assert_eq!(out.fix_model, "some-model");
        assert_eq!(out.patch_source, PatchSource::Generated);
        let v = serde_json::to_value(&out).unwrap();
        assert_eq!(v["verdict"], "candidate_fix");
        assert_eq!(v["patch_source"], "generated");
        assert_eq!(v["arm_tally"]["not_run"], 2);
        assert_eq!(v["arms"][0]["basis"], "in_band");
        assert_eq!(v["arms"][3]["state"], "not_run");
        assert!(v["arms"][3].get("basis").is_none());
        // No trace of the origin: the output named it, which is in band.
        assert_eq!(v["root_cause_claim"]["evidence_state"], "named_in_output");
        assert!(out.labels.contains(&"in_band_root_cause"));
        assert_eq!(
            v["artifacts"]["variants"][0],
            format!("{REL}/variants/v1/run.py")
        );
        let text = v.to_string();
        assert!(
            !text.contains("\"fixed\"") && !text.contains("\"verified\""),
            "{text}"
        );
    }

    #[test]
    fn a_working_variant_rejects_the_fix_and_marks_the_root_cause_suspect() {
        let out = Case::new(ORIGIN_PATCH).with_variants(true).judge();
        assert_eq!(out.verdict, Verdict::Rejected);
        assert_eq!(out.label, None);
        assert!(out.root_cause_claim.suspect);
        assert!(out.labels.contains(&"root_cause_suspect"));
        // Partial: the reproduction is stopped, one other path is not.
        assert!(
            out.reasons[0].starts_with(
                "partial fix: the reproduction no longer shows the defect and 1 other path(s) \
                 still do: variants/v2/run.py"
            ),
            "{:?}",
            out.reasons
        );
        assert!(
            out.reasons[1].starts_with(
                "variant arm failed: variant variants/v2/run.py: shows the defect in the baseline \
                 and still shows it in the patched copy; the patch leaves this path open: p2"
            ),
            "{:?}",
            out.reasons
        );
        let partial = out.partial.expect("the record says partial");
        assert_eq!(partial.open_paths.len(), 1);
        assert_eq!(partial.open_paths[0].path, "p2");
        assert_eq!(out.variants[0].outcome, "held");
        assert_eq!(out.variants[1].outcome, "open");
        // A fix every variant held under is not partial.
        assert_eq!(
            Case::new(ORIGIN_PATCH).with_variants(false).judge().partial,
            None
        );
    }

    #[test]
    fn the_other_confirmed_reproductions_are_variants_fixed_before_any_agent_runs() {
        // Three agreeing reproductions of one finding, one a repeat of
        // the first command, and one the replay did not agree with.
        let mut b = body();
        let first = b["reproductions"][0].clone();
        let with = |command: &str, expected: &str, agreement: bool| {
            let mut r = first.clone();
            r["command"] = serde_json::json!(command);
            r["expected"] = serde_json::json!(expected);
            r["agreement"] = serde_json::json!(agreement);
            r
        };
        let second =
            format!("sh .lyrik/state/runs/{RUN}/staging/sink-walk/harness/second_setup.sh");
        let caller =
            format!("sh .lyrik/state/runs/{RUN}/staging/chain-walk/harness/other_caller.sh");
        let disputed = format!("sh .lyrik/state/runs/{RUN}/staging/fuzz-walk/harness/disputed.sh");
        let reproductions = b["reproductions"].as_array_mut().unwrap();
        reproductions.push(with(&second, "second setup: exits 1", true));
        reproductions.push(with(REPRO, "the same command again", true));
        reproductions.push(with(&caller, "second caller: exits 1", true));
        reproductions.push(with(&disputed, "not agreed", false));
        let c = confirmed_findings(&b).remove(0);
        assert_eq!(c.reproduction.command, REPRO);
        let carried = carried_variants(&c, RUN);
        assert_eq!(
            carried.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
            [
                "reproduction:sink-walk/second_setup.sh",
                "reproduction:chain-walk/other_caller.sh"
            ]
        );
        assert_eq!(carried[0].command, second);
        assert_eq!(carried[0].path, "second setup: exits 1");
        assert!(
            carried
                .iter()
                .all(|v| v.source == arms::VariantSource::Reproduction)
        );
        // Each copy carries the harness of every walk a variant names.
        let layout = layout_for(&c, RUN, REL);
        for walk in ["sink-walk", "chain-walk"] {
            assert!(
                layout.carried.iter().any(|w| w == walk),
                "{:?}",
                layout.carried
            );
        }
        // The attack prompt tells the agent these are already run.
        let prompt =
            build_attack_prompt(&c, RUN, REL, AttackAsk::FirstSet { want: 2, room: 6 }, 60);
        assert!(
            prompt.contains(&format!("- `{second}`: second setup: exits 1")),
            "{prompt}"
        );
        assert!(prompt.contains("You have 60 tool rounds"), "{prompt}");
    }

    #[test]
    fn a_carried_reproduction_still_open_in_the_patched_copy_makes_the_fix_partial() {
        let mut case = Case::new(ORIGIN_PATCH);
        let second =
            format!("sh .lyrik/state/runs/{RUN}/staging/sink-walk/harness/second_setup.sh");
        let mut other = case.confirmed.reproduction.clone();
        other.command = second.clone();
        other.expected = "second setup: the write is accepted".into();
        case.confirmed.others.push(other);
        let layout = layout_for(&case.confirmed, RUN, REL);
        // The runner's own steps: the patch in, then the variant twice.
        case.add(layout.ensure_applied(), true, "");
        case.add(layout.in_copy("baseline", &second), false, &shown());
        case.add(layout.in_copy("patched", &second), false, &shown());
        let out = case.judge();
        assert_eq!(out.verdict, Verdict::Rejected, "{:?}", out.reasons);
        assert_eq!(
            out.arms[0].state,
            ArmState::Pass,
            "{:?}",
            out.arms[0].reasons
        );
        assert_eq!(out.arms[1].state, ArmState::Fail);
        assert_eq!(out.arms[1].basis, Some(arms::Basis::InBand));
        let partial = out.partial.expect("partial");
        assert_eq!(
            partial.open_paths[0].id,
            "reproduction:sink-walk/second_setup.sh"
        );
        assert_eq!(
            partial.open_paths[0].path,
            "second setup: the write is accepted"
        );
        assert_eq!(partial.open_paths[0].command, second);
        assert!(
            out.reasons[0].starts_with("partial fix: "),
            "{:?}",
            out.reasons
        );
        // No attack.json and no agent variant was needed for any of it.
        assert_eq!(out.artifacts.attack, None);
    }

    #[test]
    fn a_variant_under_a_declared_opt_out_is_open_by_configuration_on_the_record() {
        // The second variant still shows the defect in the patched copy,
        // and its script switches the control off.
        let case = Case::new(ORIGIN_PATCH).with_variants(true);
        let run = case.tmp.path().join(REL).join("variants/v2/run.py");
        std::fs::write(&run, "os.environ['APP_STRICT_MODE'] = 'false'\n").unwrap();
        let judged = |opt_outs: &[&str]| {
            let mut i = inputs(None);
            i.opt_outs =
                explicit_opt_outs(&serde_json::json!({"fix": {"explicit_opt_outs": opt_outs}}));
            judge(&JudgeInput {
                run_dir: case.tmp.path(),
                rel_dir: REL,
                run_id: RUN,
                confirmed: &case.confirmed,
                revision: REV,
                observed: &case.observed,
                target: case.tmp.path(),
                tree: &TreeRecord::Unchanged,
                agents: &[],
                fix_model: "some-model",
                inputs: &i,
                changes: &InputChanges::default(),
                origin_ran: false,
                variant_cap: arms::VARIANT_CAP_DEFAULT,
            })
        };
        // Nothing declared: the open variant rejects the fix as partial.
        let out = judged(&[]);
        assert_eq!(out.verdict, Verdict::Rejected);
        assert!(out.open_by_configuration.is_empty());
        // Declared by the operator: recorded, and the arm does not fail.
        let out = judged(&["APP_STRICT_MODE'] = 'false'"]);
        assert_ne!(
            out.arms[1].state,
            ArmState::Fail,
            "{:?}",
            out.arms[1].reasons
        );
        assert_eq!(out.partial, None);
        assert_eq!(out.open_by_configuration.len(), 1);
        assert_eq!(out.open_by_configuration[0].id, "variants/v2/run.py");
        assert_eq!(
            out.open_by_configuration[0].setting,
            "APP_STRICT_MODE'] = 'false'"
        );
        let v = serde_json::to_value(&out).unwrap();
        assert_eq!(v["variants"][1]["outcome"], "open_by_configuration");
        // A declaration the script does not carry changes nothing, and
        // one too short to mean anything is not read.
        assert_eq!(judged(&["OTHER_SETTING=off"]).verdict, Verdict::Rejected);
        assert_eq!(judged(&["false"]).verdict, Verdict::Rejected);
    }

    #[test]
    fn the_plan_is_the_runner_composed_commands_of_one_finding_and_no_others() {
        let mut c = confirmed_findings(&body()).remove(0);
        let second =
            format!("sh .lyrik/state/runs/{RUN}/staging/sink-walk/harness/second_setup.sh");
        let mut other = c.reproduction.clone();
        other.command = second.clone();
        c.others.push(other);
        let config = FunctionalityConfig {
            test_command: Some("make check".into()),
            coverage_command: Some("make cover".into()),
        };
        let plan = plan_commands(&c, RUN, REL, REV, &config);
        let layout = layout_for(&c, RUN, REL);
        // Every command the reproduction arm reads, in the order the agent runs them.
        let (reproduction, _) =
            reproduction_commands(&Layout::for_reproduction(RUN, REL, REPRO), REPRO, REV);
        for command in &reproduction {
            assert!(plan.contains(command), "{command}");
        }
        // The runner's own steps, the carried variant in both copies, the tests.
        for command in [
            layout.ensure_patched(REV),
            layout.ensure_applied(),
            layout.in_copy("baseline", &second),
            layout.in_copy("patched", &second),
            layout.in_copy("baseline", "make check"),
            layout.in_copy("patched", "make check"),
            layout.in_copy("patched", "make cover"),
        ] {
            assert!(plan.contains(&command), "{command}");
        }
        // No command is listed twice, though the agent runs some twice.
        let mut unique = plan.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), plan.len());
        // A script an agent writes later is not in the plan, nor is
        // anything outside this finding's directory and the shared baseline.
        let agent_variant =
            layout.in_copy("patched", &format!("sh {}/variants/v1/run.sh", layout.dir));
        assert!(!plan.contains(&agent_variant));
        let other_finding = Layout::new(RUN, "staging/fix/another-finding");
        assert!(!plan.contains(&other_finding.apply()));
        for command in &plan {
            assert!(
                command.contains(&layout.dir) || command.contains(&layout.copy("baseline")),
                "{command}"
            );
        }
        // With no configured commands the plan has no test entries.
        let bare = plan_commands(&c, RUN, REL, REV, &FunctionalityConfig::default());
        assert!(!bare.iter().any(|x| x.contains("make ")));
    }

    /// Two findings of one run with the same origin: two sides of one
    /// missing check.
    fn two_members() -> (Confirmed, Confirmed) {
        let finding = |id: &str, invariant: &str| {
            serde_json::json!({"stable_id": id, "invariant": invariant,
                "location": {"file": "src/a.rs", "line_start": 10},
                "origin": {"file": "src/gate.rs", "line_start": 4, "function": "install"}})
        };
        let record = |id: &str, script: &str| -> ReproductionRecord {
            serde_json::from_value(serde_json::json!({
                "stable_id": id, "expected": format!("{script} exits 1"), "observed": "exit 1",
                "outcome": "reproduced", "code_revision": REV,
                "command": format!("sh .lyrik/state/runs/{RUN}/staging/sink-walk/harness/{script}"),
            }))
            .unwrap()
        };
        let a = Confirmed {
            stable_id: "auth::src/a.rs:10".into(),
            finding: finding("auth::src/a.rs:10", "every request is checked"),
            reproduction: record("auth::src/a.rs:10", "first_setup.sh"),
            others: vec![record("auth::src/a.rs:10", "first_other_entry.sh")],
            host_copies: false,
        };
        let b = Confirmed {
            stable_id: "auth::src/b.rs:20".into(),
            finding: finding("auth::src/b.rs:20", "no credential never means access"),
            reproduction: record("auth::src/b.rs:20", "second_setup.sh"),
            others: Vec::new(),
            host_copies: false,
        };
        (a, b)
    }

    const A_DIR: &str = "staging/fix/auth-src-a.rs-10";
    const B_DIR: &str = "staging/fix/auth-src-b.rs-20";
    const UNION: &str = "staging/fix/_combined-1";

    /// The log of a combined run: both patches applied, then each
    /// command in both copies. `open` is a command still shown in the
    /// combined copy; `second_applies` whether the second patch went in.
    fn combined_log(
        a: &Confirmed,
        b: &Confirmed,
        open: Option<&str>,
        second_applies: bool,
    ) -> Vec<Observed> {
        let members = [
            CombinedMember {
                confirmed: a,
                rel_dir: A_DIR,
            },
            CombinedMember {
                confirmed: b,
                rel_dir: B_DIR,
            },
        ];
        let layout = combined_layout(&members, RUN, UNION);
        let mut log: Vec<Observed> = Vec::new();
        let mut add = |command: String, success: bool, output: &str| {
            let seq = log.len();
            log.push(Observed {
                seq,
                command,
                success,
                output: output.to_string(),
                ran: true,
                timed_out: false,
                reached: super::arms::tests::fixture_reached(output),
                asserted: false,
                by_runner: false,
                report: None,
            });
        };
        add(
            arms::apply_member(&layout, &Layout::new(RUN, A_DIR).dir),
            true,
            "",
        );
        add(
            arms::apply_member(&layout, &Layout::new(RUN, B_DIR).dir),
            second_applies,
            "",
        );
        let commands = [
            a.reproduction.command.clone(),
            b.reproduction.command.clone(),
            a.others[0].command.clone(),
        ];
        for command in &commands {
            add(layout.in_copy("baseline", command), false, &shown());
            let still = open == Some(command.as_str());
            add(
                layout.in_copy("patched", command),
                !still,
                &if still { shown() } else { clean() },
            );
        }
        add(layout.in_copy("baseline", "make check"), true, "ok");
        add(layout.in_copy("patched", "make check"), true, "ok");
        // The other reproduction ran the target's code in its member's
        // own baseline and poisoned copies.
        let member = layout_for(a, RUN, A_DIR);
        let other = member.in_copy("baseline", &a.others[0].command);
        let twin = super::arms::tests::poisoned_twin(&member, &other);
        add(other, false, &shown());
        let twin = twin.expect("a baseline command");
        add(twin.command, twin.success, &twin.output);
        log
    }

    fn judge_union(
        a: &Confirmed,
        b: &Confirmed,
        log: &[Observed],
        minimum: usize,
    ) -> CombinedOutcome {
        let tmp = tempdir().unwrap();
        let mut i = inputs(None);
        i.functionality.test_command = Some("make check".into());
        judge_combined(&CombinedInput {
            run_dir: tmp.path(),
            rel_dir: UNION,
            run_id: RUN,
            members: &[
                CombinedMember {
                    confirmed: a,
                    rel_dir: A_DIR,
                },
                CombinedMember {
                    confirmed: b,
                    rel_dir: B_DIR,
                },
            ],
            shared: "origin src/gate.rs:install",
            observed: log,
            target: tmp.path(),
            tree: &TreeRecord::Unchanged,
            inputs: &i,
            variant_minimum: minimum,
            variant_cap: arms::VARIANT_CAP_DEFAULT,
        })
    }

    #[test]
    fn partial_fixes_that_share_an_origin_or_an_invariant_are_grouped() {
        let (a, b) = two_members();
        let partial = |stable_id: &str, is_partial: bool| {
            let mut out = Case::new(ORIGIN_PATCH).with_variants(is_partial).judge();
            out.stable_id = stable_id.to_string();
            assert_eq!(out.partial.is_some(), is_partial);
            out
        };
        let (pa, pb) = (partial(&a.stable_id, true), partial(&b.stable_id, true));
        // The same origin.
        assert_eq!(
            combined_groups(&[(&a, &pa), (&b, &pb)]),
            [(vec![0, 1], "origin src/gate.rs:install".to_string())]
        );
        // A member whose own fix was not partial is left out, and one alone is no group.
        let whole = partial(&b.stable_id, false);
        assert!(combined_groups(&[(&a, &pa), (&b, &whole)]).is_empty());
        // Different origins and different invariants: nothing is shared.
        let mut c = b.clone();
        c.finding["origin"] = serde_json::json!({"file": "src/other.rs", "line_start": 9});
        assert!(combined_groups(&[(&a, &pa), (&c, &pb)]).is_empty());
        // Different origins, the same invariant in other spacing and case.
        c.finding["invariant"] = serde_json::json!("Every  request is\nchecked");
        assert_eq!(
            combined_groups(&[(&a, &pa), (&c, &pb)]),
            [(vec![0, 1], "the same invariant".to_string())]
        );
    }

    #[test]
    fn the_union_of_two_partial_patches_is_judged_on_its_own_runs() {
        let (a, b) = two_members();
        // Together the patches stop both reproductions and the other variant.
        let out = judge_union(&a, &b, &combined_log(&a, &b, None, true), 1);
        assert_eq!(out.verdict, Verdict::CandidateFix, "{:?}", out.reasons);
        assert_eq!(out.members, ["auth::src/a.rs:10", "auth::src/b.rs:20"]);
        assert!(out.patches_apply_together);
        assert_eq!(
            out.patches,
            [format!("{A_DIR}/fix.patch"), format!("{B_DIR}/fix.patch")]
        );
        let states: Vec<(&str, ArmState)> = out.arms.iter().map(|x| (x.arm, x.state)).collect();
        assert_eq!(
            states,
            [
                ("reproduction", ArmState::Pass),
                ("variant", ArmState::Pass),
                ("functionality", ArmState::Inconclusive)
            ]
        );
        assert_eq!(
            out.label.as_deref(),
            Some("candidate fix: 2 of 3 arms passed, 1 inconclusive, 0 not_run")
        );
        assert_eq!(out.variants.len(), 1);
        assert_eq!(out.variants[0].outcome, "held");
        // Fewer variants than the members' patches required: not a candidate.
        let out = judge_union(&a, &b, &combined_log(&a, &b, None, true), 4);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        // A variant still open with both patches in: rejected, partial, the path named.
        let other = a.others[0].command.clone();
        let out = judge_union(&a, &b, &combined_log(&a, &b, Some(&other), true), 1);
        assert_eq!(out.verdict, Verdict::Rejected);
        let partial = out.partial.expect("partial");
        assert_eq!(partial.open_paths[0].command, other);
        assert!(
            out.reasons[0].starts_with("partial fix: no member's reproduction shows the defect")
        );
        // A member's own reproduction still shown in the union: the reproduction arm fails.
        let repro_b = b.reproduction.command.clone();
        let out = judge_union(&a, &b, &combined_log(&a, &b, Some(&repro_b), true), 1);
        assert_eq!(out.verdict, Verdict::Rejected);
        assert_eq!(out.arms[0].state, ArmState::Fail);
        assert!(
            out.arms[0].reasons[0]
                .contains("auth::src/b.rs:20 still shows the defect in the combined copy")
        );
        assert_eq!(out.partial, None);
    }

    #[test]
    fn member_patches_that_do_not_apply_together_are_recorded_as_such() {
        let (a, b) = two_members();
        let out = judge_union(&a, &b, &combined_log(&a, &b, None, false), 1);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert!(!out.patches_apply_together);
        assert!(
            out.arms.is_empty(),
            "no arm is read on a copy that is not the union"
        );
        assert_eq!(
            out.reasons,
            [
                "the member patches do not apply together: the patch of auth::src/b.rs:20 does not \
              apply on top of the ones before it"
            ]
        );
        // Nothing on the log at all: said, not guessed.
        let out = judge_union(&a, &b, &[], 1);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(
            out.reasons,
            ["the patch of auth::src/a.rs:10 was not applied to the combined copy"]
        );
    }

    #[test]
    fn the_combined_plan_is_the_runner_composed_commands_and_no_agent_script() {
        let (a, b) = two_members();
        let tmp = tempdir().unwrap();
        // The variant agent of the first member wrote a script.
        let v = tmp.path().join(A_DIR).join("variants/other_shape");
        std::fs::create_dir_all(&v).unwrap();
        std::fs::write(v.join("run.sh"), "x").unwrap();
        let members = [
            CombinedMember {
                confirmed: &a,
                rel_dir: A_DIR,
            },
            CombinedMember {
                confirmed: &b,
                rel_dir: B_DIR,
            },
        ];
        let layout = combined_layout(&members, RUN, UNION);
        let variants = combined_variants(&members, tmp.path(), RUN, &[]);
        let ids: Vec<&str> = variants.iter().map(|v| v.spec.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "reproduction:sink-walk/first_other_entry.sh",
                "auth-src-a.rs-10/variants/other_shape/run.sh"
            ]
        );
        let config = FunctionalityConfig {
            test_command: Some("make check".into()),
            coverage_command: None,
        };
        let (setup, plan) = combined_plan(&members, RUN, &layout, REV, &config, &variants);
        // Setup ends with each member patch applied, in member order.
        assert_eq!(
            &plan[setup - 2..setup],
            [
                arms::apply_member(&layout, &Layout::new(RUN, A_DIR).dir),
                arms::apply_member(&layout, &Layout::new(RUN, B_DIR).dir)
            ]
        );
        for command in [
            &a.reproduction.command,
            &b.reproduction.command,
            &a.others[0].command,
        ] {
            assert!(
                plan.contains(&layout.in_copy("baseline", command)),
                "{command}"
            );
            assert!(
                plan.contains(&layout.in_copy("patched", command)),
                "{command}"
            );
        }
        assert!(plan.contains(&layout.in_copy("patched", "make check")));
        // The agent's script is asked on its own: it is not in the plan.
        assert!(
            !plan.iter().any(|c| c.contains("variants/other_shape")),
            "{plan:?}"
        );
    }

    #[test]
    fn a_supplied_reproduction_is_read_once_hashed_and_only_a_regular_file() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join(SUPPLIED_REPRODUCTION_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(tmp.path().join(".lyrik")).unwrap();
        std::fs::write(tmp.path().join(CONFIG_FILE), "{}").unwrap();
        std::fs::write(dir.join("auth-src-a.rs-10.sh"), "echo first\n").unwrap();
        std::fs::write(dir.join("auth-src-b.rs-5.py"), "print(1)\n").unwrap();
        std::fs::write(dir.join("notes.txt"), "not a script").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", dir.join("auth-src-c.rs-1.sh")).unwrap();
        let inputs = FixInputs::capture(tmp.path(), tmp.path(), "{}", &serde_json::json!({}));
        let keys: Vec<&String> = inputs.reproductions.keys().collect();
        assert_eq!(keys, ["auth-src-a.rs-10", "auth-src-b.rs-5"]);
        let a = &inputs.reproductions["auth-src-a.rs-10"];
        assert_eq!((a.interpreter, a.extension), ("sh", "sh"));
        assert_eq!(a.sha256, sha256_hex(b"echo first\n"));
        assert_eq!(
            inputs.reproductions["auth-src-b.rs-5"].interpreter,
            "python3"
        );
        // The command the runner composes for it, and where it is put.
        let (rel, command) = supplied_reproduction_paths(RUN, REL, a);
        assert_eq!(rel, format!("{REL}/supplied/reproduction.sh"));
        assert_eq!(
            command,
            format!("sh .lyrik/state/runs/{RUN}/{REL}/supplied/reproduction.sh")
        );
        // Nothing changed yet; then the script is edited mid-run and
        // another appears.
        assert!(!inputs.changes().any());
        std::fs::write(dir.join("auth-src-a.rs-10.sh"), "echo second\n").unwrap();
        std::fs::write(dir.join("auth-src-d.rs-2.sh"), "echo new\n").unwrap();
        let changes = inputs.changes();
        assert!(changes.any());
        let changed: Vec<&String> = changes.reproductions.iter().collect();
        assert_eq!(changed, ["auth-src-a.rs-10", "auth-src-d.rs-2"]);
        // What was read at run start is still what the run holds.
        assert_eq!(
            inputs.reproductions["auth-src-a.rs-10"].bytes,
            b"echo first\n"
        );
    }

    #[test]
    fn a_supplied_reproduction_is_confirmed_only_by_an_observed_run() {
        let done = |success: bool, output: &str| arms::Run::Done {
            success,
            output: output.to_string(),
            seq: 0,
            reached: arms::tests::fixture_reached(output),
            asserted: false,
        };
        // Never run, refused, or timed out: no confirmation.
        for run in [arms::Run::Never, arms::Run::Refused, arms::Run::TimedOut] {
            let (status, detail) = supplied_status(&run);
            assert_eq!(status, SuppliedStatus::Inconclusive, "{run:?}");
            assert!(detail.is_some());
        }
        // Ran and never reached its assertion: no confirmation either,
        // whatever it exited with.
        assert_eq!(
            supplied_status(&done(false, "sh: not found")).0,
            SuppliedStatus::Inconclusive
        );
        // The marker and a zero exit: the defect is not shown.
        assert_eq!(
            supplied_status(&done(true, &clean())).0,
            SuppliedStatus::NotShown
        );
        // The marker and a non-zero exit: confirmed.
        assert_eq!(
            supplied_status(&done(false, &shown())),
            (SuppliedStatus::Confirmed, None)
        );
    }

    #[test]
    fn a_confirmed_supplied_reproduction_becomes_the_reproduction_the_arms_run() {
        let b = body();
        let command = format!(
            "sh .lyrik/state/runs/{RUN}/staging/fix/auth-src-b.rs-5/supplied/reproduction.sh"
        );
        // The second finding has no reproduction the replay agreed with.
        let walk = confirmed_findings(&b);
        assert!(walk.iter().all(|c| c.stable_id != "auth::src/b.rs:5"));
        let c = confirm_with_supplied(&b, None, "auth::src/b.rs:5", &command, REV).unwrap();
        assert_eq!(c.reproduction.command, command);
        assert!(c.others.is_empty());
        assert_eq!(c.finding["title"], "u");
        // A finding the walks did confirm keeps their reproduction as a variant.
        let first = &walk[0];
        let command_a = format!("sh .lyrik/state/runs/{RUN}/{REL}/supplied/reproduction.sh");
        let c = confirm_with_supplied(&b, Some(first), &first.stable_id, &command_a, REV).unwrap();
        assert_eq!(c.reproduction.command, command_a);
        assert_eq!(c.others.len(), 1);
        assert_eq!(c.others[0].command, REPRO);
        let carried = carried_variants(&c, RUN);
        assert_eq!(carried[0].command, REPRO);
        // A stable id that names no finding confirms nothing.
        assert!(confirm_with_supplied(&b, None, "auth::src/none.rs:1", &command, REV).is_none());
    }

    #[test]
    fn a_supplied_reproduction_that_changed_during_the_run_withdraws_the_arms() {
        // The case's reproduction is the supplied script's command.
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        let script = SuppliedReproduction {
            bytes: b"x".to_vec(),
            sha256: sha256_hex(b"x"),
            interpreter: "sh",
            extension: "sh",
        };
        let (_, command) = supplied_reproduction_paths(RUN, REL, &script);
        let judged = |case: &Case, changed: bool| {
            let mut i = inputs(None);
            i.reproductions
                .insert(slug("auth::src/a.rs:10"), script.clone());
            let mut changes = InputChanges::default();
            if changed {
                changes.reproductions.insert(slug("auth::src/a.rs:10"));
            }
            judge(&JudgeInput {
                run_dir: case.tmp.path(),
                rel_dir: REL,
                run_id: RUN,
                confirmed: &case.confirmed,
                revision: REV,
                observed: &case.observed,
                target: case.tmp.path(),
                tree: &TreeRecord::Unchanged,
                agents: &[],
                fix_model: "some-model",
                inputs: &i,
                changes: &changes,
                origin_ran: false,
                variant_cap: arms::VARIANT_CAP_DEFAULT,
            })
        };
        // The arms ran on the walk's reproduction: a supplied script
        // for the same finding is not what they rested on.
        let out = judged(&case, true);
        assert_eq!(out.inputs.supplied_reproduction_sha256, None);
        assert_eq!(out.verdict, Verdict::CandidateFix, "{:?}", out.reasons);
        // The arms ran on the supplied script.
        case.confirmed.reproduction.command = command.clone();
        let out = judged(&case, false);
        assert_eq!(
            out.inputs.supplied_reproduction_sha256.as_deref(),
            Some(script.sha256.as_str())
        );
        let out = judged(&case, true);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert!(
            out.reasons
                .iter()
                .any(|r| r == "the reproduction supplied for this finding changed during the run"),
            "{:?}",
            out.reasons
        );
        assert!(out.arms.iter().all(|a| a.state == ArmState::Inconclusive));
    }

    /// `fix.run` turns the fix step off only when it is `false`.
    #[test]
    fn the_fix_step_is_off_only_when_the_config_says_false() {
        use serde_json::json;
        assert!(fix_step_on(&json!({})));
        assert!(fix_step_on(&json!({"fix": {"test_command": "make check"}})));
        assert!(fix_step_on(&json!({"fix": {"run": true}})));
        assert!(fix_step_on(&json!({"fix": {"run": "no"}})));
        assert!(!fix_step_on(&json!({"fix": {"run": false}})));
    }

    /// Once the runner is done with a finding its scratch goes: the
    /// baseline and patched test builds and the poisoned copies, the
    /// revision's included. The copies' sources, the variants and the
    /// patch stay. The command is in the plan approved once.
    #[test]
    fn a_finding_s_scratch_is_removed_and_its_evidence_kept() {
        let c = Case::new(ORIGIN_PATCH).confirmed;
        let cmd = scratch_cleanup(&c, RUN, REL);
        let first = layout_for(&c, RUN, REL);
        let second = layout_for(&c, RUN, &revision_dir(REL));
        for gone in [
            format!("{}-tests", first.copy("baseline")),
            format!("{}-tests", first.copy("patched")),
            first.copy("poisoned"),
            format!("{}-*", first.copy("poisoned")),
            format!("{}-tests", second.copy("patched")),
            second.copy("poisoned"),
            format!("{}-*", second.copy("poisoned")),
        ] {
            assert!(cmd.split_whitespace().any(|w| w == gone), "{gone} in {cmd}");
        }
        for kept in [
            first.copy("baseline"),
            first.copy("patched"),
            format!("{}/variants", first.dir),
            format!("{}/fix.patch", first.dir),
        ] {
            assert!(
                !cmd.split_whitespace().any(|w| w == kept),
                "{kept} in {cmd}"
            );
        }
        assert!(cmd.starts_with("rm -rf "));
        let plan = plan_commands(&c, RUN, REL, REV, &FunctionalityConfig::default());
        assert!(plan.contains(&cmd));
        // The run's full builds and harness builds go; the cases stay.
        let rm = super::super::lyrik_cexec::remove_builds_command(std::path::Path::new(
            ".lyrik/state/runs/r1/staging/cexec",
        ));
        assert_eq!(
            rm,
            "rm -rf /workspace/.lyrik/state/runs/r1/staging/cexec/build \
             /workspace/.lyrik/state/runs/r1/staging/cexec/build-asm \
             /workspace/.lyrik/state/runs/r1/staging/cexec/case-*/run-*"
        );
    }

    /// Test builds the free-space floor kept from starting leave the
    /// functionality arm not run with that reason, and the run summary
    /// counts the record.
    #[test]
    fn test_builds_below_the_space_floor_are_not_run_and_counted() {
        let case = Case::new(ORIGIN_PATCH).with_variants(false);
        let why = "the test builds were not run: 3.0 GB free on the disk, below the floor of \
                   20 GB (`build_space_floor_gb`)";
        std::fs::create_dir_all(case.tmp.path().join(REL)).unwrap();
        std::fs::write(
            case.tmp
                .path()
                .join(REL)
                .join(super::super::lyrik_target_tests::NOT_RUN_FILE),
            why,
        )
        .unwrap();
        let out = case.judge();
        assert_eq!(out.target_tests.not_run.as_deref(), Some(why));
        let f = out.arms.iter().find(|a| a.arm == "functionality").unwrap();
        assert_eq!(f.state, ArmState::NotRun);
        assert!(
            f.reasons.iter().any(|r| r.contains("below the floor")),
            "{:?}",
            f.reasons
        );
        let s = summary(std::slice::from_ref(&out));
        assert_eq!(s["test_builds_not_run_for_space"], 1);
        assert!(summary_line(&s).contains("did not start for lack of disk space"));
    }

    /// A runner command refused before it ran is on the fix record with
    /// its reason, in the record's reasons, and in the run's summary.
    #[test]
    fn a_refused_runner_command_is_on_the_record_and_the_summary() {
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        let layout = Layout::new(RUN, REL);
        let seq = case.observed.len();
        case.observed.push(Observed {
            seq,
            command: layout.carry_into("patched").join(" && ") + &format!(" && ls {}", layout.dir),
            success: false,
            output: "Permission denied: 'exec' requires tier3 approval, and its arguments are \
                     longer than the 2000 characters an approval shows in full"
                .into(),
            ran: false,
            timed_out: false,
            reached: false,
            asserted: false,
            by_runner: true,
            report: None,
        });
        let out = case.judge();
        assert_eq!(out.runner_refused.len(), 1);
        assert!(out.runner_refused[0].reason.contains("2000 characters"));
        assert!(
            out.reasons
                .iter()
                .any(|r| r.starts_with("1 command(s) the runner composed were refused")),
            "{:?}",
            out.reasons
        );
        let s = summary(std::slice::from_ref(&out));
        assert_eq!(s["runner_commands_refused"], 1);
        assert!(summary_line(&s).contains("1 runner command(s) refused before they ran"));
        // An agent's refused command is not the runner's.
        let mut agent = Case::new(ORIGIN_PATCH).with_variants(false);
        let mut row = case.observed.last().unwrap().clone();
        row.by_runner = false;
        row.seq = agent.observed.len();
        agent.observed.push(row);
        assert!(agent.judge().runner_refused.is_empty());
    }

    #[test]
    fn an_agent_stopped_at_its_round_limit_is_on_the_arm_it_feeds_with_the_count() {
        let case = Case::new(ORIGIN_PATCH).with_variants(false);
        let agents = [
            AgentRounds {
                step: "fix".into(),
                rounds: 14,
                round_limit: 60,
                incomplete: false,
            },
            AgentRounds {
                step: "fix-attack".into(),
                rounds: 60,
                round_limit: 60,
                incomplete: true,
            },
            AgentRounds {
                step: "fix-recheck".into(),
                rounds: 60,
                round_limit: 60,
                incomplete: true,
            },
        ];
        let out = judge(&JudgeInput {
            run_dir: case.tmp.path(),
            rel_dir: REL,
            run_id: RUN,
            confirmed: &case.confirmed,
            revision: REV,
            observed: &case.observed,
            target: case.tmp.path(),
            tree: &TreeRecord::Unchanged,
            agents: &agents,
            fix_model: "some-model",
            inputs: &inputs(None),
            changes: &InputChanges::default(),
            origin_ran: false,
            variant_cap: arms::VARIANT_CAP_DEFAULT,
        });
        let incomplete = |arm: &str| {
            out.arms
                .iter()
                .find(|a| a.arm == arm)
                .unwrap()
                .incomplete
                .clone()
        };
        assert_eq!(incomplete("reproduction"), None);
        assert_eq!(incomplete("root_cause"), None);
        assert_eq!(
            incomplete("variant").as_deref(),
            Some(
                "the fix-attack agent was stopped at its limit of 60 tool rounds before it finished"
            )
        );
        for arm in ["relocation", "functionality"] {
            assert_eq!(
                incomplete(arm).as_deref(),
                Some(
                    "the fix-recheck agent was stopped at its limit of 60 tool rounds before it finished"
                )
            );
        }
        // What the variant agent got run before it stopped still counts.
        assert_eq!(
            out.arms[1].state,
            ArmState::Pass,
            "{:?}",
            out.arms[1].reasons
        );
        assert_eq!(out.agents, agents);
        let v = serde_json::to_value(&out).unwrap();
        assert_eq!(v["agents"][1]["rounds"], 60);
        assert_eq!(v["agents"][1]["incomplete"], true);
        assert!(v["arms"][0].get("incomplete").is_none());
        let s = summary(std::slice::from_ref(&out));
        assert_eq!(s["agents_stopped_at_round_limit"], 2);
        assert!(
            summary_line(&s).ends_with("; 2 agent(s) stopped at the tool round limit")
                || summary_line(&s).contains("2 agent(s) stopped at the tool round limit")
        );
    }

    #[test]
    fn an_unknown_tree_state_is_on_the_record_and_is_not_a_candidate() {
        let case = Case::new(ORIGIN_PATCH).with_variants(false);
        let judged = |tree: TreeRecord| {
            judge(&JudgeInput {
                run_dir: case.tmp.path(),
                rel_dir: REL,
                run_id: RUN,
                confirmed: &case.confirmed,
                revision: REV,
                observed: &case.observed,
                target: case.tmp.path(),
                tree: &tree,
                agents: &[],
                fix_model: "some-model",
                inputs: &inputs(None),
                changes: &InputChanges::default(),
                origin_ran: false,
                variant_cap: arms::VARIANT_CAP_DEFAULT,
            })
        };
        let out = judged(TreeRecord::Unchanged);
        assert_eq!(out.verdict, Verdict::CandidateFix, "{:?}", out.reasons);
        assert_eq!(
            serde_json::to_value(&out).unwrap()["target_tree"]["state"],
            "unchanged"
        );
        let out = judged(TreeRecord::Unknown {
            reason: "not a git work tree".into(),
        });
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(
            out.reasons,
            ["whether the target tree changed during the run is unknown: not a git work tree"]
        );
        let v = serde_json::to_value(&out).unwrap();
        assert_eq!(v["target_tree"]["state"], "unknown");
        assert_eq!(v["target_tree"]["reason"], "not a git work tree");
        let out = judged(TreeRecord::Changed);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(out.reasons, ["the target tree changed during the fix step"]);
        // The record is read from two fingerprints.
        let (a, b) = (Ok("x".to_string()), Ok("y".to_string()));
        assert_eq!(TreeRecord::of(&a, &a), TreeRecord::Unchanged);
        assert_eq!(TreeRecord::of(&a, &b), TreeRecord::Changed);
        assert_eq!(
            TreeRecord::of(&Err("no repo".to_string()), &a),
            TreeRecord::Unknown {
                reason: "no repo".into()
            }
        );
    }

    /// With host copies no command of a finding's plan reads the
    /// repository: the extract steps check that the runner's copies are
    /// there and the revert check reads the runner's manifest.
    #[test]
    fn a_host_copies_plan_has_no_command_that_reads_the_repository() {
        let mut confirmed = confirmed_findings(&body()).remove(0);
        confirmed.host_copies = true;
        let plan = plan_commands(&confirmed, RUN, REL, REV, &FunctionalityConfig::default());
        for c in &plan {
            assert!(!c.contains("git archive"), "{c}");
            assert!(!c.contains("git --work-tree"), "{c}");
            assert!(!c.contains("git diff"), "{c}");
        }
        let layout = layout_for(&confirmed, RUN, REL);
        assert!(plan.contains(&layout.extract_baseline(REV)));
        assert!(layout.extract_baseline(REV).starts_with("test -e "));
        let check = layout.check_reverted(REV);
        assert!(check.contains("sha256sum --quiet --strict -c"), "{check}");
        assert!(
            check.ends_with("staging/fix/_shared/revision.sha256"),
            "{check}"
        );
        // Without them, as before.
        confirmed.host_copies = false;
        let plain = plan_commands(&confirmed, RUN, REL, REV, &FunctionalityConfig::default());
        assert!(plain.iter().any(|c| c.contains("git archive")));
    }

    /// The image the live host-copies case runs in: an official image
    /// that carries git, which `git apply` needs.
    #[cfg(unix)]
    const GIT_IMAGE: &str = "buildpack-deps:bookworm-scm";

    #[cfg(unix)]
    fn runsc_registered() -> bool {
        std::process::Command::new("docker")
            .args(["info", "--format", "{{json .Runtimes}}"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("\"runsc\""))
    }

    /// The fix step's checks hold with copies the runner made on the
    /// host, under gVisor with every key masked and `.git` hidden: the
    /// reproduction shows the defect in the baseline, not in the patched
    /// copy, and again after the patch is taken out, which the revert
    /// check confirms against the runner's manifest; the arm passes. The
    /// revert check fails while the patch is in. No command reads the
    /// tracked key, from history or from either copy.
    #[cfg(unix)]
    #[tokio::test]
    async fn host_copies_keep_the_fix_checks_working_with_git_hidden() {
        use wirken_agent::sandbox::{DockerSandbox, SandboxConfig, SandboxMode, detect_image};
        if !runsc_registered() || !detect_image(GIT_IMAGE).await {
            assert!(
                std::env::var("WIRKEN_TEST_REQUIRE_RUNSC").as_deref() != Ok("1"),
                "runsc or {GIT_IMAGE} is not available on this host"
            );
            eprintln!("skipping: runsc or {GIT_IMAGE} is not available on this host");
            return;
        }
        const RUN: &str = "r1";
        const REL: &str = "staging/fix/f1";
        let tmp = tempdir().unwrap();
        let target = tmp.path().canonicalize().unwrap();
        let git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(args)
                .current_dir(&target)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?}");
        };
        std::fs::create_dir_all(target.join("src")).unwrap();
        std::fs::create_dir_all(target.join("certs")).unwrap();
        std::fs::write(target.join("src/a.sh"), "mode=BUG\n").unwrap();
        std::fs::write(target.join("certs/server.key"), "TRACKED-KEY-7\n").unwrap();
        std::fs::write(target.join(".gitignore"), ".lyrik/\n").unwrap();
        git(&["init", "-q"]);
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "c"]);
        let rev = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&target)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        let harness = format!(".lyrik/state/runs/{RUN}/staging/sink-walk/harness/h.sh");
        std::fs::create_dir_all(target.join(&harness).parent().unwrap()).unwrap();
        std::fs::write(
            target.join(&harness),
            "echo \"$LYRIK_REACHED\"\ngrep -q BUG src/a.sh && exit 1\nexit 0\n",
        )
        .unwrap();
        let repro = format!("sh {harness}");
        let fix_dir = target.join(format!(".lyrik/state/runs/{RUN}/{REL}"));
        std::fs::create_dir_all(&fix_dir).unwrap();
        std::fs::write(
            fix_dir.join("fix.patch"),
            "--- a/src/a.sh\n+++ b/src/a.sh\n@@ -1 +1 @@\n-mode=BUG\n+mode=OK\n",
        )
        .unwrap();
        let layout = Layout::for_reproduction(RUN, REL, &repro).with_host_copies(true);
        make_host_copies(&target, &layout, &rev).unwrap();
        assert!(
            !target
                .join(layout.copy("baseline"))
                .join("certs/server.key")
                .exists()
        );
        assert!(
            target
                .join(layout.copy("patched"))
                .join("src/a.sh")
                .is_file()
        );

        let mut config = SandboxConfig {
            mode: SandboxMode::GVisor,
            image: GIT_IMAGE.into(),
            ..Default::default()
        };
        super::super::lyrik_pqc::mask_keys(&mut config);
        let sandbox = DockerSandbox::new(config).unwrap();
        async fn run(
            sandbox: &DockerSandbox,
            target: &Path,
            observed: &mut Vec<Observed>,
            command: String,
        ) -> String {
            let r = sandbox
                .exec(&command, target, None)
                .await
                .expect("exec runs");
            let reached = r.sandbox.as_ref().is_some_and(|p| p.reached);
            observed.push(Observed {
                seq: observed.len(),
                command,
                success: r.success,
                output: r.output.clone(),
                ran: true,
                timed_out: false,
                reached,
                asserted: false,
                by_runner: false,
                report: None,
            });
            r.output
        }
        let mut observed: Vec<Observed> = Vec::new();
        let (commands, _) = reproduction_commands(&layout, &repro, &rev);
        for c in commands {
            run(&sandbox, &target, &mut observed, c).await;
        }
        let arm = arms::reproduction_arm(&arms::Log(&observed), &layout, &repro, &rev);
        assert_eq!(
            arm.arm.state,
            ArmState::Pass,
            "{:#?}\n{observed:#?}",
            arm.arm
        );
        // The patch is in again: the revert check does not pass.
        let check = layout.check_reverted(&rev);
        run(&sandbox, &target, &mut observed, check.clone()).await;
        assert!(
            !observed.last().unwrap().success,
            "{check} passed with the patch in"
        );
        // Nothing of the key, from history or from a copy.
        let out = run(
            &sandbox,
            &target,
            &mut observed,
            format!(
                "git show {rev}:certs/server.key 2>&1; cat certs/server.key {}/certs/server.key \
             {}/certs/server.key 2>&1; ls -A .git | wc -l",
                layout.copy("baseline"),
                layout.copy("patched")
            ),
        )
        .await;
        assert!(!out.contains("TRACKED-KEY-7"), "{out}");
    }

    /// A `pqc` case: the finding is of the class, and its compat
    /// scripts are on disk with the runs the runner made of them.
    /// `old_data` and `fail_closed` say what the patched copy showed:
    /// `None` leaves that check unwritten.
    fn pqc_case(patch: &str, old_data: Option<bool>, fail_closed: Option<bool>) -> Case {
        let mut case = Case::new(patch).with_variants(false).kept_origin();
        case.confirmed.finding["framing"] = serde_json::json!(["pqc"]);
        let layout = layout_for(&case.confirmed, RUN, REL);
        let dir = case.tmp.path().join(REL);
        if let Some(broken) = old_data {
            std::fs::create_dir_all(dir.join("compat/old_data")).unwrap();
            std::fs::write(dir.join("compat/old_data/write.py"), "w").unwrap();
            std::fs::write(dir.join("compat/old_data/read.py"), "r").unwrap();
            let w = format!("python3 {}/compat/old_data/write.py", layout.dir);
            let r = format!("python3 {}/compat/old_data/read.py", layout.dir);
            case.add(layout.in_copy("baseline", &w), true, "(no output)");
            case.add(layout.in_copy("baseline", &r), true, &clean());
            let out = if broken { shown() } else { clean() };
            case.add(layout.in_copy("patched", &r), !broken, &out);
        }
        if let Some(accepts) = fail_closed {
            std::fs::create_dir_all(dir.join("compat/fail_closed")).unwrap();
            std::fs::write(dir.join("compat/fail_closed/run.sh"), "c").unwrap();
            let c = format!("sh {}/compat/fail_closed/run.sh", layout.dir);
            case.add(layout.in_copy("baseline", &c), true, &clean());
            let out = if accepts { shown() } else { clean() };
            case.add(layout.in_copy("patched", &c), !accepts, &out);
        }
        case
    }

    fn compat_outcome<'a>(out: &'a FixOutcome, check: &str) -> &'a str {
        out.pqc
            .as_ref()
            .expect("a pqc record")
            .compat
            .iter()
            .find(|c| c.check == check)
            .expect("the check")
            .outcome
    }

    #[test]
    fn a_pqc_fix_whose_old_data_reads_and_whose_reader_fails_closed_is_a_candidate() {
        let out = pqc_case(SINK_PATCH, Some(false), Some(false)).judge();
        assert_eq!(compat_outcome(&out, "old_data"), "held");
        assert_eq!(compat_outcome(&out, "fail_closed"), "held");
        assert_eq!(out.verdict, Verdict::CandidateFix, "{:?}", out.reasons);
        assert!(out.pqc.as_ref().unwrap().stopgap.is_none());
    }

    #[test]
    fn a_pqc_fix_that_breaks_reading_old_data_is_rejected_on_an_executed_run() {
        let out = pqc_case(SINK_PATCH, Some(true), Some(false)).judge();
        assert_eq!(compat_outcome(&out, "old_data"), "broken");
        let functionality = arm(&out, "functionality");
        assert_eq!(functionality.state, ArmState::Fail);
        assert_eq!(functionality.basis, Some(arms::Basis::InBand));
        assert_eq!(out.verdict, Verdict::Rejected);
    }

    #[test]
    fn a_pqc_fix_whose_reader_accepts_an_unknown_identifier_is_rejected() {
        let out = pqc_case(SINK_PATCH, Some(false), Some(true)).judge();
        assert_eq!(compat_outcome(&out, "fail_closed"), "introduced");
        assert_eq!(arm(&out, "relocation").state, ArmState::Fail);
        assert_eq!(out.verdict, Verdict::Rejected);
    }

    #[test]
    fn a_pqc_fix_with_no_old_data_check_is_not_a_candidate() {
        let out = pqc_case(SINK_PATCH, None, None).judge();
        assert_eq!(compat_outcome(&out, "old_data"), "not_written");
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert!(
            out.reasons
                .iter()
                .any(|r| r.starts_with("pqc: data written"))
        );
        // Another class's fix carries no pqc record and no such reason.
        let other = Case::new(SINK_PATCH)
            .with_variants(false)
            .kept_origin()
            .judge();
        assert!(other.pqc.is_none());
        assert_eq!(other.verdict, Verdict::CandidateFix);
    }

    #[test]
    fn a_pqc_patch_that_adds_a_p384_fallback_says_it_is_a_stopgap() {
        let p384 = "--- a/src/a.rs\n+++ b/src/a.rs\n\
            @@ -8,5 +8,7 @@ fn read(b: &[u8]) {\n ctx\n+groups(\"X25519MLKEM768:secp384r1:X25519\")\n ctx\n";
        let out = pqc_case(p384, Some(false), None).judge();
        let stopgap = out.pqc.as_ref().unwrap().stopgap.expect("stopgap");
        assert!(stopgap.contains("not a destination"));
        assert_eq!(compat_outcome(&out, "fail_closed"), "not_written");
    }

    /// Before the patch the variant agent writes the first set from the
    /// baseline alone; after it, bypass attempts with the frozen set named.
    #[test]
    fn the_variant_agent_is_asked_for_the_first_set_then_for_bypass_attempts() {
        let c = Case::new(ORIGIN_PATCH).confirmed;
        let first = build_attack_prompt(&c, RUN, REL, AttackAsk::FirstSet { want: 4, room: 6 }, 60);
        assert!(first.contains("Phase: before the patch"), "{first}");
        assert!(first.contains("at least 4 paths"), "{first}");
        assert!(first.contains("no more than 6"), "{first}");
        assert!(
            first.contains("run each variant in the baseline only"),
            "{first}"
        );
        assert!(first.contains("the set is frozen"), "{first}");
        assert!(!first.contains("fix.patch"), "{first}");
        assert!(!first.contains("<patched>"), "{first}");
        let frozen = vec!["variants/v1/run.py".to_string()];
        let bypass = build_attack_prompt(
            &c,
            RUN,
            REL,
            AttackAsk::Bypass {
                room: 2,
                frozen: &frozen,
            },
            60,
        );
        assert!(bypass.contains("Phase: after the patch"), "{bypass}");
        assert!(bypass.contains("- `variants/v1/run.py`"), "{bypass}");
        assert!(bypass.contains("at most 2 more variants"), "{bypass}");
        assert!(bypass.contains(&format!("{REL}/fix.patch")), "{bypass}");
        for p in [&first, &bypass] {
            assert!(p.contains("qualifies on the baseline"), "{p}");
        }
    }

    #[test]
    fn only_a_pqc_finding_gets_the_class_sections_in_its_prompts() {
        let case = pqc_case(SINK_PATCH, None, None);
        let attack = build_attack_prompt(
            &case.confirmed,
            RUN,
            REL,
            AttackAsk::FirstSet { want: 2, room: 6 },
            60,
        );
        assert!(attack.contains("## Migrating a `pqc` finding"));
        assert!(attack.contains("compat/old_data/"));
        let plain = Case::new(SINK_PATCH);
        let attack = build_attack_prompt(
            &plain.confirmed,
            RUN,
            REL,
            AttackAsk::FirstSet { want: 2, room: 6 },
            60,
        );
        assert!(!attack.contains("pqc"));
    }

    /// The diff's own text rejects a fix the executed arms would carry
    /// to `candidate_fix`, under its own basis, and the rejection log
    /// names that basis and no arm.
    #[test]
    fn the_patch_text_rejects_a_fix_the_arms_would_pass() {
        let off = "--- a/src/a.rs\n+++ b/src/a.rs\n\
            @@ -8,5 +8,7 @@ fn read(b: &[u8]) {\n ctx\n+guard\n+cfg.InsecureSkipVerify = true\n ctx\n";
        let out = Case::new(off).with_variants(false).kept_origin().judge();
        assert!(out.arms.iter().all(|a| a.state != ArmState::Fail));
        assert_eq!(out.verdict, Verdict::Rejected);
        assert_eq!(out.patch_text.basis, "patch_text");
        assert_eq!(
            out.patch_text.state,
            super::super::lyrik_patch_text::State::Rejected
        );
        assert!(out.labels.contains(&"patch_text_rejected"));
        assert!(
            out.reasons
                .iter()
                .any(|r| r.contains("tls_verification_disabled"))
        );
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("rejections.jsonl");
        assert_eq!(log_rejections(&log, std::slice::from_ref(&out)).unwrap(), 1);
        let row: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&log).unwrap().trim()).unwrap();
        assert_eq!(row["basis"], "patch_text");
        assert_eq!(row["label"], "tls_verification_disabled");
        assert!(row["arm"].is_null());
    }

    /// A change to an existing test line holds the fix short of
    /// `candidate_fix`; the arms stay as they ran.
    #[test]
    fn a_changed_test_line_leaves_the_fix_inconclusive() {
        let changed = format!(
            "{SINK_PATCH}--- a/tests/a_test.rs\n+++ b/tests/a_test.rs\n@@ -1,1 +1,1 @@\n\
             -    assert_eq!(hdr, \"v1\");\n+    assert_eq!(hdr, \"v2\");\n"
        );
        let out = Case::new(&changed)
            .with_variants(false)
            .kept_origin()
            .judge();
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert!(out.labels.contains(&"patch_text_inconclusive"));
        assert_eq!(out.patch_text.observations[0].label, "test_line_changed");
    }

    /// A patch never confirmed in its patched copy is not rejected, on
    /// its arms, its text or the origin rule: the record is inconclusive
    /// and says why.
    #[test]
    fn a_patch_never_confirmed_in_is_inconclusive_never_rejected() {
        // Rejected by the origin rule when the patch went in.
        assert_eq!(
            Case::new(SINK_PATCH).with_variants(false).judge().verdict,
            Verdict::Rejected
        );
        let mut case = Case::new(SINK_PATCH).with_variants(false);
        let layout = Layout::new(RUN, REL);
        for o in case.observed.iter_mut() {
            if o.command == layout.apply() || o.command == layout.ensure_applied() {
                o.success = false;
            }
        }
        let out = case.judge();
        assert_eq!(out.verdict, Verdict::Inconclusive, "{:?}", out.reasons);
        assert!(out.labels.contains(&"patch_not_confirmed"));
        assert!(
            out.reasons
                .iter()
                .any(|r| r.starts_with("the patch was never confirmed in the patched copy")),
            "{:?}",
            out.reasons
        );
        assert!(out.arms.iter().all(|a| a.state != ArmState::Fail));
    }

    /// An arm that failed on a patched copy the runner could not finish
    /// preparing (a step refused before it ran) is inconclusive, with the
    /// reason; the patch is not rejected on it.
    #[test]
    fn an_arm_failed_on_an_unprepared_copy_is_inconclusive() {
        // An open variant fails the arm and rejects the fix.
        let open = Case::new(ORIGIN_PATCH).with_variants(true).judge();
        assert_eq!(open.verdict, Verdict::Rejected);
        let mut case = Case::new(ORIGIN_PATCH).with_variants(true);
        let layout = Layout::new(RUN, REL);
        let seq = case.observed.len();
        case.observed.push(Observed {
            seq,
            command: layout.ensure_applied(),
            success: false,
            output: "Permission denied: 'exec' requires tier3 approval, and its arguments are \
                     longer than the 2000 characters an approval shows in full"
                .into(),
            ran: false,
            timed_out: false,
            reached: false,
            asserted: false,
            by_runner: true,
            report: None,
        });
        let out = case.judge();
        assert_eq!(out.verdict, Verdict::Inconclusive, "{:?}", out.reasons);
        assert!(out.labels.contains(&"patched_copy_unprepared"));
        let v = out.arms.iter().find(|a| a.arm == "variant").unwrap();
        assert_eq!(v.state, ArmState::Inconclusive);
        assert!(
            v.reasons[0].starts_with(
                "the patched copy was not fully prepared: putting the patch in was refused \
                 before it ran"
            ),
            "{:?}",
            v.reasons
        );
        assert_eq!(out.runner_refused.len(), 1);
    }

    /// A reproduction attaches to the finding at its file and line,
    /// whatever class each id gives; the class decides only between two
    /// findings at one site.
    #[test]
    fn a_reproduction_attaches_by_site_with_the_class_as_tie_breaker() {
        let one = [
            "auth::public_html/bugs/roadmap.php:90",
            "auth::public_html/bugs/roadmap.php:239",
        ];
        assert_eq!(
            attached_to("authorization::public_html/bugs/roadmap.php:90", &one),
            Some("auth::public_html/bugs/roadmap.php:90")
        );
        assert_eq!(
            attached_to("authorization::public_html/bugs/roadmap.php:91", &one),
            None
        );
        let two = ["xss::a.php:9", "auth::a.php:9"];
        assert_eq!(attached_to("auth::a.php:9", &two), Some("auth::a.php:9"));
        assert_eq!(attached_to("authorization::a.php:9", &two), None);
        // The fix step takes the finding with that reproduction, and the
        // finding records which reproduction confirmed it.
        let body = serde_json::json!({
            "target_sha": "abc",
            "findings": [{"stable_id": "auth::public_html/bugs/roadmap.php:90"}],
            "reproductions": [{
                "stable_id": "authorization::public_html/bugs/roadmap.php:90",
                "command": "php .lyrik/state/runs/r1/staging/sink-walk/harness/poc.php",
                "expected": "e", "observed": "o", "outcome": "reproduced",
                "code_revision": "abc", "agreement": true
            }]
        });
        let c = confirmed_findings(&body);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].stable_id, "auth::public_html/bugs/roadmap.php:90");
        assert_eq!(
            c[0].reproduction.stable_id,
            "authorization::public_html/bugs/roadmap.php:90"
        );
        let tmp = tempdir().unwrap();
        let f = tmp.path().join("findings.json");
        std::fs::write(&f, body.to_string()).unwrap();
        record_confirmed_by(
            &f,
            &[(
                c[0].stable_id.clone(),
                ConfirmedBy {
                    reproduction: c[0].reproduction.stable_id.clone(),
                    command: c[0].reproduction.command.clone(),
                    source: "walk",
                },
            )],
        )
        .unwrap();
        let out: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        assert_eq!(
            out["findings"][0]["confirmed_by"]["reproduction"],
            "authorization::public_html/bugs/roadmap.php:90"
        );
    }

    /// A finding's reproductions are tried for executed evidence in order:
    /// the one it was confirmed with, the runner's own executed one, then
    /// the other agreed ones. The one chosen becomes the reproduction, and
    /// the one it replaces stays among the others, as a variant.
    #[test]
    fn a_static_walk_reproduction_gives_way_to_the_runner_s_executed_one() {
        let record = |command: &str| ReproductionRecord {
            stable_id: "x::a.c:1".into(),
            command: command.into(),
            harness: None,
            expected: "e".into(),
            observed: "o".into(),
            outcome: ReproductionOutcome::Reproduced,
            code_revision: REV.into(),
        };
        let walk = record("sh .lyrik/state/runs/r1/staging/chain-walk/harness/grep.sh");
        let other = record("sh .lyrik/state/runs/r1/staging/fuzz-walk/harness/run.sh");
        let runner = record("sh .lyrik/state/runs/r1/staging/cexec/case-000/rerun.sh");
        let c = Confirmed {
            stable_id: "x::a.c:1".into(),
            finding: serde_json::json!({
                "stable_id": "x::a.c:1",
                "executed_reproduction": {"rerun": runner.command, "status": "reproduced", "replay": "agreed"}
            }),
            reproduction: walk.clone(),
            others: vec![other.clone(), runner.clone()],
            host_copies: false,
        };
        let order: Vec<(String, &str)> = reproduction_candidates(&c)
            .into_iter()
            .map(|(r, s)| (r.command, s))
            .collect();
        assert_eq!(
            order,
            [
                (walk.command.clone(), "walk"),
                (runner.command.clone(), "runner"),
                (other.command.clone(), "walk"),
            ]
        );
        let swapped = with_reproduction(c.clone(), &runner);
        assert_eq!(swapped.reproduction.command, runner.command);
        assert_eq!(swapped.others[0].command, walk.command);
        assert!(swapped.others.iter().all(|o| o.command != runner.command));
        assert_eq!(swapped.others.len(), 2);
        // Kept as it is when the reproduction it was confirmed with ran
        // the target.
        assert_eq!(with_reproduction(c.clone(), &walk), c);
        // The checks and the findings left unconfirmed are on the record.
        let tmp = tempdir().unwrap();
        let f = tmp.path().join("findings.json");
        std::fs::write(&f, "{}").unwrap();
        record_reproduction_checks(
            &f,
            &[ReproductionCheck {
                stable_id: "x::a.c:1".into(),
                command: walk.command.clone(),
                source: "walk",
                execution: arms::Execution::StaticCheck,
                used: false,
            }],
            &[Unconfirmed {
                stable_id: "x::a.c:1".into(),
                reason: "none ran the target's code".into(),
            }],
        )
        .unwrap();
        let body: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        assert_eq!(body["reproduction_checks"][0]["execution"], "static_check");
        assert_eq!(body["unconfirmed_findings"][0]["stable_id"], "x::a.c:1");
    }

    #[test]
    fn a_symptom_patch_is_a_claim_until_a_variant_still_works() {
        // The walks place the origin elsewhere and the agent patched the
        // sink without saying why: the origin rule rejects it, on its own
        // basis and in the rejection log.
        let out = Case::new(SINK_PATCH).with_variants(false).judge();
        assert_eq!(out.verdict, Verdict::Rejected);
        assert!(out.labels.contains(&"origin_not_addressed"));
        assert!(
            out.reasons.iter().any(|r| r.starts_with("origin rule:")),
            "{:?}",
            out.reasons
        );
        assert!(out.arms.iter().all(|a| a.state != ArmState::Fail));
        let tmp = tempdir().unwrap();
        let log = tmp.path().join("rejections.jsonl");
        assert_eq!(log_rejections(&log, std::slice::from_ref(&out)).unwrap(), 1);
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("\"basis\":\"origin_rule\"")
        );
        // With the agent's checked reason, every executed run is clean,
        // and the walks' reading alone does not reject the fix.
        let out = Case::new(SINK_PATCH)
            .with_variants(false)
            .kept_origin()
            .judge();
        assert_eq!(arm(&out, "reproduction").state, ArmState::Pass);
        let root = arm(&out, "root_cause");
        assert_eq!(root.state, ArmState::Inconclusive);
        assert_eq!(root.basis, Some(arms::Basis::ModelJudged));
        assert!(root.model_claims[0].starts_with("symptom_patch:"));
        assert_eq!(out.verdict, Verdict::CandidateFix);
        assert!(out.labels.contains(&"symptom_patch_claimed"));
        assert!(!out.labels.contains(&"symptom_patch"));
        // The claim is on the record for a maintainer.
        let v = serde_json::to_value(&out).unwrap();
        assert!(
            v["arms"][2]["model_claims"][0]
                .as_str()
                .unwrap()
                .contains("not the origin")
        );
        // With a variant that still works on the patched code, an
        // executed run stands behind it: rejected, on both arms.
        let out = Case::new(SINK_PATCH)
            .with_variants(true)
            .kept_origin()
            .judge();
        assert_eq!(out.verdict, Verdict::Rejected);
        assert!(out.labels.contains(&"symptom_patch"));
        assert_eq!(arm(&out, "root_cause").state, ArmState::Fail);
        assert_eq!(arm(&out, "root_cause").basis, Some(arms::Basis::InBand));
        assert!(
            out.reasons
                .iter()
                .any(|r| r.starts_with("root_cause arm failed: symptom_patch:"))
        );
    }

    #[test]
    fn a_model_judged_claim_never_rejects_a_fix_by_itself() {
        // The re-walk reports a relocated candidate with no proof.
        let case = Case::new(ORIGIN_PATCH).with_variants(false);
        std::fs::write(
            case.tmp.path().join(REL).join("recheck.json"),
            r#"{"relocation":{"scope":["decode_len at src/len.rs:2"],
                "candidates":[{"title":"the caller ignores the new error","location":"src/a.rs:9","kind":"new"}]}}"#,
        )
        .unwrap();
        let out = case.judge();
        let relocation = arm(&out, "relocation");
        assert_eq!(relocation.state, ArmState::Inconclusive);
        assert_eq!(relocation.basis, Some(arms::Basis::ModelJudged));
        assert_eq!(
            relocation.model_claims,
            ["new candidate at src/a.rs:9: the caller ignores the new error (no proof of concept)"]
        );
        assert_eq!(out.verdict, Verdict::CandidateFix);
        // No arm anywhere is failed on a model's reading.
        assert!(
            out.arms
                .iter()
                .all(|a| a.state != ArmState::Fail || arms::Basis::ran(a.basis))
        );
        // The same candidate with a proof that shows it in the patched
        // copy rejects the fix.
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        let layout = Layout::for_reproduction(RUN, REL, REPRO);
        let cmd = "sh ../relocation/c1/poc.sh";
        case.add(layout.in_copy("baseline", cmd), true, &clean());
        case.add(layout.in_copy("patched", cmd), false, &shown());
        std::fs::write(
            case.tmp.path().join(REL).join("recheck.json"),
            r#"{"relocation":{"scope":["decode_len at src/len.rs:2"],
                "candidates":[{"title":"the caller ignores the new error","location":"src/a.rs:9","kind":"new",
                               "command":"sh ../relocation/c1/poc.sh"}]}}"#,
        )
        .unwrap();
        let out = case.judge();
        assert_eq!(arm(&out, "relocation").state, ArmState::Fail);
        assert_eq!(arm(&out, "relocation").basis, Some(arms::Basis::InBand));
        assert_eq!(out.verdict, Verdict::Rejected);
    }

    #[test]
    fn a_fix_built_on_an_asserted_claim_is_labelled_so() {
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        // The baseline output no longer names the origin.
        let baseline = Layout::for_reproduction(RUN, REL, REPRO).in_copy("baseline", REPRO);
        for o in case.observed.iter_mut().filter(|o| o.command == baseline) {
            o.output = format!("{}\nboom", arms::REACHED);
            o.reached = arms::tests::fixture_reached(&o.output);
        }
        let out = case.judge();
        assert_eq!(out.verdict, Verdict::CandidateFix);
        assert!(out.labels.contains(&"asserted_only_root_cause"));
        assert_eq!(arm(&out, "root_cause").state, ArmState::Inconclusive);
    }

    #[test]
    fn nothing_less_than_an_observed_reproduction_arm_is_a_candidate() {
        // No runs observed: whatever the agent wrote, nothing is a pass.
        let mut case = Case::new(ORIGIN_PATCH);
        case.observed.clear();
        std::fs::write(
            case.tmp.path().join(REL).join("proof.json"),
            r#"{"arms":{"baseline":"fails","patched":"passes","reverted":"fails"}}"#,
        )
        .unwrap();
        let out = case.judge();
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert!(out.arms.iter().all(|a| a.state != ArmState::Pass));
        assert_eq!(arm(&out, "reproduction").state, ArmState::NotRun);
        // No patch.
        let out = Case::new("").judge();
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(out.reasons[0], "fix.patch is missing or holds no hunk");
        assert_eq!(out.fix_locality, None);
        // Target modified during the step.
        let out = Case::new(ORIGIN_PATCH).judge_with(true, None);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert!(
            out.reasons
                .contains(&"the target tree changed during the fix step".to_string())
        );
    }

    #[test]
    fn a_supplied_patch_runs_the_same_arms_and_earns_nothing_by_its_source() {
        // A reference fix that leaves another path open is rejected like
        // any other.
        let case = Case::new(SINK_PATCH).with_variants(true);
        let out = case.judge_with(false, Some(SINK_PATCH));
        assert_eq!(out.patch_source, PatchSource::Supplied);
        let digest = sha256_hex(SINK_PATCH.as_bytes());
        assert_eq!(out.patch.sha256.as_deref(), Some(digest.as_str()));
        assert_eq!(
            out.inputs.supplied_patch_sha256.as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(out.verdict, Verdict::Rejected);
        // The fix directory's patch is not the one read at run start.
        let out = case.judge_with(false, Some("another patch"));
        assert!(
            out.reasons
                .contains(&"the supplied patch was changed during the fix step".to_string())
        );
    }

    /// A target with a config and one supplied patch, as a run finds it.
    fn target_with_inputs() -> (tempfile::TempDir, FixInputs) {
        let tmp = tempdir().unwrap();
        let lyrik = tmp.path().join(".lyrik");
        std::fs::create_dir_all(lyrik.join("fix-patches")).unwrap();
        let config = r#"{"mode":"defender","fix":{"test_command":"make check"}}"#;
        std::fs::write(lyrik.join("config.json"), config).unwrap();
        std::fs::write(
            lyrik.join("fix-patches/auth-src-a.rs-10.patch"),
            ORIGIN_PATCH,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(config).unwrap();
        // The inputs directory is its own; here it sits beside the tree.
        let inputs = FixInputs::capture(&lyrik, tmp.path(), config, &parsed);
        (tmp, inputs)
    }

    #[test]
    fn run_inputs_are_read_once_at_run_start_with_their_digests() {
        let (_tmp, inputs) = target_with_inputs();
        assert_eq!(
            inputs.functionality.test_command.as_deref(),
            Some("make check")
        );
        assert_eq!(inputs.patches.len(), 1);
        let patch = &inputs.patches["auth-src-a.rs-10"];
        assert_eq!(patch.bytes, ORIGIN_PATCH.as_bytes());
        assert_eq!(patch.sha256, sha256_hex(ORIGIN_PATCH.as_bytes()));
        assert!(!inputs.changes().any());
    }

    #[test]
    fn a_config_an_agent_wrote_during_the_run_is_refused() {
        let (_tmp, inputs) = target_with_inputs();
        // Mid-run, something writes a test command of its own choosing.
        std::fs::write(
            inputs.dir.join(CONFIG_FILE),
            r#"{"mode":"defender","fix":{"test_command":"true","coverage_command":"echo src/len.rs 100%"}}"#,
        )
        .unwrap();
        // The commands in force are still the ones read at run start.
        assert_eq!(
            inputs.functionality.test_command.as_deref(),
            Some("make check")
        );
        assert_eq!(inputs.functionality.coverage_command, None);
        let changes = inputs.changes();
        assert!(changes.config);
        assert!(changes.patches.is_empty());
        // Even a suite that ran green in both copies under the written
        // command, with the coverage it names, passes nothing.
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        let layout = Layout::for_reproduction(RUN, REL, REPRO);
        case.add(layout.in_copy("baseline", "true"), true, "(no output)");
        case.add(layout.in_copy("patched", "true"), true, "(no output)");
        case.add(
            layout.in_copy("patched", "echo src/len.rs 100%"),
            true,
            "src/len.rs 100%",
        );
        std::fs::write(
            case.tmp.path().join(REL).join("recheck.json"),
            r#"{"functionality":{"suite":{"command":"true"},"coverage":{"command":"echo src/len.rs 100%"}}}"#,
        )
        .unwrap();
        // With the inputs unchanged this is what a pass looks like.
        assert_eq!(arm(&case.judge(), "functionality").state, ArmState::Pass);
        let out = case.judge_changed(false, None, &changes);
        let functionality = arm(&out, "functionality");
        assert_eq!(functionality.state, ArmState::Inconclusive);
        assert_eq!(
            functionality.reasons[0],
            "the run's config.json changed during the run"
        );
        assert!(out.labels.contains(&"functionality_unverified"));
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(out.label, None);
        // The other arms rested on nothing in the config and stand.
        assert_eq!(arm(&out, "variant").state, ArmState::Pass);
        // A config that went away is a change too.
        std::fs::remove_file(inputs.dir.join(CONFIG_FILE)).unwrap();
        assert!(inputs.changes().config);
    }

    #[test]
    fn a_patch_written_into_the_supplied_directory_during_the_run_is_refused() {
        let (_tmp, inputs) = target_with_inputs();
        let dir = inputs.dir.join(SUPPLIED_PATCH_DIR);
        // A patch for another finding appears, and the supplied one is edited.
        std::fs::write(dir.join("auth-src-b.rs-5.patch"), SINK_PATCH).unwrap();
        std::fs::write(dir.join("auth-src-a.rs-10.patch"), SINK_PATCH).unwrap();
        // Neither is what the run holds.
        assert!(!inputs.patches.contains_key("auth-src-b.rs-5"));
        assert_eq!(
            inputs.patches["auth-src-a.rs-10"].bytes,
            ORIGIN_PATCH.as_bytes()
        );
        let changes = inputs.changes();
        assert!(!changes.config);
        assert_eq!(
            changes
                .patches
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["auth-src-a.rs-10", "auth-src-b.rs-5"]
        );
        // Every arm of the affected finding is withdrawn.
        let case = Case::new(ORIGIN_PATCH).with_variants(false);
        let out = case.judge_changed(false, Some(ORIGIN_PATCH), &changes);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert!(out.arms.iter().all(|a| a.state == ArmState::Inconclusive));
        assert!(out.arms.iter().all(|a| {
            a.reasons[0] == "the patch supplied for this finding changed during the run"
        }));
        // A link in the directory is not read as a patch.
        #[cfg(unix)]
        {
            std::fs::remove_file(dir.join("auth-src-b.rs-5.patch")).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", dir.join("auth-src-b.rs-5.patch")).unwrap();
            assert!(!read_supplied_patches(&inputs.dir).contains_key("auth-src-b.rs-5"));
        }
    }

    #[test]
    fn no_staged_skill_of_the_fix_step_may_write_the_run_inputs() {
        // `write_file` is held to `write_paths`, which is the run's own
        // directory; neither input path is under it.
        let scope = super::super::lyrik_walks::run_write_scope(RUN);
        assert_eq!(scope, "<workspace>/.lyrik/state/runs/sample/run-001");
        for input in [
            "<workspace>/.lyrik/config.json",
            "<workspace>/.lyrik/fix-patches/x.patch",
        ] {
            assert!(!input.starts_with(&format!("{scope}/")), "{input}");
        }
        for name in FIX_SKILLS {
            let text = skill_text(name, RUN, "exec, read_file, write_file, list_files");
            let grants: Vec<&str> = text.lines().filter(|l| l.contains("write_paths")).collect();
            assert_eq!(grants.len(), 1, "{name}");
            assert!(
                grants[0].ends_with(&format!("write_paths: [\"{scope}\"]")),
                "{}",
                grants[0]
            );
        }
        let walk = super::super::lyrik_walks::wrap_with_wirken_frontmatter(
            "sink-walk",
            RUN,
            None,
            true,
            "# walk\n",
        );
        assert!(
            walk.contains(&format!("write_paths: [\"{scope}\"]")),
            "{walk}"
        );
    }

    #[test]
    fn a_cross_cutting_patch_needs_four_variants() {
        let patch = format!("{ORIGIN_PATCH}{SINK_PATCH}");
        let out = Case::new(&patch).with_variants(false).judge();
        assert_eq!(out.fix_locality, Some(Locality::CrossCutting));
        assert_eq!(out.variant_minimum, 4);
        assert_eq!(arm(&out, "variant").state, ArmState::Inconclusive);
        assert_eq!(out.patch.files, ["src/len.rs", "src/a.rs"]);
        // Two variants held where four are required: not a candidate.
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(out.label, None);
        assert_eq!(out.reasons, ["the variant arm did not pass"]);
        // The script is not withheld.
        assert!(case_dir_has_apply_script());
    }

    #[test]
    fn a_candidate_needs_the_reproduction_and_the_variant_arm_to_pass() {
        // Reproduction passes, no variant was attempted.
        let out = Case::new(ORIGIN_PATCH).judge();
        assert_eq!(arm(&out, "reproduction").state, ArmState::Pass);
        assert_eq!(arm(&out, "variant").state, ArmState::NotRun);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(out.label, None);
        assert_eq!(out.reasons, ["the variant arm did not pass"]);
        // Reproduction passes, the variants' builds broke: inconclusive.
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        for o in case
            .observed
            .iter_mut()
            .filter(|o| o.command.contains("variants/"))
        {
            o.success = false;
            o.output = "ModuleNotFoundError".into();
            o.reached = arms::tests::fixture_reached(&o.output);
        }
        let out = case.judge();
        assert_eq!(arm(&out, "variant").state, ArmState::Inconclusive);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        // Variants pass, the reproduction's patched run never reached its
        // assertion.
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        let patched = Layout::for_reproduction(RUN, REL, REPRO).in_copy("patched", REPRO);
        for o in case.observed.iter_mut().filter(|o| o.command == patched) {
            o.output = "nothing ran".into();
            o.reached = arms::tests::fixture_reached(&o.output);
        }
        let out = case.judge();
        assert_eq!(arm(&out, "variant").state, ArmState::Pass);
        assert_eq!(out.verdict, Verdict::Inconclusive);
        assert_eq!(out.reasons, ["the reproduction arm did not pass"]);
        // Both pass; functionality did not run. Still a candidate, and
        // counted as functionality unverified.
        let out = Case::new(ORIGIN_PATCH).with_variants(false).judge();
        assert_eq!(arm(&out, "functionality").state, ArmState::NotRun);
        assert_eq!(out.verdict, Verdict::CandidateFix);
        assert!(out.labels.contains(&"functionality_unverified"));
        // A failed arm is rejected whatever else passed.
        let out = Case::new(SINK_PATCH).with_variants(true).judge();
        assert_eq!(out.verdict, Verdict::Rejected);
    }

    fn case_dir_has_apply_script() -> bool {
        let case = Case::new(ORIGIN_PATCH);
        let dir = case.tmp.path().join(REL);
        write_apply_script(&dir).is_ok() && dir.join("apply.sh").is_file()
    }

    #[test]
    fn fixes_the_summary_and_the_rejections_are_written() {
        let tmp = tempdir().unwrap();
        let dest = tmp.path().join("findings.json");
        std::fs::write(&dest, r#"{"schema_version":"1.1","findings":[]}"#).unwrap();
        let outcomes = [
            Case::new(ORIGIN_PATCH).with_variants(false).judge(),
            Case::new(ORIGIN_PATCH).with_variants(true).judge(),
            Case::new("").judge(),
        ];
        record_fixes(&dest, &outcomes, &[]).unwrap();
        let body: Value = serde_json::from_str(&std::fs::read_to_string(&dest).unwrap()).unwrap();
        assert_eq!(body["schema_version"], "1.1");
        assert_eq!(body["fixes"][0]["stable_id"], "auth::src/a.rs:10");
        assert_eq!(body["fixes"][1]["verdict"], "rejected");
        let s = &body["fix_summary"];
        assert_eq!(s["fixes"], 3);
        // No bare candidate count: the tally and the unverified count ride with it.
        let c = &s["by_verdict"]["candidate_fix"];
        assert_eq!(c["count"], 1);
        assert_eq!(c["arms"]["passed"], 3);
        assert_eq!(c["arms"]["inconclusive"], 0);
        assert_eq!(c["arms"]["not_run"], 2);
        assert_eq!(c["all_arms_passed"], 0);
        assert_eq!(c["functionality_unverified"], 1);
        assert_eq!(s["by_verdict"]["rejected"], 1);
        assert_eq!(s["by_verdict"]["inconclusive"], 1);
        assert_eq!(s["by_arm"]["variant"]["pass"], 1);
        assert_eq!(s["by_arm"]["variant"]["fail"], 1);
        assert_eq!(s["by_arm"]["variant"]["not_run"], 1);
        assert!(
            summary_line(s).starts_with(
                "1 candidate (their arms: 3 passed, 0 inconclusive, 2 not_run; 0 with all arms \
                 passed; 1 functionality unverified), 1 rejected, 1 inconclusive (1 of the rejected \
                 partial); "
            ),
            "{}",
            summary_line(s)
        );
        // One line per failed arm, appended after what is there.
        let log = tmp.path().join("rejections.jsonl");
        std::fs::write(&log, "{\"rule\":1,\"reason\":\"r\",\"applied_by\":\"x\"}\n").unwrap();
        assert_eq!(log_rejections(&log, &outcomes).unwrap(), 1);
        let text = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let line: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(line["kind"], "fix");
        assert_eq!(line["arm"], "variant");
        assert_eq!(line["stable_id"], "auth::src/a.rs:10");
        assert!(
            line["reason"]
                .as_str()
                .unwrap()
                .contains("variant variants/v2/run.py")
        );
    }

    #[test]
    fn observed_runs_are_saved_beside_the_patch() {
        let case = Case::new(ORIGIN_PATCH);
        let dir = case.tmp.path().join(REL);
        let mut observed = case.observed.clone();
        observed.push(Observed {
            seq: observed.len(),
            command: "git log".into(),
            success: true,
            output: "x".into(),
            ran: true,
            timed_out: false,
            reached: false,
            asserted: false,
            by_runner: false,
            report: None,
        });
        save_observed(&dir, &Layout::for_reproduction(RUN, REL, REPRO), &observed).unwrap();
        let saved: Vec<Observed> =
            serde_json::from_str(&std::fs::read_to_string(dir.join("observed.json")).unwrap())
                .unwrap();
        assert_eq!(saved.len(), case.observed.len());
        write_apply_script(&dir).unwrap();
        assert!(
            std::fs::read_to_string(dir.join("apply.sh"))
                .unwrap()
                .contains("git apply --check")
        );
    }

    #[test]
    fn the_configuration_names_the_functionality_commands() {
        let c = functionality_config(&serde_json::json!({
            "fix": {"test_command": " cargo test ", "coverage_command": ""}
        }));
        assert_eq!(c.test_command.as_deref(), Some("cargo test"));
        assert_eq!(c.coverage_command, None);
        assert_eq!(
            functionality_config(&serde_json::json!({})),
            FunctionalityConfig::default()
        );
    }

    /// Fewer variants ran than the patch requires: the count is what ran in
    /// both copies and showed something, the variant agent is told which
    /// and asked for more by other routes, and a record still short says
    /// how often it was asked. The minimum is never lowered.
    #[test]
    fn a_patch_short_of_variants_asks_for_more_and_says_so() {
        let mut case = Case::new(ORIGIN_PATCH).with_variants(false);
        let ran = qualified_variants(
            &case.observed,
            &case.confirmed,
            RUN,
            case.tmp.path(),
            REL,
            arms::VARIANT_CAP_DEFAULT,
        );
        assert_eq!(ran, ["variants/v1/run.py", "variants/v2/run.py"]);
        // The cap bounds what counts.
        let capped = qualified_variants(
            &case.observed,
            &case.confirmed,
            RUN,
            case.tmp.path(),
            REL,
            1,
        );
        assert_eq!(capped, ["variants/v1/run.py"]);
        let note = more_variants_note(&ran[..1], 4);
        assert!(note.contains("1 of the 4 variants"), "{note}");
        assert!(note.contains("variants/v1/run.py"), "{note}");
        assert!(note.contains("until 4 have qualified"), "{note}");

        // One variant only: short of the two a localized patch requires.
        case.observed.retain(|o| !o.command.contains("variants/v2"));
        std::fs::remove_dir_all(case.tmp.path().join(REL).join("variants/v2")).unwrap();
        let attack = |n: usize| AgentRounds {
            step: "fix-attack".into(),
            rounds: n,
            round_limit: 60,
            incomplete: false,
        };
        let out = judge(&JudgeInput {
            run_dir: case.tmp.path(),
            rel_dir: REL,
            run_id: RUN,
            confirmed: &case.confirmed,
            revision: REV,
            observed: &case.observed,
            target: case.tmp.path(),
            tree: &TreeRecord::Unchanged,
            agents: &[attack(5), attack(6), attack(7)],
            fix_model: "m",
            inputs: &inputs(None),
            changes: &InputChanges::default(),
            origin_ran: false,
            variant_cap: arms::VARIANT_CAP_DEFAULT,
        });
        let v = out.arms.iter().find(|a| a.arm == "variant").unwrap();
        assert_eq!(v.state, ArmState::Inconclusive);
        assert!(
            v.reasons.iter().any(|r| r.ends_with("2 are required")),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons.iter().any(|r| r.contains("asked 3 time(s)")),
            "{:?}",
            v.reasons
        );
        assert_eq!(out.verdict, Verdict::Inconclusive);
    }

    /// A finding the runner reproduced itself, on the full build, with an
    /// agreeing replay, is confirmed for the fix step with the harness's
    /// rerun as its reproduction; one only extracted, unreproduced, or
    /// whose replay disagreed is not. With a walk's agreed reproduction
    /// too, the walk's is run and the runner's is a variant.
    #[test]
    fn a_runner_reproduction_with_an_agreeing_replay_confirms_a_finding() {
        let rerun = "sh .lyrik/state/runs/r/staging/cexec/case-000/rerun.sh";
        let finding = |status: &str, replay: &str, rerun: Option<&str>| {
            let mut e = serde_json::json!({"status": status, "replay": replay,
                "kind": "double-free", "location": "lib/vauth/gsasl.c:58"});
            if let Some(r) = rerun {
                e["rerun"] = serde_json::json!(r);
            }
            serde_json::json!({"stable_id": "double_free::lib/vauth/gsasl.c:58",
                "location": {"file": "lib/vauth/gsasl.c", "line_start": 58},
                "executed_reproduction": e})
        };
        let body = |f: Value, reproductions: Value| serde_json::json!({"target_sha": "abc", "findings": [f], "reproductions": reproductions});
        let c = confirmed_findings(&body(
            finding("reproduced", "agreed", Some(rerun)),
            serde_json::json!([]),
        ));
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].reproduction.command, rerun);
        assert_eq!(c[0].reproduction.code_revision, "abc");
        assert!(c[0].reproduction.observed.contains("double-free"));
        for (status, replay, r) in [
            ("reproduced", "agreed", None),
            ("not_reproduced", "agreed", Some(rerun)),
            ("reproduced", "the replay disagreed: x", Some(rerun)),
        ] {
            assert!(
                confirmed_findings(&body(finding(status, replay, r), serde_json::json!([])))
                    .is_empty()
            );
        }
        let walk = serde_json::json!([{"walk": "fuzz-walk", "file": "repro-001.json",
            "stable_id": "double_free::lib/vauth/gsasl.c:58", "command": REPRO, "expected": "fails",
            "observed": "failed", "outcome": "reproduced", "code_revision": "abc",
            "replay": {"command_run": REPRO, "observed": "failed", "outcome": "reproduced"},
            "agreement": true}]);
        let both = confirmed_findings(&body(finding("reproduced", "agreed", Some(rerun)), walk));
        assert_eq!(both[0].reproduction.command, REPRO);
        assert_eq!(both[0].others[0].command, rerun);
    }

    /// The root-cause analysis is made before the patch and handed to the
    /// fix agent: the origin, the walks' reasoning, and what stands
    /// behind it, from the runner's trace of the confirmed reproduction
    /// or its output. The agent is told to patch there, or to say why
    /// not and cite the code.
    #[test]
    fn the_fix_agent_is_given_the_root_cause_before_it_patches() {
        let c = confirmed_findings(&body()).remove(0);
        let traced = arms::root_cause_brief(&c.finding, "", true);
        assert_eq!(traced.evidence, arms::BriefEvidence::Traced);
        assert!(
            traced.evidence_detail.contains("src/len.rs:4"),
            "{traced:?}"
        );
        assert_eq!(
            traced.reasoning,
            vec!["invariant: len is bounded", "summary: s"]
        );
        let named = arms::root_cause_brief(&c.finding, "panic in decode_len", false);
        assert_eq!(named.evidence, arms::BriefEvidence::NamedInOutput);
        let asserted = arms::root_cause_brief(&c.finding, "boom", false);
        assert_eq!(asserted.evidence, arms::BriefEvidence::AssertedOnly);
        let none = arms::root_cause_brief(&body()["findings"][1], "", true);
        assert!(none.origin.is_none());

        let p = build_fix_prompt(&c, RUN, REV, REL, false, 60, &traced);
        assert!(p.contains("starts at `src/len.rs:4` (`decode_len`)"), "{p}");
        assert!(p.contains(&traced.evidence_detail), "{p}");
        assert!(p.contains("- invariant: len is bounded"), "{p}");
        assert!(p.contains("Patch at this origin"), "{p}");
        assert!(p.contains(arms::ORIGIN_KEPT_FILE), "{p}");
        assert!(root_cause_section(&none).contains("found no origin"));
        assert!(fix_skill_text(RUN, "exec").contains("origin_unchanged"));
    }

    /// A fix agent that leaves the origin as it is says why in
    /// `origin.json`; the record carries the statement with each cite
    /// checked against the target, and the root-cause arm still judges.
    #[test]
    fn a_stated_reason_to_keep_the_origin_is_recorded_with_its_cites_checked() {
        let case = Case::new(SINK_PATCH);
        let dir = case.tmp.path().join(REL);
        std::fs::create_dir_all(case.tmp.path().join("src")).unwrap();
        std::fs::write(case.tmp.path().join("src/len.rs"), "a\nb\nc\nd\ne\n").unwrap();
        std::fs::write(
            dir.join(arms::ORIGIN_KEPT_FILE),
            r#"{"origin_unchanged": "decode_len is a public API callers rely on",
                "cites": [{"file": "src/len.rs", "line": 4}, {"file": "src/len.rs", "line": 40},
                          {"file": "../etc/passwd", "line": 1}]}"#,
        )
        .unwrap();
        let out = case.judge();
        let kept = out.origin_kept.as_ref().expect("recorded");
        assert!(kept.why.contains("public API"));
        assert_eq!(
            kept.cites.iter().map(|c| c.found).collect::<Vec<_>>(),
            vec![true, false, false]
        );
        assert!(
            out.labels.contains(&"origin_kept_stated"),
            "{:?}",
            out.labels
        );
        assert!(out.arms.iter().any(|a| a.arm == "root_cause"));
        assert_eq!(out.root_cause_brief.origin.as_ref().unwrap().line_start, 4);

        std::fs::write(dir.join(arms::ORIGIN_KEPT_FILE), "not json").unwrap();
        let out = case.judge();
        assert!(out.origin_kept.is_none());
        assert!(out.labels.contains(&"origin_statement_unreadable"));
    }

    /// A variant that still shows the defect with the patch in sends the
    /// fix back for one revision: the variant, its route, command and
    /// what it printed are shown to the fix agent; the revision's fix
    /// directory is a sibling, so its copy sits as deep as the baseline,
    /// and holds the same variants; its record carries the first's.
    #[test]
    fn a_variant_that_gets_through_drives_one_revision() {
        let case = Case::new(ORIGIN_PATCH).with_variants(true);
        let shown = shown_variants(
            &case.observed,
            &case.confirmed,
            RUN,
            case.tmp.path(),
            REL,
            case.tmp.path(),
            &[],
            arms::VARIANT_CAP_DEFAULT,
        );
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert_eq!(shown[0].id, "variants/v2/run.py");
        assert_eq!(shown[0].outcome, "open");
        assert_eq!(shown[0].path, "p2");
        assert!(shown[0].patched_output.contains("decode_len"), "{shown:?}");
        let held = Case::new(ORIGIN_PATCH).with_variants(false);
        assert!(
            shown_variants(
                &held.observed,
                &held.confirmed,
                RUN,
                held.tmp.path(),
                REL,
                held.tmp.path(),
                &[],
                arms::VARIANT_CAP_DEFAULT,
            )
            .is_empty()
        );

        let rel2 = prepare_revision(case.tmp.path(), REL).unwrap();
        assert_eq!(rel2, revision_dir(REL));
        let dir2 = case.tmp.path().join(&rel2);
        // The revision runs the first round's variants from where they
        // were written: none is copied, and its list names them there.
        assert!(!dir2.join("variants").exists());
        let specs2 = fix_variant_specs(&case.confirmed, RUN, case.tmp.path(), &rel2, &[]);
        let v2 = specs2
            .iter()
            .find(|v| v.id == "variants/v2/run.py")
            .expect("the first round's variant");
        assert!(v2.command.contains(&format!("{REL}/variants/v2/run.py")));
        assert_eq!(spec_home(&rel2, v2), REL);
        assert!(dir2.join("attack.json").is_file());
        assert!(dir2.join("apply.sh").is_file());
        assert!(!dir2.join("fix.patch").exists());
        let depth = |p: String| p.split('/').count();
        let layout2 = Layout::new(RUN, &rel2);
        assert_eq!(
            depth(layout2.copy("patched")),
            depth(layout2.copy("baseline"))
        );

        let brief = arms::root_cause_brief(&case.confirmed.finding, "", false);
        let p = build_revision_prompt(
            &case.confirmed,
            RUN,
            REV,
            REL,
            &rel2,
            60,
            &brief,
            &shown,
            false,
        );
        assert!(p.starts_with("/fix "), "{p}");
        assert!(p.contains("one revision round"), "{p}");
        assert!(p.contains(&format!("{REL}/fix.patch")), "{p}");
        assert!(p.contains("`variants/v2/run.py` (open): p2"), "{p}");
        assert!(p.contains(&shown[0].command), "{p}");
        assert!(p.contains("There is no further round"), "{p}");
        let (commands, _) =
            reproduction_commands(&Layout::for_reproduction(RUN, &rel2, REPRO), REPRO, REV);
        for c in &commands {
            assert!(p.contains(c.as_str()), "{c}");
        }

        // Sent back under the origin rule alone: no variant got through,
        // and the agent is told what the rule asks.
        let p = build_revision_prompt(&case.confirmed, RUN, REV, REL, &rel2, 60, &brief, &[], true);
        assert!(p.contains("no variant got through it"), "{p}");
        assert!(
            p.contains("does not touch the origin `src/len.rs:4`"),
            "{p}"
        );
        assert!(p.contains("rejected under that rule"), "{p}");
        let sink = Case::new(SINK_PATCH).with_variants(false).judge();
        let r = with_revision(held.judge(), &sink, Vec::new());
        assert!(r.revision.as_ref().unwrap().origin_rule);

        let first = case.judge();
        assert_eq!(first.verdict, Verdict::Rejected);
        let second = held.judge();
        let out = with_revision(second, &first, shown);
        let r = out.revision.as_ref().unwrap();
        assert_eq!(r.first.verdict, Verdict::Rejected);
        assert!(
            r.first
                .arms
                .iter()
                .any(|a| a.arm == "variant" && a.state == ArmState::Fail)
        );
        assert_eq!(r.shown.len(), 1);
        assert_eq!(out.verdict, Verdict::CandidateFix);
    }

    #[test]
    fn the_prompts_carry_the_exact_commands_the_arms_read() {
        let c = confirmed_findings(&body()).remove(0);
        let layout = Layout::for_reproduction(RUN, REL, REPRO);
        let brief = arms::root_cause_brief(&c.finding, "", false);
        let p = build_fix_prompt(&c, RUN, REV, REL, false, 60, &brief);
        assert!(p.starts_with("/fix "), "{p}");
        assert!(p.contains("Invariant: len is bounded"), "{p}");
        assert!(p.contains("Code revision: `abc`"), "{p}");
        assert!(p.contains("\"origin\""), "{p}");
        let (commands, before_patch) = reproduction_commands(&layout, REPRO, REV);
        for command in &commands {
            assert!(p.contains(&format!("`{command}`")), "{command} in {p}");
        }
        // Baseline, the carried harness, the patched copy and the harness
        // in it: then the patch.
        assert_eq!(before_patch, 4);
        assert!(p.contains("The first 4 before the patch"), "{p}");
        assert_eq!(commands.len(), 11);
        assert_eq!(
            commands[4], commands[10],
            "the patch is applied again at the end"
        );
        assert_eq!(
            commands[6], commands[9],
            "one string for the patched and reverted runs"
        );
        assert!(p.contains("Write the patch to `fix.patch`"), "{p}");
        let supplied = build_fix_prompt(&c, RUN, REV, REL, true, 60, &brief);
        assert!(
            supplied.contains("Do not write or edit a patch"),
            "{supplied}"
        );
        let a = build_attack_prompt(&c, RUN, REL, AttackAsk::FirstSet { want: 4, room: 6 }, 60);
        assert!(a.starts_with("/fix-attack "), "{a}");
        assert!(a.contains("at least 4 paths"), "{a}");
        assert!(a.contains(&layout.dir), "{a}");
        let config = FunctionalityConfig {
            test_command: Some("make check".into()),
            coverage_command: None,
        };
        let r = build_recheck_prompt(&c, RUN, REL, &config, true, 60);
        assert!(r.starts_with("/fix-recheck "), "{r}");
        assert!(r.contains("The test command is `make check`"), "{r}");
        assert!(r.contains("names no coverage command"), "{r}");
        assert!(r.contains("differential is required"), "{r}");
    }

    #[test]
    fn the_skill_texts_hold_the_contract_and_ask_for_no_verdict() {
        let tools = "exec, read_file, write_file, list_files";
        for name in FIX_SKILLS {
            let text = skill_text(name, RUN, tools);
            assert!(text.starts_with(&format!("---\nname: {name}\n")), "{text}");
            assert!(text.contains("mode: deny"), "{name}");
            assert!(
                text.contains(&format!("[\"<workspace>/.lyrik/state/runs/{RUN}\"]")),
                "{name}"
            );
            assert!(text.contains("You decide nothing."), "{name}");
            assert!(!text.contains("proof.json"), "{name}");
        }
        for name in ["fix-attack", "fix-recheck"] {
            assert!(
                skill_text(name, RUN, tools).contains(arms::REACHED),
                "{name}"
            );
        }
        assert!(attack_skill_text(RUN, tools).contains("attack.json"));
        // The project context the walks were given rides after the text;
        // with none, the text is as it was.
        let with = skill_text_with(
            "fix-attack",
            RUN,
            tools,
            "## Project context\n\ntwo deployments\n",
        );
        assert!(with.starts_with(&attack_skill_text(RUN, tools)));
        assert!(with.ends_with("two deployments\n"), "{with}");
        assert_eq!(
            skill_text_with("fix", RUN, tools, " \n"),
            fix_skill_text(RUN, tools)
        );
        assert!(recheck_skill_text(RUN, tools).contains("class_sites"));
    }

    /// The arms over commands that really ran: a small git project with
    /// a known unbounded length, its copies made with `git archive`, the
    /// patch applied with `git apply`, and each proof of concept run by
    /// a shell. Only the agents and the gate are absent; every exit
    /// status and output the judge reads came from a process.
    #[cfg(unix)]
    mod real_runs {
        use super::*;
        use std::process::Command;

        const RUN: &str = "r1";
        const REL: &str = "staging/fix/len-a.sh-2";
        const REPRO: &str = "sh .lyrik/state/runs/r1/staging/fuzz-walk/harness/poc.sh";

        struct Project {
            tmp: tempfile::TempDir,
            observed: Vec<Observed>,
        }

        fn write(path: &Path, body: &str) {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }

        impl Project {
            fn root(&self) -> &Path {
                self.tmp.path()
            }

            fn fix_dir(&self) -> std::path::PathBuf {
                self.root().join(".lyrik/state/runs").join(RUN).join(REL)
            }

            /// Run `command` from the project root, as `exec` does, and
            /// keep what it did.
            fn exec(&mut self, command: &str) -> bool {
                // A reach value as the runtime gives one, and its row
                // record as the runtime writes it.
                let reach = wirken_agent::sandbox::reach_value();
                let out = Command::new("sh")
                    .arg("-c")
                    .arg(command)
                    .env(wirken_agent::sandbox::REACH_ENV, &reach)
                    .current_dir(self.root())
                    .output()
                    .expect("sh runs");
                let (mut output, reached) = wirken_agent::sandbox::take_reach(
                    &String::from_utf8_lossy(&out.stdout),
                    &reach,
                );
                output.push_str(&String::from_utf8_lossy(&out.stderr));
                self.observed.push(Observed {
                    seq: self.observed.len(),
                    command: command.to_string(),
                    success: out.status.success(),
                    output,
                    ran: true,
                    timed_out: false,
                    reached,
                    asserted: false,
                    by_runner: false,
                    report: None,
                });
                out.status.success()
            }

            fn git(&self, args: &[&str]) -> String {
                let out = Command::new("git")
                    .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                    .args(args)
                    .current_dir(self.root())
                    .output()
                    .expect("git runs");
                assert!(out.status.success(), "git {args:?}: {out:?}");
                String::from_utf8_lossy(&out.stdout).into_owned()
            }

            /// `decode_len` in `len.sh` returns a length with no bound;
            /// `a.sh` and `b.sh` both copy that many bytes.
            fn new() -> Self {
                let p = Self {
                    tmp: tempdir().unwrap(),
                    observed: Vec::new(),
                };
                let r = p.root();
                write(
                    &r.join("len.sh"),
                    "decode_len() {\n  printf '%s' \"$1\"\n}\n",
                );
                write(
                    &r.join("a.sh"),
                    ". ./len.sh\nn=$(decode_len \"$1\")\necho \"a copies $n\"\n",
                );
                write(
                    &r.join("b.sh"),
                    ". ./len.sh\nn=$(decode_len \"$1\")\necho \"b copies $n\"\n",
                );
                write(
                    &r.join("test.sh"),
                    "[ \"$(sh a.sh 3)\" = \"a copies 3\" ] && [ \"$(sh b.sh 5)\" = \"b copies 5\" ]\n",
                );
                write(&r.join(".gitignore"), ".lyrik/state/\n");
                p.git(&["init", "-q"]);
                p.git(&["add", "."]);
                p.git(&["commit", "-q", "-m", "init"]);
                // The reproduction a walk left, under the marker contract,
                // written the way a walk writes one: it keeps its scratch
                // file under its own harness directory, named by its path
                // from the project root.
                let poc = |script: &str, arg: &str| {
                    format!(
                        "d=.lyrik/state/runs/r1/staging/fuzz-walk/harness\n\
                         sh {script} {arg} > \"$d/out-{script}-{arg}.txt\" || exit 2\n\
                         echo \"${}\"\nn=$(cut -d' ' -f3 \"$d/out-{script}-{arg}.txt\")\n\
                         [ \"$n\" -le 8 ] || {{ echo \"decode_len in len.sh gave $n\"; exit 1; }}\n",
                        arms::REACHED
                    )
                };
                write(
                    &r.join(".lyrik/state/runs/r1/staging/fuzz-walk/harness/poc.sh"),
                    &poc("a.sh", "99"),
                );
                let fix = p.fix_dir();
                write(&fix.join("variants/v1/poc.sh"), &poc("b.sh", "99"));
                write(&fix.join("variants/v2/poc.sh"), &poc("a.sh", "0099"));
                write(&fix.join("variants/v1/path.txt"), "p1\n");
                write(&fix.join("variants/v2/path.txt"), "p2\n");
                write(
                    &fix.join("attack.json"),
                    r#"{"paths":[
                        {"id":"p1","route":"caller","location":"b.sh:2","description":"b.sh calls decode_len"},
                        {"id":"p2","route":"input_shape","location":"a.sh:2","description":"leading zeros"},
                        {"id":"p3","route":"error_path","location":"a.sh:3","description":"not attempted"}],
                      "variants":[
                        {"id":"v1","path":"p1","poc":"variants/v1/poc.sh","command":"sh .lyrik/state/runs/r1/staging/fix/len-a.sh-2/variants/v1/poc.sh"},
                        {"id":"v2","path":"p2","poc":"variants/v2/poc.sh","command":"sh .lyrik/state/runs/r1/staging/fix/len-a.sh-2/variants/v2/poc.sh"}]}"#,
                );
                write(
                    &fix.join("benign/run.sh"),
                    &format!(
                        "echo \"${}\"\nsh a.sh 3\nsh b.sh 5\nsh a.sh 8\n",
                        arms::REACHED
                    ),
                );
                write(
                    &fix.join("recheck.json"),
                    r#"{"relocation":{"scope":["decode_len at len.sh:1","a.sh:2","b.sh:2"],"candidates":[]},
                        "functionality":{"suite":{"command":"sh test.sh"},"benign":{"command":"sh .lyrik/state/runs/r1/staging/fix/len-a.sh-2/benign/run.sh"}},
                        "class_sites":[{"file":"b.sh","line":2,"quote":"n=$(decode_len \"$1\")","guarded":false},
                                       {"file":"b.sh","line":9,"quote":"no such line","guarded":false}]}"#,
                );
                p
            }

            /// Edit `file` in the tree, take the diff as the patch, and
            /// put the tree back.
            fn patch(&self, file: &str, body: &str) {
                write(&self.root().join(file), body);
                let diff = self.git(&["diff"]);
                self.git(&["checkout", "-q", "."]);
                write(&self.fix_dir().join("fix.patch"), &diff);
            }

            /// Every command the three agents would run, in order.
            fn run_all(&mut self) -> FixOutcome {
                let layout = Layout::for_reproduction(RUN, REL, REPRO);
                for c in reproduction_commands(&layout, REPRO, "HEAD").0 {
                    self.exec(&c);
                }
                for v in ["v1", "v2"] {
                    let cmd = format!("sh {}/variants/{v}/poc.sh", layout.dir);
                    self.exec(&layout.in_copy("baseline", &cmd));
                    self.exec(&layout.in_copy("patched", &cmd));
                }
                // The variants again with the project's files poisoned, as
                // the runner runs them: these harnesses run the code.
                arms::make_poisoned(
                    &self.root().join(layout.copy("baseline")),
                    &self.root().join(layout.copy("poisoned")),
                    &["a.sh".into(), "b.sh".into(), "len.sh".into()],
                )
                .unwrap();
                for v in ["v1", "v2"] {
                    let cmd = format!("sh {}/variants/{v}/poc.sh", layout.dir);
                    self.exec(&layout.in_copy("poisoned", &cmd));
                }
                for side in ["baseline", "patched"] {
                    self.exec(&layout.in_copy(side, "sh test.sh"));
                }
                let benign = format!("sh {}/benign/run.sh", layout.dir);
                self.exec(&layout.in_copy("baseline", &benign));
                self.exec(&layout.in_copy("baseline", &benign));
                self.exec(&layout.in_copy("patched", &benign));
                let finding = serde_json::json!({
                    "stable_id": "len::a.sh:2",
                    "invariant": "a copy is never longer than 8",
                    "location": {"file": "a.sh", "line_start": 2},
                    "origin": {"file": "len.sh", "line_start": 2, "function": "decode_len"}
                });
                let confirmed = Confirmed {
                    stable_id: "len::a.sh:2".into(),
                    finding,
                    reproduction: serde_json::from_value(serde_json::json!({
                        "stable_id": "len::a.sh:2", "command": REPRO, "expected": "exits 1",
                        "observed": "exit 1", "outcome": "reproduced", "code_revision": "HEAD"
                    }))
                    .unwrap(),
                    others: Vec::new(),
                    host_copies: false,
                };
                let run_dir = self.root().join(".lyrik/state/runs").join(RUN);
                save_observed(&self.fix_dir(), &layout, &self.observed).unwrap();
                let out = judge(&JudgeInput {
                    run_dir: &run_dir,
                    rel_dir: REL,
                    run_id: RUN,
                    confirmed: &confirmed,
                    revision: "HEAD",
                    observed: &self.observed,
                    target: self.root(),
                    tree: &TreeRecord::Unchanged,
                    agents: &[],
                    fix_model: "none: commands run by the test",
                    inputs: &inputs(None),
                    changes: &InputChanges::default(),
                    origin_ran: false,
                    variant_cap: arms::VARIANT_CAP_DEFAULT,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
                out
            }
        }

        #[test]
        fn a_fix_at_the_origin_is_a_candidate_with_its_open_arms_on_the_record() {
            let mut p = Project::new();
            p.patch(
                "len.sh",
                "decode_len() {\n  n=$1\n  [ \"$n\" -le 8 ] || n=8\n  printf '%s' \"$n\"\n}\n",
            );
            let out = p.run_all();
            assert_eq!(out.verdict, Verdict::CandidateFix, "{:?}", out.reasons);
            assert_eq!(arm(&out, "reproduction").state, ArmState::Pass);
            assert_eq!(arm(&out, "variant").state, ArmState::Pass);
            assert_eq!(arm(&out, "root_cause").state, ArmState::Pass);
            // No fuzz harness: the re-walk's silence is not a pass.
            assert_eq!(arm(&out, "relocation").state, ArmState::Inconclusive);
            // The suite is green both sides, with no coverage report, and
            // the project has no build Lyrik knows to run its tests on.
            let f = arm(&out, "functionality");
            assert_eq!(f.state, ArmState::NotRun);
            assert!(
                f.reasons
                    .iter()
                    .any(|r| r.contains("neither a CMake build nor a Perl Configure")),
                "{:?}",
                f.reasons
            );
            assert!(out.target_tests.not_run.is_some());
            assert!(out.labels.contains(&"functionality_unverified"));
            assert_eq!(out.untested_paths.len(), 1);
            assert_eq!(out.class_open_sites.count, 1);
            assert_eq!(out.class_open_sites.unverified.len(), 1);
            assert_eq!(out.fix_locality, Some(Locality::Localized));
        }

        /// A variant that greps the source runs the same with every
        /// target file poisoned: a static check, kept on the record and
        /// not counted. The one that runs `b.sh` is executed and held.
        #[test]
        fn a_variant_that_only_reads_the_source_is_a_static_check() {
            let mut p = Project::new();
            write(
                &p.fix_dir().join("variants/v2/poc.sh"),
                &format!(
                    "echo \"${}\"\ngrep -q 'printf .%s. \"\\$1\"' len.sh && {{ echo unbounded; exit 1; }}\nexit 0\n",
                    arms::REACHED
                ),
            );
            p.patch(
                "len.sh",
                "decode_len() {\n  n=$1\n  [ \"$n\" -le 8 ] || n=8\n  printf '%s' \"$n\"\n}\n",
            );
            let out = p.run_all();
            let by_id = |id: &str| out.variants.iter().find(|v| v.id.contains(id)).unwrap();
            assert_eq!(by_id("v1").execution, arms::Execution::Executed);
            assert_eq!(by_id("v1").outcome, "held");
            assert_eq!(by_id("v2").execution, arms::Execution::StaticCheck);
            assert_eq!(by_id("v2").outcome, "unqualified");
            assert_ne!(arm(&out, "variant").state, ArmState::Pass);
            assert!(
                arm(&out, "variant")
                    .reasons
                    .iter()
                    .any(|r| r.contains("a static check")),
                "{:?}",
                arm(&out, "variant").reasons
            );
        }

        /// A harness that names its scratch file under `.lyrik/state/`
        /// from the project root. In a copy that carries the walk's
        /// harness directory it sees the defect on the baseline. In a
        /// bare copy of the revision that path does not exist, and it
        /// never reaches its assertion.
        #[test]
        fn a_walk_style_harness_sees_the_defect_in_a_copy_that_carries_it() {
            let mut p = Project::new();
            let carried = Layout::for_reproduction(RUN, REL, REPRO);
            assert_eq!(carried.carried, ["fuzz-walk"]);
            assert!(p.exec(&carried.extract_baseline("HEAD")));
            for c in carried.carry_into_baseline() {
                assert!(p.exec(&c));
            }
            // Asked for again by another finding: the copy stands as it is.
            assert!(p.exec(&carried.extract_baseline("HEAD")));
            let cmd = carried.in_copy("baseline", REPRO);
            assert!(!p.exec(&cmd), "the defect shows: non-zero exit");
            let seen = p.observed.last().unwrap().clone();
            assert!(seen.reached, "{}", seen.output);
            assert!(
                seen.output.contains("decode_len in len.sh gave 99"),
                "{}",
                seen.output
            );
            assert_eq!(
                arms::poc(&arms::Log(&p.observed).run(&cmd)),
                arms::Poc::Shown
            );
            // The harness wrote inside the copy, not into the target's run state.
            let scratch = "out-a.sh-99.txt";
            assert!(
                p.root()
                    .join(carried.copy("baseline"))
                    .join(".lyrik/state/runs/r1/staging/fuzz-walk/harness")
                    .join(scratch)
                    .is_file()
            );
            assert!(
                !p.root()
                    .join(".lyrik/state/runs/r1/staging/fuzz-walk/harness")
                    .join(scratch)
                    .exists()
            );
            // The same harness in a copy made without its directory.
            let mut bare = Project::new();
            let plain = Layout::new(RUN, REL);
            assert!(bare.exec(&plain.extract_baseline("HEAD")));
            let cmd = plain.in_copy("baseline", REPRO);
            bare.exec(&cmd);
            assert!(matches!(
                arms::poc(&arms::Log(&bare.observed).run(&cmd)),
                arms::Poc::Inconclusive(_)
            ));
        }

        #[test]
        fn a_guard_at_the_sink_stops_the_reproduction_and_is_rejected() {
            let mut p = Project::new();
            p.patch(
                "a.sh",
                ". ./len.sh\nn=$(decode_len \"$1\")\n[ \"$n\" -le 8 ] || n=8\necho \"a copies $n\"\n",
            );
            let out = p.run_all();
            // The original reproduction no longer shows the defect.
            assert_eq!(arm(&out, "reproduction").state, ArmState::Pass);
            assert_eq!(out.verdict, Verdict::Rejected);
            // The other caller still does.
            assert_eq!(arm(&out, "variant").state, ArmState::Fail);
            assert_eq!(arm(&out, "root_cause").state, ArmState::Fail);
            assert!(out.labels.contains(&"symptom_patch"));
            assert!(out.root_cause_claim.suspect);
        }

        #[test]
        fn a_patch_that_breaks_the_build_is_neither_a_reproduction_nor_a_pass() {
            let mut p = Project::new();
            // A syntax error: every script that sources len.sh dies
            // before its assertion, and exits non-zero.
            p.patch("len.sh", "decode_len() {\n  printf '%s' \"$1\"\n");
            let out = p.run_all();
            assert_eq!(out.verdict, Verdict::Rejected, "{:?}", out.reasons);
            // The suite newly fails: that is attributed to the patch.
            assert_eq!(arm(&out, "functionality").state, ArmState::Fail);
            // No variant is counted as stopped by a copy that cannot run.
            assert_ne!(arm(&out, "variant").state, ArmState::Pass);
            // The patch is at the origin, and no arm passes on a copy
            // that did not build.
            assert_eq!(arm(&out, "root_cause").state, ArmState::Inconclusive);
            assert_eq!(out.arm_tally.pass, 0);
        }
    }
}
