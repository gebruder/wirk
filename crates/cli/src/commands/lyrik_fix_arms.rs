//! The arms that check a patch: patch in, verdict out.
//!
//! Nothing here asks a model whether a patch is right. Each arm reads
//! the `exec` results the session log recorded for commands this
//! module composed, and the files the fix step's agents left under the
//! fix directory, and returns a state: `pass`, `fail`, `inconclusive`
//! or `not_run`. The patch may be Lyrik's own or one supplied to the
//! run; the arms do not know which, and a patch that matches a
//! reference fix gets nothing for it.
//!
//! A command that shows a defect follows one contract. It prints the
//! value of [`REACHED`] on a line of its own on stdout immediately before its assertion,
//! exits non-zero when the defect shows and zero when it does not.
//! With no such line in the recorded output the harness never reached
//! its assertion (a failed build, a missing dependency, an import
//! error), and the run is `inconclusive`: neither a reproduction nor a
//! pass. A refused command is `not_run`.
//!
//! One command string per check runs unchanged in each copy of the
//! scanned revision; the copy is chosen by the `cd` this module
//! prefixes. A command that names a copy is refused, so a check cannot
//! assert on where it runs instead of on the code.
//!
//! A step that rests on a model's reading (where a walk placed the
//! origin, what a re-walk reported, which paths reach the sink) is
//! marked `model_judged`. It cannot pass an arm and it cannot fail one:
//! the arm is inconclusive and the claim is recorded on it. An arm
//! fails only on an executed run.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wirken_audit::SessionEvent;

/// The variable whose value a defect-showing command prints, on a line
/// of its own on stdout, before its assertion. Each `exec` is given a
/// fresh value, and its result row records whether the command printed
/// it, so nothing the code under test prints or holds can stand for
/// the line.
pub const REACHED: &str = wirken_agent::sandbox::REACH_ENV;

/// The copies of the scanned revision a fix is checked in. The
/// baseline is made once per run and shared by every finding, so its
/// build is paid for once. Each finding has its own patched copy. There
/// is no third copy: the revert is checked in the patched copy, in
/// place, where the toolchain rebuilds only what the patch touched, and
/// the patch is then applied again.
///
/// A side-blind command may contain none of these words.
const SIDE_WORDS: [&str; 4] = ["baseline", "patched", "reverted", "poisoned"];

/// The directory under `staging/fix/` that holds the shared baseline.
pub const SHARED_DIR: &str = "_shared";

/// Variants a localized patch must survive, by different paths.
pub const VARIANT_MIN_LOCALIZED: usize = 2;
/// Variants a cross-cutting patch must survive.
pub const VARIANT_MIN_CROSS_CUTTING: usize = 4;

/// One `exec` call as the session log recorded it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observed {
    /// Position among the run's `exec` results.
    pub seq: usize,
    pub command: String,
    pub success: bool,
    pub output: String,
    /// Whether the command ran: the result row says where it ran. A
    /// call refused before it ran has no such record, and nothing a
    /// command prints can give it one. This alone decides a refusal.
    /// Absent from a file saved before the field, which reads as not
    /// run.
    #[serde(default)]
    pub ran: bool,
    /// Whether the command was stopped at its time limit, as the result
    /// row's run record says. Never read from the output.
    #[serde(default)]
    pub timed_out: bool,
    /// Whether the command printed its reach value, as the result row's
    /// run record says. Never read from the output.
    #[serde(default)]
    pub reached: bool,
    /// Whether the command printed its assertion value, as the result
    /// row's run record says.
    #[serde(default)]
    pub asserted: bool,
    /// Whether the fix step's runner composed it, not an agent.
    #[serde(default)]
    pub by_runner: bool,
    /// The sanitizer reports it printed, as the result row's run record
    /// kept them from the whole output, before `output` was cut to size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
}

/// How the runtime names a call the harness made, not a model: the fix
/// step's runner makes its calls that way.
pub const HARNESS_CALL_PREFIX: &str = "harness-";

/// A command the fix step's runner composed that was refused before it
/// ran, and the reason the refusal gave.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RefusedCommand {
    pub command: String,
    pub reason: String,
}

/// The runner's commands for `layout` (its fix directory or the shared
/// baseline) that were refused before they ran.
pub fn runner_refused(log: &Log, layout: &Layout) -> Vec<RefusedCommand> {
    let baseline = layout.copy("baseline");
    let mut out: Vec<RefusedCommand> = Vec::new();
    for o in log.0 {
        if o.by_runner
            && !o.ran
            && (o.command.contains(&layout.dir) || o.command.contains(&baseline))
            && !out.iter().any(|r| r.command == o.command)
        {
            out.push(RefusedCommand {
                command: o.command.clone(),
                reason: o.output.trim().chars().take(400).collect(),
            });
        }
    }
    out
}

/// The `exec` calls in `events`, in order, each with the result the
/// runtime recorded for it. A call with no result row is left out.
pub fn observed_execs<'a>(events: impl IntoIterator<Item = &'a SessionEvent>) -> Vec<Observed> {
    let mut commands: BTreeMap<String, String> = BTreeMap::new();
    let mut out = Vec::new();
    for event in events {
        match event {
            SessionEvent::AssistantToolCalls { calls, .. } => {
                for call in calls.iter().filter(|c| c.name == "exec") {
                    let Ok(args) = serde_json::from_str::<Value>(&call.arguments) else {
                        continue;
                    };
                    let command = match args.get("command") {
                        Some(Value::String(s)) => s.clone(),
                        Some(Value::Array(items)) => items
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" "),
                        _ => continue,
                    };
                    commands.insert(call.id.clone(), command);
                }
            }
            SessionEvent::ToolResult {
                call_id,
                tool_name,
                output,
                success,
                sandbox,
                ..
            } if tool_name == "exec" => {
                if let Some(command) = commands.get(call_id) {
                    out.push(Observed {
                        seq: out.len(),
                        command: command.clone(),
                        success: *success,
                        output: output.clone(),
                        ran: sandbox.is_some(),
                        timed_out: sandbox.as_ref().is_some_and(|s| s.timed_out),
                        reached: sandbox.as_ref().is_some_and(|s| s.reached),
                        asserted: sandbox.as_ref().is_some_and(|s| s.asserted),
                        by_runner: call_id.starts_with(HARNESS_CALL_PREFIX),
                        report: sandbox.as_ref().and_then(|s| s.sanitizer_report.clone()),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// What the log holds for one command.
#[derive(Debug, Clone, PartialEq)]
pub enum Run {
    /// No call of it is on the log.
    Never,
    /// Every call of it was refused before it ran: by the gate, or by
    /// the sandbox when its runtime could not start a container.
    Refused,
    TimedOut,
    /// It ran more than once and the exit statuses differ. The first
    /// result is not replaced by a later one.
    Disagree,
    Done {
        success: bool,
        output: String,
        seq: usize,
        /// Whether it printed its reach value.
        reached: bool,
        /// Whether it printed its assertion value.
        asserted: bool,
    },
}

/// The observed `exec` results, looked up by exact command.
pub struct Log<'a>(pub &'a [Observed]);

impl Log<'_> {
    /// Every result recorded for `command` that was not a refusal.
    pub fn runs(&self, command: &str) -> Vec<&Observed> {
        self.0
            .iter()
            .filter(|o| o.command.trim() == command.trim() && !refused(o))
            .collect()
    }

    pub fn run(&self, command: &str) -> Run {
        let asked = self.0.iter().any(|o| o.command.trim() == command.trim());
        let runs = self.runs(command);
        let Some(first) = runs.first() else {
            return if asked { Run::Refused } else { Run::Never };
        };
        if runs.iter().any(|o| o.timed_out) {
            return Run::TimedOut;
        }
        if runs.iter().any(|o| o.success != first.success) {
            return Run::Disagree;
        }
        Run::Done {
            success: first.success,
            output: first.output.clone(),
            seq: first.seq,
            reached: first.reached,
            asserted: first.asserted,
        }
    }
}

/// A call refused before it ran: its result row records no run. The
/// row's record decides, never the output: a command can print a
/// refusal's words, and a refusal's words change between releases.
fn refused(o: &Observed) -> bool {
    !o.ran
}

/// What a defect-showing command showed.
#[derive(Debug, Clone, PartialEq)]
pub enum Poc {
    Shown,
    NotShown,
    /// It reached its attack step and the code it attacked ended the run
    /// before the assertion: an exception, an exit, a refusal. Read only
    /// for a command that follows the assertion contract.
    Refused,
    Inconclusive(String),
    NotRun(String),
}

/// Whether any of `runs` printed its assertion value: the command follows
/// the contract in which the reach value marks the attack and the
/// assertion value the verdict, so a run that reached the attack and
/// never asserted was ended by the target.
pub fn asserts(runs: &[&Run]) -> bool {
    runs.iter()
        .any(|r| matches!(r, Run::Done { asserted: true, .. }))
}

/// What a run's output shows of a sanitizer report or a fatal signal:
/// the memory-safety defect showing itself mid-attack, which by its nature
/// never gets to an assertion.
fn crashed(output: &str) -> bool {
    crash_kind(output).is_some()
}

/// The first sanitizer report or fatal signal in `output`.
fn crash_kind(output: &str) -> Option<&'static str> {
    const MARKS: &[&str] = &[
        "ERROR: AddressSanitizer",
        "ERROR: LeakSanitizer",
        "WARNING: MemorySanitizer",
        "WARNING: ThreadSanitizer",
        ": runtime error: ",
        "Segmentation fault",
        "Bus error",
        "Aborted",
        "Illegal instruction",
    ];
    MARKS.iter().copied().find(|m| output.contains(m))
}

/// What a run showed, under the assertion contract when `contract` is
/// set: reached and asserted, its exit status decides; reached and not
/// asserted, with a non-zero exit, either the defect showed itself as a
/// sanitizer report or a fatal signal (shown), or the target refused the
/// attack (an exception, an exit); reached and not asserted with a zero
/// exit says nothing. Without the contract, as [`poc`] reads it.
pub fn poc_under(run: &Run, contract: bool) -> Poc {
    match run {
        Run::Done {
            success,
            reached: true,
            asserted: false,
            output,
            ..
        } if contract => {
            if !*success && crashed(output) {
                Poc::Shown
            } else if *success {
                Poc::Inconclusive(format!(
                    "it reached its attack and exited zero without printing its {ASSERTED} value"
                ))
            } else {
                Poc::Refused
            }
        }
        other => poc(other),
    }
}

/// The variable whose value a harness prints immediately before it exits
/// with its assertion's verdict.
pub const ASSERTED: &str = wirken_agent::sandbox::ASSERT_ENV;

/// A refusal where the defect must show, the baseline or the reverted
/// copy: the attack did not get through there, so nothing is shown.
fn refusal_where_shown(p: Poc, side: &str) -> Poc {
    match p {
        Poc::Refused => Poc::Inconclusive(format!(
            "it reached its attack and the target refused it before the assertion in the {side} \
             copy, so the defect was not shown there"
        )),
        other => other,
    }
}

pub fn poc(run: &Run) -> Poc {
    match run {
        Run::Never => Poc::NotRun("not run".into()),
        Run::Refused => Poc::NotRun("refused before it ran".into()),
        Run::TimedOut => Poc::Inconclusive("timed out".into()),
        Run::Disagree => Poc::Inconclusive("its runs disagree".into()),
        Run::Done {
            success,
            reached,
            output,
            ..
        } => {
            if !reached {
                Poc::Inconclusive(no_reach_why(None, output))
            } else if *success {
                Poc::NotShown
            } else {
                Poc::Shown
            }
        }
    }
}

/// Why a run that did not print its reach value is inconclusive.
fn no_reach_line() -> String {
    format!(
        "it did not print its {REACHED} value on a line of its own: the harness did not \
         reach its assertion"
    )
}

/// Whether `output` has the variable's name on a line of its own, where
/// a harness that follows the contract prints its value.
pub(super) fn prints_reach_name(output: &str) -> bool {
    output.lines().any(|l| {
        let l = l.trim();
        l == REACHED || l.strip_prefix('$') == Some(REACHED) || l == format!("${{{REACHED}}}")
    })
}

/// Why a run of `command` that printed no reach value is inconclusive:
/// the command set the variable itself, or the harness printed its name
/// and not its value, or the harness did not reach its assertion.
pub(super) fn no_reach_why(command: Option<&str>, output: &str) -> String {
    if command.is_some_and(wirken_agent::sandbox::sets_reach) {
        format!(
            "the command sets {REACHED} itself, so what its harness printed is the command's \
             own value and not the runner's"
        )
    } else if prints_reach_name(output) {
        format!("it printed the name {REACHED} on a line of its own, not the runner's value in it")
    } else {
        no_reach_line()
    }
}

fn seq_of(run: &Run) -> Option<usize> {
    match run {
        Run::Done { seq, .. } => Some(*seq),
        _ => None,
    }
}

/// Where a finding's fix directory is and the commands that run in it.
#[derive(Debug, Clone, PartialEq)]
pub struct Layout {
    /// The fix directory, relative to the target root, where `exec`
    /// starts.
    pub dir: String,
    run_id: String,
    /// The walks whose harness directory each copy carries, at the path
    /// it has in the target.
    pub carried: Vec<String>,
    /// The runner made the copies on the host, with no git in the
    /// sandbox: the extract steps check they are there, and the revert
    /// check compares the patched copy with the runner's manifest of the
    /// revision.
    host_copies: bool,
}

impl Layout {
    pub fn new(run_id: &str, rel_dir: &str) -> Self {
        Self {
            dir: format!(".lyrik/state/runs/{run_id}/{rel_dir}"),
            run_id: run_id.to_string(),
            carried: Vec::new(),
            host_copies: false,
        }
    }

    /// The same layout with copies made by the runner on the host.
    pub fn with_host_copies(mut self, on: bool) -> Self {
        self.host_copies = on;
        self
    }

    /// Where the runner keeps the digests of the revision's files, one
    /// `sha256sum` line each, relative to the target root.
    pub fn manifest(&self) -> String {
        format!("{}/fix/{SHARED_DIR}/revision.sha256", self.staging())
    }

    /// The layout for a finding whose reproduction is `command`. A
    /// walk's harness lives under the run's staging directory, which a
    /// copy of the scanned revision does not hold, and a harness names
    /// its own files by their path from the project root. So each copy
    /// is given the harness directory of every walk the command names,
    /// at the same relative path, and the command runs in a copy
    /// exactly as it ran in the target.
    pub fn for_reproduction(run_id: &str, rel_dir: &str, command: &str) -> Self {
        Self::for_commands(run_id, rel_dir, [command])
    }

    /// The layout whose copies carry the harness directory of every
    /// walk any of `commands` names: the reproduction's and each
    /// carried variant's.
    pub fn for_commands<'a>(
        run_id: &str,
        rel_dir: &str,
        commands: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut layout = Self::new(run_id, rel_dir);
        let staging = layout.staging();
        for command in commands {
            for piece in command.split(&format!("{staging}/")).skip(1) {
                if let Some((walk, rest)) = piece.split_once('/')
                    && rest.starts_with("harness")
                    && !walk.is_empty()
                    && walk
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    && !layout.carried.iter().any(|w| w == walk)
                {
                    layout.carried.push(walk.to_string());
                }
            }
        }
        layout
    }

    fn staging(&self) -> String {
        format!(".lyrik/state/runs/{}/staging", self.run_id)
    }

    /// Where a copy is, relative to the target root.
    pub fn copy(&self, side: &str) -> String {
        if side == "baseline" {
            format!("{}/fix/{SHARED_DIR}/baseline", self.staging())
        } else {
            format!("{}/{side}", self.dir)
        }
    }

    fn carry(&self, copy: &str) -> Vec<String> {
        let s = self.staging();
        self.carried
            .iter()
            .map(|walk| {
                format!("mkdir -p {copy}/{s}/{walk} && cp -R {s}/{walk}/harness {copy}/{s}/{walk}/")
            })
            .collect()
    }

    /// Make the run's baseline copy, once. The command is the same
    /// string for every finding and does nothing when the copy is
    /// there, so what was built in it stays built.
    pub fn extract_baseline(&self, revision: &str) -> String {
        let b = self.copy("baseline");
        if self.host_copies {
            return format!("test -e {b}.ready");
        }
        format!(
            "[ -e {b}.ready ] || {{ mkdir -p {b} && git archive --format=tar {revision} | tar -x \
             -C {b} && touch {b}.ready; }}"
        )
    }

    /// Put this finding's carried harness directories into the shared
    /// baseline: one short command per walk, so no command grows with
    /// the number of walks carried. Empty when the reproduction names no
    /// harness.
    pub fn carry_into_baseline(&self) -> Vec<String> {
        self.carry(&self.copy("baseline"))
    }

    /// Make this finding's patched copy. The carried harness directories
    /// go in with [`Layout::carry_into`], one command per walk.
    pub fn extract_patched(&self, revision: &str) -> String {
        let p = self.copy("patched");
        if self.host_copies {
            format!("test -d {p}")
        } else {
            format!("mkdir -p {p} && git archive --format=tar {revision} | tar -x -C {p}")
        }
    }

    /// Make this finding's patched copy if it is not there. The runner
    /// runs this before its own variants, so they do not depend on the
    /// fix agent having reached its own extract step.
    pub fn ensure_patched(&self, revision: &str) -> String {
        let p = self.copy("patched");
        if self.host_copies {
            return format!("test -d {p}");
        }
        format!(
            "[ -d {p} ] || {{ mkdir -p {p} && git archive --format=tar {revision} | tar -x -C {p}; }}"
        )
    }

    /// Put the carried harness directories into one copy: one short
    /// command per walk, whatever the number of walks.
    pub fn carry_into(&self, side: &str) -> Vec<String> {
        self.carry(&self.copy(side))
    }

    /// Leave the patched copy with the patch in, whatever state it is
    /// in: the reverse dry run succeeds exactly when the patch is
    /// applied, and otherwise the patch is applied.
    pub fn ensure_applied(&self) -> String {
        let (p, d) = (self.copy("patched"), &self.dir);
        format!(
            "git apply -R --check --directory={p} {d}/fix.patch 2>/dev/null || git apply \
             --directory={p} {d}/fix.patch"
        )
    }

    /// The path from a copy's root back to the target root.
    pub fn up(&self) -> String {
        "../".repeat(
            self.copy("patched")
                .split('/')
                .filter(|c| !c.is_empty())
                .count(),
        )
    }

    /// `command` run from inside one copy.
    pub fn in_copy(&self, side: &str, command: &str) -> String {
        format!("cd {} && {}", self.copy(side), self.rebase(command))
    }

    /// Apply the patch to the patched copy, from the target root. A
    /// copy sits inside the target's own repository, where `git apply`
    /// run from the copy would skip every path outside it and exit zero
    /// having changed nothing; `--directory` puts the patch's paths
    /// under the copy. The same command applies the patch again after
    /// the revert check.
    pub fn apply(&self) -> String {
        format!(
            "git apply --directory={} {}/fix.patch",
            self.copy("patched"),
            self.dir
        )
    }

    /// Take the patch back out of the patched copy, in place.
    pub fn revert(&self) -> String {
        format!(
            "git apply -R --directory={} {}/fix.patch",
            self.copy("patched"),
            self.dir
        )
    }

    /// Whether every file the patched copy was made from is as the
    /// scanned revision has it. The copy is the revision's archive, which
    /// leaves out every path its `.gitattributes` marks `export-ignore`
    /// (openssl's `fuzz/corpora`, its dotfiles): only the files the
    /// archive holds are compared, listed from it beside the patch. Build
    /// output and the carried harness are not tracked and are not compared.
    pub fn check_reverted(&self, revision: &str) -> String {
        if self.host_copies {
            return format!(
                "cd {} && sha256sum --quiet --strict -c {}{}",
                self.copy("patched"),
                self.up(),
                self.manifest()
            );
        }
        let (p, d) = (self.copy("patched"), &self.dir);
        format!(
            "git archive --format=tar {revision} | tar -t | grep -v '/$' > {d}/archived.txt && \
             names=$(git -c core.quotePath=false --work-tree={p} diff --name-only {revision} --) \
             && test -z \"$(printf '%s\\n' \"$names\" | grep -xFf {d}/archived.txt)\""
        )
    }

    /// A command written to run from the target root, as it runs from
    /// inside a copy. A path into a harness directory the copy carries
    /// is left as it is. Any other path into the run's state is
    /// re-pointed at the target root, which a copy does not hold.
    pub fn rebase(&self, command: &str) -> String {
        const STATE: &str = ".lyrik/state/runs/";
        // Both copies sit at the same depth below the target root.
        let up = self.up();
        let carried: Vec<String> = self
            .carried
            .iter()
            .map(|w| format!("{}/staging/{w}/harness", self.run_id))
            .collect();
        let mut out = String::with_capacity(command.len());
        let mut before: Option<char> = None;
        for (i, piece) in command.split(STATE).enumerate() {
            if i > 0 {
                let in_copy = carried.iter().any(|c| piece.starts_with(c.as_str()));
                if !in_copy
                    && before.is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '='))
                {
                    out.push_str(&up);
                }
                out.push_str(STATE);
            }
            out.push_str(piece);
            // The text before the next occurrence ends with this piece,
            // or with the marker itself when the piece is empty.
            before = piece.chars().last().or((i > 0).then_some('/'));
        }
        out
    }
}

/// One hunk of a unified diff, by its old-side range.
#[derive(Debug, Clone, PartialEq)]
pub struct Hunk {
    pub file: String,
    pub start: u32,
    pub len: u32,
    /// The enclosing-function text after the second `@@`.
    pub function: String,
    /// The old-side lines the hunk changes: each removed line, and for
    /// each added line the old line it follows.
    pub changed: Vec<u32>,
}

/// What a patch touches, read from its text.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PatchShape {
    pub files: Vec<String>,
    pub hunks: Vec<Hunk>,
}

fn strip_prefix_ab(path: &str) -> &str {
    let path = path.split('\t').next().unwrap_or(path).trim();
    path.strip_prefix("a/")
        .or_else(|| path.strip_prefix("b/"))
        .unwrap_or(path)
}

pub fn parse_patch(text: &str) -> PatchShape {
    let mut shape = PatchShape::default();
    let mut old: Option<String> = None;
    let mut current: Option<String> = None;
    // The old-side line the next hunk body line stands at.
    let mut at: u32 = 0;
    for line in text.lines() {
        if let Some(h) = shape.hunks.last_mut()
            && current.is_some()
            && !line.starts_with("@@")
            && !line.starts_with("--- ")
            && !line.starts_with("+++ ")
        {
            if line.starts_with('-') {
                h.changed.push(at);
                at += 1;
                continue;
            } else if line.starts_with('+') {
                h.changed.push(at.saturating_sub(1));
                continue;
            } else if line.starts_with(' ') || line.is_empty() {
                at += 1;
                continue;
            }
        }
        if let Some(p) = line.strip_prefix("--- ") {
            old = Some(strip_prefix_ab(p).to_string());
        } else if let Some(p) = line.strip_prefix("+++ ") {
            let new = strip_prefix_ab(p).to_string();
            let file = match old.take() {
                Some(o) if o != "/dev/null" => o,
                _ => new,
            };
            if !shape.files.contains(&file) {
                shape.files.push(file.clone());
            }
            current = Some(file);
        } else if let Some(rest) = line.strip_prefix("@@ -")
            && let Some(file) = &current
        {
            let range = rest.split(' ').next().unwrap_or("");
            let mut parts = range.split(',');
            let start = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let len = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            let function = rest
                .split_once(" @@")
                .map(|(_, f)| f.trim().to_string())
                .unwrap_or_default();
            at = start;
            shape.hunks.push(Hunk {
                file: file.clone(),
                start,
                len,
                function,
                changed: Vec::new(),
            });
        }
    }
    shape
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Locality {
    /// One hunk, or hunks inside one function of one file.
    Localized,
    /// More than one file, function or path.
    CrossCutting,
}

impl PatchShape {
    pub fn locality(&self) -> Locality {
        let one_function = self.hunks.first().is_some_and(|h| !h.function.is_empty())
            && self
                .hunks
                .iter()
                .all(|h| h.function == self.hunks[0].function);
        if self.files.len() <= 1 && (self.hunks.len() <= 1 || one_function) {
            Locality::Localized
        } else {
            Locality::CrossCutting
        }
    }

    /// Whether a hunk's old-side range covers `line` of `file`.
    /// Whether a hunk in `file` changes a line within `lo..=hi`.
    pub fn changes_within(&self, file: &str, lo: u32, hi: u32) -> bool {
        let file = strip_prefix_ab(file).trim_start_matches("./");
        self.hunks.iter().any(|h| {
            h.file.trim_start_matches("./") == file
                && h.changed.iter().any(|l| (lo..=hi).contains(l))
        })
    }

    pub fn touches(&self, file: &str, line: u32) -> bool {
        let file = strip_prefix_ab(file).trim_start_matches("./");
        self.hunks.iter().any(|h| {
            h.file.trim_start_matches("./") == file
                && line >= h.start
                && line < h.start + h.len.max(1)
        })
    }

    pub fn test_files(&self) -> Vec<&str> {
        self.files
            .iter()
            .map(String::as_str)
            .filter(|f| is_test_path(f))
            .collect()
    }

    pub fn dependency_manifests(&self) -> Vec<&str> {
        const MANIFESTS: &[&str] = &[
            "Cargo.toml",
            "Cargo.lock",
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "go.mod",
            "go.sum",
            "requirements.txt",
            "pyproject.toml",
            "poetry.lock",
            "Gemfile",
            "Gemfile.lock",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
        ];
        self.files
            .iter()
            .map(String::as_str)
            .filter(|f| MANIFESTS.contains(&f.rsplit('/').next().unwrap_or(f)))
            .collect()
    }
}

pub fn is_test_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.split('/')
        .any(|c| matches!(c, "test" | "tests" | "spec" | "__tests__" | "testdata"))
        || name.starts_with("test_")
        || name.contains("_test.")
        || name.contains(".test.")
        || name.contains(".spec.")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmState {
    Pass,
    Fail,
    Inconclusive,
    NotRun,
}

impl ArmState {
    pub fn as_str(self) -> &'static str {
        match self {
            ArmState::Pass => "pass",
            ArmState::Fail => "fail",
            ArmState::Inconclusive => "inconclusive",
            ArmState::NotRun => "not_run",
        }
    }
}

/// What an arm's state rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// What the runner itself recorded of a command that ran: its
    /// tracer's record of which lines executed.
    Executed,
    /// Commands that ran, read from what the code under test can
    /// write: its output, its exit status and its reach value, which
    /// it can read from its own environment. Evidence from inside the
    /// run, not about it.
    InBand,
    /// A model's reading, with or without executed parts beside it.
    ModelJudged,
}

impl Basis {
    /// Whether the state rests on a run, in band or recorded by the
    /// runner.
    pub fn ran(basis: Option<Basis>) -> bool {
        matches!(basis, Some(Basis::Executed | Basis::InBand))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ArmResult {
    pub arm: &'static str,
    pub state: ArmState,
    /// Absent when nothing ran and nothing was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basis: Option<Basis>,
    pub reasons: Vec<String>,
    /// What a model reported that no executed run confirmed. Kept for a
    /// maintainer to read. A claim here never fails the arm.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub model_claims: Vec<String>,
    /// Set when the agent that feeds this arm was stopped at its tool
    /// round limit before it finished: what the arm holds is what the
    /// agent got done, and it says how many rounds that was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<String>,
}

impl ArmResult {
    fn with_claims(mut self, claims: Vec<String>) -> Self {
        debug_assert!(
            claims.is_empty() || self.state != ArmState::Fail || Basis::ran(self.basis),
            "an arm fails on executed evidence, not on a claim"
        );
        self.model_claims = claims;
        self
    }

    /// The arm marked as resting on an agent that ran out of rounds.
    pub fn incomplete(mut self, why: &str) -> Self {
        self.incomplete = Some(why.to_string());
        self
    }

    /// The arm with its state withdrawn: an input it rested on changed
    /// while the run was under way.
    /// A failed arm made inconclusive, with `reason` first: what it
    /// failed on may rest on a copy that was not what it should have been.
    /// An arm in any other state is left as it is.
    pub fn not_failed_on(mut self, reason: &str) -> Self {
        if self.state == ArmState::Fail {
            self.state = ArmState::Inconclusive;
            self.reasons.insert(0, reason.to_string());
        }
        self
    }

    pub fn withheld(mut self, reason: &str) -> Self {
        self.state = ArmState::Inconclusive;
        self.reasons.insert(0, reason.to_string());
        self
    }

    pub fn new(
        arm: &'static str,
        state: ArmState,
        basis: Option<Basis>,
        reasons: Vec<String>,
    ) -> Self {
        debug_assert!(
            !(state == ArmState::Pass && !Basis::ran(basis)),
            "an arm passes on executed evidence only"
        );
        debug_assert!(
            !(state == ArmState::Fail && !Basis::ran(basis)),
            "an arm fails on executed evidence only"
        );
        Self {
            arm,
            state,
            basis,
            reasons,
            model_claims: Vec::new(),
            incomplete: None,
        }
    }
}

/// A file one of the fix step's agents wrote: `Ok(None)` when absent.
pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read_to_string(path) {
        Err(_) => Ok(None),
        Ok(body) => serde_json::from_str(&body)
            .map(Some)
            .map_err(|e| format!("{} does not parse: {e}", file_name(path))),
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `attack.json`: the paths the variant agent says reach the same sink
/// or invariant. Optional. It names paths nothing was run for; which
/// variants exist and what they showed is read from the scripts and
/// the log, never from here.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Attack {
    #[serde(default)]
    pub paths: Vec<AttackPath>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttackPath {
    pub id: String,
    /// `caller`, `input_shape`, `cleanup`, `error_path` or `other`.
    #[serde(default)]
    pub route: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub description: String,
}

/// A path with no variant that held, listed and never assumed safe.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UntestedPath {
    pub id: String,
    pub route: String,
    pub location: String,
    pub description: String,
    /// Why no variant counts for it.
    pub reason: String,
}

/// `recheck.json`: what the re-walk of the patched code reported, the
/// functionality commands, and the same-pattern sites.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Recheck {
    #[serde(default)]
    pub relocation: Option<Relocation>,
    #[serde(default)]
    pub functionality: Option<FunctionalityPlan>,
    #[serde(default)]
    pub class_sites: Vec<ClassSite>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Relocation {
    /// What was walked: everything reachable from the patched functions.
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub candidates: Vec<Candidate>,
    /// A bounded fuzz run over the patched functions, where a harness
    /// exists.
    #[serde(default)]
    pub fuzz: Option<Cmd>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Candidate {
    pub title: String,
    pub location: String,
    /// `new` or `relocated` for a security defect the patch introduced
    /// or moved; `regression` for behaviour that worked before the
    /// patch and does not after it, which is not a security defect and
    /// is read by the functionality arm.
    #[serde(default)]
    pub kind: String,
    /// A proof of concept for the candidate under the marker contract,
    /// as run from a copy's root. Without one the candidate is a claim.
    #[serde(default)]
    pub command: Option<String>,
}

impl Candidate {
    /// Whether the candidate is a functional regression, not a
    /// security defect.
    pub fn is_regression(&self) -> bool {
        matches!(
            self.kind.trim().to_ascii_lowercase().as_str(),
            "regression" | "functional_regression" | "functional"
        )
    }
}

/// The functional regressions the re-walk reported whose proof shows
/// in the patched copy and not in the baseline, and the ones no run
/// confirms.
fn regressions(
    log: &Log,
    layout: &Layout,
    recheck: &Result<Option<Recheck>, String>,
) -> (Vec<String>, Vec<String>) {
    let (mut shown, mut claims) = (Vec::new(), Vec::new());
    let candidates = recheck
        .as_ref()
        .ok()
        .and_then(|r| r.as_ref())
        .and_then(|r| r.relocation.as_ref())
        .map(|r| r.candidates.as_slice())
        .unwrap_or_default();
    for c in candidates.iter().filter(|c| c.is_regression()) {
        let text = format!("regression at {}: {}", c.location, c.title);
        let Some(cmd) = c.command.as_ref().filter(|cmd| !names_a_copy(cmd)) else {
            claims.push(format!("{text} (no proof of concept)"));
            continue;
        };
        let patched = poc(&log.run(&layout.in_copy("patched", cmd)));
        let baseline = poc(&log.run(&layout.in_copy("baseline", cmd)));
        if patched == Poc::Shown && baseline == Poc::NotShown {
            shown.push(format!(
                "{text}; its proof shows in the patched copy and not in the baseline"
            ));
        } else {
            claims.push(format!(
                "{text} (patched copy: {}; baseline copy: {})",
                poc_word(&patched),
                poc_word(&baseline)
            ));
        }
    }
    (shown, claims)
}

#[derive(Debug, Clone, Deserialize)]
pub struct Cmd {
    pub command: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FunctionalityPlan {
    #[serde(default)]
    pub suite: Option<Cmd>,
    #[serde(default)]
    pub coverage: Option<Cmd>,
    #[serde(default)]
    pub benign: Option<Cmd>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClassSite {
    pub file: String,
    pub line: u32,
    /// The line at that site, quoted.
    pub quote: String,
    #[serde(default)]
    pub guarded: bool,
}

/// Where a variant came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VariantSource {
    /// Another confirmed reproduction of the same finding: another
    /// deployment, another caller. Listed by the runner before any
    /// agent ran and run by the runner.
    Reproduction,
    /// A proof of concept the variant agent wrote under `variants/`.
    Agent,
}

/// Whether a variant's harness runs the target's code, as its runs show:
/// the same command in the baseline copy and in the poisoned copy, where
/// every target file it could load fails as soon as it is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Execution {
    /// Its poisoned run went differently: it loads or calls the target.
    Executed,
    /// Its poisoned run went exactly as its baseline run did: it reads,
    /// greps or parses the source and runs none of it.
    StaticCheck,
    /// No poisoned run, or no baseline run that reached its attack, to
    /// compare.
    Unchecked,
}

/// What a variant's baseline and poisoned runs of `command` show of
/// whether it runs the target's code. A run that reached its attack in
/// the baseline and went the same way (reach, assertion, exit, sanitizer
/// report or fatal signal) with every target file it could load poisoned,
/// and never printed the poison's mark, never touched the target's code.
pub fn execution_of(log: &Log, layout: &Layout, command: &str) -> Execution {
    execution_against(log, layout, command, "poisoned")
}

fn execution_against(log: &Log, layout: &Layout, command: &str, side: &str) -> Execution {
    let base = log.run(&layout.in_copy("baseline", command));
    let poisoned = log.run(&layout.in_copy(side, command));
    match (&base, &poisoned) {
        (
            Run::Done {
                reached: true,
                asserted: b_a,
                success: b_s,
                output: b_out,
                ..
            },
            Run::Done {
                reached: p_r,
                asserted: p_a,
                success: p_s,
                output: p_out,
                ..
            },
        ) => {
            let ran_poison = p_out.contains(POISON_MARK);
            if !ran_poison
                && *p_r
                && p_a == b_a
                && p_s == b_s
                && crash_kind(b_out) == crash_kind(p_out)
            {
                Execution::StaticCheck
            } else {
                Execution::Executed
            }
        }
        (Run::Done { reached: true, .. }, Run::TimedOut | Run::Disagree) => Execution::Executed,
        _ => Execution::Unchecked,
    }
}

/// The copy with only `file`, one of a finding's cited files, poisoned:
/// `poisoned-<file>` beside the copy that poisons every file at once.
pub fn poisoned_side(file: &str) -> String {
    let name: String = file
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("poisoned-{name}")
}

/// [`execution_of`] against the copy with only `file` poisoned: whether a
/// variant runs that one file's code. Recorded for every variant that
/// reaches its attack; no rule reads it yet.
pub fn execution_of_file(log: &Log, layout: &Layout, command: &str, file: &str) -> Execution {
    execution_against(log, layout, command, &poisoned_side(file))
}

/// What a poisoned file carries, and what a run prints when the poison
/// itself ran.
pub const POISON_MARK: &str = "lyrik: poisoned to tell running the code from reading it";

/// A target file's text, poisoned by its kind: a first statement that
/// fails as soon as the file is loaded or compiled, and one at the start of
/// every function body, so a harness that copies a function out of the
/// file and runs it fails too. The text a reading harness looks for is all
/// still there.
pub fn poisoned_text(path: &Path, text: &str) -> String {
    let m = POISON_MARK;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let after_shebang = |text: &str, line: &str| match text.strip_prefix("#!") {
        Some(_) => {
            let cut = text.find('\n').map(|n| n + 1).unwrap_or(text.len());
            let (head, tail) = text.split_at(cut);
            format!("{head}{line}\n{tail}")
        }
        None => format!("{line}\n{text}"),
    };
    match ext.as_str() {
        "php" | "inc" | "phtml" | "module" => {
            let text = after_function_brace(text, &format!(" throw new \\Error('{m}');"));
            match text.find("<?php") {
                Some(at) => {
                    let (head, tail) = text.split_at(at + "<?php".len());
                    format!("{head} throw new \\Error('{m}');{tail}")
                }
                None => format!("<?php throw new \\Error('{m}'); ?>{text}"),
            }
        }
        "py" => {
            let text = after_lines(
                text,
                |t| (t.starts_with("def ") || t.starts_with("async def ")) && t.ends_with(':'),
                &format!("raise SystemExit('{m}')"),
                true,
            );
            after_shebang(&text, &format!("raise SystemExit('{m}')"))
        }
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => {
            let text = after_function_brace(text, &format!(" throw new Error('{m}');"));
            after_shebang(&text, &format!("throw new Error('{m}');"))
        }
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" => {
            format!("#error {m}\n{}", after_c_function_brace(text))
        }
        "s" => format!("#error {m}\n{text}"),
        "pl" | "pm" => {
            let text = after_lines(
                text,
                |t| t.starts_with("sub ") && t.ends_with('{'),
                &format!("die '{m}';"),
                false,
            );
            after_shebang(&text, &format!("die '{m}';"))
        }
        "rb" => {
            let text = after_lines(
                text,
                |t| t.starts_with("def "),
                &format!("raise '{m}'"),
                true,
            );
            after_shebang(&text, &format!("raise '{m}'"))
        }
        "sh" | "bash" => {
            let text = after_lines(
                text,
                |t| t.ends_with('{') && (t.contains("()") || t.starts_with("function ")),
                &format!("echo '{m}' >&2; exit 99"),
                false,
            );
            after_shebang(&text, &format!("echo '{m}' >&2; exit 99"))
        }
        _ => format!("{m}\n{text}"),
    }
}

/// `stmt` after the opening brace of every `function` body: past the
/// parameter list, up to the first `{`; a declaration that reaches `;`
/// first has no body.
fn after_function_brace(text: &str, stmt: &str) -> String {
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$';
    let find = |from: usize, want: &dyn Fn(u8) -> bool| {
        b.iter().skip(from).position(|c| want(*c)).map(|n| n + from)
    };
    let key = b"function";
    let mut out: Vec<u8> = Vec::with_capacity(b.len() + 64);
    let mut copied = 0;
    let mut i = 0;
    while let Some(at) = b
        .windows(key.len())
        .skip(i)
        .position(|w| w == key)
        .map(|n| n + i)
    {
        i = at + key.len();
        if (at > 0 && b.get(at - 1).is_some_and(|c| word(*c))) || b.get(i).is_some_and(|c| word(*c))
        {
            continue;
        }
        let Some(open) = find(i, &|c| c == b'(') else {
            break;
        };
        let mut depth = 0usize;
        let mut close = None;
        for (k, c) in b.iter().enumerate().skip(open) {
            match c {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(k);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else { break };
        let Some(brace) = find(close, &|c| c == b'{' || c == b';') else {
            break;
        };
        if b.get(brace) == Some(&b'{') {
            out.extend(b.iter().take(brace + 1).skip(copied));
            out.extend(stmt.as_bytes());
            copied = brace + 1;
        }
        i = brace + 1;
    }
    out.extend(b.iter().skip(copied));
    // Only ASCII went in, at ASCII bytes: the text stays UTF-8.
    String::from_utf8_lossy(&out).into_owned()
}

/// `stmt` after every C function's opening brace: a `{` alone in the
/// first column after a line that ends with `)`, or a line in the first
/// column that ends with `) {`.
fn after_c_function_brace(text: &str) -> String {
    let stmt = "__builtin_trap();";
    let mut out = String::with_capacity(text.len());
    let mut last = "";
    for line in text.split_inclusive('\n') {
        out.push_str(line);
        let t = line.trim_end();
        let one_line = !t.starts_with(char::is_whitespace)
            && !t.starts_with(['#', '/', '*', '}'])
            && t.ends_with('{')
            && t.trim_end_matches('{').trim_end().ends_with(')')
            && !t.contains('=');
        if (t == "{" && last.ends_with(')')) || one_line {
            if !line.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(stmt);
            out.push('\n');
        }
        if !t.trim().is_empty() {
            last = t;
        }
    }
    out
}

/// `stmt` on its own line after every line `opens` matches (trimmed). With
/// `indent`, at the body's indentation: the next line's when it is
/// deeper, four spaces past the opening line's otherwise.
fn after_lines(text: &str, opens: impl Fn(&str) -> bool, stmt: &str, indent: bool) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let lead = |l: &str| l.len() - l.trim_start().len();
    let mut out = String::with_capacity(text.len());
    for (n, line) in lines.iter().enumerate() {
        out.push_str(line);
        if !opens(line.trim()) {
            continue;
        }
        if !line.ends_with('\n') {
            out.push('\n');
        }
        let pad = if indent {
            let own: String = line.chars().take_while(|c| c.is_whitespace()).collect();
            match lines.iter().skip(n + 1).find(|l| !l.trim().is_empty()) {
                Some(next) if lead(next) > own.len() => {
                    next.chars().take_while(|c| c.is_whitespace()).collect()
                }
                _ => format!("{own}    "),
            }
        } else {
            String::new()
        };
        out.push_str(&format!("{pad}{stmt}\n"));
    }
    out
}

/// Make `poisoned` a copy of `baseline` with each of `files` (paths from
/// the copy's root) poisoned. A file not in the copy, under `.lyrik/`, or
/// not text is left out. The poisoned files, in order.
pub fn make_poisoned(
    baseline: &Path,
    poisoned: &Path,
    files: &[String],
) -> std::io::Result<Vec<String>> {
    if std::fs::symlink_metadata(poisoned).is_ok() {
        std::fs::remove_dir_all(poisoned)?;
    }
    super::lyrik_replay::copy_tree(baseline, poisoned)?;
    let mut done = Vec::new();
    for f in files {
        let plain = Path::new(f)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
        if !plain || f.starts_with(".lyrik") || done.contains(f) {
            continue;
        }
        let path = poisoned.join(f);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        std::fs::write(&path, poisoned_text(&path, &text))?;
        done.push(f.clone());
    }
    Ok(done)
}

/// The target files a variant's own script names by their path from the
/// project root, as `root` holds them: the files it may load.
pub fn files_named_by(script: &str, root: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for word in script.split(|c: char| !(c.is_ascii_alphanumeric() || "._/-".contains(c))) {
        let word = word.trim_start_matches("./").trim_matches('/');
        if word.len() < 3
            || !word.contains('.')
            || word.starts_with(".lyrik")
            || word.contains("..")
            || out.iter().any(|w| w == word)
        {
            continue;
        }
        if root.join(word).is_file() {
            out.push(word.to_string());
        }
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// One variant the arm reads. It exists because a script exists and
/// ran, not because an agent listed it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VariantSpec {
    pub id: String,
    pub source: VariantSource,
    /// What route it takes, in the words of whoever wrote it.
    pub path: String,
    /// The command as run from the project root. In a copy it runs as
    /// [`Layout::in_copy`] makes it.
    pub command: String,
}

/// What the runs of one variant showed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VariantResult {
    pub id: String,
    pub source: VariantSource,
    pub path: String,
    pub command: String,
    /// `shown`, `not_shown`, or why neither can be said.
    pub baseline: String,
    pub patched: String,
    /// `unqualified`: it never showed the defect in the baseline by
    /// running the target's code, so it says nothing (`reason` says
    /// why). `over_cap`: qualified after the cap was reached. Of the
    /// qualified and counted: `held`, not shown in the patched copy;
    /// `open`, shown there, the patch does not cover this path;
    /// `open_by_configuration`, shown there with a setting the operator
    /// declared an explicit opt-out of the control set, so it says
    /// nothing about the patch; `inconclusive` otherwise.
    pub outcome: &'static str,
    /// Why an `unqualified` variant does not count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The operator-declared opt-out the variant's script sets, on an
    /// `open_by_configuration` variant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opt_out: Option<String>,
    /// Whether its harness runs the target's code. Only an `executed`
    /// variant is held or open.
    pub execution: Execution,
    /// When it was written: before the patch, in the frozen first set,
    /// or after, as a bypass attempt.
    pub phase: Phase,
}

/// When a variant was written, as the frozen first set records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// In the first set, written and run in the baseline before any
    /// patch existed, and frozen: it judges the first patch and the
    /// revision alike. The finding's other confirmed reproductions are
    /// in it too.
    BeforePatch,
    /// A bypass attempt, written with a patch to look at.
    AfterPatch,
    /// In the frozen first set, but its run file changed after it was
    /// frozen.
    ChangedAfterFreeze,
}

/// The default cap on qualified variants per fix record.
pub const VARIANT_CAP_DEFAULT: usize = 6;

/// The first set as the runner froze it, before the fix agent ran:
/// each variant's id and the SHA-256 of its run file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Frozen {
    pub variants: Vec<FrozenVariant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenVariant {
    pub id: String,
    pub sha256: String,
}

pub const FROZEN_FILE: &str = "frozen.json";

fn file_sha256(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    Some(
        Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Freeze the first set: every variant written under `fix_dir` so far,
/// by its run file's digest, into `frozen.json`.
pub fn freeze(fix_dir: &Path, layout: &Layout) -> std::io::Result<Frozen> {
    let frozen = Frozen {
        variants: registered_variants(fix_dir, layout, &[])
            .into_iter()
            .filter_map(|v| {
                file_sha256(&fix_dir.join(&v.id)).map(|sha256| FrozenVariant { id: v.id, sha256 })
            })
            .collect(),
    };
    std::fs::write(
        fix_dir.join(FROZEN_FILE),
        serde_json::to_string_pretty(&frozen).unwrap_or_default(),
    )?;
    Ok(frozen)
}

/// A variant's phase. `first` is the first round's fix directory and
/// layout, where the frozen set was written; a variant of the
/// revision's own directory is a bypass attempt.
pub fn phase_of(first_dir: &Path, first: &Layout, spec: &VariantSpec) -> Phase {
    if spec.source == VariantSource::Reproduction {
        return Phase::BeforePatch;
    }
    if !spec.command.contains(&format!("{}/variants/", first.dir)) {
        return Phase::AfterPatch;
    }
    let frozen: Frozen = std::fs::read_to_string(first_dir.join(FROZEN_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    match frozen.variants.iter().find(|f| f.id == spec.id) {
        None => Phase::AfterPatch,
        Some(f) if file_sha256(&first_dir.join(&spec.id)).as_deref() == Some(f.sha256.as_str()) => {
            Phase::BeforePatch
        }
        Some(_) => Phase::ChangedAfterFreeze,
    }
}

/// The qualified variants of `specs` that count: in the order they
/// qualified on the baseline, at most `cap`.
pub fn counted<'s>(
    log: &Log,
    layouts: &[&Layout],
    specs: &'s [VariantSpec],
    cap: usize,
    memory: Option<&MemoryRule>,
) -> Vec<&'s VariantSpec> {
    let Some(home) = layouts.first() else {
        return Vec::new();
    };
    let mut q: Vec<(usize, &VariantSpec)> = specs
        .iter()
        .filter(|s| qualifies(log, layouts, s, memory))
        .map(|s| {
            let seq = match log.run(&home.in_copy("baseline", &s.command)) {
                Run::Done { seq, .. } => seq,
                _ => usize::MAX,
            };
            (seq, s)
        })
        .collect();
    q.sort_by_key(|(seq, _)| *seq);
    q.into_iter().take(cap).map(|(_, s)| s).collect()
}

/// The order the runner runs `specs` in with the patch in: the counted
/// ones first, in the order they count, then every other one, so the
/// record holds each variant's run with the patch in.
pub fn patched_order<'s>(
    counted: &[&'s VariantSpec],
    specs: &'s [VariantSpec],
) -> Vec<&'s VariantSpec> {
    counted
        .iter()
        .copied()
        .chain(
            specs
                .iter()
                .filter(|s| !counted.iter().any(|c| c.command == s.command)),
        )
        .collect()
}

/// [`execution_of`] in the first of `layouts` that has a poisoned run of
/// `command`: a variant is checked once, where it qualified.
pub fn execution_in(log: &Log, layouts: &[&Layout], command: &str) -> Execution {
    layouts
        .iter()
        .map(|l| execution_of(log, l, command))
        .find(|e| *e != Execution::Unchecked)
        .unwrap_or(Execution::Unchecked)
}

/// Whether `spec` qualifies on the baseline: shown there, by a harness
/// the poisoned copy shows runs the target's code.
pub fn qualifies(
    log: &Log,
    layouts: &[&Layout],
    spec: &VariantSpec,
    memory: Option<&MemoryRule>,
) -> bool {
    let Some(home) = layouts.first() else {
        return false;
    };
    let base_cmd = home.in_copy("baseline", &spec.command);
    let shown = match memory {
        Some(m) => {
            let rows = log.runs(&base_cmd);
            rows.iter()
                .rev()
                .find(|o| o.reached)
                .or(rows.last())
                .is_some_and(|o| m.read(report_text(o)) == ReportReading::Fits)
        }
        None => {
            let base_run = log.run(&base_cmd);
            poc_under(&base_run, asserts(&[&base_run])) == Poc::Shown
        }
    };
    shown && execution_in(log, layouts, &spec.command) == Execution::Executed
}

fn poc_word(p: &Poc) -> String {
    match p {
        Poc::Shown => "shown".into(),
        Poc::NotShown => "not_shown".into(),
        Poc::Refused => "refused_by_target".into(),
        Poc::Inconclusive(why) | Poc::NotRun(why) => why.clone(),
    }
}

/// The agent-written variants under `fix_dir`: every `variants/<id>/`
/// holding a `run.sh` or `run.py`, and every script under `variants/`
/// the log shows run in the baseline copy. A variant is registered by
/// its script being there or having run; no list is read.
pub fn registered_variants(
    fix_dir: &Path,
    layout: &Layout,
    observed: &[Observed],
) -> Vec<VariantSpec> {
    let mut out: Vec<VariantSpec> = Vec::new();
    let describe = |id_dir: &Path, fallback: &str| {
        std::fs::read_to_string(id_dir.join("path.txt"))
            .ok()
            .and_then(|t| {
                t.lines()
                    .next()
                    .map(|l| l.trim().chars().take(240).collect::<String>())
            })
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    };
    let mut names: Vec<String> = std::fs::read_dir(fix_dir.join("variants"))
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    for name in names {
        let dir = fix_dir.join("variants").join(&name);
        for (file, interpreter) in [("run.sh", "sh"), ("run.py", "python3")] {
            if dir.join(file).is_file() {
                out.push(VariantSpec {
                    id: format!("variants/{name}/{file}"),
                    source: VariantSource::Agent,
                    path: describe(&dir, &name),
                    command: format!("{interpreter} {}/variants/{name}/{file}", layout.dir),
                });
                break;
            }
        }
    }
    let prefix = format!("cd {} && ", layout.copy("baseline"));
    let under = format!("{}{}/variants/", layout.up(), layout.dir);
    for o in observed {
        let Some(rest) = o.command.trim().strip_prefix(&prefix) else {
            continue;
        };
        let Some((interpreter, script)) = rest.split_once(' ') else {
            continue;
        };
        let Some(rel) = script.strip_prefix(&under) else {
            continue;
        };
        if !matches!(interpreter, "sh" | "bash" | "python3")
            || rel.split('/').any(|c| c.is_empty() || c == "..")
            || rel.contains(char::is_whitespace)
            || !fix_dir.join("variants").join(rel).is_file()
        {
            continue;
        }
        let command = format!("{interpreter} {}/variants/{rel}", layout.dir);
        if out.iter().any(|v| v.command == command) {
            continue;
        }
        let id_dir = fix_dir
            .join("variants")
            .join(rel.split('/').next().unwrap_or_default());
        out.push(VariantSpec {
            id: format!("variants/{rel}"),
            source: VariantSource::Agent,
            path: describe(&id_dir, rel),
            command,
        });
    }
    out
}

/// What the reproduction arm leaves for the arms after it.
pub struct Reproduction {
    pub arm: ArmResult,
    pub baseline: Poc,
    /// What the reproduction showed in the patched copy.
    pub patched: Poc,
    /// What the baseline run printed, when it ran.
    pub baseline_output: Option<String>,
    /// Whether the patched copy was left with the patch taken out: the
    /// revert ran and no apply followed it.
    pub left_reverted: bool,
}

fn setup(log: &Log, command: &str, what: &str, reasons: &mut Vec<String>) -> (Option<usize>, bool) {
    let run = log.run(command);
    let ran = !matches!(run, Run::Never | Run::Refused);
    match &run {
        Run::Done { success: true, .. } => {}
        Run::Done { .. } => reasons.push(format!("{what} failed")),
        Run::Never => reasons.push(format!("{what} was not run")),
        Run::Refused => reasons.push(format!("{what} was refused before it ran")),
        Run::TimedOut => reasons.push(format!("{what} timed out")),
        Run::Disagree => reasons.push(format!("{what} ran more than once with different results")),
    }
    (seq_of(&run), ran)
}

/// The successful runs of `command`, by position on the log.
/// Whether the patch was ever confirmed in `layout`'s patched copy: an
/// apply of `fix.patch` to it, or the runner's apply-if-out, succeeded.
pub fn patch_confirmed(log: &Log, layout: &Layout) -> bool {
    !successes(log, &layout.apply()).is_empty()
        || !successes(log, &layout.ensure_applied()).is_empty()
}

/// Why `layout`'s patched copy was not fully prepared: the last run of a
/// command that makes it, carries a walk's harness into it, or puts the
/// patch in failed or was refused. `None` when each of those that ran
/// last succeeded.
pub fn patched_copy_unprepared(log: &Log, layout: &Layout, revision: &str) -> Option<String> {
    let mut steps = vec![
        (layout.extract_patched(revision), "making the patched copy"),
        (layout.ensure_patched(revision), "making the patched copy"),
    ];
    steps.extend(
        layout
            .carry_into("patched")
            .into_iter()
            .map(|c| (c, "carrying a walk's harness into the patched copy")),
    );
    steps.push((layout.ensure_applied(), "putting the patch in"));
    for (command, what) in steps {
        let Some(last) = log.0.iter().rev().find(|o| o.command == command) else {
            continue;
        };
        if !last.success {
            let why: String = last.output.trim().chars().take(240).collect();
            let how = if last.ran {
                "failed"
            } else {
                "was refused before it ran"
            };
            return Some(format!("{what} {how}: {why}"));
        }
    }
    None
}

fn successes(log: &Log, command: &str) -> Vec<usize> {
    log.runs(command)
        .iter()
        .filter(|o| o.success)
        .map(|o| o.seq)
        .collect()
}

fn as_run(o: &Observed) -> Run {
    if o.timed_out {
        Run::TimedOut
    } else {
        Run::Done {
            success: o.success,
            output: o.output.clone(),
            seq: o.seq,
            reached: o.reached,
            asserted: o.asserted,
        }
    }
}

/// The original reproduction, in order: it shows the defect in the
/// shared baseline, does not in the patched copy, and shows it again in
/// the patched copy after the patch is taken back out and every tracked
/// file there is as the scanned revision has it. The patch is then
/// applied again. The patched copy is one directory, so which state a
/// run saw is read from where it sits on the log between the apply, the
/// revert and the second apply.
pub fn reproduction_arm(log: &Log, layout: &Layout, command: &str, revision: &str) -> Reproduction {
    let mut reasons = Vec::new();
    let mut ran_any = false;
    let mut step = |cmd: String, what: &str, reasons: &mut Vec<String>| {
        let (seq, ran) = setup(log, &cmd, what, reasons);
        ran_any |= ran;
        seq
    };
    let base_ready = step(
        layout.extract_baseline(revision),
        "extracting the baseline copy",
        &mut reasons,
    );
    for cmd in layout.carry_into_baseline() {
        step(
            cmd,
            "carrying the harness into the baseline copy",
            &mut reasons,
        );
    }
    step(
        layout.extract_patched(revision),
        "extracting the patched copy",
        &mut reasons,
    );
    for cmd in layout.carry_into("patched") {
        step(
            cmd,
            "carrying the harness into the patched copy",
            &mut reasons,
        );
    }
    let revert = step(layout.revert(), "reverting the patch", &mut reasons);
    let checked = step(
        layout.check_reverted(revision),
        "the check that the reverted copy is the scanned revision",
        &mut reasons,
    );
    let applies = successes(log, &layout.apply());
    let asked = !log.runs(&layout.apply()).is_empty();
    ran_any |= asked;
    let applied = applies.first().copied();
    if applied.is_none() {
        reasons.push(if asked {
            "applying the patch failed".to_string()
        } else {
            "applying the patch was not run".to_string()
        });
    }
    if !(applied < revert && revert < checked) && checked.is_some() {
        reasons.push("the apply, revert and check did not run in that order".into());
    }

    let b_run = log.run(&layout.in_copy("baseline", command));
    let patched_cmd = layout.in_copy("patched", command);
    let patched_runs = log.runs(&patched_cmd);
    let refused = patched_runs.is_empty() && log.run(&patched_cmd) == Run::Refused;
    let missing = || if refused { Run::Refused } else { Run::Never };
    // The first run after the apply and before the revert saw the patch.
    let p_run = patched_runs
        .iter()
        .find(|o| applied.is_some_and(|a| o.seq > a) && revert.is_none_or(|r| o.seq < r))
        .map(|o| as_run(o))
        .unwrap_or_else(missing);
    // The first run after the revert was checked saw the revision again.
    let r_run = patched_runs
        .iter()
        .find(|o| checked.is_some_and(|c| o.seq > c))
        .map(|o| as_run(o))
        .unwrap_or_else(missing);
    let reapplied = match (seq_of(&r_run), applies.get(1)) {
        (Some(r), Some(again)) => *again > r,
        _ => false,
    };
    let contract = asserts(&[&b_run, &p_run, &r_run]);
    let (b, p, r) = (
        refusal_where_shown(poc_under(&b_run, contract), "baseline"),
        poc_under(&p_run, contract),
        refusal_where_shown(poc_under(&r_run, contract), "reverted"),
    );
    ran_any |= [&b, &p, &r].iter().any(|o| !matches!(o, Poc::NotRun(_)));
    if seq_of(&b_run).is_some() && seq_of(&b_run) < base_ready {
        reasons.push("the baseline copy was run before it was extracted".into());
    }
    let mut note = |side: &str, o: &Poc, want_shown: bool| match o {
        Poc::Shown if !want_shown => reasons.push(format!(
            "the reproduction still shows the defect in the {side} copy"
        )),
        Poc::NotShown if want_shown => reasons.push(format!(
            "the reproduction does not show the defect in the {side} copy"
        )),
        Poc::Inconclusive(why) | Poc::NotRun(why) => {
            reasons.push(format!("the reproduction in the {side} copy: {why}"))
        }
        _ => {}
    };
    note("baseline", &b, true);
    note("patched", &p, false);
    note("reverted", &r, true);
    if seq_of(&r_run).is_some() && !reapplied {
        reasons.push("the patch was not applied again after the revert check".into());
    }

    let state = if p == Poc::Shown && applied.is_some() {
        ArmState::Fail
    } else if reasons.is_empty() {
        ArmState::Pass
    } else if ran_any {
        ArmState::Inconclusive
    } else {
        ArmState::NotRun
    };
    let baseline_output = match b_run {
        Run::Done { output, .. } => Some(output),
        _ => None,
    };
    Reproduction {
        arm: ArmResult::new(
            "reproduction",
            state,
            ran_any.then_some(Basis::InBand),
            reasons,
        ),
        baseline: b,
        patched: p,
        baseline_output,
        left_reverted: {
            // The patch went back in through the apply or through the
            // runner's own ensure step.
            let back_in = applies
                .iter()
                .chain(successes(log, &layout.ensure_applied()).iter())
                .max()
                .copied();
            revert.is_some() && back_in < revert
        },
    }
}

fn names_a_copy(command: &str) -> bool {
    SIDE_WORDS.iter().any(|s| command.contains(s))
}

/// Whether the patch was in the patched copy when the run at `seq`
/// started: the last of the apply, the runner's ensure and the revert
/// before it put the patch in.
pub fn patch_in_at(log: &Log, layout: &Layout, seq: usize) -> bool {
    let last = |command: &str| {
        successes(log, command)
            .into_iter()
            .filter(|s| *s < seq)
            .max()
    };
    let put_in = last(&layout.apply()).max(last(&layout.ensure_applied()));
    put_in.is_some() && put_in > last(&layout.revert())
}

/// What `command` showed in the patched copy with the patch in, under
/// the assertion contract when `contract` is set.
pub fn patched_poc(log: &Log, layout: &Layout, command: &str, contract: bool) -> Poc {
    let runs = log.runs(command);
    if runs.is_empty() {
        return poc_under(&log.run(command), contract);
    }
    let with_patch: Vec<&&Observed> = runs
        .iter()
        .filter(|o| patch_in_at(log, layout, o.seq))
        .collect();
    let Some(first) = with_patch.first() else {
        return Poc::Inconclusive("it ran only while the patch was out of the copy".into());
    };
    if with_patch.iter().any(|o| o.success != first.success) {
        return Poc::Inconclusive("its runs disagree".into());
    }
    poc_under(&as_run(first), contract)
}

/// The variant arm: other routes to the same sink or invariant, each
/// with its own proof of concept. `specs` is every variant on record:
/// the finding's other confirmed reproductions and the scripts under
/// `variants/`. Each is read from the log alone. A variant holds when
/// it shows the defect in the baseline and not in the patched copy.
/// One that shows it in both fails the arm: the fix is partial, and
/// the path is named. `attack` is the variant agent's own list of
/// paths, when it wrote one; it adds the paths nothing was run for and
/// nothing else.
#[cfg(test)]
pub fn variant_arm(
    log: &Log,
    layout: &Layout,
    specs: &[VariantSpec],
    attack: Result<Option<Attack>, String>,
    reproduction_command: &str,
    minimum: usize,
    opt_out: &dyn Fn(&VariantSpec) -> Option<String>,
) -> (ArmResult, Vec<UntestedPath>, Vec<VariantResult>) {
    variant_arm_in(
        log,
        layout,
        specs,
        attack,
        &[reproduction_command],
        &VariantRules {
            minimum,
            cap: usize::MAX,
            opt_out,
            patched_run: &|command, contract| patched_poc(log, layout, command, contract),
            execution: &|spec| execution_of(log, layout, &spec.command),
            phase: &|_| Phase::BeforePatch,
            memory: None,
            patch_in: &|seq| patch_in_at(log, layout, seq),
        },
    )
}

/// How a memory-safety finding's variants are read: only a sanitizer report
/// of a kind that fits the finding, with a frame from code built from the
/// target, shows the defect. An exit code or the harness's own assertion
/// decides nothing.
#[derive(Debug, Clone)]
pub struct MemoryRule {
    /// What a fitting report says.
    pub marks: Vec<&'static str>,
    /// The target's copy on the host, to tell a frame's relative source
    /// path is the target's.
    pub source_root: std::path::PathBuf,
    /// The stems of the finding's cited files: a generated file built from
    /// one (`aes-cfb-avx512.s` from `aes-cfb-avx512.pl`) is the target's.
    pub stems: Vec<String>,
    /// The symbols the cited files define as assembly (`.globl` or a
    /// label). A frame with no source line, only a binary offset, is the
    /// target's when its function is one of these.
    pub symbols: Vec<String>,
    /// The functions the cited C files define, with the lines their
    /// definitions span. A frame in a copy the harness made of a cited
    /// file under another name (`gsasl_under_test.c` from `gsasl.c`) is
    /// the target's when its function is one of these.
    pub spans: Vec<(String, usize, usize)>,
}

/// What a run's sanitizer output shows under a [`MemoryRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportReading {
    /// A report of a fitting kind with a frame from the target's code.
    Fits,
    NoReport,
    OtherKind,
    NoTargetFrame,
}

impl ReportReading {
    /// Why a variant with this reading does not qualify.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Fits => "",
            Self::NoReport => {
                "no sanitizer report: for a memory-safety finding an exit code or the \
                 harness's own assertion shows nothing"
            }
            Self::OtherKind => "a sanitizer report of a kind that does not fit the finding",
            Self::NoTargetFrame => "a sanitizer report with no frame from the target's code",
        }
    }
}

const SANITIZER_MARKS: &[&str] = &[
    "ERROR: AddressSanitizer",
    "ERROR: LeakSanitizer",
    ": runtime error: ",
    "WARNING: MemorySanitizer",
    "WARNING: ThreadSanitizer",
    "SUMMARY: AddressSanitizer",
];

impl MemoryRule {
    /// The rule for a finding of a memory-safety class, by the class its
    /// stable id or framing gives. `None` for every other class.
    pub fn for_finding(finding: &Value, stable_id: &str, source_root: &Path) -> Option<Self> {
        let mut classes: Vec<String> = vec![stable_id.split("::").next().unwrap_or("").to_string()];
        match finding.get("framing") {
            Some(Value::Array(a)) => {
                classes.extend(a.iter().filter_map(Value::as_str).map(str::to_string))
            }
            Some(Value::String(f)) => classes.push(f.clone()),
            _ => {}
        }
        let class = classes
            .into_iter()
            .find(|c| super::lyrik_cexec::MEMORY_SAFETY_CLASSES.contains(&c.as_str()))?;
        let overflow = vec![
            "buffer-overflow",
            "out of bounds",
            "out-of-bounds",
            "AddressSanitizer: SEGV",
            "unknown-crash",
        ];
        let marks = match class.as_str() {
            "use_after_free" | "dangling_reference" => vec![
                "heap-use-after-free",
                "stack-use-after-return",
                "stack-use-after-scope",
                "use-after-poison",
            ],
            "double_free" => vec!["attempting double-free", "attempting free on address"],
            "null_dereference" | "null_pointer_dereference" => vec![
                "null pointer",
                "SEGV on unknown address 0x000000000",
                "SEGV on unknown address (nil)",
            ],
            "integer_overflow" | "integer_underflow" => vec![
                "integer overflow",
                "shift exponent",
                "implicit conversion",
                "negation of",
            ],
            "uninitialized_memory" => vec!["use-of-uninitialized-value"],
            "memory_safety" | "memory_corruption" | "type_confusion" => {
                vec!["ERROR: AddressSanitizer", ": runtime error: "]
            }
            _ => overflow,
        };
        let cited: Vec<String> = ["location", "origin"]
            .iter()
            .filter_map(|k| site(finding, k))
            .map(|s| s.file)
            .collect();
        let stems = cited
            .iter()
            .filter_map(|f| {
                Path::new(f)
                    .file_stem()
                    .map(|x| x.to_string_lossy().into_owned())
            })
            .collect();
        let texts: Vec<String> = cited
            .iter()
            .filter_map(|f| std::fs::read_to_string(source_root.join(f)).ok())
            .collect();
        let mut symbols: Vec<String> = texts.iter().flat_map(|t| asm_symbols(t)).collect();
        let spans = texts.iter().flat_map(|t| c_spans(t)).collect();
        symbols.sort();
        symbols.dedup();
        Some(Self {
            marks,
            source_root: source_root.to_path_buf(),
            stems,
            symbols,
            spans,
        })
    }

    /// Whether a frame at `src` (`path:line[:col]`) in `func`, outside the
    /// target's paths, runs a copy of a cited file's function. Strict, for
    /// the baseline: the line must fall in the function's span, as it does
    /// in a copy that keeps the lines. Otherwise the name is enough: a
    /// patch can move the lines, and reading the defect as still there is
    /// the safe side.
    fn copied_function(&self, func: &str, src: &str, strict: bool) -> bool {
        let path = src.split(':').next().unwrap_or(src);
        if ["/usr/", "/lib/", "/lib64/"]
            .iter()
            .any(|p| path.starts_with(p))
        {
            return false;
        }
        let line = src.split(':').nth(1).and_then(|n| n.parse::<usize>().ok());
        self.spans.iter().any(|(name, start, end)| {
            name == func && (!strict || line.is_some_and(|n| (*start..=*end).contains(&n)))
        })
    }

    /// Whether a frame with only a binary offset, `fn (module+0x3887)`,
    /// runs the target's code: its function is one the cited files define,
    /// in a module that is not a system library.
    fn target_symbol(&self, func: &str, location: &str) -> bool {
        let module = location.trim_start_matches('(');
        !["/lib/", "/lib64/", "/usr/"]
            .iter()
            .any(|p| module.starts_with(p))
            && self.symbols.iter().any(|s| s == func)
    }

    /// Whether a frame's source path is the target's code.
    fn target_source(&self, src: &str) -> bool {
        let path = src.split(':').next().unwrap_or(src);
        if path.contains("/variants/")
            || path.contains("/harness/")
            || path.contains("/relocation/")
        {
            return false;
        }
        if path.contains("/staging/cexec/build") {
            return true;
        }
        if let Some(i) = ["/baseline/", "/patched/", "/poisoned/"]
            .iter()
            .find_map(|c| path.find(c).filter(|_| path.contains("/staging/fix/")))
        {
            return i > 0;
        }
        if path.starts_with('/') {
            return false;
        }
        let mut rel = path;
        while let Some(r) = rel.strip_prefix("../") {
            rel = r;
        }
        let rel = rel.strip_prefix("src/").unwrap_or(rel);
        if !rel.is_empty() && self.source_root.join(rel).is_file() {
            return true;
        }
        // A file the build generated from a cited one.
        Path::new(rel)
            .file_stem()
            .is_some_and(|stem| self.stems.iter().any(|s| s == &stem.to_string_lossy()))
    }

    /// What `text`, a baseline run's sanitizer report or output, shows.
    pub fn read(&self, text: &str) -> ReportReading {
        self.read_as(text, true)
    }

    /// What `text` shows for a run with the patch in.
    pub fn read_patched(&self, text: &str) -> ReportReading {
        self.read_as(text, false)
    }

    fn read_as(&self, text: &str, strict: bool) -> ReportReading {
        if !SANITIZER_MARKS.iter().any(|m| text.contains(m)) {
            return ReportReading::NoReport;
        }
        if !self.marks.iter().any(|m| text.contains(m)) {
            return ReportReading::OtherKind;
        }
        for line in text.lines() {
            let l = line.trim_start();
            // A frame: `#3 0x55d in fn path/file.c:12:3`.
            if l.starts_with('#')
                && let Some((_, rest)) = l.split_once(" in ")
                && let Some(src) = rest.split_whitespace().nth(1)
                && let Some(func) = rest.split_whitespace().next()
                && if src.starts_with('(') {
                    self.target_symbol(func, src)
                } else {
                    self.target_source(src) || self.copied_function(func, src, strict)
                }
            {
                return ReportReading::Fits;
            }
            // An UndefinedBehaviorSanitizer line names its source first.
            if let Some((src, _)) = l.split_once(": runtime error: ")
                && self.target_source(src)
            {
                return ReportReading::Fits;
            }
            // The summary line: `SUMMARY: AddressSanitizer: SEGV path:line in fn`.
            if let Some(rest) = l.strip_prefix("SUMMARY: AddressSanitizer: ")
                && let Some(src) = rest.split_whitespace().nth(1)
                && let Some((_, func)) = rest.rsplit_once(" in ")
                && if src.starts_with('(') {
                    self.target_symbol(func.trim(), src)
                } else {
                    self.target_source(src) || self.copied_function(func.trim(), src, strict)
                }
            {
                return ReportReading::Fits;
            }
        }
        ReportReading::NoTargetFrame
    }
}

/// The names an assembly or perlasm file defines: the operand of each
/// `.globl` or `.global`, and each label that starts a line.
fn asm_symbols(text: &str) -> Vec<String> {
    let ident = |s: &str| {
        s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if let Some(rest) = t
            .strip_prefix(".globl")
            .or_else(|| t.strip_prefix(".global"))
        {
            let name = rest
                .trim()
                .split([',', ' ', '\t', ';'])
                .next()
                .unwrap_or("");
            if ident(name) {
                out.push(name.to_string());
            }
        } else if let Some((name, _)) = line.split_once(':')
            && ident(name)
        {
            out.push(name.to_string());
        }
    }
    out
}

/// The functions a C file defines, each with the line of its head and the
/// line of its closing brace: a head starts at column 0 and names the
/// function before its `(`, and the body ends at the next `}` at column 0.
fn c_spans(text: &str) -> Vec<(String, usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        let head = !l.starts_with([' ', '\t', '#', '{', '}', '/', '*'])
            && !l.trim_end().ends_with(';')
            && l.contains('(');
        let name = l
            .split('(')
            .next()
            .and_then(|b| {
                b.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .rfind(|w| !w.is_empty())
            })
            .filter(|n| {
                n.chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && !["if", "while", "for", "switch", "return", "sizeof"].contains(n)
            });
        if head && let Some(name) = name {
            // The body opens before any statement ends at column 0.
            let open = (i..lines.len().min(i + 12))
                .take_while(|&j| {
                    j == i
                        || !lines[j].trim_end().ends_with(';')
                        || lines[j].starts_with([' ', '\t'])
                })
                .find(|&j| lines[j].trim_end().ends_with('{'));
            if let Some(o) = open
                && let Some(close) = (o + 1..lines.len()).find(|&j| lines[j].starts_with('}'))
            {
                out.push((name.to_string(), i + 1, close + 1));
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// The text a run's sanitizer reading is taken from: the report its run
/// record kept, else its output.
fn report_text(o: &Observed) -> &str {
    o.report.as_deref().unwrap_or(&o.output)
}

/// How a variant arm reads its variants: the minimum that must hold,
/// the cap on how many qualified variants count, and the readings that
/// differ between one finding's copy and a combined one.
pub struct VariantRules<'a> {
    pub minimum: usize,
    /// The most qualified variants that count, in the order they
    /// qualified. The rest are `over_cap`.
    pub cap: usize,
    pub opt_out: &'a dyn Fn(&VariantSpec) -> Option<String>,
    /// The reading of a patched run: for one finding's copy, the run that
    /// saw the patch in; for a combined copy, which only ever holds the
    /// patches, the run itself.
    pub patched_run: &'a dyn Fn(&str, bool) -> Poc,
    pub execution: &'a dyn Fn(&VariantSpec) -> Execution,
    pub phase: &'a dyn Fn(&VariantSpec) -> Phase,
    /// For a memory-safety finding: only a fitting sanitizer report shows
    /// the defect, in the baseline and in the patched copy.
    pub memory: Option<&'a MemoryRule>,
    /// Whether a run of the patched copy at this sequence saw the patch in.
    pub patch_in: &'a dyn Fn(usize) -> bool,
}

/// The variant arm. A variant counts only once it qualifies on the
/// baseline: its run there shows the defect, and its poisoned run shows
/// the harness runs the target's code. Every other variant is
/// `unqualified`, with the reason, and is never held or open. Qualified
/// variants count in the order they qualified, up to the cap.
/// `reproductions` are the commands the reproduction arm already reads.
pub fn variant_arm_in(
    log: &Log,
    layout: &Layout,
    specs: &[VariantSpec],
    attack: Result<Option<Attack>, String>,
    reproductions: &[&str],
    rules: &VariantRules,
) -> (ArmResult, Vec<UntestedPath>, Vec<VariantResult>) {
    let minimum = rules.minimum;
    let mut reasons = Vec::new();
    let mut failed = false;
    let mut ran_any = false;
    let mut held: Vec<&VariantSpec> = Vec::new();
    struct Read {
        base: Poc,
        patched: Poc,
        /// When it first ran in the baseline: the order it qualified in.
        base_seq: usize,
        unqualified: Option<String>,
    }
    let unread = || Poc::NotRun("not read".into());
    let reads: Vec<Read> = specs
        .iter()
        .map(|v| {
            let not_read = |why: &str| Read {
                base: unread(),
                patched: unread(),
                base_seq: usize::MAX,
                unqualified: Some(why.to_string()),
            };
            if v.source == VariantSource::Agent && names_a_copy(&v.command.replace(&layout.dir, ""))
            {
                return not_read("its command names a copy");
            }
            if reproductions
                .iter()
                .any(|r| layout.rebase(&v.command).trim() == layout.rebase(r).trim())
            {
                return not_read("it is the original reproduction");
            }
            let base_run = log.run(&layout.in_copy("baseline", &v.command));
            let base_seq = match &base_run {
                Run::Done { seq, .. } => *seq,
                _ => usize::MAX,
            };
            let patched_cmd = layout.in_copy("patched", &v.command);
            let patched_runs: Vec<Run> = log.runs(&patched_cmd).into_iter().map(as_run).collect();
            let mut all: Vec<&Run> = patched_runs.iter().collect();
            all.push(&base_run);
            let contract = asserts(&all);
            let mut base = refusal_where_shown(poc_under(&base_run, contract), "baseline");
            let mut patched = (rules.patched_run)(&patched_cmd, contract);
            let mut memory_reason: Option<&'static str> = None;
            if let Some(m) = rules.memory {
                let rows = log.runs(&layout.in_copy("baseline", &v.command));
                match rows.iter().rev().find(|o| o.reached).or(rows.last()) {
                    None => {}
                    Some(o) => match m.read(report_text(o)) {
                        ReportReading::Fits => base = Poc::Shown,
                        r => {
                            base = Poc::NotShown;
                            memory_reason = Some(r.reason());
                        }
                    },
                }
                let patched_rows = log.runs(&patched_cmd);
                let with_patch: Vec<&&Observed> = patched_rows
                    .iter()
                    .filter(|o| (rules.patch_in)(o.seq))
                    .collect();
                patched = match with_patch.last() {
                    None => Poc::NotRun("not run with the patch in".into()),
                    Some(o) if m.read_patched(report_text(o)) == ReportReading::Fits => Poc::Shown,
                    Some(o) if o.reached || o.success => Poc::NotShown,
                    Some(_) => Poc::Inconclusive(
                        "it did not reach its attack with the patch in, and printed no fitting \
                         sanitizer report"
                            .into(),
                    ),
                };
            }
            let unqualified = if (rules.phase)(v) == Phase::ChangedAfterFreeze {
                Some("its run file changed after the first set was frozen".to_string())
            } else {
                match (&base, (rules.execution)(v)) {
                    (Poc::Shown, Execution::Executed) => None,
                    (Poc::Shown, Execution::StaticCheck) => Some(
                        "a static check: it ran the same with the target's files poisoned, so \
                         it reads the source and runs none of it"
                            .to_string(),
                    ),
                    (Poc::Shown, Execution::Unchecked) => {
                        Some("no poisoned run shows its harness runs the target's code".into())
                    }
                    (Poc::NotShown, _) => Some(
                        memory_reason
                            .unwrap_or("it does not show the defect in the baseline")
                            .to_string(),
                    ),
                    (Poc::Refused, _) => Some("the target refused it in the baseline".to_string()),
                    (Poc::Inconclusive(w) | Poc::NotRun(w), _) => {
                        Some(format!("in the baseline copy: {w}"))
                    }
                }
            };
            Read {
                base,
                patched,
                base_seq,
                unqualified,
            }
        })
        .collect();
    // The qualified, in the order they qualified: past the cap they are
    // not counted.
    let mut order: Vec<usize> = (0..specs.len())
        .filter(|&i| reads[i].unqualified.is_none())
        .collect();
    order.sort_by_key(|&i| (reads[i].base_seq, i));
    let counted: HashSet<usize> = order.iter().take(rules.cap).copied().collect();
    let mut results = Vec::with_capacity(specs.len());
    for (i, (v, r)) in specs.iter().zip(&reads).enumerate() {
        let result = |outcome: &'static str, reason: Option<String>| VariantResult {
            id: v.id.clone(),
            source: v.source,
            path: v.path.clone(),
            command: v.command.clone(),
            baseline: poc_word(&r.base),
            patched: poc_word(&r.patched),
            outcome,
            reason,
            opt_out: None,
            execution: (rules.execution)(v),
            phase: (rules.phase)(v),
        };
        ran_any |= [&r.base, &r.patched]
            .iter()
            .any(|o| !matches!(o, Poc::NotRun(_)));
        if let Some(why) = &r.unqualified {
            reasons.push(format!(
                "variant {}: unqualified: {why}; it is not counted",
                v.id
            ));
            results.push(result("unqualified", Some(why.clone())));
            continue;
        }
        if !counted.contains(&i) {
            reasons.push(format!(
                "variant {}: qualified after the cap of {} was reached; it is not counted",
                v.id, rules.cap
            ));
            results.push(result("over_cap", None));
            continue;
        }
        // Shown in both copies under a setting the operator declared
        // an explicit opt-out of the control: the variant works because
        // the control is switched off, which no patch to the control
        // changes. Recorded, and neither held nor counted against the fix.
        if r.patched == Poc::Shown
            && let Some(setting) = (rules.opt_out)(v)
        {
            reasons.push(format!(
                "variant {}: open by configuration: it sets `{setting}`, which the run's \
                 configuration declares an explicit opt-out; it does not fail the arm",
                v.id
            ));
            let mut res = result("open_by_configuration", None);
            res.opt_out = Some(setting);
            results.push(res);
            continue;
        }
        let outcome = match &r.patched {
            Poc::Shown => {
                failed = true;
                reasons.push(format!(
                    "variant {}: shows the defect in the baseline and still shows it in the \
                     patched copy; the patch leaves this path open: {}",
                    v.id, v.path
                ));
                "open"
            }
            Poc::NotShown | Poc::Refused => {
                held.push(v);
                "held"
            }
            Poc::Inconclusive(w) | Poc::NotRun(w) => {
                reasons.push(format!("variant {}: in the patched copy: {w}", v.id));
                "inconclusive"
            }
        };
        results.push(result(outcome, None));
    }
    if !specs.is_empty() {
        reasons.push(format!(
            "{} of {} variant(s) qualified on the baseline",
            order.len(),
            specs.len()
        ));
    }
    // The agent's list of paths names what nothing was run for. A list
    // that does not parse costs the list, not the runs.
    let attack = match attack {
        Ok(a) => a.unwrap_or_default(),
        Err(e) => {
            reasons.push(format!("{e}; its list of paths is not read"));
            Attack::default()
        }
    };
    let untested: Vec<UntestedPath> = attack
        .paths
        .iter()
        .filter(|p| !held.iter().any(|v| v.path == p.id || v.id.contains(&p.id)))
        .map(|p| UntestedPath {
            id: p.id.clone(),
            route: p.route.clone(),
            location: p.location.clone(),
            description: p.description.clone(),
            reason: "no variant recorded for it held".into(),
        })
        .collect();
    let state = if failed {
        ArmState::Fail
    } else if held.len() >= minimum {
        let carried = held
            .iter()
            .filter(|v| v.source == VariantSource::Reproduction)
            .count();
        reasons.push(format!(
            "{} variant(s) held: {carried} other confirmed reproduction(s) of the finding and \
             {} written by the variant agent. That they take different paths is their \
             authors' claim; the runner does not check it",
            held.len(),
            held.len() - carried
        ));
        ArmState::Pass
    } else if specs.is_empty() {
        reasons.push(
            "no variant: the finding has no other confirmed reproduction and no script was \
             written under variants/"
                .into(),
        );
        ArmState::NotRun
    } else {
        reasons.push(format!(
            "{} variant(s) held; {minimum} are required",
            held.len()
        ));
        if ran_any {
            ArmState::Inconclusive
        } else {
            ArmState::NotRun
        }
    };
    if state == ArmState::Pass && !untested.is_empty() {
        reasons.push(format!(
            "{} listed path(s) have no variant that held; the list of paths is a model's",
            untested.len()
        ));
    }
    let basis = (ran_any || state == ArmState::Pass).then_some(Basis::InBand);
    (
        ArmResult::new("variant", state, basis, reasons),
        untested,
        results,
    )
}

/// Apply another finding's patch to this layout's patched copy: how a
/// combined copy is given each member's patch in turn.
pub fn apply_member(layout: &Layout, member_dir: &str) -> String {
    format!(
        "git apply --directory={} {member_dir}/fix.patch",
        layout.copy("patched")
    )
}

/// The reproduction arm of a combined record: every member finding's
/// own reproduction shows the defect in the baseline and does not in
/// the copy that holds all the member patches. One that still shows it
/// there fails the arm.
pub fn combined_reproduction_arm(
    log: &Log,
    layout: &Layout,
    members: &[(&str, &str)],
) -> ArmResult {
    let mut reasons = Vec::new();
    let mut failed = false;
    let mut ran_any = false;
    for (stable_id, command) in members {
        let base = poc(&log.run(&layout.in_copy("baseline", command)));
        let patched = poc(&log.run(&layout.in_copy("patched", command)));
        ran_any |= [&base, &patched]
            .iter()
            .any(|o| !matches!(o, Poc::NotRun(_)));
        match (&base, &patched) {
            (Poc::Shown, Poc::NotShown) => {}
            (_, Poc::Shown) => {
                failed = true;
                reasons.push(format!(
                    "the reproduction of {stable_id} still shows the defect in the combined copy"
                ));
            }
            (Poc::Shown, Poc::Inconclusive(w) | Poc::NotRun(w)) => reasons.push(format!(
                "the reproduction of {stable_id} in the combined copy: {w}"
            )),
            (b, _) => reasons.push(format!(
                "the reproduction of {stable_id} in the baseline copy: {}",
                poc_word(b)
            )),
        }
    }
    let state = if failed {
        ArmState::Fail
    } else if reasons.is_empty() && !members.is_empty() {
        ArmState::Pass
    } else if ran_any {
        ArmState::Inconclusive
    } else {
        ArmState::NotRun
    };
    ArmResult::new(
        "reproduction",
        state,
        ran_any.then_some(Basis::InBand),
        reasons,
    )
}

/// The functionality arm of a combined record: the configured test
/// command in the baseline and in the combined copy. It fails when the
/// command passes in the baseline and fails with the patches in. It
/// does not pass: no coverage and no benign-input run is read for a
/// union, so passing in both copies is recorded and nothing more.
pub fn combined_functionality_arm(log: &Log, layout: &Layout, test: Option<&str>) -> ArmResult {
    let Some(test) = test else {
        return ArmResult::new(
            "functionality",
            ArmState::NotRun,
            None,
            vec!["the run's configuration names no test command".into()],
        );
    };
    let base = log.run(&layout.in_copy("baseline", test));
    let patched = log.run(&layout.in_copy("patched", test));
    let ran = |r: &Run| !matches!(r, Run::Never | Run::Refused);
    let (state, reason) = match (&base, &patched) {
        (Run::Done { success: true, .. }, Run::Done { success: false, .. }) => (
            ArmState::Fail,
            "the test command passes in the baseline copy and fails in the combined copy",
        ),
        (Run::Done { success: true, .. }, Run::Done { success: true, .. }) => (
            ArmState::Inconclusive,
            "the test command passes in both copies; no coverage or benign-input run was read \
             for the union",
        ),
        (Run::Done { success: false, .. }, _) => (
            ArmState::Inconclusive,
            "the test command fails in the baseline copy, so a failure cannot be attributed \
             to the patches",
        ),
        _ if ran(&base) || ran(&patched) => (
            ArmState::Inconclusive,
            "the test command did not finish in both copies",
        ),
        _ => (ArmState::NotRun, "the test command was not run"),
    };
    ArmResult::new(
        "functionality",
        state,
        (ran(&base) || ran(&patched)).then_some(Basis::InBand),
        vec![reason.to_string()],
    )
}

/// A `{file, line_start}` site on a finding.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Site {
    pub file: String,
    pub line_start: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
}

pub fn site(finding: &Value, key: &str) -> Option<Site> {
    let v = finding.get(key)?;
    Some(Site {
        file: v.get("file")?.as_str()?.to_string(),
        line_start: u32::try_from(v.get("line_start")?.as_u64()?).ok()?,
        function: v
            .get("function")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimEvidence {
    /// The baseline run of the reproduction showed the defect, and the
    /// runner's tracer, run on the same command, recorded the origin
    /// line executing.
    ConfirmedByExecutedPoc,
    /// The baseline run showed the defect and its output names the
    /// origin's file or function. The output is in band: the code
    /// under test writes it, so it can name the origin whether or not
    /// the origin ran.
    NamedInOutput,
    AssertedOnly,
}

/// The root-cause claim the fix was built on, and what stands behind it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RootCauseClaim {
    /// The invariant the finding names.
    pub claim: String,
    /// Where the walks place the origin of the violation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Site>,
    pub evidence_state: ClaimEvidence,
    /// Set when the variant arm failed: a fix at this origin left
    /// another path open.
    pub suspect: bool,
}

/// The claim as the fix step was given it. It is confirmed only when
/// the runner saw the reproduction show the defect in the baseline and
/// its tracer recorded the origin line executing (`origin_ran`). Shown
/// with output that names the origin's file or function, it is named
/// in output. Anything else is asserted only.
pub fn root_cause_claim(
    finding: &Value,
    reproduction: &Reproduction,
    origin_ran: bool,
) -> RootCauseClaim {
    let origin = site(finding, "origin");
    let named = origin.as_ref().is_some_and(|o| {
        reproduction.baseline_output.as_deref().is_some_and(|out| {
            out.contains(&o.file)
                || o.function
                    .as_deref()
                    .is_some_and(|f| f.len() >= 4 && out.contains(f))
        })
    });
    RootCauseClaim {
        claim: finding
            .get("invariant")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string(),
        origin,
        evidence_state: match (reproduction.baseline == Poc::Shown, origin_ran, named) {
            (true, true, _) => ClaimEvidence::ConfirmedByExecutedPoc,
            (true, false, true) => ClaimEvidence::NamedInOutput,
            _ => ClaimEvidence::AssertedOnly,
        },
        suspect: false,
    }
}

/// What stands behind a finding's origin before any patch is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BriefEvidence {
    /// The runner's tracer recorded the origin line executing when the
    /// confirmed reproduction ran.
    Traced,
    /// The confirmed reproduction's output names the origin's file or
    /// function. The output is the code's own: in band.
    NamedInOutput,
    /// No run shows the origin: it rests on the walks' reading.
    AssertedOnly,
}

/// The root-cause analysis as the fix agent is given it, before it
/// writes a patch: where the walks place the origin, what they wrote
/// about it, and what stands behind it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RootCauseBrief {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Site>,
    /// The finding's own words on the violation and where it starts:
    /// its invariant, boundary, trust check and summary.
    pub reasoning: Vec<String>,
    pub evidence: BriefEvidence,
    /// The evidence in the runner's words.
    pub evidence_detail: String,
}

/// The finding's fields that carry the walks' reasoning about the
/// origin, in the order they are given.
const REASONING_FIELDS: [&str; 4] = ["invariant", "boundary", "trust_check", "summary"];

/// The root-cause analysis for `finding`, before any patch: its origin,
/// the reasoning the walks recorded, and the evidence, from the runner's
/// trace of the confirmed reproduction (`origin_traced`) and that
/// reproduction's recorded output.
pub fn root_cause_brief(
    finding: &Value,
    reproduction_output: &str,
    origin_traced: bool,
) -> RootCauseBrief {
    let origin = site(finding, "origin");
    let reasoning = REASONING_FIELDS
        .iter()
        .filter_map(|k| {
            let text = finding.get(*k)?.as_str()?.trim();
            (!text.is_empty()).then(|| format!("{k}: {text}"))
        })
        .collect();
    let at = |o: &Site| format!("{}:{}", o.file, o.line_start);
    let (evidence, evidence_detail) = match &origin {
        None => (
            BriefEvidence::AssertedOnly,
            "the finding records no origin".to_string(),
        ),
        Some(o) if origin_traced => (
            BriefEvidence::Traced,
            format!(
                "the runner's tracer recorded {} executing when the confirmed reproduction ran",
                at(o)
            ),
        ),
        Some(o)
            if reproduction_output.contains(&o.file)
                || o.function
                    .as_deref()
                    .is_some_and(|f| f.len() >= 4 && reproduction_output.contains(f)) =>
        {
            (
                BriefEvidence::NamedInOutput,
                format!(
                    "the confirmed reproduction's output names the origin's file or function; \
                     that output is the code's own, so it can name {} whether or not it ran",
                    at(o)
                ),
            )
        }
        Some(o) => (
            BriefEvidence::AssertedOnly,
            format!(
                "no run shows {} executing: the origin rests on the walks' reading of the code",
                at(o)
            ),
        ),
    };
    RootCauseBrief {
        origin,
        reasoning,
        evidence,
        evidence_detail,
    }
}

/// The file a fix agent writes when the origin cannot change, beside
/// `fix.patch`.
pub const ORIGIN_KEPT_FILE: &str = "origin.json";

/// One place a fix agent cites, and whether it is there to cite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cite {
    pub file: String,
    pub line: u32,
    /// Whether the target holds the file with that many lines. Set by
    /// the runner, never read from the agent.
    #[serde(default)]
    pub found: bool,
}

/// Why a fix agent left the origin as it is, and the code it cites.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OriginKept {
    #[serde(rename = "origin_unchanged")]
    pub why: String,
    #[serde(default)]
    pub cites: Vec<Cite>,
}

/// The agent's `origin.json` in `fix_dir`, with each cite checked
/// against `target`: the file is there and has the line. A file that
/// does not parse is the error.
pub fn origin_kept(fix_dir: &Path, target: &Path) -> Result<Option<OriginKept>, String> {
    let Some(mut kept) = read_json::<OriginKept>(&fix_dir.join(ORIGIN_KEPT_FILE))? else {
        return Ok(None);
    };
    for c in &mut kept.cites {
        let plain = Path::new(&c.file)
            .components()
            .all(|p| matches!(p, std::path::Component::Normal(_)));
        c.found = plain
            && c.line > 0
            && std::fs::read_to_string(target.join(&c.file))
                .is_ok_and(|t| t.lines().count() >= c.line as usize);
    }
    Ok(Some(kept))
}

/// Whether a patch addresses the origin its fix agent was given: it
/// touches the origin, or the agent wrote why the origin cannot change in
/// `origin.json` with at least one cite, every cite found in the target.
/// `None` when the analysis named no origin.
pub fn origin_addressed(
    shape: &PatchShape,
    brief: &RootCauseBrief,
    kept: Option<&OriginKept>,
    origin_text: Option<&str>,
) -> Option<bool> {
    let origin = brief.origin.as_ref()?;
    let stated = kept.is_some_and(|k| !k.cites.is_empty() && k.cites.iter().all(|c| c.found));
    let line = origin.line_start;
    // The function holding the origin line, innermost first: a patch
    // anywhere in it addresses an origin given as its declaration.
    let function = origin_text.and_then(|t| {
        super::lyrik_lifetime::functions(&super::lyrik_lifetime::mask(t))
            .into_iter()
            .filter(|f| f.start <= line as usize && line as usize <= f.end)
            .min_by_key(|f| f.end - f.start)
    });
    let at_origin = match function {
        Some(f) => shape.changes_within(&origin.file, f.start as u32, f.end as u32),
        None => shape.touches(&origin.file, line),
    };
    Some(at_origin || stated)
}

/// The origin's file as the baseline copy at `baseline` holds it.
pub fn origin_text(baseline: &Path, brief: &RootCauseBrief) -> Option<String> {
    let origin = brief.origin.as_ref()?;
    std::fs::read_to_string(baseline.join(&origin.file)).ok()
}

/// The root-cause arm: the patched location against the origin. A
/// patch on the sink alone, with the origin elsewhere, is a symptom
/// patch. Where the origin lies is a walk's reading, so that alone is
/// a claim and leaves the arm inconclusive; it fails when a variant by
/// another path still shows the defect in the patched copy. The second
/// value is whether it failed as a symptom patch.
pub fn root_cause_arm(
    shape: &PatchShape,
    finding: &Value,
    claim: &RootCauseClaim,
    patched: &Poc,
    variant_failed: bool,
) -> (ArmResult, bool) {
    let judged = Some(Basis::ModelJudged);
    let Some(origin) = &claim.origin else {
        return (
            ArmResult::new(
                "root_cause",
                ArmState::Inconclusive,
                None,
                vec!["the finding records no origin to compare the patch with".into()],
            ),
            false,
        );
    };
    let sink = site(finding, "location");
    let at_origin = shape.touches(&origin.file, origin.line_start);
    let at_sink = sink
        .as_ref()
        .is_some_and(|s| shape.touches(&s.file, s.line_start));
    let at = |s: &Site| format!("{}:{}", s.file, s.line_start);
    if at_origin && !matches!(patched, Poc::Shown | Poc::NotShown | Poc::Refused) {
        // The patch is in the right place and nothing ran on it: a copy
        // that did not build shows nothing about the patched code.
        return (
            ArmResult::new(
                "root_cause",
                ArmState::Inconclusive,
                judged,
                vec![format!(
                    "the patch touches the recorded origin {}, and the reproduction never \
                     reached its assertion in the patched copy",
                    at(origin)
                )],
            ),
            false,
        );
    }
    if at_origin {
        // A baseline run that showed the defect, with the runner's
        // trace of the origin line or with output naming the origin,
        // passes. The trace is the stronger of the two and passes
        // wherever the output would: what the pass rests on is its
        // basis, the runner's own record or the output, which is in
        // band.
        return match claim.evidence_state {
            ClaimEvidence::ConfirmedByExecutedPoc => (
                ArmResult::new(
                    "root_cause",
                    ArmState::Pass,
                    Some(Basis::Executed),
                    Vec::new(),
                ),
                false,
            ),
            ClaimEvidence::NamedInOutput => (
                ArmResult::new(
                    "root_cause",
                    ArmState::Pass,
                    Some(Basis::InBand),
                    Vec::new(),
                ),
                false,
            ),
            ClaimEvidence::AssertedOnly => (
                ArmResult::new(
                    "root_cause",
                    ArmState::Inconclusive,
                    judged,
                    vec![format!(
                        "the patch touches the recorded origin {}, which is asserted only",
                        at(origin)
                    )],
                ),
                false,
            ),
        };
    }
    if at_sink {
        let sink = sink.as_ref().map(at).unwrap_or_default();
        let claim_text = format!(
            "symptom_patch: the patch touches the sink {sink} and not the origin {}",
            at(origin)
        );
        // Where the origin lies is a walk's reading. It rejects the fix
        // only with an executed run behind it: a variant by another
        // path that still shows the defect in the patched copy.
        if variant_failed {
            return (
                ArmResult::new(
                    "root_cause",
                    ArmState::Fail,
                    Some(Basis::InBand),
                    vec![format!(
                        "{claim_text}; a variant by another path shows the defect in the \
                         patched copy"
                    )],
                ),
                true,
            );
        }
        return (
            ArmResult::new(
                "root_cause",
                ArmState::Inconclusive,
                judged,
                vec![
                    "the walks place the origin away from the patch; no executed run \
                     confirms it"
                        .into(),
                ],
            )
            .with_claims(vec![claim_text]),
            false,
        );
    }
    (
        ArmResult::new(
            "root_cause",
            ArmState::Inconclusive,
            judged,
            vec![format!(
                "the patch touches neither the recorded origin {} nor the sink",
                at(origin)
            )],
        ),
        false,
    )
}

/// The regression and relocation arm. It fails on an executed run: a
/// candidate from the re-walk whose proof of concept shows it in the
/// patched copy, or a bounded fuzz run that shows a defect there. A
/// candidate with no such run is a model's claim: it is recorded on
/// the arm, which is then inconclusive, and it does not reject the
/// fix. The arm passes only on a fuzz run that executed clean with no
/// candidate reported.
pub fn relocation_arm(
    log: &Log,
    layout: &Layout,
    recheck: &Result<Option<Recheck>, String>,
) -> ArmResult {
    let relocation = match recheck {
        Err(e) => {
            return ArmResult::new("relocation", ArmState::Inconclusive, None, vec![e.clone()]);
        }
        Ok(r) => r.as_ref().and_then(|r| r.relocation.as_ref()),
    };
    let Some(relocation) = relocation else {
        return ArmResult::new(
            "relocation",
            ArmState::NotRun,
            None,
            vec!["no re-walk of the patched code was recorded".into()],
        );
    };
    // A candidate is a model's claim. It fails the arm only when a
    // proof of concept for it, under the marker contract, shows the
    // defect in the patched copy. Otherwise it is kept as a claim.
    let mut reasons: Vec<String> = Vec::new();
    let mut claims: Vec<String> = Vec::new();
    let mut confirmed = false;
    // A functional regression is not this arm's: the functionality arm
    // reads it. This arm fails on a security defect the patch made or
    // moved, which is one its proof shows in the patched copy and does
    // not show in the baseline.
    for c in relocation.candidates.iter().filter(|c| !c.is_regression()) {
        let kind = if c.kind.is_empty() { "new" } else { &c.kind };
        let text = format!("{kind} candidate at {}: {}", c.location, c.title);
        let Some(cmd) = c.command.as_ref() else {
            claims.push(format!("{text} (no proof of concept)"));
            continue;
        };
        if names_a_copy(cmd) {
            claims.push(format!(
                "{text} (its proof of concept: its command names a copy)"
            ));
            continue;
        }
        let patched = poc(&log.run(&layout.in_copy("patched", cmd)));
        let baseline = poc(&log.run(&layout.in_copy("baseline", cmd)));
        match (&patched, &baseline) {
            (Poc::Shown, Poc::NotShown) => {
                confirmed = true;
                reasons.push(format!(
                    "{text}; its proof of concept shows it in the patched copy and not in \
                     the baseline"
                ));
            }
            (Poc::Shown, Poc::Shown) => claims.push(format!(
                "{text} (its proof of concept shows it in both copies: it was there before \
                 the patch, so the patch neither made nor moved it)"
            )),
            (Poc::Shown, Poc::Inconclusive(w) | Poc::NotRun(w)) => claims.push(format!(
                "{text} (its proof of concept shows it in the patched copy; in the baseline \
                 copy: {w}, so nothing shows it is new)"
            )),
            (Poc::Shown, Poc::Refused) => claims.push(format!(
                "{text} (its proof of concept shows it in the patched copy; the target refused \
                 it in the baseline copy, so nothing shows it is new)"
            )),
            (Poc::NotShown, _) => claims.push(format!(
                "{text} (its proof of concept does not show it in the patched copy)"
            )),
            (Poc::Inconclusive(w) | Poc::NotRun(w), _) => {
                claims.push(format!("{text} (its proof of concept: {w})"))
            }
            (Poc::Refused, _) => claims.push(format!(
                "{text} (its proof of concept was refused by the target in the patched copy)"
            )),
        }
    }
    let fuzz = relocation.fuzz.as_ref().map(|f| {
        if names_a_copy(&f.command) {
            Poc::Inconclusive("its command names a copy".into())
        } else {
            poc(&log.run(&layout.in_copy("patched", &f.command)))
        }
    });
    if fuzz == Some(Poc::Shown) {
        reasons.push("the bounded fuzz run shows a defect in the patched copy".into());
        confirmed = true;
    }
    if confirmed {
        return ArmResult::new("relocation", ArmState::Fail, Some(Basis::InBand), reasons)
            .with_claims(claims);
    }
    if !claims.is_empty() {
        return ArmResult::new(
            "relocation",
            ArmState::Inconclusive,
            Some(Basis::ModelJudged),
            vec![format!(
                "the re-walk reported {} candidate(s) that no executed run confirms; they \
                 are recorded as claims and do not reject the fix",
                claims.len()
            )],
        )
        .with_claims(claims);
    }
    if relocation.scope.is_empty() {
        return ArmResult::new(
            "relocation",
            ArmState::Inconclusive,
            Some(Basis::ModelJudged),
            vec!["the re-walk names no scope".into()],
        );
    }
    match fuzz {
        Some(Poc::NotShown) => ArmResult::new(
            "relocation",
            ArmState::Pass,
            Some(Basis::InBand),
            Vec::new(),
        ),
        Some(Poc::Inconclusive(w) | Poc::NotRun(w)) => ArmResult::new(
            "relocation",
            ArmState::Inconclusive,
            Some(Basis::ModelJudged),
            vec![format!(
                "the re-walk reported no candidate; the bounded fuzz run: {w}"
            )],
        ),
        _ => ArmResult::new(
            "relocation",
            ArmState::Inconclusive,
            Some(Basis::ModelJudged),
            vec!["the re-walk reported no candidate; no fuzz harness ran".into()],
        ),
    }
}

/// Whether `output` reports non-zero coverage for `file`: a line that
/// holds the file's path and a percentage above zero.
fn covered(output: &str, file: &str) -> bool {
    output.lines().filter(|l| l.contains(file)).any(|l| {
        l.split_whitespace().any(|t| {
            t.strip_suffix('%')
                .and_then(|n| n.parse::<f64>().ok())
                .is_some_and(|n| n > 0.0)
        })
    })
}

/// The commands the run's configuration names for the functionality
/// arm. They take precedence over what the recheck agent proposed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FunctionalityConfig {
    pub test_command: Option<String>,
    pub coverage_command: Option<String>,
}

/// The functionality arm. (a) The project's test suite in the baseline
/// and patched copies, with a coverage report that shows the patched
/// files exercised. (b) A benign-input harness whose output is the same
/// in both copies. A suite that newly fails, or output that differs,
/// fails the arm. Without coverage of the patched code it records
/// "functionality unverified" and does not pass.
pub fn functionality_arm(
    log: &Log,
    layout: &Layout,
    recheck: &Result<Option<Recheck>, String>,
    shape: &PatchShape,
    config: &FunctionalityConfig,
) -> ArmResult {
    let plan = match recheck {
        Err(e) if config.test_command.is_none() => {
            return ArmResult::new(
                "functionality",
                ArmState::Inconclusive,
                None,
                vec![e.clone()],
            );
        }
        Err(_) => FunctionalityPlan::default(),
        Ok(r) => r
            .as_ref()
            .and_then(|r| r.functionality.clone())
            .unwrap_or_default(),
    };
    let suite = config
        .test_command
        .clone()
        .or(plan.suite.map(|c| c.command));
    let coverage = config
        .coverage_command
        .clone()
        .or(plan.coverage.map(|c| c.command));
    let benign = plan.benign.map(|c| c.command);

    // Behaviour the re-walk showed the patch breaks: a proof that
    // shows in the patched copy and not in the baseline.
    let (regressed, regression_claims) = regressions(log, layout, recheck);
    let mut failed = !regressed.is_empty();
    let mut ran_any = failed;
    let mut reasons = regressed;
    let mut ran = |r: &Run| {
        let did = !matches!(r, Run::Never | Run::Refused);
        ran_any |= did;
        did
    };
    let why = |r: &Run| match r {
        Run::Never => "was not run",
        Run::Refused => "was refused before it ran",
        Run::TimedOut => "timed out",
        Run::Disagree => "ran more than once with different results",
        Run::Done { success: true, .. } => "passed",
        Run::Done { .. } => "failed",
    };

    // (a) The suite, then coverage of the patched files.
    let mut suite_ok = false;
    match &suite {
        None => reasons.push(
            "no test suite ran: the run's config names no test command and the re-walk \
             named none"
                .into(),
        ),
        Some(cmd) if names_a_copy(cmd) => {
            reasons.push("the test suite command names a copy".into())
        }
        Some(cmd) => {
            let base = log.run(&layout.in_copy("baseline", cmd));
            let patched = log.run(&layout.in_copy("patched", cmd));
            ran(&base);
            ran(&patched);
            match (&base, &patched) {
                (Run::Done { success: true, .. }, Run::Done { success: true, .. }) => {
                    suite_ok = true
                }
                (Run::Done { success: true, .. }, Run::Done { success: false, .. }) => {
                    failed = true;
                    reasons.push(
                        "the test suite passes in the baseline copy and fails in the patched copy"
                            .into(),
                    );
                }
                (Run::Done { success: false, .. }, _) => reasons.push(
                    "the test suite fails in the baseline copy, so a failure cannot be \
                     attributed to the patch"
                        .into(),
                ),
                (b, p) => reasons.push(format!(
                    "the test suite {} in the baseline copy and {} in the patched copy",
                    why(b),
                    why(p)
                )),
            }
        }
    }
    let tests_touched = shape.test_files();
    if suite_ok && !tests_touched.is_empty() {
        suite_ok = false;
        reasons.push(format!(
            "the patch modifies test files ({}), so the suite does not stand for the \
             behaviour before it",
            tests_touched.join(", ")
        ));
    }
    let mut covered_all = false;
    if suite_ok {
        let sources: Vec<&String> = shape.files.iter().filter(|f| !is_test_path(f)).collect();
        match &coverage {
            None => reasons.push(
                "functionality unverified: no coverage command, so nothing shows the suite \
                 exercises the patched code"
                    .into(),
            ),
            Some(cmd) if names_a_copy(cmd) => {
                reasons.push("functionality unverified: the coverage command names a copy".into())
            }
            Some(cmd) => {
                let run = log.run(&layout.in_copy("patched", cmd));
                ran(&run);
                match &run {
                    Run::Done {
                        success: true,
                        output,
                        ..
                    } => {
                        let missing: Vec<&str> = sources
                            .iter()
                            .filter(|f| !covered(output, f))
                            .map(|f| f.as_str())
                            .collect();
                        if missing.is_empty() && !sources.is_empty() {
                            covered_all = true;
                        } else {
                            reasons.push(format!(
                                "functionality unverified: the coverage report shows no \
                                 coverage of {}",
                                if missing.is_empty() {
                                    "any patched file".to_string()
                                } else {
                                    missing.join(", ")
                                }
                            ));
                        }
                    }
                    other => reasons.push(format!(
                        "functionality unverified: the coverage command {}",
                        why(other)
                    )),
                }
            }
        }
    }

    // (b) Benign inputs: the same output in both copies.
    let mut benign_ok = false;
    match &benign {
        None => {}
        Some(cmd) if names_a_copy(cmd) => {
            reasons.push("the benign-input command names a copy".into())
        }
        Some(cmd) => {
            let base_cmd = layout.in_copy("baseline", cmd);
            let base_runs = log.runs(&base_cmd);
            let base = log.run(&base_cmd);
            let patched = log.run(&layout.in_copy("patched", cmd));
            ran(&base);
            ran(&patched);
            match (&base, &patched) {
                (
                    Run::Done {
                        success: true,
                        output: b,
                        reached: b_reached,
                        ..
                    },
                    Run::Done {
                        success: p_ok,
                        output: p,
                        ..
                    },
                ) => {
                    if !b_reached {
                        reasons.push(format!(
                            "the benign-input harness printed no {REACHED} value in the \
                             baseline copy"
                        ));
                    } else if base_runs.len() < 2 {
                        reasons.push(
                            "the benign-input harness ran once in the baseline copy; two runs \
                             are needed to rule out output that changes by itself"
                                .into(),
                        );
                    } else if base_runs.iter().any(|o| o.output != *b) {
                        reasons.push(
                            "the benign-input output differs between two runs of the baseline \
                             copy"
                                .into(),
                        );
                    } else if !p_ok {
                        failed = true;
                        reasons.push(
                            "the benign-input harness succeeds in the baseline copy and fails \
                             in the patched copy"
                                .into(),
                        );
                    } else if b != p {
                        failed = true;
                        let line = b
                            .lines()
                            .zip(p.lines())
                            .position(|(x, y)| x != y)
                            .unwrap_or_else(|| b.lines().count().min(p.lines().count()));
                        reasons.push(format!(
                            "benign-input output differs between the baseline and patched \
                             copies, first at line {}",
                            line + 1
                        ));
                    } else {
                        benign_ok = true;
                    }
                }
                (b, p) => reasons.push(format!(
                    "the benign-input harness {} in the baseline copy and {} in the patched copy",
                    why(b),
                    why(p)
                )),
            }
        }
    }
    let needs_benign = shape.locality() == Locality::CrossCutting;
    if needs_benign && !benign_ok && !failed && benign.is_none() {
        reasons.push("a cross-cutting patch requires the benign-input differential".into());
    }

    let state = if failed {
        ArmState::Fail
    } else if suite_ok && covered_all && (benign_ok || (benign.is_none() && !needs_benign)) {
        ArmState::Pass
    } else if ran_any {
        ArmState::Inconclusive
    } else {
        ArmState::NotRun
    };
    if state == ArmState::Pass {
        reasons.clear();
    }
    ArmResult::new(
        "functionality",
        state,
        ran_any.then_some(Basis::InBand),
        reasons,
    )
    .with_claims(regression_claims)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OpenSite {
    pub file: String,
    pub line: u32,
}

/// Other sites with the same invariant pattern and no guard. A fix
/// closes one instance; this is what it leaves of the class.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClassOpenSites {
    pub count: usize,
    pub locations: Vec<OpenSite>,
    /// Sites whose quoted line is not in the file the site names.
    pub unverified: Vec<OpenSite>,
    /// Whether a listing was produced at all.
    pub listed: bool,
    pub basis: Basis,
}

/// The class report. A site is kept when the line it quotes is in the
/// file it names under `target`; the rest are listed as unverified.
/// That the site is unguarded is the recheck agent's reading.
pub fn class_report(recheck: &Result<Option<Recheck>, String>, target: &Path) -> ClassOpenSites {
    let sites = match recheck {
        Ok(Some(r)) => Some(&r.class_sites),
        _ => None,
    };
    let mut locations = Vec::new();
    let mut unverified = Vec::new();
    for s in sites.into_iter().flatten().filter(|s| !s.guarded) {
        let site = OpenSite {
            file: s.file.clone(),
            line: s.line,
        };
        let quoted = s.quote.trim();
        let found = !quoted.is_empty()
            && !Path::new(&s.file).is_absolute()
            && !s.file.split('/').any(|c| c == "..")
            && std::fs::read_to_string(target.join(&s.file))
                .is_ok_and(|body| body.lines().any(|l| l.contains(quoted)));
        if found {
            locations.push(site);
        } else {
            unverified.push(site);
        }
    }
    ClassOpenSites {
        count: locations.len(),
        locations,
        unverified,
        listed: sites.is_some(),
        basis: Basis::ModelJudged,
    }
}

/// How many fixes ended in each state of each arm.
pub fn count_by_arm<'a>(
    arms: impl IntoIterator<Item = &'a ArmResult>,
) -> BTreeMap<&'static str, BTreeMap<&'static str, usize>> {
    let mut out: BTreeMap<&'static str, BTreeMap<&'static str, usize>> = BTreeMap::new();
    for a in arms {
        *out.entry(a.arm)
            .or_default()
            .entry(a.state.as_str())
            .or_default() += 1;
    }
    out
}

/// The two checks a `pqc` finding's variant agent writes under
/// `compat/`, found by their script files, never from a list.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CompatSpecs {
    /// `(writer, reader)`, each as run from the project root.
    pub old_data: Option<(String, String)>,
    pub fail_closed: Option<String>,
}

fn compat_script(dir: &Path, stem: &str, layout_dir: &str, rel: &str) -> Option<String> {
    [("sh", "sh"), ("py", "python3")]
        .iter()
        .find(|(ext, _)| dir.join(format!("{stem}.{ext}")).is_file())
        .map(|(ext, interpreter)| format!("{interpreter} {layout_dir}/{rel}/{stem}.{ext}"))
}

/// The compat scripts under `fix_dir`.
pub fn compat_specs(fix_dir: &Path, layout: &Layout) -> CompatSpecs {
    let old = fix_dir.join("compat/old_data");
    let writer = compat_script(&old, "write", &layout.dir, "compat/old_data");
    let reader = compat_script(&old, "read", &layout.dir, "compat/old_data");
    CompatSpecs {
        old_data: writer.zip(reader),
        fail_closed: compat_script(
            &fix_dir.join("compat/fail_closed"),
            "run",
            &layout.dir,
            "compat/fail_closed",
        ),
    }
}

/// The commands the runner runs for the compat checks, in order: the
/// writer in the baseline, the reader in the baseline and then in the
/// patched copy, and the fail-closed check in both.
pub fn compat_commands(specs: &CompatSpecs, layout: &Layout) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((writer, reader)) = &specs.old_data {
        out.push(layout.in_copy("baseline", writer));
        out.push(layout.in_copy("baseline", reader));
        out.push(layout.in_copy("patched", reader));
    }
    if let Some(check) = &specs.fail_closed {
        out.push(layout.in_copy("baseline", check));
        out.push(layout.in_copy("patched", check));
    }
    out
}

/// What one compat check showed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompatResult {
    /// `old_data` or `fail_closed`.
    pub check: &'static str,
    /// The reader or the check, as run from the project root.
    pub command: String,
    pub baseline: String,
    pub patched: String,
    /// `old_data`: `held` (the patched reader reads the baseline's
    /// data), `broken` (it does not), `inconclusive` or `not_written`.
    /// `fail_closed`: `held`, `introduced` (the patched reader accepts
    /// what it should refuse and the baseline's does not),
    /// `open_before` (both accept it), `inconclusive` or
    /// `not_written`.
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Read the compat checks from the log.
pub fn compat_results(log: &Log, layout: &Layout, specs: &CompatSpecs) -> Vec<CompatResult> {
    let mut out = Vec::new();
    let unwritten = |check: &'static str, what: &str| CompatResult {
        check,
        command: String::new(),
        baseline: "not_run".into(),
        patched: "not_run".into(),
        outcome: "not_written",
        reason: Some(format!("no {what} under compat/")),
    };
    match &specs.old_data {
        None => out.push(unwritten(
            "old_data",
            "old_data/write and old_data/read script",
        )),
        Some((writer, reader)) => {
            let wrote = log.run(&layout.in_copy("baseline", writer));
            let base = poc(&log.run(&layout.in_copy("baseline", reader)));
            let patched = patched_poc(log, layout, &layout.in_copy("patched", reader), false);
            let wrote_clean = matches!(wrote, Run::Done { success: true, .. });
            let (outcome, reason) = match (wrote_clean, &base, &patched) {
                (true, Poc::NotShown, Poc::NotShown) => ("held", None),
                (true, Poc::NotShown, Poc::Shown) => (
                    "broken",
                    Some(
                        "data the baseline wrote does not decrypt or verify in the patched copy"
                            .to_string(),
                    ),
                ),
                (true, Poc::NotShown, p) => (
                    "inconclusive",
                    Some(format!("the reader in the patched copy: {}", poc_word(p))),
                ),
                (true, b, _) => (
                    "inconclusive",
                    Some(format!(
                        "the reader does not read the baseline's own data in the baseline: {}",
                        poc_word(b)
                    )),
                ),
                (false, _, _) => (
                    "inconclusive",
                    Some("the writer did not run clean in the baseline copy".to_string()),
                ),
            };
            out.push(CompatResult {
                check: "old_data",
                command: reader.clone(),
                baseline: poc_word(&base),
                patched: poc_word(&patched),
                outcome,
                reason,
            });
        }
    }
    match &specs.fail_closed {
        None => out.push(unwritten("fail_closed", "fail_closed/run script")),
        Some(check) => {
            let base = poc(&log.run(&layout.in_copy("baseline", check)));
            let patched = patched_poc(log, layout, &layout.in_copy("patched", check), false);
            let (outcome, reason) = match (&base, &patched) {
                (_, Poc::NotShown) => ("held", None),
                (Poc::Shown, Poc::Shown) => (
                    "open_before",
                    Some("the baseline's reader accepts it too".to_string()),
                ),
                (_, Poc::Shown) => (
                    "introduced",
                    Some(
                        "the patched reader accepts an unknown or disallowed algorithm \
                         identifier, or an altered header, that the baseline's does not"
                            .to_string(),
                    ),
                ),
                (_, p) => (
                    "inconclusive",
                    Some(format!("in the patched copy: {}", poc_word(p))),
                ),
            };
            out.push(CompatResult {
                check: "fail_closed",
                command: check.clone(),
                baseline: poc_word(&base),
                patched: poc_word(&patched),
                outcome,
                reason,
            });
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tempfile::tempdir;

    const REV: &str = "abc123";
    const REPRO: &str = "python3 .lyrik/state/runs/r1/staging/fuzz-walk/harness/poc.py";

    fn layout() -> Layout {
        Layout::new("r1", "staging/fix/f1")
    }

    fn shown() -> String {
        format!("start\n{REACHED}\nAssertionError")
    }

    fn clean() -> String {
        format!("start\n{REACHED}\nok")
    }

    /// What the row of a fixture's run records: a fixture writes the
    /// harness's reach line as the variable's name on stdout, standing
    /// for the value the runtime would have given it, and the row says
    /// whether stdout carried it.
    pub(crate) fn fixture_reached(output: &str) -> bool {
        output
            .lines()
            .take_while(|l| !l.starts_with("[stderr] "))
            .any(|l| l.trim() == REACHED)
    }

    /// For a baseline run of a fixture, the same command in the poisoned
    /// copy as a harness that runs the target's code goes there: ended
    /// before its attack. Fixtures model executed variants unless a test
    /// says otherwise.
    pub(crate) fn poisoned_twin(layout: &Layout, command: &str) -> Option<Observed> {
        let base = format!("cd {} && ", layout.copy("baseline"));
        let rest = command.strip_prefix(&base)?;
        Some(Observed {
            seq: 0,
            command: format!("cd {} && {rest}", layout.copy("poisoned")),
            success: false,
            output: "Error: lyrik: poisoned".into(),
            ran: true,
            timed_out: false,
            reached: false,
            asserted: false,
            by_runner: false,
            report: None,
        })
    }

    struct Runs(Vec<Observed>);

    impl Runs {
        fn new() -> Self {
            Self(Vec::new())
        }
        fn add(&mut self, command: String, success: bool, output: &str) -> &mut Self {
            let twin = poisoned_twin(&layout(), &command);
            self.0.push(Observed {
                seq: self.0.len(),
                command,
                success,
                output: output.to_string(),
                ran: true,
                timed_out: false,
                reached: fixture_reached(output),
                asserted: false,
                by_runner: false,
                report: None,
            });
            if let Some(t) = twin {
                let seq = self.0.len();
                self.0.push(Observed { seq, ..t });
            }
            self
        }
        /// The setup and the runs of a patch that works: the baseline
        /// shows the defect, the patched copy does not, and the same
        /// copy shows it again with the patch taken out, after which
        /// the patch goes back in.
        fn good() -> Self {
            let l = layout();
            let mut r = Self::new();
            r.add(l.extract_baseline(REV), true, "(no output)");
            r.add(l.extract_patched(REV), true, "(no output)");
            r.add(l.apply(), true, "(no output)");
            r.add(l.in_copy("baseline", REPRO), false, &shown());
            r.add(l.in_copy("patched", REPRO), true, &clean());
            r.add(l.revert(), true, "(no output)");
            r.add(l.check_reverted(REV), true, "(no output)");
            r.add(l.in_copy("patched", REPRO), false, &shown());
            r.add(l.apply(), true, "(no output)");
            r
        }
        fn set(&mut self, command: &str, success: bool, output: &str) -> &mut Self {
            self.set_nth(command, 0, success, output)
        }
        /// Change the `n`th run of `command`.
        fn set_nth(&mut self, command: &str, n: usize, success: bool, output: &str) -> &mut Self {
            let o = self
                .0
                .iter_mut()
                .filter(|o| o.command == command)
                .nth(n)
                .unwrap_or_else(|| panic!("no run {n} of {command}"));
            o.success = success;
            o.output = output.to_string();
            o.reached = fixture_reached(output);
            self
        }
    }

    fn repro(r: &Runs) -> Reproduction {
        reproduction_arm(&Log(&r.0), &layout(), REPRO, REV)
    }

    /// The revert check compares the files the copy was made from. A
    /// copy is the revision's archive, which leaves out `export-ignore`
    /// paths; their absence is not a difference, an edited or missing
    /// archived file is.
    /// Under the assertion contract, a run that reached its attack and
    /// was ended by the target before the assertion is a refusal: held in
    /// the patched copy, and nothing shown in the baseline. One that never
    /// reached the attack is inconclusive. A command that never printed
    /// its assertion value anywhere is read as before: reached and failed
    /// is the defect shown.
    #[test]
    fn a_refusal_by_the_target_is_held_and_never_reaching_the_attack_is_not() {
        let layout = Layout::new("r1", "staging/fix/f1");
        let cmd = "python3 .lyrik/state/runs/r1/staging/fix/f1/variants/v1/run.py";
        let spec = VariantSpec {
            id: "variants/v1/run.py".into(),
            source: VariantSource::Agent,
            path: "p".into(),
            command: cmd.into(),
        };
        let obs =
            |seq: usize, command: String, success: bool, reached: bool, asserted: bool| Observed {
                seq,
                command,
                success,
                output: String::new(),
                ran: true,
                timed_out: false,
                reached,
                asserted,
                by_runner: false,
                report: None,
            };
        let outcome = |base: (bool, bool, bool), patched: (bool, bool, bool)| {
            let log = vec![
                obs(0, layout.apply(), true, false, false),
                obs(1, layout.in_copy("baseline", cmd), base.0, base.1, base.2),
                obs(
                    2,
                    layout.in_copy("patched", cmd),
                    patched.0,
                    patched.1,
                    patched.2,
                ),
                obs(3, layout.in_copy("poisoned", cmd), false, false, false),
            ];
            let (_, _, results) = variant_arm(
                &Log(&log),
                &layout,
                std::slice::from_ref(&spec),
                Ok(None),
                "python3 other.py",
                1,
                &|_| None,
            );
            (results[0].outcome, results[0].patched.clone())
        };
        // (success, reached, asserted)
        let shown = (false, true, true);
        assert_eq!(
            outcome(shown, (false, true, false)),
            ("held", "refused_by_target".to_string())
        );
        assert_eq!(outcome(shown, (true, true, true)).0, "held");
        assert_eq!(outcome(shown, (false, true, true)).0, "open");
        assert_eq!(outcome(shown, (false, false, false)).0, "inconclusive");
        // A sanitizer report between the attack and the assertion is the
        // defect showing itself, not a refusal.
        let asan = Run::Done {
            success: false,
            output: "==17==ERROR: AddressSanitizer: double-free on 0x1".into(),
            seq: 0,
            reached: true,
            asserted: false,
        };
        assert_eq!(poc_under(&asan, true), Poc::Shown);
        let thrown = Run::Done {
            success: false,
            output: "PHP Fatal error:  Uncaught Exception: forbidden".into(),
            seq: 0,
            reached: true,
            asserted: false,
        };
        assert_eq!(poc_under(&thrown, true), Poc::Refused);
        // Refused in the baseline: the attack shows nothing there, so it
        // never qualifies, whatever the patched copy does.
        assert_eq!(
            outcome((false, true, false), (true, true, true)).0,
            "unqualified"
        );
        assert_eq!(
            outcome((false, true, false), (false, true, true)).0,
            "unqualified"
        );
        // No run asserted: the old reading, reached and failed is shown.
        assert_eq!(
            outcome((false, true, false), (false, true, false)).0,
            "open"
        );
        assert_eq!(
            poc_under(
                &Run::Done {
                    success: true,
                    output: String::new(),
                    seq: 0,
                    reached: true,
                    asserted: false
                },
                true
            ),
            Poc::Inconclusive(format!(
                "it reached its attack and exited zero without printing its {ASSERTED} value"
            ))
        );
    }

    #[test]
    fn the_revert_check_compares_the_files_the_archive_holds() {
        let git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git runs");
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        git(root, &["init", "-q"]);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("fuzz/corpora")).unwrap();
        std::fs::write(root.join("src/a.c"), "int a;\n").unwrap();
        std::fs::write(root.join("fuzz/corpora/x"), "seed\n").unwrap();
        std::fs::write(
            root.join(".gitattributes"),
            "fuzz/corpora/** export-ignore\n.* export-ignore\n",
        )
        .unwrap();
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", "r"]);
        let rev = git(root, &["rev-parse", "HEAD"]);
        let layout = Layout::new("r1", "staging/fix/f1");
        let p = root.join(layout.copy("patched"));
        std::fs::create_dir_all(&p).unwrap();
        let sh = |cmd: &str| {
            std::process::Command::new("sh")
                .args(["-c", cmd])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        };
        assert!(sh(&format!(
            "git archive --format=tar {rev} | tar -x -C {}",
            layout.copy("patched")
        )));
        assert!(!p.join("fuzz/corpora/x").exists() && !p.join(".gitattributes").exists());
        let check = layout.check_reverted(&rev);
        assert!(sh(&check), "a clean copy is the revision: {check}");
        std::fs::write(p.join("src/a.c"), "int b;\n").unwrap();
        assert!(!sh(&check), "an edited file is a difference");
        std::fs::write(p.join("src/a.c"), "int a;\n").unwrap();
        assert!(sh(&check));
        std::fs::remove_file(p.join("src/a.c")).unwrap();
        assert!(!sh(&check), "a missing archived file is a difference");
    }

    /// A command the runner composed that the gate refused is on the log
    /// as the runner's, with the refusal's reason, and is read back as
    /// refused for its fix directory and for no other.
    #[test]
    fn a_runner_command_the_gate_refuses_is_recorded_with_its_reason() {
        let l = Layout::new("r1", "staging/fix/f1");
        let mine = format!("mkdir -p {}/x", l.copy("patched"));
        let other = "mkdir -p .lyrik/state/runs/r1/staging/fix/f2/patched/x";
        let refusal = "Permission denied: 'exec' requires tier3 approval, and its arguments are \
                       longer than the 2000 characters an approval shows in full";
        let events: Vec<SessionEvent> = serde_json::from_value(serde_json::json!([
            {"kind": "assistant_tool_calls", "calls": [
                {"id": "harness-1", "name": "exec", "arguments": serde_json::json!({"command": mine}).to_string()},
                {"id": "harness-2", "name": "exec", "arguments": serde_json::json!({"command": other}).to_string()},
                {"id": "c3", "name": "exec", "arguments": serde_json::json!({"command": mine.clone() + " && true"}).to_string()}
            ]},
            {"kind": "tool_result", "call_id": "harness-1", "tool_name": "exec", "output": refusal, "success": false},
            {"kind": "tool_result", "call_id": "harness-2", "tool_name": "exec", "output": refusal, "success": false},
            {"kind": "tool_result", "call_id": "c3", "tool_name": "exec", "output": refusal, "success": false}
        ]))
        .expect("session events parse");
        let seen = observed_execs(&events);
        assert!(seen[0].by_runner && seen[1].by_runner && !seen[2].by_runner);
        let refused = runner_refused(&Log(&seen), &l);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].command, mine);
        assert!(
            refused[0]
                .reason
                .contains("longer than the 2000 characters")
        );
    }

    /// The sanitizer report the run record kept is on the exec row.
    #[test]
    fn an_exec_row_carries_the_sanitizer_report_its_run_record_kept() {
        let events: Vec<SessionEvent> = serde_json::from_value(serde_json::json!([
            {"kind": "assistant_tool_calls", "calls": [
                {"id": "c1", "name": "exec", "arguments": "{\"command\":\"sh run.sh\"}"}
            ]},
            {"kind": "tool_result", "call_id": "c1", "tool_name": "exec", "output": "cut", "success": false,
             "sandbox": {"mode": "exec_only", "runtime": "docker",
                         "sanitizer_report": "==1==ERROR: AddressSanitizer: heap-use-after-free"}}
        ]))
        .expect("session events parse");
        let seen = observed_execs(&events);
        assert_eq!(
            seen[0].report.as_deref(),
            Some("==1==ERROR: AddressSanitizer: heap-use-after-free")
        );
    }

    #[test]
    fn exec_results_are_read_from_the_session_log_not_from_the_agent() {
        let events: Vec<SessionEvent> = serde_json::from_value(serde_json::json!([
            {"kind": "assistant_tool_calls", "calls": [
                {"id": "c1", "name": "exec", "arguments": "{\"command\":\"ls a\"}"},
                {"id": "c2", "name": "read_file", "arguments": "{\"path\":\"x\"}"},
                {"id": "c3", "name": "exec", "arguments": "{\"command\":[\"ls\",\"b\"]}"}
            ]},
            {"kind": "tool_result", "call_id": "c1", "tool_name": "exec", "output": "x", "success": true,
             "sandbox": {"mode": "exec_only", "runtime": "docker"}},
            {"kind": "tool_result", "call_id": "c2", "tool_name": "read_file", "output": "y", "success": true},
            {"kind": "tool_result", "call_id": "c3", "tool_name": "exec",
             "output": "Permission denied: 'exec' was not executed", "success": false}
        ]))
        .expect("session events parse");
        let seen = observed_execs(&events);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].command, "ls a");
        assert!(seen[0].success);
        assert_eq!(seen[1].command, "ls b");
        let log = Log(&seen);
        assert!(matches!(log.run("ls a"), Run::Done { success: true, .. }));
        assert_eq!(log.run("ls b"), Run::Refused);
        assert_eq!(log.run("ls c"), Run::Never);
    }

    /// A command in the scanned code can print the gate's refusal and
    /// exit non-zero. It ran, the row says where, and it is read as a
    /// failed run, not as a call the gate refused.
    #[test]
    fn a_command_that_prints_a_refusal_is_a_run_not_a_refusal() {
        let events: Vec<SessionEvent> = serde_json::from_value(serde_json::json!([
            {"kind": "assistant_tool_calls", "calls": [
                {"id": "c1", "name": "exec", "arguments": "{\"command\":\"sh check.sh\"}"},
                {"id": "c2", "name": "exec", "arguments": "{\"command\":\"sh other.sh\"}"}
            ]},
            {"kind": "tool_result", "call_id": "c1", "tool_name": "exec",
             "output": "Permission denied: 'exec' requires tier3 approval. This action was not executed.",
             "success": false,
             "sandbox": {"mode": "exec_only", "runtime": "docker"}},
            {"kind": "tool_result", "call_id": "c2", "tool_name": "exec",
             "output": "Permission denied: 'exec' requires tier3 approval. This action was not executed.",
             "success": false}
        ]))
        .expect("session events parse");
        let seen = observed_execs(&events);
        assert!(seen[0].ran && !seen[1].ran, "{seen:?}");
        // The record decides alone: a row with no run is a refusal
        // whatever it says, and one with a run is a run whatever it
        // says.
        let mut other = seen.clone();
        other[1].output = "sandbox runtime unavailable: runsc not found".into();
        other[0].output = "Command finished.".into();
        let log = Log(&other);
        assert_eq!(log.run("sh other.sh"), Run::Refused);
        assert!(matches!(
            log.run("sh check.sh"),
            Run::Done { success: false, .. }
        ));
        let log = Log(&seen);
        assert!(
            matches!(log.run("sh check.sh"), Run::Done { success: false, .. }),
            "{:?}",
            log.run("sh check.sh")
        );
        assert_eq!(log.run("sh other.sh"), Run::Refused);
    }

    /// A timeout is read from the row's run record. A command that
    /// prints a timeout's words is a failed run; one the sandbox cut is
    /// a timeout whatever it printed.
    #[test]
    fn a_timeout_is_read_from_the_row_not_from_the_output() {
        let events: Vec<SessionEvent> = serde_json::from_value(serde_json::json!([
            {"kind": "assistant_tool_calls", "calls": [
                {"id": "c1", "name": "exec", "arguments": "{\"command\":\"sh printed.sh\"}"},
                {"id": "c2", "name": "exec", "arguments": "{\"command\":\"sh cut.sh\"}"}
            ]},
            {"kind": "tool_result", "call_id": "c1", "tool_name": "exec",
             "output": "Command timed out after 300s (sandbox)", "success": false,
             "sandbox": {"mode": "exec_only", "runtime": "docker"}},
            {"kind": "tool_result", "call_id": "c2", "tool_name": "exec",
             "output": "partial output", "success": false,
             "sandbox": {"mode": "exec_only", "runtime": "docker", "timed_out": true}}
        ]))
        .expect("session events parse");
        let seen = observed_execs(&events);
        let log = Log(&seen);
        assert!(
            matches!(log.run("sh printed.sh"), Run::Done { success: false, .. }),
            "{:?}",
            log.run("sh printed.sh")
        );
        assert_eq!(log.run("sh cut.sh"), Run::TimedOut);
    }

    #[test]
    fn a_run_without_the_marker_is_neither_a_reproduction_nor_a_pass() {
        let done = |success, reached, output: &str| Run::Done {
            success,
            output: output.to_string(),
            seq: 0,
            reached,
            asserted: false,
        };
        assert_eq!(poc(&done(false, true, "AssertionError")), Poc::Shown);
        assert_eq!(poc(&done(true, true, "ok")), Poc::NotShown);
        // A failed build exits non-zero and never reaches the assertion.
        assert!(matches!(
            poc(&done(false, false, "error: linker `cc` not found")),
            Poc::Inconclusive(_)
        ));
        // Exit zero with no marker is not a pass either.
        assert!(matches!(
            poc(&done(true, false, "ok")),
            Poc::Inconclusive(_)
        ));
        assert!(matches!(poc(&Run::TimedOut), Poc::Inconclusive(_)));
        assert!(matches!(poc(&Run::Refused), Poc::NotRun(_)));
        assert!(matches!(poc(&Run::Never), Poc::NotRun(_)));
    }

    /// The row's record decides whether a harness reached its
    /// assertion. Output that carries the variable's name, or any text
    /// at all, on a line of its own counts for nothing: the code under
    /// test can print it, and the repository can hold it.
    #[test]
    fn the_reach_line_is_the_rows_record_and_never_the_output() {
        for output in [
            format!("{REACHED}\nAssertionError"),
            format!("start\n{REACHED}\n"),
            "0123456789abcdef0123456789abcdef\n".to_string(),
        ] {
            let run = Run::Done {
                success: false,
                output: output.clone(),
                seq: 0,
                reached: false,
                asserted: false,
            };
            assert!(matches!(poc(&run), Poc::Inconclusive(_)), "{output:?}");
        }
    }

    #[test]
    fn exec_output_holds_both_streams() {
        use wirken_agent::sandbox::exec_output;
        // The streams as the log holds them.
        assert_eq!(exec_output("out\n", "err\n"), "out\n\n[stderr] err\n");
        assert_eq!(exec_output("", "err"), "[stderr] err");
        assert_eq!(exec_output("", ""), "(no output)");
        // A cut inside a multi-byte character does not panic.
        // Byte 32,000 is the second byte of a two-byte character here.
        let long = format!("a{}", "\u{00e9}".repeat(20_000));
        assert!(!long.is_char_boundary(32_000));
        let cut = exec_output(&long, "");
        assert_eq!(cut.len(), 31_999 + "\n... (truncated)".len());
        assert!(cut.ends_with("... (truncated)"));
    }

    #[test]
    fn a_later_passing_run_does_not_replace_an_earlier_one() {
        let mut r = Runs::new();
        r.add("cmd".into(), false, &shown());
        r.add("cmd".into(), true, &clean());
        assert_eq!(Log(&r.0).run("cmd"), Run::Disagree);
    }

    #[test]
    fn commands_are_rebased_into_a_copy() {
        let l = layout();
        assert_eq!(l.dir, ".lyrik/state/runs/r1/staging/fix/f1");
        assert_eq!(
            l.in_copy("baseline", REPRO),
            "cd .lyrik/state/runs/r1/staging/fix/_shared/baseline && python3 \
             ../../../../../../../../.lyrik/state/runs/r1/staging/fuzz-walk/harness/poc.py"
        );
        // An absolute path is left as it is.
        assert_eq!(
            l.rebase("cat /w/.lyrik/state/runs/r1/x"),
            "cat /w/.lyrik/state/runs/r1/x"
        );
        assert_eq!(l.rebase("cargo test"), "cargo test");
        // A reproduction's own harness directory rides in each copy, so
        // the command, and every path the harness names from the project
        // root, is the same there as in the target.
        let carried = Layout::for_reproduction("r1", "staging/fix/f1", REPRO);
        assert_eq!(carried.carried, ["fuzz-walk"]);
        assert_eq!(
            carried.in_copy("baseline", REPRO),
            format!("cd .lyrik/state/runs/r1/staging/fix/_shared/baseline && {REPRO}")
        );
        assert_eq!(
            carried.in_copy("patched", REPRO),
            format!("cd .lyrik/state/runs/r1/staging/fix/f1/patched && {REPRO}")
        );
        // The baseline is made once: the command is the same for every
        // finding of the run and does nothing when the copy is there.
        let other = Layout::for_reproduction("r1", "staging/fix/f2", "cargo test");
        assert_eq!(carried.extract_baseline(REV), other.extract_baseline(REV));
        assert_eq!(
            carried.extract_baseline(REV),
            "[ -e .lyrik/state/runs/r1/staging/fix/_shared/baseline.ready ] || { mkdir -p \
             .lyrik/state/runs/r1/staging/fix/_shared/baseline && git archive --format=tar \
             abc123 | tar -x -C .lyrik/state/runs/r1/staging/fix/_shared/baseline && touch \
             .lyrik/state/runs/r1/staging/fix/_shared/baseline.ready; }"
        );
        assert_eq!(
            carried.carry_into_baseline(),
            [
                "mkdir -p .lyrik/state/runs/r1/staging/fix/_shared/baseline/.lyrik/state/runs/r1/staging/fuzz-walk \
                 && cp -R .lyrik/state/runs/r1/staging/fuzz-walk/harness \
                 .lyrik/state/runs/r1/staging/fix/_shared/baseline/.lyrik/state/runs/r1/staging/fuzz-walk/"
            ]
        );
        assert!(other.carry_into_baseline().is_empty());
        assert_eq!(
            carried.extract_patched(REV),
            "mkdir -p .lyrik/state/runs/r1/staging/fix/f1/patched && git archive --format=tar \
             abc123 | tar -x -C .lyrik/state/runs/r1/staging/fix/f1/patched"
        );
        assert_eq!(
            carried.carry_into("patched"),
            [
                "mkdir -p .lyrik/state/runs/r1/staging/fix/f1/patched/.lyrik/state/runs/r1/staging/fuzz-walk \
                 && cp -R .lyrik/state/runs/r1/staging/fuzz-walk/harness \
                 .lyrik/state/runs/r1/staging/fix/f1/patched/.lyrik/state/runs/r1/staging/fuzz-walk/"
            ]
        );
        // The revert is taken in the patched copy and checked against
        // the revision's tracked files; there is no third copy.
        assert_eq!(
            carried.revert(),
            "git apply -R --directory=.lyrik/state/runs/r1/staging/fix/f1/patched \
             .lyrik/state/runs/r1/staging/fix/f1/fix.patch"
        );
        let check = carried.check_reverted(REV);
        assert!(
            check.starts_with(
                "git archive --format=tar abc123 | tar -t | grep -v '/$' > \
                 .lyrik/state/runs/r1/staging/fix/f1/archived.txt && "
            ),
            "{check}"
        );
        assert!(
            check.contains(
                "--work-tree=.lyrik/state/runs/r1/staging/fix/f1/patched diff --name-only abc123 --"
            ),
            "{check}"
        );
        assert_eq!(carried.up(), "../".repeat(8));
        // A path into another walk's staging is still re-pointed.
        assert!(
            carried
                .rebase("cat .lyrik/state/runs/r1/staging/sink-walk/notes.txt")
                .starts_with("cat ../../")
        );
        // A command that names no harness carries nothing.
        assert!(
            Layout::for_reproduction("r1", "staging/fix/f1", "cargo test")
                .carried
                .is_empty()
        );
        // A command that starts with the path.
        assert!(
            l.rebase(".lyrik/state/runs/r1/x.sh --go")
                .starts_with("../../../../../../../../.lyrik/state/runs/r1/x.sh")
        );
    }

    #[test]
    fn the_reproduction_arm_passes_on_runs_observed_in_order() {
        let out = repro(&Runs::good());
        assert_eq!(out.arm.state, ArmState::Pass, "{:?}", out.arm.reasons);
        assert_eq!(out.arm.basis, Some(Basis::InBand));
        assert_eq!(out.baseline, Poc::Shown);
        assert_eq!(out.patched, Poc::NotShown);
        assert!(!out.left_reverted);
    }

    #[test]
    fn the_reproduction_arm_fails_when_the_patched_copy_still_shows_the_defect() {
        let l = layout();
        let mut r = Runs::good();
        r.set(&l.in_copy("patched", REPRO), false, &shown());
        let out = repro(&r);
        assert_eq!(out.arm.state, ArmState::Fail);
        assert!(
            out.arm.reasons[0].contains("still shows the defect in the patched copy"),
            "{:?}",
            out.arm.reasons
        );
    }

    #[test]
    fn the_reproduction_arm_is_inconclusive_on_a_broken_build_and_not_run_on_nothing() {
        let l = layout();
        // The baseline build broke: non-zero exit, no marker.
        let mut r = Runs::good();
        r.set(&l.in_copy("baseline", REPRO), false, "error: missing dep");
        let out = repro(&r);
        assert_eq!(out.arm.state, ArmState::Inconclusive);
        assert_ne!(out.baseline, Poc::Shown);
        // The patched copy "passing" because its build broke is not a pass.
        let mut r = Runs::good();
        r.set(&l.in_copy("patched", REPRO), true, "nothing to run");
        assert_eq!(repro(&r).arm.state, ArmState::Inconclusive);
        // A tracked file in the reverted copy is not as the revision has it.
        let mut r = Runs::good();
        r.set(&l.check_reverted(REV), false, "(no output)");
        assert_eq!(repro(&r).arm.state, ArmState::Inconclusive);
        // With the patch out, the defect does not come back: something
        // other than the patch explains the patched run.
        let mut r = Runs::good();
        r.set_nth(&l.in_copy("patched", REPRO), 1, true, &clean());
        let out = repro(&r);
        assert_eq!(out.arm.state, ArmState::Inconclusive);
        assert!(
            out.arm
                .reasons
                .contains(&"the reproduction does not show the defect in the reverted copy".into()),
            "{:?}",
            out.arm.reasons
        );
        // The patch was not put back after the revert check.
        let mut r = Runs::good();
        r.0.pop();
        let out = repro(&r);
        assert_eq!(out.arm.state, ArmState::Inconclusive);
        assert!(out.left_reverted);
        // One run in the patched copy only: nothing saw the revert.
        let mut r = Runs::good();
        r.0.remove(7);
        let out = repro(&r);
        assert_eq!(
            out.arm.state,
            ArmState::Inconclusive,
            "{:?}",
            out.arm.reasons
        );
        // Every command refused before it ran.
        let mut r = Runs::good();
        for o in &mut r.0 {
            o.success = false;
            o.ran = false;
            o.output = "Permission denied: 'exec' was not executed".into();
        }
        let out = repro(&r);
        assert_eq!(out.arm.state, ArmState::NotRun);
        assert_eq!(out.arm.basis, None);
        // Nothing in the log at all.
        assert_eq!(repro(&Runs::new()).arm.state, ArmState::NotRun);
    }

    fn attack(paths: &[&str]) -> Attack {
        Attack {
            paths: paths
                .iter()
                .map(|id| AttackPath {
                    id: id.to_string(),
                    route: "caller".into(),
                    location: format!("src/{id}.rs:1"),
                    description: String::new(),
                })
                .collect(),
        }
    }

    /// An agent-written variant `variants/<id>/run.py`, whose path is `path`.
    fn agent_spec(id: &str, path: &str) -> VariantSpec {
        VariantSpec {
            id: format!("variants/{id}/run.py"),
            source: VariantSource::Agent,
            path: path.to_string(),
            command: format!("python3 {}/variants/{id}/run.py", layout().dir),
        }
    }

    /// Another confirmed reproduction of the finding, from `walk`.
    fn carried_spec(walk: &str, file: &str) -> VariantSpec {
        VariantSpec {
            id: format!("reproduction:{walk}/{file}"),
            source: VariantSource::Reproduction,
            path: format!("{file} as {walk} wrote it"),
            command: format!("sh .lyrik/state/runs/r1/staging/{walk}/harness/{file}"),
        }
    }

    /// The patch put in, then both runs of a variant.
    fn variant_runs(
        r: &mut Runs,
        l: &Layout,
        v: &VariantSpec,
        base_shown: bool,
        patched_shown: bool,
    ) {
        let out = |s: bool| if s { shown() } else { clean() };
        if r.0.iter().all(|o| o.command != l.ensure_applied()) {
            r.add(l.ensure_applied(), true, "");
        }
        r.add(
            l.in_copy("baseline", &v.command),
            !base_shown,
            &out(base_shown),
        );
        r.add(
            l.in_copy("patched", &v.command),
            !patched_shown,
            &out(patched_shown),
        );
    }

    #[test]
    fn the_variant_arm_passes_on_observed_runs_with_no_list_from_an_agent() {
        let l = layout();
        let specs = [agent_spec("v1", "p1"), agent_spec("v2", "p2")];
        let mut r = Runs::new();
        variant_runs(&mut r, &l, &specs[0], true, false);
        variant_runs(&mut r, &l, &specs[1], true, false);
        // No attack.json at all: the runs alone carry the arm.
        let (arm, untested, results) =
            variant_arm(&Log(&r.0), &l, &specs, Ok(None), REPRO, 2, &|_| None);
        assert_eq!(arm.state, ArmState::Pass, "{:?}", arm.reasons);
        assert_eq!(arm.basis, Some(Basis::InBand));
        assert!(untested.is_empty());
        assert_eq!(
            results.iter().map(|v| v.outcome).collect::<Vec<_>>(),
            ["held", "held"]
        );
        // With the agent's list of paths, the one nothing ran for is listed.
        let a = attack(&["p1", "p2", "p3"]);
        let (arm, untested, _) =
            variant_arm(&Log(&r.0), &l, &specs, Ok(Some(a)), REPRO, 2, &|_| None);
        assert_eq!(arm.state, ArmState::Pass);
        assert_eq!(untested.len(), 1);
        assert_eq!(untested[0].id, "p3");
        // A list that does not parse costs the list, not the runs.
        let (arm, _, _) = variant_arm(
            &Log(&r.0),
            &l,
            &specs,
            Err("attack.json does not parse".into()),
            REPRO,
            2,
            &|_| None,
        );
        assert_eq!(arm.state, ArmState::Pass, "{:?}", arm.reasons);
    }

    #[test]
    fn another_confirmed_reproduction_is_a_variant_the_runner_ran() {
        let specs = [
            carried_spec("sink-walk", "second_setup.sh"),
            carried_spec("chain-walk", "first_setup.sh"),
        ];
        let l = Layout::for_commands(
            "r1",
            "staging/fix/f1",
            specs.iter().map(|v| v.command.as_str()),
        );
        assert_eq!(l.carried, ["sink-walk", "chain-walk"]);
        let mut r = Runs::new();
        variant_runs(&mut r, &l, &specs[0], true, false);
        variant_runs(&mut r, &l, &specs[1], true, false);
        // The command runs in a copy from the harness the copy carries.
        assert!(r.0.iter().any(|o| o.command
            == format!(
                "cd {} && sh .lyrik/state/runs/r1/staging/sink-walk/harness/second_setup.sh",
                l.copy("patched")
            )));
        let (arm, _, results) = variant_arm(&Log(&r.0), &l, &specs, Ok(None), REPRO, 2, &|_| None);
        assert_eq!(arm.state, ArmState::Pass, "{:?}", arm.reasons);
        assert!(
            results
                .iter()
                .all(|v| v.source == VariantSource::Reproduction)
        );
        assert!(
            arm.reasons
                .iter()
                .any(|x| x.starts_with("2 variant(s) held: 2 other confirmed"))
        );
    }

    #[test]
    fn a_variant_shown_in_the_baseline_and_in_the_patched_copy_fails_the_arm_and_names_the_path() {
        let l = layout();
        let specs = [
            agent_spec("v1", "p1"),
            carried_spec("sink-walk", "second_setup.sh"),
        ];
        let l2 = Layout::for_commands(
            "r1",
            "staging/fix/f1",
            specs.iter().map(|v| v.command.as_str()),
        );
        let mut r = Runs::new();
        variant_runs(&mut r, &l2, &specs[0], true, false);
        variant_runs(&mut r, &l2, &specs[1], true, true);
        let (arm, _, results) = variant_arm(&Log(&r.0), &l2, &specs, Ok(None), REPRO, 1, &|_| None);
        assert_eq!(arm.state, ArmState::Fail);
        assert_eq!(arm.basis, Some(Basis::InBand));
        assert!(
            arm.reasons.iter().any(|x| x.contains(
                "reproduction:sink-walk/second_setup.sh: shows the defect in the baseline and \
                 still shows it in the patched copy; the patch leaves this path open: \
                 second_setup.sh as sink-walk wrote it"
            )),
            "{:?}",
            arm.reasons
        );
        assert_eq!(results[1].outcome, "open");
        assert_eq!(
            (results[1].baseline.as_str(), results[1].patched.as_str()),
            ("shown", "shown")
        );
        // Shown in the patched copy only: it never showed the defect in
        // the baseline, so it says nothing about the patch and does not
        // fail the arm.
        let mut r = Runs::new();
        variant_runs(&mut r, &l, &specs[0], false, true);
        let (arm, _, results) =
            variant_arm(&Log(&r.0), &l, &specs[..1], Ok(None), REPRO, 1, &|_| None);
        assert_eq!(arm.state, ArmState::Inconclusive, "{:?}", arm.reasons);
        assert_eq!(results[0].outcome, "unqualified");
        assert_eq!(
            results[0].reason.as_deref(),
            Some("it does not show the defect in the baseline")
        );
    }

    /// A harness whose poisoned run reached its attack and ended as its
    /// baseline run did ran none of the target: it is a static check and
    /// neither held nor open. With no poisoned run it is unchecked.
    #[test]
    fn a_variant_counts_only_when_its_harness_runs_the_target() {
        let l = layout();
        let spec = agent_spec("v1", "p1");
        let judge = |poisoned: Option<(bool, &str)>, patched_shown: bool| {
            let mut log = Vec::new();
            let mut push = |command: String, success: bool, output: String| {
                log.push(Observed {
                    seq: log.len(),
                    reached: fixture_reached(&output),
                    command,
                    success,
                    output,
                    ran: true,
                    timed_out: false,
                    asserted: false,
                    by_runner: false,
                    report: None,
                })
            };
            push(l.apply(), true, String::new());
            push(l.in_copy("baseline", &spec.command), false, shown());
            push(
                l.in_copy("patched", &spec.command),
                !patched_shown,
                if patched_shown { shown() } else { clean() },
            );
            if let Some((success, output)) = poisoned {
                push(l.in_copy("poisoned", &spec.command), success, output.into());
            }
            let (arm, _, results) = variant_arm(
                &Log(&log),
                &l,
                std::slice::from_ref(&spec),
                Ok(None),
                REPRO,
                1,
                &|_| None,
            );
            (arm.state, results[0].outcome, results[0].execution)
        };
        // Grepped the source: the poisoned copy changed nothing.
        let same = shown();
        for patched_shown in [false, true] {
            assert_eq!(
                judge(Some((false, &same)), patched_shown),
                (
                    ArmState::Inconclusive,
                    "unqualified",
                    Execution::StaticCheck
                )
            );
        }
        // Loaded the code: it ended before its attack.
        assert_eq!(
            judge(Some((false, "Error: lyrik: poisoned")), false),
            (ArmState::Pass, "held", Execution::Executed)
        );
        assert_eq!(
            judge(Some((false, "Error: lyrik: poisoned")), true),
            (ArmState::Fail, "open", Execution::Executed)
        );
        // Reached its attack and came out the other way: it ran the code.
        assert_eq!(judge(Some((true, &clean())), false).2, Execution::Executed);
        // The same reach, assertion and exit, but the poison's own mark is
        // in its output, or another fatal signal than the baseline's.
        let marked = format!("{}\nError: {POISON_MARK}", shown());
        assert_eq!(judge(Some((false, &marked)), false).2, Execution::Executed);
        let trapped = format!("{}\nIllegal instruction", shown());
        assert_eq!(judge(Some((false, &trapped)), false).2, Execution::Executed);
        assert_eq!(
            judge(None, true),
            (ArmState::Inconclusive, "unqualified", Execution::Unchecked)
        );
    }

    #[test]
    fn poisoning_a_file_keeps_its_text_and_fails_it_at_load() {
        let p = |name: &str, text: &str| poisoned_text(Path::new(name), text);
        let php = p("a.php", "<?php\nfunction f() {}\n");
        assert!(php.starts_with("<?php throw new \\Error("), "{php}");
        assert!(php.contains("\nfunction f() { throw new \\Error("), "{php}");
        // Every body, past nested parentheses, and not a declaration's.
        let php = p(
            "c.php",
            "<?php\nclass C {\n  abstract function a($x);\n  public function b($y = array(1)) : int {\n    return 1;\n  }\n}\n",
        );
        assert_eq!(php.matches("throw new").count(), 2, "{php}");
        assert!(php.contains("abstract function a($x);\n"));
        assert!(php.contains(": int { throw new \\Error("));
        // A function copied out of a C file and compiled alone traps.
        let c = p(
            "gsasl.c",
            "static int x = 1;\nbool is_supported(struct a *d,\n    const char *m)\n{\n  return 1;\n}\nvoid f(void) {\n}\n",
        );
        assert!(c.starts_with("#error "), "{c}");
        assert!(
            c.contains("    const char *m)\n{\n__builtin_trap();\n  return 1;"),
            "{c}"
        );
        assert!(c.contains("void f(void) {\n__builtin_trap();\n}"), "{c}");
        assert!(c.contains("static int x = 1;\nbool"));
        let py = p("d.py", "class A:\n    def m(self):\n        return 1\n");
        assert!(
            py.contains("    def m(self):\n        raise SystemExit("),
            "{py}"
        );
        assert!(p("t.phtml", "<b>x</b>").starts_with("<?php throw new \\Error("));
        let py = p("m.py", "#!/usr/bin/env python3\nimport os\n");
        assert!(
            py.starts_with("#!/usr/bin/env python3\nraise SystemExit("),
            "{py}"
        );
        assert!(py.ends_with("import os\n"));
        assert!(p("m.js", "x()\n").starts_with("throw new Error("));
        assert!(p("m.c", "int x;\n").starts_with("#error "));
        assert!(p("m.pm", "1;\n").starts_with("die "));
        assert!(p("m.rb", "x\n").starts_with("raise "));
        let sh = p("s.sh", "#!/bin/sh\necho hi\n");
        assert!(sh.starts_with("#!/bin/sh\necho "), "{sh}");
        assert!(sh.contains("exit 99\necho hi\n"));
        let other = p("conf.ini", "a=1\n");
        assert!(other.ends_with("\na=1\n") && !other.starts_with("a=1"));
    }

    /// A frame with only a binary offset is the target's when its function
    /// is one the cited perlasm defines: a harness assembles the copy's own
    /// file and links it without line information.
    #[test]
    fn a_binary_frame_in_a_function_the_cited_file_defines_is_the_targets() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("crypto/aes/asm")).unwrap();
        std::fs::create_dir_all(root.join("lib/vauth")).unwrap();
        std::fs::write(
            root.join("crypto/aes/asm/aes-cfb-avx512.pl"),
            "$code.=<<___;\n.globl   ossl_aes_cfb128_vaes_enc\n\
             .type    ossl_aes_cfb128_vaes_enc,\\@function,6\n.align 32\n\
             ossl_aes_cfb128_vaes_enc:\n.Lcfb_enc_loop:\n\tret\n___\n",
        )
        .unwrap();
        // Curl_auth_gsasl_cleanup at lines 119 to 126, as in the cited file.
        let gsasl = format!(
            "{}void Curl_auth_gsasl_cleanup(struct gsasldata *gsasl)\n{{\n  \
             gsasl_finish(gsasl->client);\n  gsasl->client = NULL;\n\n  \
             gsasl_done(gsasl->ctx);\n  gsasl->ctx = NULL;\n}}\n",
            "/* x */\n".repeat(118)
        );
        std::fs::write(root.join("lib/vauth/gsasl.c"), gsasl).unwrap();
        let finding = serde_json::json!({
            "location": {"file": "crypto/aes/asm/aes-cfb-avx512.pl", "line_start": 756}
        });
        let m = MemoryRule::for_finding(
            &finding,
            "out_of_bounds_read::crypto/aes/asm/aes-cfb-avx512.pl:756",
            root,
        )
        .unwrap();
        let v =
            "/workspace/.lyrik/state/runs/r/staging/fix/f/variants/v2-enc-iv-num1/build/harness";
        let guard = format!(
            "AddressSanitizer:DEADLYSIGNAL\n\
             ==26==ERROR: AddressSanitizer: SEGV on unknown address 0x7ec2cd675000 \
             (pc 0x55946916e887 bp 0x7ed1b363db30 sp 0x7ed1b363d938 T0)\n\
             ==26==The signal is caused by a READ memory access.\n    \
             #0 0x55946916e887 in ossl_aes_cfb128_vaes_enc ({v}+0x3887)\n    \
             #1 0x55946916e721 in main {v}.c:35\n    \
             #2 0x7ec2cce46249 in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58\n    \
             #4 0x55946916e260 in _start ({v}+0x3260)\n\n\
             SUMMARY: AddressSanitizer: SEGV ({v}+0x3887) in ossl_aes_cfb128_vaes_enc\n==26==ABORTING\n"
        );
        assert_eq!(m.read(&guard), ReportReading::Fits);
        let summary_only = format!(
            "==26==ERROR: AddressSanitizer: SEGV on unknown address 0x7ec2cd675000\n\
             SUMMARY: AddressSanitizer: SEGV ({v}+0x3887) in ossl_aes_cfb128_vaes_enc\n"
        );
        assert_eq!(m.read(&summary_only), ReportReading::Fits);
        // A function the cited file does not define, or one in a system
        // library, is not the target's.
        let other = guard.replace("ossl_aes_cfb128_vaes_enc", "harness_copy");
        assert_eq!(m.read(&other), ReportReading::NoTargetFrame);
        let system = guard.replace(v, "/usr/lib/x86_64-linux-gnu/libcrypto.so.3");
        assert_eq!(m.read(&system), ReportReading::NoTargetFrame);

        // A double free whose frame is the copy's own file counts, and so
        // does one in a copy a harness made of it that keeps its lines.
        let f = serde_json::json!({"location": {"file": "lib/vauth/gsasl.c", "line_start": 124}});
        let d = MemoryRule::for_finding(&f, "double_free::lib/vauth/gsasl.c:124", root).unwrap();
        let double = |frame: &str| {
            format!(
                "==12==ERROR: AddressSanitizer: attempting double-free on 0x61c000005080 in thread T0:\n    \
                 #0 0x7ed7b30b76a8 in __interceptor_free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52\n    \
                 #1 0x7ed7b37cf854 in gsasl_done (/lib/x86_64-linux-gnu/libgsasl.so.18+0x4854)\n    \
                 #2 0x556fdf354b39 in Curl_auth_gsasl_cleanup {frame}\n"
            )
        };
        assert_eq!(
            d.read(&double(
                "/workspace/.lyrik/state/runs/r/staging/fix/_shared/baseline/lib/vauth/gsasl.c:124"
            )),
            ReportReading::Fits
        );
        let copy = "/workspace/.lyrik/state/runs/r/staging/fix/f/variants/v/gsasl_under_test.c";
        assert_eq!(d.read(&double(&format!("{copy}:124"))), ReportReading::Fits);
        // Outside the function's span the baseline reading does not count
        // it; with the patch in, the name is enough.
        let moved = double(&format!("{copy}:131"));
        assert_eq!(d.read(&moved), ReportReading::NoTargetFrame);
        assert_eq!(d.read_patched(&moved), ReportReading::Fits);
        // A function no cited file defines never counts.
        let mock = double(&format!("{copy}:124")).replace("Curl_auth_gsasl_cleanup", "cleanup");
        assert_eq!(d.read(&mock), ReportReading::NoTargetFrame);
        assert_eq!(d.read_patched(&mock), ReportReading::NoTargetFrame);
        let spans = c_spans(&std::fs::read_to_string(root.join("lib/vauth/gsasl.c")).unwrap());
        assert_eq!(
            spans,
            vec![("Curl_auth_gsasl_cleanup".to_string(), 119, 126)]
        );
    }

    /// For a memory-safety finding only a sanitizer report of a fitting
    /// kind with a frame from the target's code shows the defect. An exit
    /// code or the harness's own assertion decides nothing; once the patch
    /// is in, the variant is held when the report is gone and open when it
    /// is still there.
    #[test]
    fn a_memory_safety_variant_is_judged_by_its_sanitizer_report() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("crypto/cms")).unwrap();
        std::fs::write(root.join("crypto/cms/cms_rsa.c"), "int f(void);\n").unwrap();
        let finding = serde_json::json!({
            "location": {"file": "crypto/cms/cms_rsa.c", "line_start": 84},
            "origin": {"file": "crypto/aes/asm/aes-cfb-avx512.pl", "line_start": 1}
        });
        assert!(MemoryRule::for_finding(&finding, "auth::a.php:1", root).is_none());
        let m =
            MemoryRule::for_finding(&finding, "null_dereference::crypto/cms/cms_rsa.c:84", root)
                .unwrap();
        let ubsan = "crypto/cms/cms_rsa.c:84:28: runtime error: member access within null pointer of type 'X'";
        assert_eq!(m.read(ubsan), ReportReading::Fits);
        assert_eq!(m.read("LYRIK_ASSERTED\nexit 1"), ReportReading::NoReport);
        let other = "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x7ee46a652000\n    #0 0x5 in f crypto/cms/cms_rsa.c:84";
        assert_eq!(m.read(other), ReportReading::OtherKind);
        let harness =
            "variants/v1/h.c:3:1: runtime error: member access within null pointer of type 'X'";
        assert_eq!(m.read(harness), ReportReading::NoTargetFrame);
        // An overflow in assembly the build generated from the cited perlasm.
        let o = MemoryRule::for_finding(
            &finding,
            "out_of_bounds_read::crypto/aes/asm/aes-cfb-avx512.pl:1",
            root,
        )
        .unwrap();
        let asm = "==30==ERROR: AddressSanitizer: SEGV on unknown address 0x7ef07c855000\n    \
                   #0 0x5 in ossl_aes_cfb128_vaes_enc crypto/aes/aes-cfb-avx512.s:83\n    \
                   #1 0x6 in main /workspace/r/staging/fix/f/variants/v2/run.c:9";
        assert_eq!(o.read(asm), ReportReading::Fits);
        let lib = "==13==ERROR: AddressSanitizer: attempting double-free on 0x6\n    \
                   #1 0x5 in gsasl_done (/lib/x86_64-linux-gnu/libgsasl.so.18+0x4854)";
        let d = MemoryRule::for_finding(&finding, "double_free::crypto/cms/cms_rsa.c:84", root)
            .unwrap();
        assert_eq!(d.read(lib), ReportReading::NoTargetFrame);

        // At the arm.
        let l = layout();
        let spec = agent_spec("v1", "p1");
        let judge = |base: (&str, bool), patched: (&str, bool)| {
            let mut log = Vec::new();
            let mut push = |command: String, success: bool, output: &str, reached: bool| {
                log.push(Observed {
                    seq: log.len(),
                    command,
                    success,
                    output: output.to_string(),
                    ran: true,
                    timed_out: false,
                    reached,
                    asserted: false,
                    by_runner: false,
                    report: None,
                })
            };
            push(l.apply(), true, "", false);
            push(l.in_copy("baseline", &spec.command), false, base.0, base.1);
            push(
                l.in_copy("poisoned", &spec.command),
                false,
                "Error: lyrik: poisoned",
                false,
            );
            push(
                l.in_copy("patched", &spec.command),
                false,
                patched.0,
                patched.1,
            );
            let log = Log(&log);
            let (_, _, results) = variant_arm_in(
                &log,
                &l,
                std::slice::from_ref(&spec),
                Ok(None),
                &[REPRO],
                &VariantRules {
                    minimum: 1,
                    cap: VARIANT_CAP_DEFAULT,
                    opt_out: &|_| None,
                    patched_run: &|c, contract| patched_poc(&log, &l, c, contract),
                    execution: &|spec| execution_of(&log, &l, &spec.command),
                    phase: &|_| Phase::BeforePatch,
                    memory: Some(&m),
                    patch_in: &|seq| patch_in_at(&log, &l, seq),
                },
            );
            (results[0].outcome, results[0].reason.clone())
        };
        // The report gone with the patch in: held, though the harness still
        // asserts its own check and exits 1.
        assert_eq!(judge((ubsan, true), ("LYRIK_ASSERTED", true)).0, "held");
        // Still there: open.
        assert_eq!(judge((ubsan, true), (ubsan, true)).0, "open");
        // An assertion and an exit code in the baseline: unqualified.
        let (outcome, reason) = judge(("LYRIK_ASSERTED\nexit 1", true), ("", true));
        assert_eq!(outcome, "unqualified");
        assert!(reason.unwrap().starts_with("no sanitizer report"));
    }

    /// Past the cap, qualified variants are recorded and not counted, in
    /// the order they qualified on the baseline, not by name.
    #[test]
    fn qualified_variants_count_up_to_the_cap_in_the_order_they_qualified() {
        let l = layout();
        let specs = [
            agent_spec("a", "pa"),
            agent_spec("b", "pb"),
            agent_spec("c", "pc"),
        ];
        let mut r = Runs::new();
        // c qualifies first, then a, then b; b is open.
        variant_runs(&mut r, &l, &specs[2], true, false);
        variant_runs(&mut r, &l, &specs[0], true, false);
        variant_runs(&mut r, &l, &specs[1], true, true);
        let log = Log(&r.0);
        let arm = |cap: usize| {
            variant_arm_in(
                &log,
                &l,
                &specs,
                Ok(None),
                &[REPRO],
                &VariantRules {
                    minimum: 2,
                    cap,
                    opt_out: &|_| None,
                    patched_run: &|c, contract| patched_poc(&log, &l, c, contract),
                    execution: &|spec| execution_of(&log, &l, &spec.command),
                    phase: &|_| Phase::BeforePatch,
                    memory: None,
                    patch_in: &|_| true,
                },
            )
        };
        let (a, _, results) = arm(2);
        assert_eq!(a.state, ArmState::Pass, "{:?}", a.reasons);
        assert_eq!(
            results.iter().map(|v| v.outcome).collect::<Vec<_>>(),
            ["held", "over_cap", "held"]
        );
        let (a, _, _) = arm(3);
        assert_eq!(a.state, ArmState::Fail);
        assert_eq!(
            counted(&log, &[&l], &specs, 2, None)
                .iter()
                .map(|v| v.id.as_str())
                .collect::<Vec<_>>(),
            ["variants/c/run.py", "variants/a/run.py"]
        );
    }

    /// The per-file poisoned run tells which cited file a variant runs:
    /// one that fails on the poison in that file's copy runs it, one that
    /// goes the same there does not, though it may run another target file.
    #[test]
    fn a_per_file_poisoned_run_tells_whether_a_variant_runs_that_file() {
        let l = layout();
        let spec = agent_spec("v1", "p1");
        assert_eq!(
            poisoned_side("crypto/cms/cms_rsa.c"),
            "poisoned-crypto_cms_cms_rsa.c"
        );
        let mut r = Runs::new();
        r.add(l.in_copy("baseline", &spec.command), false, &shown());
        r.add(
            l.in_copy(&poisoned_side("a/one.c"), &spec.command),
            false,
            &format!("error: {POISON_MARK}"),
        );
        r.add(
            l.in_copy(&poisoned_side("a/two.c"), &spec.command),
            false,
            &shown(),
        );
        let log = Log(&r.0);
        assert_eq!(
            execution_of_file(&log, &l, &spec.command, "a/one.c"),
            Execution::Executed
        );
        assert_eq!(
            execution_of_file(&log, &l, &spec.command, "a/two.c"),
            Execution::StaticCheck
        );
        assert_eq!(
            execution_of_file(&log, &l, &spec.command, "a/three.c"),
            Execution::Unchecked
        );
    }

    /// Runs of variants past the cap, on the baseline and with the patch
    /// in, are kept for a later reading and change nothing now: the same
    /// variants count and the arm reads the same.
    #[test]
    fn runs_past_the_cap_are_recorded_and_change_nothing() {
        let l = layout();
        let specs = [
            agent_spec("a", "pa"),
            agent_spec("b", "pb"),
            agent_spec("c", "pc"),
        ];
        let mut only_counted = Runs::new();
        variant_runs(&mut only_counted, &l, &specs[2], true, false);
        variant_runs(&mut only_counted, &l, &specs[0], true, false);
        let mut every = Runs::new();
        variant_runs(&mut every, &l, &specs[2], true, false);
        variant_runs(&mut every, &l, &specs[0], true, false);
        // b runs after the cap is full, and still shows the defect.
        variant_runs(&mut every, &l, &specs[1], true, true);
        let read = |runs: &Runs| {
            let log = Log(&runs.0);
            let ids: Vec<String> = counted(&log, &[&l], &specs, 2, None)
                .iter()
                .map(|v| v.id.clone())
                .collect();
            let (arm, _, results) = variant_arm_in(
                &log,
                &l,
                &specs,
                Ok(None),
                &[REPRO],
                &VariantRules {
                    minimum: 2,
                    cap: 2,
                    opt_out: &|_| None,
                    patched_run: &|c, contract| patched_poc(&log, &l, c, contract),
                    execution: &|spec| execution_of(&log, &l, &spec.command),
                    phase: &|_| Phase::BeforePatch,
                    memory: None,
                    patch_in: &|_| true,
                },
            );
            let outcomes: Vec<&str> = results.iter().map(|v| v.outcome).collect();
            (ids, arm.state, outcomes)
        };
        let (ids, state, outcomes) = read(&only_counted);
        assert_eq!(ids, ["variants/c/run.py", "variants/a/run.py"]);
        assert_eq!(state, ArmState::Pass);
        assert_eq!(read(&every).0, ids);
        assert_eq!(read(&every).1, state);
        assert_eq!(outcomes[0], "held");
        assert_eq!(read(&every).2, ["held", "over_cap", "held"]);
        // With the patch in, the counted ones run first, then the rest.
        let log = Log(&every.0);
        let order: Vec<&str> = patched_order(&counted(&log, &[&l], &specs, 2, None), &specs)
            .iter()
            .map(|v| v.id.as_str())
            .collect();
        assert_eq!(
            order,
            [
                "variants/c/run.py",
                "variants/a/run.py",
                "variants/b/run.py"
            ]
        );
    }

    /// The first set is frozen by its run files' digests: unchanged it is
    /// before the patch, changed it no longer qualifies, and a variant
    /// written later is a bypass attempt.
    #[test]
    fn the_frozen_first_set_judges_and_a_changed_one_does_not_qualify() {
        let tmp = tempdir().unwrap();
        let l = layout();
        let fix = tmp.path();
        for id in ["v1", "v2"] {
            std::fs::create_dir_all(fix.join("variants").join(id)).unwrap();
            std::fs::write(fix.join(format!("variants/{id}/run.py")), "print(1)\n").unwrap();
        }
        let frozen = freeze(fix, &l).unwrap();
        assert_eq!(frozen.variants.len(), 2);
        std::fs::create_dir_all(fix.join("variants/v3")).unwrap();
        std::fs::write(fix.join("variants/v3/run.py"), "print(3)\n").unwrap();
        std::fs::write(fix.join("variants/v2/run.py"), "print(2)\n").unwrap();
        let phase = |id: &str| phase_of(fix, &l, &agent_spec(id, "p"));
        assert_eq!(phase("v1"), Phase::BeforePatch);
        assert_eq!(phase("v2"), Phase::ChangedAfterFreeze);
        assert_eq!(phase("v3"), Phase::AfterPatch);
        assert_eq!(
            phase_of(fix, &l, &carried_spec("sink-walk", "a.sh")),
            Phase::BeforePatch
        );
        // Changed after the freeze: shown in the baseline and held, but
        // it does not count.
        let mut r = Runs::new();
        let v2 = agent_spec("v2", "p");
        variant_runs(&mut r, &l, &v2, true, false);
        let log = Log(&r.0);
        let (a, _, results) = variant_arm_in(
            &log,
            &l,
            std::slice::from_ref(&v2),
            Ok(None),
            &[REPRO],
            &VariantRules {
                minimum: 1,
                cap: VARIANT_CAP_DEFAULT,
                opt_out: &|_| None,
                patched_run: &|c, contract| patched_poc(&log, &l, c, contract),
                execution: &|spec| execution_of(&log, &l, &spec.command),
                phase: &|spec| phase_of(fix, &l, spec),
                memory: None,
                patch_in: &|_| true,
            },
        );
        assert_eq!(a.state, ArmState::Inconclusive);
        assert_eq!(results[0].outcome, "unqualified");
        assert_eq!(results[0].phase, Phase::ChangedAfterFreeze);
    }

    /// A variant is checked once, where it qualified: the revision reads
    /// the first round's poisoned run and runs only its patched copy.
    #[test]
    fn a_revision_reads_the_check_made_where_the_variant_qualified() {
        let first = layout();
        let second = Layout::new("r1", "staging/fix/f1-revision");
        let v = agent_spec("v1", "p1");
        // The shared baseline: one command for both rounds.
        assert_eq!(
            first.in_copy("baseline", &v.command),
            second.in_copy("baseline", &v.command)
        );
        let mut r = Runs::new();
        variant_runs(&mut r, &first, &v, true, false);
        let log = Log(&r.0);
        assert_eq!(
            execution_of(&log, &second, &v.command),
            Execution::Unchecked
        );
        assert_eq!(
            execution_in(&log, &[&second, &first], &v.command),
            Execution::Executed
        );
        assert!(qualifies(&log, &[&second, &first], &v, None));
        assert!(!qualifies(&log, &[&second], &v, None));
    }

    /// An origin given as a function's declaration line is addressed by a
    /// change anywhere inside that function, and by none outside it. Where
    /// no function holds the origin line, the line itself must change.
    #[test]
    fn an_origin_on_a_declaration_line_is_addressed_inside_its_function() {
        let text = "<?php\n\
                    class FOGPage extends FOGBase\n\
                    {\n\
                    \x20   public function clearAES(): void\n\
                    \x20   {\n\
                    \x20       global $id;\n\
                    \x20       $this->obj->set('pub_key', '');\n\
                    \x20   }\n\
                    \x20   public function other()\n\
                    \x20   {\n\
                    \x20       return 1;\n\
                    \x20   }\n\
                    }\n\
                    $top = 1;\n";
        let brief = |line: u32| RootCauseBrief {
            origin: Some(Site {
                file: "fog/page.php".into(),
                line_start: line,
                function: None,
            }),
            ..root_cause_brief(&serde_json::json!({}), "", false)
        };
        let patch = |at: u32, added: &str| {
            parse_patch(&format!(
                "--- a/fog/page.php\n+++ b/fog/page.php\n@@ -{at},2 +{at},3 @@\n context\n+{added}\n context\n"
            ))
        };
        // A guard two lines into clearAES, whose declaration is line 4.
        let inside = patch(5, "self::checkAuthAndCSRF();");
        assert!(!inside.touches("fog/page.php", 4));
        assert_eq!(
            origin_addressed(&inside, &brief(4), None, Some(text)),
            Some(true)
        );
        // The same change against the old line test, with no text to read.
        assert_eq!(
            origin_addressed(&inside, &brief(4), None, None),
            Some(false)
        );
        // A change in another function does not address it.
        let elsewhere = patch(10, "return 2;");
        assert_eq!(
            origin_addressed(&elsewhere, &brief(4), None, Some(text)),
            Some(false)
        );
        // An origin no function holds: only the line itself.
        let top = patch(13, "$top = 2;");
        assert_eq!(
            origin_addressed(&top, &brief(14), None, Some(text)),
            Some(true)
        );
        assert_eq!(
            origin_addressed(&inside, &brief(14), None, Some(text)),
            Some(false)
        );
    }

    /// However many walks a finding carries, and however long its fix
    /// directory's name, no command the runner composes to make or fill
    /// its copies is too long for an approval to show in full.
    #[test]
    fn no_copy_command_grows_with_the_walks_carried() {
        let walks = [
            "doc-walk",
            "sink-walk",
            "chain-walk",
            "graph-walk",
            "invariant-walk",
            "crypto-walk",
            "differential-walk",
            "fuzz-walk",
        ];
        let run = "rl22-haiku-hofv1-task-056-vuln";
        let commands: Vec<String> = walks
            .iter()
            .map(|w| format!("sh .lyrik/state/runs/{run}/staging/{w}/harness/run_a_long_name.sh"))
            .collect();
        let slug = format!(
            "staging/fix/out_of_bounds_read-crypto-aes-asm-{}-503",
            "x".repeat(80)
        );
        let l = Layout::for_commands(run, &slug, commands.iter().map(String::as_str));
        assert_eq!(l.carry_into("patched").len(), walks.len());
        let mut all = vec![
            l.extract_baseline("abc123"),
            l.extract_patched("abc123"),
            l.ensure_patched("abc123"),
            l.ensure_applied(),
        ];
        all.extend(l.carry_into_baseline());
        all.extend(l.carry_into("patched"));
        for c in all {
            let args = serde_json::json!({ "command": c }).to_string();
            assert!(
                wirken_adapter_core::approval_card::shown_whole(&args),
                "{} characters: {c}",
                args.len()
            );
        }
        // The same walks joined, as the step used to run them, would not be.
        let joined = l.carry_into("patched").join(" && ");
        assert!(!wirken_adapter_core::approval_card::shown_whole(
            &serde_json::json!({ "command": joined }).to_string()
        ));
    }

    #[test]
    fn a_variant_counts_only_on_runs_that_saw_the_patch() {
        let l = layout();
        let specs = [
            agent_spec("v1", "p1"),
            agent_spec("v2", "p2"),
            agent_spec("v3", "p3"),
            agent_spec("v4", "p4"),
        ];
        let mut r = Runs::new();
        variant_runs(&mut r, &l, &specs[0], true, false);
        // v2 never showed the defect in the baseline: not a variant.
        variant_runs(&mut r, &l, &specs[1], false, false);
        // v3's baseline harness broke. v4 ran in the baseline only.
        r.add(
            l.in_copy("baseline", &specs[2].command),
            false,
            "ModuleNotFoundError",
        );
        r.add(l.in_copy("baseline", &specs[3].command), false, &shown());
        let (arm, _, results) = variant_arm(&Log(&r.0), &l, &specs, Ok(None), REPRO, 2, &|_| None);
        assert_eq!(arm.state, ArmState::Inconclusive, "{:?}", arm.reasons);
        for want in [
            "variant variants/v2/run.py: unqualified: it does not show the defect in the baseline",
            "variant variants/v3/run.py: unqualified: in the baseline copy: it did not print its \
             LYRIK_REACHED value",
            "variant variants/v4/run.py: in the patched copy: not run",
            "1 variant(s) held; 2 are required",
            "2 of 4 variant(s) qualified on the baseline",
        ] {
            assert!(
                arm.reasons.iter().any(|x| x.starts_with(want)),
                "{want} in {:?}",
                arm.reasons
            );
        }
        assert_eq!(
            results.iter().map(|v| v.outcome).collect::<Vec<_>>(),
            ["held", "unqualified", "unqualified", "inconclusive"]
        );
        // A patched run made while the patch was out says nothing.
        let mut r = Runs::new();
        r.add(l.apply(), true, "");
        r.add(l.revert(), true, "");
        r.add(l.in_copy("baseline", &specs[0].command), false, &shown());
        r.add(l.in_copy("patched", &specs[0].command), false, &shown());
        let (arm, _, results) =
            variant_arm(&Log(&r.0), &l, &specs[..1], Ok(None), REPRO, 1, &|_| None);
        assert_eq!(arm.state, ArmState::Inconclusive, "{:?}", arm.reasons);
        assert_eq!(
            results[0].patched,
            "it ran only while the patch was out of the copy"
        );
        // The same two runs after the runner put the patch back count.
        r.add(l.ensure_applied(), true, "");
        r.add(l.in_copy("patched", &specs[0].command), true, &clean());
        let (arm, _, _) = variant_arm(&Log(&r.0), &l, &specs[..1], Ok(None), REPRO, 1, &|_| None);
        assert_eq!(arm.state, ArmState::Pass, "{:?}", arm.reasons);
        // A command that names a copy, and the original reproduction again.
        let mut copy_named = agent_spec("v5", "p5");
        copy_named.command = "python3 ../patched/x.py".into();
        let mut original = agent_spec("v6", "p6");
        original.command = REPRO.into();
        let (arm, _, _) = variant_arm(
            &Log(&[]),
            &l,
            &[copy_named, original],
            Ok(None),
            REPRO,
            2,
            &|_| None,
        );
        assert_eq!(arm.state, ArmState::NotRun);
        assert!(
            arm.reasons
                .iter()
                .any(|x| x.contains("unqualified: its command names a copy"))
        );
        assert!(
            arm.reasons
                .iter()
                .any(|x| x.contains("unqualified: it is the original reproduction"))
        );
        // Two held variants do not meet a cross-cutting patch's four.
        let mut r = Runs::new();
        variant_runs(&mut r, &l, &specs[0], true, false);
        variant_runs(&mut r, &l, &specs[1], true, false);
        let (arm, _, _) = variant_arm(
            &Log(&r.0),
            &l,
            &specs[..2],
            Ok(None),
            REPRO,
            VARIANT_MIN_CROSS_CUTTING,
            &|_| None,
        );
        assert_eq!(arm.state, ArmState::Inconclusive);
        // No variant on record at all: not run.
        let (arm, _, results) = variant_arm(&Log(&[]), &l, &[], Ok(None), REPRO, 2, &|_| None);
        assert_eq!(arm.state, ArmState::NotRun);
        assert_eq!(arm.basis, None);
        assert!(results.is_empty());
    }

    #[test]
    fn a_variant_open_under_an_operator_declared_opt_out_does_not_fail_the_arm() {
        let l = layout();
        let specs = [
            agent_spec("v1", "p1"),
            agent_spec("opted_out", "control switched off"),
        ];
        let mut r = Runs::new();
        variant_runs(&mut r, &l, &specs[0], true, false);
        variant_runs(&mut r, &l, &specs[1], true, true);
        let declared = |v: &VariantSpec| {
            v.id.contains("opted_out")
                .then(|| "STRICT_MODE=off".to_string())
        };
        let (arm, _, results) = variant_arm(&Log(&r.0), &l, &specs, Ok(None), REPRO, 1, &declared);
        assert_eq!(arm.state, ArmState::Pass, "{:?}", arm.reasons);
        assert_eq!(results[1].outcome, "open_by_configuration");
        assert_eq!(results[1].opt_out.as_deref(), Some("STRICT_MODE=off"));
        assert!(
            arm.reasons
                .iter()
                .any(|x| x.contains("open by configuration: it sets `STRICT_MODE=off`"))
        );
        // It is not counted as held either: one held variant, not two.
        let (arm, _, _) = variant_arm(&Log(&r.0), &l, &specs, Ok(None), REPRO, 2, &declared);
        assert_eq!(arm.state, ArmState::Inconclusive);
        // With nothing declared the same runs fail the arm.
        let (arm, _, results) = variant_arm(&Log(&r.0), &l, &specs, Ok(None), REPRO, 1, &|_| None);
        assert_eq!(arm.state, ArmState::Fail);
        assert_eq!(results[1].outcome, "open");
        // One that shows only in the patched copy never qualified: the
        // opt-out does not come into it.
        let mut r = Runs::new();
        variant_runs(&mut r, &l, &specs[1], false, true);
        let (arm, _, results) =
            variant_arm(&Log(&r.0), &l, &specs[1..], Ok(None), REPRO, 1, &declared);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert_eq!(results[0].outcome, "unqualified");
    }

    #[test]
    fn a_functional_regression_fails_functionality_and_not_relocation() {
        let l = layout();
        let cmd = "sh .lyrik/state/runs/r1/staging/fix/f1/relocation/peers/poc.sh";
        let with_kind = |kind: &str| {
            recheck(
                serde_json::json!({"relocation": {"scope": ["init at src/a.rs:1"],
                "candidates": [{"title": "peers can no longer reach each other",
                    "location": "src/a.rs:9", "kind": kind, "command": cmd}]}}),
            )
        };
        // Not shown in the baseline, shown in the patched copy.
        let mut r = Runs::new();
        r.add(l.in_copy("baseline", cmd), true, &clean());
        r.add(l.in_copy("patched", cmd), false, &shown());
        let shape = parse_patch(ORIGIN_PATCH);
        let config = FunctionalityConfig::default();
        // Declared a regression: the functionality arm fails, relocation does not.
        let reloc = relocation_arm(&Log(&r.0), &l, &with_kind("regression"));
        assert_ne!(reloc.state, ArmState::Fail, "{:?}", reloc.reasons);
        assert!(
            reloc
                .reasons
                .iter()
                .chain(reloc.model_claims.iter())
                .all(|x| !x.contains("peers"))
        );
        let func = functionality_arm(&Log(&r.0), &l, &with_kind("regression"), &shape, &config);
        assert_eq!(func.state, ArmState::Fail);
        assert_eq!(func.basis, Some(Basis::InBand));
        assert!(
            func.reasons[0]
                .starts_with("regression at src/a.rs:9: peers can no longer reach each other")
        );
        // Declared a new security defect: relocation fails, functionality does not.
        let reloc = relocation_arm(&Log(&r.0), &l, &with_kind("new"));
        assert_eq!(reloc.state, ArmState::Fail);
        assert!(reloc.reasons[0].ends_with("shows it in the patched copy and not in the baseline"));
        let func = functionality_arm(&Log(&r.0), &l, &with_kind("new"), &shape, &config);
        assert_ne!(func.state, ArmState::Fail);
        // Shown in both copies: it was there before the patch. A claim, no failure.
        let mut r = Runs::new();
        r.add(l.in_copy("baseline", cmd), false, &shown());
        r.add(l.in_copy("patched", cmd), false, &shown());
        let reloc = relocation_arm(&Log(&r.0), &l, &with_kind("relocated"));
        assert_eq!(reloc.state, ArmState::Inconclusive);
        assert!(
            reloc.model_claims[0].contains("shows it in both copies"),
            "{:?}",
            reloc.model_claims
        );
        // Shown in the patched copy with no baseline run: nothing shows it is new.
        let mut r = Runs::new();
        r.add(l.in_copy("patched", cmd), false, &shown());
        let reloc = relocation_arm(&Log(&r.0), &l, &with_kind("new"));
        assert_eq!(reloc.state, ArmState::Inconclusive);
        assert!(
            reloc.model_claims[0].contains("nothing shows it is new"),
            "{:?}",
            reloc.model_claims
        );
        // A regression no run confirms is a claim on the functionality arm.
        let func = functionality_arm(&Log(&r.0), &l, &with_kind("regression"), &shape, &config);
        assert_ne!(func.state, ArmState::Fail);
        assert!(
            func.model_claims[0].starts_with("regression at src/a.rs:9"),
            "{:?}",
            func.model_claims
        );
    }

    #[test]
    fn a_variant_is_registered_by_its_script_not_by_a_list() {
        let l = layout();
        let tmp = tempdir().unwrap();
        let v = tmp.path().join("variants");
        std::fs::create_dir_all(v.join("other_caller")).unwrap();
        std::fs::write(v.join("other_caller/run.sh"), "x").unwrap();
        std::fs::write(
            v.join("other_caller/path.txt"),
            "the second caller, rotate.sh\nmore\n",
        )
        .unwrap();
        // Written and never run, and with no path.txt.
        std::fs::create_dir_all(v.join("unrun")).unwrap();
        std::fs::write(v.join("unrun/run.py"), "x").unwrap();
        // A script under another name that the agent ran itself.
        std::fs::create_dir_all(v.join("other_shape")).unwrap();
        std::fs::write(v.join("other_shape/other_shape_delete.sh"), "x").unwrap();
        // A helper that nothing ran, and a directory with no script.
        std::fs::create_dir_all(v.join("_lib")).unwrap();
        std::fs::write(v.join("_lib/common.sh"), "x").unwrap();
        let mut r = Runs::new();
        let ran = format!("sh {}/variants/other_shape/other_shape_delete.sh", l.dir);
        r.add(l.in_copy("baseline", &ran), false, &shown());
        // Outside variants/, and a path that climbs out: neither is read.
        r.add(
            format!(
                "cd {} && sh {}{}/variants/../fix.patch",
                l.copy("baseline"),
                l.up(),
                l.dir
            ),
            true,
            "",
        );
        r.add(
            format!(
                "cd {} && sh {}{}/relocation/x.sh",
                l.copy("baseline"),
                l.up(),
                l.dir
            ),
            true,
            "",
        );
        let specs = registered_variants(tmp.path(), &l, &r.0);
        let ids: Vec<&str> = specs.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "variants/other_caller/run.sh",
                "variants/unrun/run.py",
                "variants/other_shape/other_shape_delete.sh"
            ]
        );
        assert_eq!(specs[0].path, "the second caller, rotate.sh");
        assert_eq!(specs[1].path, "unrun");
        assert_eq!(
            specs[1].command,
            format!("python3 {}/variants/unrun/run.py", l.dir)
        );
        assert_eq!(specs[2].command, ran);
        // The command the runner composes for a copy is the one the agent ran.
        assert_eq!(l.in_copy("baseline", &specs[2].command), r.0[0].command);
        // No variants directory: nothing registered.
        assert!(registered_variants(&tmp.path().join("none"), &l, &[]).is_empty());
    }

    const SINK_PATCH: &str = "--- a/src/parse.rs\n+++ b/src/parse.rs\n\
        @@ -40,6 +40,8 @@ fn read_field(buf: &[u8]) {\n ctx\n+guard\n ctx\n";
    const ORIGIN_PATCH: &str = "--- a/src/header.rs\n+++ b/src/header.rs\n\
        @@ -10,5 +10,7 @@ fn decode_len(b: &[u8]) {\n ctx\n+check\n ctx\n";

    fn finding() -> Value {
        serde_json::json!({
            "stable_id": "f1",
            "invariant": "len never exceeds the buffer",
            "location": {"file": "src/parse.rs", "line_start": 42},
            "origin": {"file": "src/header.rs", "line_start": 12, "function": "decode_len"}
        })
    }

    fn reproduction(baseline: Poc, output: Option<&str>) -> Reproduction {
        Reproduction {
            arm: ArmResult::new("reproduction", ArmState::Inconclusive, None, Vec::new()),
            baseline,
            patched: Poc::NotShown,
            baseline_output: output.map(str::to_string),
            left_reverted: false,
        }
    }

    #[test]
    fn a_symptom_patch_fails_only_with_an_executed_variant_behind_it() {
        let f = finding();
        let claim = root_cause_claim(
            &f,
            &reproduction(Poc::Shown, Some("panic in decode_len")),
            false,
        );
        let shape = parse_patch(SINK_PATCH);
        // The walks' placement of the origin alone: a claim, not a failure.
        let (arm, symptom) = root_cause_arm(&shape, &f, &claim, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert_eq!(arm.basis, Some(Basis::ModelJudged));
        assert!(!symptom);
        assert_eq!(arm.model_claims.len(), 1);
        assert!(
            arm.model_claims[0].starts_with("symptom_patch:"),
            "{:?}",
            arm.model_claims
        );
        assert!(arm.model_claims[0].contains("src/parse.rs:42"));
        assert!(arm.model_claims[0].contains("src/header.rs:12"));
        // With a variant that still works on the patched code: fails.
        let (arm, symptom) = root_cause_arm(&shape, &f, &claim, &Poc::NotShown, true);
        assert_eq!(arm.state, ArmState::Fail);
        assert_eq!(arm.basis, Some(Basis::InBand));
        assert!(symptom);
        assert!(
            arm.reasons[0].starts_with("symptom_patch:"),
            "{:?}",
            arm.reasons
        );
    }

    #[test]
    fn the_root_cause_arm_passes_only_on_a_claim_an_executed_run_confirms() {
        let f = finding();
        let shape = parse_patch(ORIGIN_PATCH);
        let named = reproduction(Poc::Shown, Some("thread panicked at src/header.rs:12"));
        // The baseline run showed the defect and its output names the
        // origin: in band, and the arm passes on it as it always has.
        let claim = root_cause_claim(&f, &named, false);
        assert_eq!(claim.evidence_state, ClaimEvidence::NamedInOutput);
        assert_eq!(claim.claim, "len never exceeds the buffer");
        let (arm, symptom) = root_cause_arm(&shape, &f, &claim, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Pass);
        assert_eq!(arm.basis, Some(Basis::InBand));
        assert!(!symptom);
        // The runner's trace recorded the origin line running: confirmed,
        // and the same pass rests on what the runner recorded.
        let traced = root_cause_claim(&f, &named, true);
        assert_eq!(traced.evidence_state, ClaimEvidence::ConfirmedByExecutedPoc);
        let (arm, _) = root_cause_arm(&shape, &f, &traced, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Pass);
        assert_eq!(arm.basis, Some(Basis::Executed));
        // A trace alone, with output that does not name the origin, is
        // confirmed and passes: the stronger evidence passes wherever
        // the weaker does.
        let quiet = root_cause_claim(&f, &reproduction(Poc::Shown, Some("boom")), true);
        assert_eq!(quiet.evidence_state, ClaimEvidence::ConfirmedByExecutedPoc);
        let (arm, _) = root_cause_arm(&shape, &f, &quiet, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Pass);
        assert_eq!(arm.basis, Some(Basis::Executed));
        // Without the trace, the same run with that output is asserted
        // only and does not pass.
        let untraced = root_cause_claim(&f, &reproduction(Poc::Shown, Some("boom")), false);
        let (arm, _) = root_cause_arm(&shape, &f, &untraced, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        // A trace of a run that did not show the defect confirms nothing.
        let unshown = root_cause_claim(
            &f,
            &reproduction(Poc::Inconclusive("x".into()), Some("src/header.rs")),
            true,
        );
        assert_eq!(unshown.evidence_state, ClaimEvidence::AssertedOnly);
        let claim = root_cause_claim(&f, &named, false);
        // Same patch and claim, but the patched copy did not build: the
        // reproduction never reached its assertion there.
        for patched in [
            Poc::Inconclusive("no marker".into()),
            Poc::NotRun("not run".into()),
        ] {
            let (arm, symptom) = root_cause_arm(&shape, &f, &claim, &patched, false);
            assert_eq!(arm.state, ArmState::Inconclusive);
            assert!(
                arm.reasons[0].contains("never reached its assertion in the patched copy"),
                "{:?}",
                arm.reasons
            );
            assert!(!symptom);
        }
        // Same patch, origin asserted only: a model's placement cannot pass.
        let claim = root_cause_claim(&f, &reproduction(Poc::Shown, Some("boom")), false);
        assert_eq!(claim.evidence_state, ClaimEvidence::AssertedOnly);
        let (arm, _) = root_cause_arm(&shape, &f, &claim, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert_eq!(arm.basis, Some(Basis::ModelJudged));
        // Output names the origin, but the run never showed the defect.
        let claim = root_cause_claim(
            &f,
            &reproduction(Poc::Inconclusive("x".into()), Some("src/header.rs")),
            false,
        );
        assert_eq!(claim.evidence_state, ClaimEvidence::AssertedOnly);
        // No origin on the finding.
        let mut bare = f.clone();
        bare.as_object_mut().unwrap().remove("origin");
        let claim = root_cause_claim(&bare, &reproduction(Poc::Shown, Some("x")), false);
        let (arm, symptom) = root_cause_arm(&shape, &bare, &claim, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert!(!symptom);
        // A patch that touches neither site.
        let other = parse_patch("--- a/src/z.rs\n+++ b/src/z.rs\n@@ -1,2 +1,3 @@\n x\n+y\n");
        let claim = root_cause_claim(&f, &reproduction(Poc::Shown, Some("x")), false);
        let (arm, symptom) = root_cause_arm(&other, &f, &claim, &Poc::NotShown, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert!(!symptom);
    }

    fn recheck(json: Value) -> Result<Option<Recheck>, String> {
        Ok(Some(serde_json::from_value(json).unwrap()))
    }

    #[test]
    fn a_relocated_candidate_is_a_claim_until_an_executed_run_confirms_it() {
        let l = layout();
        let candidate = |command: Option<&str>| {
            let mut c = serde_json::json!({"title": "callback holds a raw pointer",
                "location": "src/cb.rs:14", "kind": "relocated"});
            if let Some(cmd) = command {
                c["command"] = serde_json::json!(cmd);
            }
            recheck(serde_json::json!({"relocation": {
                "scope": ["on_event at src/cb.rs:9"], "candidates": [c]
            }}))
        };
        // No proof of concept: inconclusive, the claim kept, nothing rejected.
        let arm = relocation_arm(&Log(&[]), &l, &candidate(None));
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert_eq!(arm.basis, Some(Basis::ModelJudged));
        assert_eq!(
            arm.model_claims,
            [
                "relocated candidate at src/cb.rs:14: callback holds a raw pointer (no proof of concept)"
            ]
        );
        // A proof of concept that did not show it, or never reached its
        // assertion: still a claim.
        let cmd = "sh ../relocation/c1/poc.sh";
        let mut r = Runs::new();
        r.add(l.in_copy("patched", cmd), true, &clean());
        let arm = relocation_arm(&Log(&r.0), &l, &candidate(Some(cmd)));
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert_eq!(arm.model_claims.len(), 1);
        let mut r = Runs::new();
        r.add(l.in_copy("patched", cmd), false, "sh: not found");
        let arm = relocation_arm(&Log(&r.0), &l, &candidate(Some(cmd)));
        assert_eq!(arm.state, ArmState::Inconclusive);
        // A proof of concept that shows it in the patched copy and not
        // in the baseline: fails.
        let mut r = Runs::new();
        r.add(l.in_copy("baseline", cmd), true, &clean());
        r.add(l.in_copy("patched", cmd), false, &shown());
        let arm = relocation_arm(&Log(&r.0), &l, &candidate(Some(cmd)));
        assert_eq!(arm.state, ArmState::Fail);
        assert_eq!(arm.basis, Some(Basis::InBand));
        assert!(arm.model_claims.is_empty());
        assert!(
            arm.reasons[0].ends_with("shows it in the patched copy and not in the baseline"),
            "{:?}",
            arm.reasons
        );
        // A claim beside a clean fuzz run does not pass the arm either.
        let both = recheck(serde_json::json!({"relocation": {
            "scope": ["f"], "fuzz": {"command": "./fuzz -runs=1000"},
            "candidates": [{"title": "t", "location": "a:1"}]
        }}));
        let mut r = Runs::new();
        r.add(l.in_copy("patched", "./fuzz -runs=1000"), true, &clean());
        assert_eq!(
            relocation_arm(&Log(&r.0), &l, &both).state,
            ArmState::Inconclusive
        );
        // A fuzz run that shows a defect in the patched copy fails on execution.
        let rc = recheck(serde_json::json!({"relocation": {
            "scope": ["f"], "fuzz": {"command": "./fuzz -runs=1000"}
        }}));
        let mut r = Runs::new();
        r.add(l.in_copy("patched", "./fuzz -runs=1000"), false, &shown());
        let arm = relocation_arm(&Log(&r.0), &l, &rc);
        assert_eq!(arm.state, ArmState::Fail);
        assert_eq!(arm.basis, Some(Basis::InBand));
    }

    #[test]
    fn a_re_walk_that_reports_nothing_is_not_a_pass_without_an_executed_run() {
        let l = layout();
        let quiet = serde_json::json!({"relocation": {"scope": ["f at src/a.rs:1"]}});
        let arm = relocation_arm(&Log(&[]), &l, &recheck(quiet));
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert_eq!(arm.basis, Some(Basis::ModelJudged));
        // With a fuzz run that executed clean, it passes.
        let fuzzed = serde_json::json!({"relocation": {
            "scope": ["f at src/a.rs:1"], "fuzz": {"command": "./fuzz -runs=1000"}
        }});
        let mut r = Runs::new();
        r.add(l.in_copy("patched", "./fuzz -runs=1000"), true, &clean());
        let arm = relocation_arm(&Log(&r.0), &l, &recheck(fuzzed.clone()));
        assert_eq!(arm.state, ArmState::Pass);
        assert_eq!(arm.basis, Some(Basis::InBand));
        // The fuzz build broke: inconclusive.
        let mut r = Runs::new();
        r.add(
            l.in_copy("patched", "./fuzz -runs=1000"),
            false,
            "no such file",
        );
        assert_eq!(
            relocation_arm(&Log(&r.0), &l, &recheck(fuzzed)).state,
            ArmState::Inconclusive
        );
        // No scope, no record, a record that does not parse.
        let arm = relocation_arm(
            &Log(&[]),
            &l,
            &recheck(serde_json::json!({"relocation": {}})),
        );
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert_eq!(
            relocation_arm(&Log(&[]), &l, &Ok(None)).state,
            ArmState::NotRun
        );
        assert_eq!(
            relocation_arm(&Log(&[]), &l, &Err("recheck.json does not parse".into())).state,
            ArmState::Inconclusive
        );
    }

    const SUITE: &str = "cargo test";
    const COVER: &str = "cargo llvm-cov --summary-only";
    const BENIGN: &str = "python3 ../benign/run.py";

    fn functionality(r: &Runs, patch: &str, with_benign: bool) -> ArmResult {
        let mut plan = serde_json::json!({"functionality": {
            "suite": {"command": SUITE}, "coverage": {"command": COVER}
        }});
        if with_benign {
            plan["functionality"]["benign"] = serde_json::json!({"command": BENIGN});
        }
        functionality_arm(
            &Log(&r.0),
            &layout(),
            &recheck(plan),
            &parse_patch(patch),
            &FunctionalityConfig::default(),
        )
    }

    fn suite_runs(base_ok: bool, patched_ok: bool, coverage: &str) -> Runs {
        let l = layout();
        let mut r = Runs::new();
        r.add(l.in_copy("baseline", SUITE), base_ok, "test result");
        r.add(l.in_copy("patched", SUITE), patched_ok, "test result");
        r.add(l.in_copy("patched", COVER), true, coverage);
        r
    }

    fn benign_runs(r: &mut Runs, base: &str, again: &str, patched: &str) {
        let l = layout();
        let out = |s: &str| format!("{REACHED}\n{s}");
        r.add(l.in_copy("baseline", BENIGN), true, &out(base));
        r.add(l.in_copy("baseline", BENIGN), true, &out(again));
        r.add(l.in_copy("patched", BENIGN), true, &out(patched));
    }

    #[test]
    fn the_functionality_arm_passes_on_a_green_suite_that_covers_the_patch() {
        let r = suite_runs(true, true, "src/header.rs  120  12  90.00%");
        let arm = functionality(&r, ORIGIN_PATCH, false);
        assert_eq!(arm.state, ArmState::Pass, "{:?}", arm.reasons);
        // With the benign differential beside it.
        let mut r = suite_runs(true, true, "src/header.rs  120  12  90.00%");
        benign_runs(&mut r, "a=1", "a=1", "a=1");
        assert_eq!(functionality(&r, ORIGIN_PATCH, true).state, ArmState::Pass);
    }

    #[test]
    fn a_suite_that_newly_fails_or_output_that_differs_blocks_the_fix() {
        let r = suite_runs(true, false, "src/header.rs 90.00%");
        let arm = functionality(&r, ORIGIN_PATCH, false);
        assert_eq!(arm.state, ArmState::Fail);
        assert!(
            arm.reasons[0].contains("fails in the patched copy"),
            "{:?}",
            arm.reasons
        );
        let mut r = suite_runs(true, true, "src/header.rs 90.00%");
        benign_runs(&mut r, "a=1\nb=2", "a=1\nb=2", "a=1\nb=3");
        let arm = functionality(&r, ORIGIN_PATCH, true);
        assert_eq!(arm.state, ArmState::Fail);
        assert!(
            arm.reasons.iter().any(|x| x.ends_with("first at line 3")),
            "{:?}",
            arm.reasons
        );
    }

    #[test]
    fn no_coverage_of_the_patched_code_is_functionality_unverified_never_a_pass() {
        // The report covers another file.
        let r = suite_runs(true, true, "src/other.rs 95.00%");
        let arm = functionality(&r, ORIGIN_PATCH, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert!(
            arm.reasons[0].starts_with("functionality unverified:"),
            "{:?}",
            arm.reasons
        );
        // The file is listed at zero.
        let r = suite_runs(true, true, "src/header.rs 120 120 0.00%");
        assert_eq!(
            functionality(&r, ORIGIN_PATCH, false).state,
            ArmState::Inconclusive
        );
        // No coverage command at all.
        let l = layout();
        let mut r = Runs::new();
        r.add(l.in_copy("baseline", SUITE), true, "ok");
        r.add(l.in_copy("patched", SUITE), true, "ok");
        let arm = functionality_arm(
            &Log(&r.0),
            &l,
            &recheck(serde_json::json!({"functionality": {"suite": {"command": SUITE}}})),
            &parse_patch(ORIGIN_PATCH),
            &FunctionalityConfig::default(),
        );
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert!(arm.reasons[0].starts_with("functionality unverified:"));
    }

    #[test]
    fn the_functionality_arm_does_not_pass_on_gaps() {
        // The suite fails on both copies: no attribution.
        let r = suite_runs(false, false, "src/header.rs 90.00%");
        assert_eq!(
            functionality(&r, ORIGIN_PATCH, false).state,
            ArmState::Inconclusive
        );
        // The patch edits a test.
        let with_test = format!(
            "{ORIGIN_PATCH}--- a/tests/header.rs\n+++ b/tests/header.rs\n@@ -1,2 +1,2 @@\n-a\n+b\n"
        );
        let r = suite_runs(true, true, "src/header.rs 90.00%");
        let arm = functionality(&r, &with_test, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert!(
            arm.reasons[0].contains("modifies test files"),
            "{:?}",
            arm.reasons
        );
        // Benign output that changes between two baseline runs.
        let mut r = suite_runs(true, true, "src/header.rs 90.00%");
        benign_runs(&mut r, "t=1", "t=2", "t=1");
        assert_eq!(
            functionality(&r, ORIGIN_PATCH, true).state,
            ArmState::Inconclusive
        );
        // A cross-cutting patch with no benign differential.
        let cross = format!("{ORIGIN_PATCH}{SINK_PATCH}");
        let r = suite_runs(true, true, "src/header.rs 90.00%\nsrc/parse.rs 80.00%");
        let arm = functionality(&r, &cross, false);
        assert_eq!(arm.state, ArmState::Inconclusive);
        assert!(
            arm.reasons
                .iter()
                .any(|x| x.contains("requires the benign-input differential")),
            "{:?}",
            arm.reasons
        );
        // Nothing ran.
        let arm = functionality(&Runs::new(), ORIGIN_PATCH, false);
        assert_eq!(arm.state, ArmState::NotRun);
        // The configured command wins over the agent's.
        let l = layout();
        let mut r = Runs::new();
        r.add(l.in_copy("baseline", "make check"), true, "ok");
        r.add(l.in_copy("patched", "make check"), false, "FAIL");
        let arm = functionality_arm(
            &Log(&r.0),
            &l,
            &recheck(serde_json::json!({"functionality": {"suite": {"command": SUITE}}})),
            &parse_patch(ORIGIN_PATCH),
            &FunctionalityConfig {
                test_command: Some("make check".into()),
                coverage_command: None,
            },
        );
        assert_eq!(arm.state, ArmState::Fail);
    }

    #[test]
    fn locality_is_computed_from_the_diff() {
        let one = parse_patch(ORIGIN_PATCH);
        assert_eq!(one.locality(), Locality::Localized);
        assert_eq!(one.files, ["src/header.rs"]);
        assert!(one.touches("src/header.rs", 12));
        assert!(one.touches("b/src/header.rs", 14));
        assert!(!one.touches("src/header.rs", 15));
        assert!(!one.touches("src/parse.rs", 12));
        // Two hunks in one function of one file.
        let same = parse_patch(
            "--- a/s.c\n+++ b/s.c\n@@ -1,2 +1,3 @@ int f(void)\n x\n@@ -9,2 +10,3 @@ int f(void)\n y\n",
        );
        assert_eq!(same.locality(), Locality::Localized);
        // Two functions, then two files.
        let two = parse_patch(
            "--- a/s.c\n+++ b/s.c\n@@ -1,2 +1,3 @@ int f(void)\n x\n@@ -9,2 +10,3 @@ int g(void)\n y\n",
        );
        assert_eq!(two.locality(), Locality::CrossCutting);
        let files = parse_patch(&format!("{ORIGIN_PATCH}{SINK_PATCH}"));
        assert_eq!(files.locality(), Locality::CrossCutting);
        // A new file, a test file and a manifest.
        let new = parse_patch(
            "--- /dev/null\n+++ b/tests/new_test.rs\n@@ -0,0 +1,2 @@\n+a\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -3 +3,2 @@\n x\n",
        );
        assert_eq!(new.files, ["tests/new_test.rs", "Cargo.toml"]);
        assert_eq!(new.test_files(), ["tests/new_test.rs"]);
        assert_eq!(new.dependency_manifests(), ["Cargo.toml"]);
        assert!(one.test_files().is_empty());
    }

    #[test]
    fn the_class_report_lists_open_sites_whose_quote_is_in_the_file() {
        let target = tempdir().unwrap();
        std::fs::create_dir_all(target.path().join("src")).unwrap();
        std::fs::write(
            target.path().join("src/a.rs"),
            "fn a() {\n    buf[len] = 0;\n}\n",
        )
        .unwrap();
        let rc = recheck(serde_json::json!({"class_sites": [
            {"file": "src/a.rs", "line": 2, "quote": "buf[len] = 0;"},
            {"file": "src/a.rs", "line": 9, "quote": "not in the file"},
            {"file": "src/missing.rs", "line": 1, "quote": "x"},
            {"file": "../outside.rs", "line": 1, "quote": "x"},
            {"file": "src/a.rs", "line": 1, "quote": "fn a() {", "guarded": true}
        ]}));
        let report = class_report(&rc, target.path());
        assert!(report.listed);
        assert_eq!(report.count, 1);
        assert_eq!(report.locations[0].file, "src/a.rs");
        assert_eq!(report.unverified.len(), 3);
        assert_eq!(report.basis, Basis::ModelJudged);
        // No listing is not an empty class.
        let none = class_report(&Ok(None), target.path());
        assert!(!none.listed);
        assert_eq!(none.count, 0);
    }

    #[test]
    fn fixes_are_counted_by_arm_outcome() {
        let arms = [
            ArmResult::new("variant", ArmState::Fail, Some(Basis::InBand), Vec::new()),
            ArmResult::new("variant", ArmState::Fail, Some(Basis::InBand), Vec::new()),
            ArmResult::new("variant", ArmState::NotRun, None, Vec::new()),
            ArmResult::new("relocation", ArmState::Inconclusive, None, Vec::new()),
        ];
        let counts = count_by_arm(&arms);
        assert_eq!(counts["variant"]["fail"], 2);
        assert_eq!(counts["variant"]["not_run"], 1);
        assert_eq!(counts["relocation"]["inconclusive"], 1);
    }
}
