//! The target's own tests, for the fix step's functionality arm. Where Lyrik
//! has a full build of the target (CMake, or a Perl `Configure`), the
//! runner builds the baseline copy and the patched copy, each outside the
//! copy, and runs the tests that cover the patched files on both, or the
//! whole suite where that cannot be narrowed, offline in the exec sandbox
//! with a time bound. The arm compares the two.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Serialize;

use super::lyrik_fix_arms::{ArmResult, ArmState, Basis, Layout, Log, Run};

/// How long the tests may run on one build, in seconds. The build is not
/// counted.
pub const TEST_TIMEOUT_SECS: u64 = 1200;

/// How a target's tests run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Suite {
    /// A CMake build whose tests run through `tests/runtests.pl`.
    Runtests,
    /// A CMake build whose tests are CTest's.
    Ctest,
    /// A Perl `Configure` build whose tests run through `make test`.
    MakeTest,
}

/// Which tests run, and why those.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TestPlan {
    pub suite: Suite,
    /// Keywords for `runtests.pl`, names for CTest's pattern, recipe
    /// names for `make test`. Empty: the whole suite.
    pub selection: Vec<String>,
    pub basis: String,
}

/// Path pieces too common to name what a file is about.
const GENERIC: &[&str] = &[
    "src", "lib", "libs", "include", "crypto", "asm", "test", "tests", "main", "util", "utils",
    "common", "core", "source", "internal", "the",
];

/// The words of the patched files' paths: each directory and each piece
/// of the file's stem, lowercased, three letters or more, without the
/// generic ones.
fn tokens(files: &[String]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for f in files {
        let path = Path::new(f);
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let dirs = path
            .parent()
            .into_iter()
            .flat_map(|p| p.components())
            .filter_map(|c| c.as_os_str().to_str());
        for w in dirs.chain(stem.split(['-', '_', '.'])) {
            let w = w.to_ascii_lowercase();
            if w.len() >= 3
                && w.chars().all(|c| c.is_ascii_alphanumeric())
                && !GENERIC.contains(&w.as_str())
            {
                out.insert(w);
            }
        }
    }
    out
}

/// The single-word keywords `runtests.pl` test files declare.
fn runtests_keywords(source: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(dir) = std::fs::read_dir(source.join("tests/data")) else {
        return out;
    };
    for e in dir.filter_map(|e| e.ok()) {
        let Ok(text) = std::fs::read_to_string(e.path()) else {
            continue;
        };
        let Some((_, rest)) = text.split_once("<keywords>") else {
            continue;
        };
        let block = rest.split("</keywords>").next().unwrap_or_default();
        for k in block.lines().map(str::trim) {
            if !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                out.insert(k.to_string());
            }
        }
    }
    out
}

/// Which of the target's tests cover `patched_files`, as far as their names
/// say. `source` is a copy of the target. An error says why none can run.
pub fn plan(source: &Path, patched_files: &[String]) -> Result<TestPlan, String> {
    let words = tokens(patched_files);
    if source.join("CMakeLists.txt").is_file() {
        if source.join("tests/runtests.pl").is_file() {
            // A keyword that names the file: `SASL` for `gsasl.c`.
            let selection: Vec<String> = runtests_keywords(source)
                .into_iter()
                .filter(|k| {
                    let k = k.to_ascii_lowercase();
                    k.len() >= 4 && words.iter().any(|w| w.contains(&k))
                })
                .collect();
            let basis = if selection.is_empty() {
                "no test keyword names a patched file: the whole suite".to_string()
            } else {
                "the test keywords a patched file's name contains".to_string()
            };
            return Ok(TestPlan {
                suite: Suite::Runtests,
                selection,
                basis,
            });
        }
        return Ok(TestPlan {
            suite: Suite::Ctest,
            selection: words.into_iter().collect(),
            basis: "the CTest names that contain a word of a patched file's path, or the \
                    whole suite where none does"
                .to_string(),
        });
    }
    let configure = std::fs::read_to_string(source.join("Configure")).unwrap_or_default();
    let perl = configure
        .lines()
        .next()
        .is_some_and(|l| l.starts_with("#!") && l.contains("perl"));
    if perl {
        let recipes = source.join("test/recipes");
        let Ok(dir) = std::fs::read_dir(&recipes) else {
            return Err("the target's Perl Configure build has no test/recipes".into());
        };
        let mut selection = BTreeSet::new();
        for e in dir.filter_map(|e| e.ok()) {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".t") else {
                continue;
            };
            let Some((_, test)) = stem.split_once('-') else {
                continue;
            };
            // Its name, or a data file of its own, names a patched file.
            let data: Vec<String> = std::fs::read_dir(recipes.join(format!("{stem}_data")))
                .map(|d| {
                    d.filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            if words
                .iter()
                .any(|w| test.contains(w.as_str()) || data.iter().any(|d| d.contains(w.as_str())))
            {
                selection.insert(test.to_string());
            }
        }
        let basis = if selection.is_empty() {
            "no test recipe names a patched file: the whole suite".to_string()
        } else {
            "the test recipes whose name or data files contain a word of a patched file's path"
                .to_string()
        };
        return Ok(TestPlan {
            suite: Suite::MakeTest,
            selection: selection.into_iter().collect(),
            basis,
        });
    }
    Err(
        "the target has neither a CMake build nor a Perl Configure, so Lyrik has no build \
         to run its tests on"
            .to_string(),
    )
}

/// The file in a fix directory that says why the runner did not start its
/// test builds.
pub const NOT_RUN_FILE: &str = "tests-not-run.txt";

/// The plan for a fix directory, unless the runner left a reason there
/// for not starting its test builds.
pub fn plan_for(
    fix_dir: &Path,
    source: &Path,
    patched_files: &[String],
) -> Result<TestPlan, String> {
    match std::fs::read_to_string(fix_dir.join(NOT_RUN_FILE)) {
        Ok(why) if !why.trim().is_empty() => Err(why.trim().to_string()),
        _ => plan(source, patched_files),
    }
}

/// Where the tests of `side`'s copy build: beside the copy, never in it.
pub fn build_dir(layout: &Layout, side: &str) -> String {
    format!("{}-tests", layout.copy(side))
}

/// What prints each test's result, from the suite's log: one line each for
/// the tests that passed, the tests that failed and how many were skipped.
fn summary(suite: Suite) -> &'static str {
    match suite {
        Suite::Runtests => {
            "perl -ne 'if (/^test (\\d+)\\.\\.\\./) { $t = $1 + 0 } \
             if (/^test (\\d+) SKIPPED/) { $s++ } \
             if (defined $t && /\\sOK \\(/) { $p{$t} = 1; undef $t } \
             if (defined $t && /FAILED/) { $f{$t} = 1; undef $t } \
             if (/^TESTFAIL: These test cases failed: (.*)/) { $f{$_ + 0} = 1 for split / /, $1 } \
             END { print \"LYRIK_TESTS_PASSED:\", (map { \" $_\" } sort { $a <=> $b } grep { !$f{$_} } keys %p), \"\\n\"; \
             print \"LYRIK_TESTS_FAILED:\", (map { \" $_\" } sort { $a <=> $b } keys %f), \"\\n\"; \
             printf \"LYRIK_TESTS_SKIPPED: %d\\n\", $s }'"
        }
        Suite::Ctest => {
            "perl -ne 'if (/Test\\s+#\\d+: (\\S+) \\.+.*?(Passed|Failed|Not Run|Timeout|Exception)/) \
             { if ($2 eq \"Passed\") { $p{$1} = 1 } elsif ($2 eq \"Not Run\") { $s++ } else { $f{$1} = 1 } } \
             END { print \"LYRIK_TESTS_PASSED:\", (map { \" $_\" } sort keys %p), \"\\n\"; \
             print \"LYRIK_TESTS_FAILED:\", (map { \" $_\" } sort keys %f), \"\\n\"; \
             printf \"LYRIK_TESTS_SKIPPED: %d\\n\", $s }'"
        }
        Suite::MakeTest => {
            "perl -ne 'if (/\\d+-(test_\\w+)\\.t \\.+ ?(.*)$/) { my ($n, $r) = ($1, $2); \
             if ($r =~ /^ok/) { $p{$n} = 1 } elsif ($r =~ /^skipped/) { $s++ } elsif ($r =~ /\\S/) { $f{$n} = 1 } } \
             END { print \"LYRIK_TESTS_PASSED:\", (map { \" $_\" } sort grep { !$f{$_} } keys %p), \"\\n\"; \
             print \"LYRIK_TESTS_FAILED:\", (map { \" $_\" } sort keys %f), \"\\n\"; \
             printf \"LYRIK_TESTS_SKIPPED: %d\\n\", $s }'"
        }
    }
}

/// The command that builds `side`'s copy outside it and runs the plan's
/// tests, run from the project root. It prints only the summary lines
/// [`parse`] reads.
pub fn command(plan: &TestPlan, layout: &Layout, side: &str) -> String {
    let src = layout.copy(side);
    let build = build_dir(layout, side);
    let sel = plan.selection.join(" ");
    let head = format!("set -u; S=$(pwd)/{src}; B=$(pwd)/{build}; mkdir -p $B; ");
    let built = "then echo LYRIK_TESTS_BUILD=ok; else echo LYRIK_TESTS_BUILD=failed; \
                 tail -c 300 $B/build.log; exit 0; fi; ";
    let timeout = format!("timeout {TEST_TIMEOUT_SECS}");
    let after = format!(
        "rc=$?; [ $rc -eq 124 ] && echo LYRIK_TESTS_TIMEOUT; {} $B/tests.log",
        summary(plan.suite)
    );
    match plan.suite {
        Suite::Runtests => format!(
            "{head}if cmake -S $S -B $B -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON \
             > $B/configure.log 2>&1 && cmake --build $B -j8 > $B/build.log 2>&1 && \
             cmake --build $B -j8 --target testdeps >> $B/build.log 2>&1; {built}\
             cd $B/tests && {timeout} perl $S/tests/runtests.pl -a -p '~flaky' \
             '~timing-dependent' -j8 {sel} > $B/tests.log 2>&1; {after}"
        ),
        Suite::Ctest => format!(
            "{head}if cmake -S $S -B $B -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON \
             > $B/configure.log 2>&1 && cmake --build $B -j8 > $B/build.log 2>&1; {built}\
             cd $B && R='{}'; if [ -n \"$R\" ] && ctest -N -R \"$R\" | grep -q 'Test *#'; \
             then {timeout} ctest -R \"$R\" -j8 > $B/tests.log 2>&1; \
             else {timeout} ctest -j8 > $B/tests.log 2>&1; fi; {after}",
            plan.selection.join("|")
        ),
        Suite::MakeTest => format!(
            "{head}cd $B && if perl $S/Configure -d no-shared > $B/configure.log 2>&1 && \
             make -j8 > $B/build.log 2>&1; {built}\
             {timeout} make test{} HARNESS_JOBS=8 > $B/tests.log 2>&1; {after}",
            if sel.is_empty() {
                String::new()
            } else {
                format!(" TESTS=\"{sel}\"")
            }
        ),
    }
}

/// What one run of the tests showed.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TestRun {
    pub built: bool,
    pub timed_out: bool,
    pub passed: BTreeSet<String>,
    pub failed: BTreeSet<String>,
    pub skipped: usize,
}

/// The summary lines of a run's output. `None` when it carries none.
pub fn parse(output: &str) -> Option<TestRun> {
    let mut run = TestRun::default();
    let mut seen = false;
    let names =
        |rest: &str| -> BTreeSet<String> { rest.split_whitespace().map(str::to_string).collect() };
    for l in output.lines().map(str::trim) {
        if let Some(v) = l.strip_prefix("LYRIK_TESTS_BUILD=") {
            seen = true;
            run.built = v == "ok";
        } else if l == "LYRIK_TESTS_TIMEOUT" {
            run.timed_out = true;
        } else if let Some(rest) = l.strip_prefix("LYRIK_TESTS_PASSED:") {
            run.passed = names(rest);
        } else if let Some(rest) = l.strip_prefix("LYRIK_TESTS_FAILED:") {
            run.failed = names(rest);
        } else if let Some(n) = l.strip_prefix("LYRIK_TESTS_SKIPPED:") {
            run.skipped = n.trim().parse().unwrap_or_default();
        }
    }
    seen.then_some(run)
}

/// One test that ran on both builds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TestResult {
    pub name: String,
    pub baseline: &'static str,
    pub patched: &'static str,
}

/// The target's tests on the record: what was planned, what ran on both
/// builds, and the tests that pass on the baseline and fail patched.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TargetTests {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suite: Option<Suite>,
    pub selection: Vec<String>,
    pub basis: String,
    pub ran: Vec<TestResult>,
    pub regressions: Vec<String>,
    pub timed_out: bool,
    /// Why the tests did not run, or ran on only one build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_run: Option<String>,
    pub commands: Vec<String>,
}

/// The arm's reading of the target's tests: passes when no test that
/// passes on the baseline build fails on the patched build, fails when
/// one does, and is not run, with the reason, where there is no build or
/// no test ran on both. `patch_in` says whether a run of the patched
/// command saw the patch in.
pub fn reading(
    log: &Log,
    layout: &Layout,
    plan: Result<TestPlan, String>,
    patch_in: &dyn Fn(usize) -> bool,
) -> (ArmState, Vec<String>, TargetTests) {
    let mut tests = TargetTests::default();
    let plan = match plan {
        Ok(p) => p,
        Err(why) => {
            tests.not_run = Some(why.clone());
            return (ArmState::NotRun, vec![why], tests);
        }
    };
    tests.suite = Some(plan.suite);
    tests.selection = plan.selection.clone();
    tests.basis = plan.basis.clone();
    let commands = [
        command(&plan, layout, "baseline"),
        command(&plan, layout, "patched"),
    ];
    tests.commands = commands.to_vec();
    let not_run = |mut tests: TargetTests, why: String| {
        tests.not_run = Some(why.clone());
        (ArmState::NotRun, vec![why], tests)
    };
    let baseline = match log.run(&commands[0]) {
        Run::Done { output, .. } => parse(&output),
        _ => None,
    };
    let Some(baseline) = baseline else {
        return not_run(
            tests,
            "the target's tests did not run on the baseline build".into(),
        );
    };
    if !baseline.built {
        return not_run(
            tests,
            "the baseline copy did not build with its tests".into(),
        );
    }
    let patched = log
        .runs(&commands[1])
        .into_iter()
        .filter(|o| patch_in(o.seq))
        .find_map(|o| parse(&o.output));
    let Some(patched) = patched else {
        return not_run(
            tests,
            "the target's tests did not run on the patched build with the patch in".into(),
        );
    };
    tests.timed_out = baseline.timed_out || patched.timed_out;
    if !patched.built {
        tests
            .regressions
            .push("the patched copy does not build".into());
        return (
            ArmState::Fail,
            vec!["the patched copy does not build with its tests; the baseline does".into()],
            tests,
        );
    }
    let word = |r: &TestRun, n: &str| {
        if r.passed.contains(n) {
            Some("passed")
        } else if r.failed.contains(n) {
            Some("failed")
        } else {
            None
        }
    };
    let mut names: BTreeSet<&String> = baseline.passed.iter().collect();
    names.extend(baseline.failed.iter());
    for n in names {
        if let (Some(b), Some(p)) = (word(&baseline, n), word(&patched, n)) {
            tests.ran.push(TestResult {
                name: n.clone(),
                baseline: b,
                patched: p,
            });
            if b == "passed" && p == "failed" {
                tests.regressions.push(n.clone());
            }
        }
    }
    if tests.ran.is_empty() {
        return not_run(tests, "no test ran on both builds".into());
    }
    let ran = format!(
        "{} test(s) ran on both builds ({}){}",
        tests.ran.len(),
        if plan.selection.is_empty() {
            "the whole suite".to_string()
        } else {
            plan.selection.join(", ")
        },
        if tests.timed_out {
            "; the time bound cut a run short, and only tests that ran on both are compared"
        } else {
            ""
        }
    );
    if tests.regressions.is_empty() {
        (
            ArmState::Pass,
            vec![format!(
                "{ran}; none that passes on the baseline fails on the patched build"
            )],
            tests,
        )
    } else {
        let failed = tests.regressions.join(", ");
        (
            ArmState::Fail,
            vec![format!(
                "{ran}; these pass on the baseline and fail on the patched build: {failed}"
            )],
            tests,
        )
    }
}

/// The functionality arm with the target's tests read into it. Tests that
/// ran on both builds decide it, except that a failure the arm already
/// found stands. Where they did not run, the arm keeps a result it
/// reached by other means and is otherwise not run, with the reason.
pub fn merge(mut arm: ArmResult, state: ArmState, reasons: Vec<String>) -> ArmResult {
    match state {
        ArmState::Fail => {
            arm.state = ArmState::Fail;
            arm.basis = Some(Basis::InBand);
            arm.reasons.splice(0..0, reasons);
        }
        ArmState::Pass => {
            if arm.state != ArmState::Fail {
                arm.state = ArmState::Pass;
                arm.basis = Some(Basis::InBand);
            }
            arm.reasons.splice(0..0, reasons);
        }
        _ => {
            if !matches!(arm.state, ArmState::Pass | ArmState::Fail) {
                arm.state = ArmState::NotRun;
            }
            arm.reasons.extend(
                reasons
                    .into_iter()
                    .map(|r| format!("the target's own tests: {r}")),
            );
        }
    }
    arm
}

#[cfg(test)]
mod tests {
    use super::super::lyrik_fix_arms::Observed;
    use super::*;
    use tempfile::tempdir;

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn a_runtests_suite_is_narrowed_to_the_keywords_a_patched_file_names() {
        let t = tempdir().unwrap();
        let r = t.path();
        write(r, "CMakeLists.txt", "project(x)\n");
        write(r, "tests/runtests.pl", "#!/usr/bin/env perl\n");
        write(
            r,
            "tests/data/test1",
            "<keywords>\nHTTP\nHTTP GET\n</keywords>\n",
        );
        write(
            r,
            "tests/data/test2",
            "<keywords>\nIMAP\nSASL\n</keywords>\n",
        );
        let p = plan(r, &["lib/vauth/gsasl.c".into()]).unwrap();
        assert_eq!(p.suite, Suite::Runtests);
        assert_eq!(p.selection, ["SASL"]);
        let whole = plan(r, &["lib/escape.c".into()]).unwrap();
        assert!(whole.selection.is_empty());
        assert!(whole.basis.contains("the whole suite"), "{}", whole.basis);
    }

    #[test]
    fn a_make_test_suite_is_narrowed_to_the_recipes_a_patched_file_names() {
        let t = tempdir().unwrap();
        let r = t.path();
        write(r, "Configure", "#! /usr/bin/env perl\n");
        write(r, "test/recipes/30-test_evp.t", "");
        write(
            r,
            "test/recipes/30-test_evp_data/evpciph_aes_common.txt",
            "",
        );
        write(r, "test/recipes/30-test_aesgcm.t", "");
        write(r, "test/recipes/10-test_bn.t", "");
        let p = plan(r, &["crypto/aes/asm/aes-cfb-avx512.pl".into()]).unwrap();
        assert_eq!(p.suite, Suite::MakeTest);
        assert_eq!(p.selection, ["test_aesgcm", "test_evp"]);
        let c = command(&p, &Layout::new("r1", "staging/fix/f1"), "patched");
        assert!(
            c.contains("make test TESTS=\"test_aesgcm test_evp\""),
            "{c}"
        );
        assert!(c.contains(&format!("timeout {TEST_TIMEOUT_SECS}")), "{c}");
        assert!(c.contains("staging/fix/f1/patched-tests"), "{c}");
    }

    #[test]
    fn no_build_lyrik_knows_means_no_tests() {
        let t = tempdir().unwrap();
        write(t.path(), "index.php", "<?php\n");
        let e = plan(t.path(), &["index.php".into()]).unwrap_err();
        assert!(
            e.contains("neither a CMake build nor a Perl Configure"),
            "{e}"
        );
    }

    #[test]
    fn the_summary_lines_are_read_back() {
        let run = parse(
            "LYRIK_TESTS_BUILD=ok\nLYRIK_TESTS_TIMEOUT\nLYRIK_TESTS_PASSED: 1 2\n\
             LYRIK_TESTS_FAILED: 3\nLYRIK_TESTS_SKIPPED: 4\n",
        )
        .unwrap();
        assert!(run.built && run.timed_out);
        assert_eq!(run.passed.len(), 2);
        assert!(run.failed.contains("3"));
        assert_eq!(run.skipped, 4);
        assert!(parse("no summary").is_none());
        assert!(!parse("LYRIK_TESTS_BUILD=failed\n").unwrap().built);
    }

    fn observed(seq: usize, command: String, output: &str) -> Observed {
        Observed {
            seq,
            command,
            success: true,
            output: output.into(),
            ran: true,
            timed_out: false,
            reached: false,
            asserted: false,
            by_runner: false,
            report: None,
        }
    }

    #[test]
    fn a_test_that_passes_on_the_baseline_and_fails_patched_fails_the_arm() {
        let t = tempdir().unwrap();
        let l = Layout::new("r1", "staging/fix/f1");
        let src = t.path().join(l.copy("baseline"));
        write(&src, "CMakeLists.txt", "");
        write(&src, "tests/runtests.pl", "");
        let p = || plan(&src, &["lib/x.c".into()]);
        let pl = p().unwrap();
        let base = command(&pl, &l, "baseline");
        let patched = command(&pl, &l, "patched");
        let ok = "LYRIK_TESTS_BUILD=ok\nLYRIK_TESTS_PASSED: 1 2 3\nLYRIK_TESTS_FAILED:\n";
        let read = |log: &[Observed], patch_in: bool| reading(&Log(log), &l, p(), &|_| patch_in);
        // Both pass.
        let log = [
            observed(0, base.clone(), ok),
            observed(1, patched.clone(), ok),
        ];
        let (state, reasons, tests) = read(&log, true);
        assert_eq!(state, ArmState::Pass, "{reasons:?}");
        assert_eq!(tests.ran.len(), 3);
        assert!(tests.regressions.is_empty());
        assert_eq!(tests.commands, [base.clone(), patched.clone()]);
        // One regresses.
        let worse = "LYRIK_TESTS_BUILD=ok\nLYRIK_TESTS_PASSED: 1 3\nLYRIK_TESTS_FAILED: 2\n";
        let log = [
            observed(0, base.clone(), ok),
            observed(1, patched.clone(), worse),
        ];
        let (state, reasons, tests) = read(&log, true);
        assert_eq!(state, ArmState::Fail);
        assert_eq!(tests.regressions, ["2"]);
        assert!(
            reasons[0].contains("fail on the patched build: 2"),
            "{reasons:?}"
        );
        // The patched copy does not build.
        let log = [
            observed(0, base.clone(), ok),
            observed(1, patched.clone(), "LYRIK_TESTS_BUILD=failed\n"),
        ];
        assert_eq!(read(&log, true).0, ArmState::Fail);
        // Run with the patch out, or never: not run.
        let log = [
            observed(0, base.clone(), ok),
            observed(1, patched.clone(), ok),
        ];
        assert_eq!(read(&log, false).0, ArmState::NotRun);
        let (state, reasons, _) = read(&log[..1], true);
        assert_eq!(state, ArmState::NotRun);
        assert!(
            reasons[0].contains("did not run on the patched build"),
            "{reasons:?}"
        );
        // No build Lyrik knows.
        let (state, _, tests) = reading(&Log(&[]), &l, Err("no build".into()), &|_| true);
        assert_eq!(state, ArmState::NotRun);
        assert_eq!(tests.not_run.as_deref(), Some("no build"));
    }

    #[test]
    fn the_tests_decide_the_arm_unless_it_already_failed() {
        let arm = |state| {
            let basis = matches!(state, ArmState::Pass | ArmState::Fail).then_some(Basis::InBand);
            ArmResult::new("functionality", state, basis, vec!["before".into()])
        };
        let m = merge(
            arm(ArmState::Inconclusive),
            ArmState::Pass,
            vec!["t".into()],
        );
        assert_eq!(m.state, ArmState::Pass);
        assert_eq!(m.reasons[0], "t");
        assert_eq!(
            merge(arm(ArmState::Fail), ArmState::Pass, vec![]).state,
            ArmState::Fail
        );
        assert_eq!(
            merge(arm(ArmState::Pass), ArmState::Fail, vec![]).state,
            ArmState::Fail
        );
        let m = merge(
            arm(ArmState::Inconclusive),
            ArmState::NotRun,
            vec!["why".into()],
        );
        assert_eq!(m.state, ArmState::NotRun);
        assert!(m.reasons.iter().any(|r| r == "the target's own tests: why"));
        assert_eq!(
            merge(arm(ArmState::Fail), ArmState::NotRun, vec![]).state,
            ArmState::Fail
        );
    }

    /// The summary each suite's log is read with, on lines of the shapes
    /// the suites print.
    #[cfg(unix)]
    #[test]
    fn the_summary_reads_each_suite_s_log() {
        if std::process::Command::new("perl")
            .arg("-v")
            .output()
            .is_err()
        {
            return;
        }
        let t = tempdir().unwrap();
        let run = |suite: Suite, log: &str| {
            let f = t.path().join("tests.log");
            std::fs::write(&f, log).unwrap();
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("{} {}", summary(suite), f.display()))
                .output()
                .unwrap();
            parse(&format!(
                "LYRIK_TESTS_BUILD=ok\n{}",
                String::from_utf8_lossy(&out.stdout)
            ))
            .unwrap()
        };
        let r = run(
            Suite::Runtests,
            "test 0001 SKIPPED: disabled by missing keyword\n\
             test 0819...[IMAP plain authentication]\n--pd---e-v- OK (1 out of 2)\n\
             test 0820...[IMAP login]\n\n 0820: data FAILED\n\
             TESTFAIL: These test cases failed: 820\n",
        );
        assert_eq!(r.passed.iter().collect::<Vec<_>>(), ["819"]);
        assert_eq!(r.failed.iter().collect::<Vec<_>>(), ["820"]);
        assert_eq!(r.skipped, 1);
        let r = run(
            Suite::MakeTest,
            "30-test_evp.t .. ok\n30-test_aesgcm.t .. Dubious, test returned 1\n\
             90-test_x.t .. skipped: not built\n",
        );
        assert_eq!(r.passed.iter().collect::<Vec<_>>(), ["test_evp"]);
        assert_eq!(r.failed.iter().collect::<Vec<_>>(), ["test_aesgcm"]);
        assert_eq!(r.skipped, 1);
        let r = run(
            Suite::Ctest,
            "1/2 Test #1: unit_a ...........   Passed    0.01 sec\n\
             2/2 Test #2: unit_b ...........***Failed    0.02 sec\n",
        );
        assert_eq!(r.passed.iter().collect::<Vec<_>>(), ["unit_a"]);
        assert_eq!(r.failed.iter().collect::<Vec<_>>(), ["unit_b"]);
    }
}
