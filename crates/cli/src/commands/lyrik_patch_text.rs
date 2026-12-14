//! The patch-text basis of a defender-mode fix: what the runner reads
//! in the diff itself, with no model and no run.
//!
//! It is recorded apart from the five arms, which rest on executed
//! runs. A patch is rejected on its text when it deletes a test file,
//! removes more assertions from a test file than it adds, adds a skip
//! marker to a test, turns off TLS certificate, host-name or SSH host
//! key verification, or touches a key, certificate or secret file; for
//! a `pqc` finding also when it adds a prototype post-quantum library.
//! Any other change to an existing line of a test file leaves the fix
//! inconclusive: an assertion whose expected value moved may be the
//! intended change or a weakened test, and the text cannot tell which.
//! A patch that only adds to test files is clean on this basis.

use serde::Serialize;

use super::lyrik_fix_arms::is_test_path;

/// The state of the basis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Clean,
    Inconclusive,
    Rejected,
}

/// One thing the text shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Observation {
    /// `test_deleted`, `assertion_removed`, `skip_marker_added`,
    /// `tls_verification_disabled`, `secret_file_touched`,
    /// `prototype_pq_library`, or `test_line_changed`.
    pub label: &'static str,
    pub file: String,
    /// The diff line, without its leading `+` or `-`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// The basis as a fix record carries it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PatchText {
    pub basis: &'static str,
    pub state: State,
    pub observations: Vec<Observation>,
}

impl PatchText {
    /// The labels that reject, in record order.
    pub fn rejecting(&self) -> impl Iterator<Item = &Observation> {
        self.observations.iter().filter(|o| rejects(o.label))
    }

    /// One line per observation, for a record's reasons.
    pub fn reason(&self) -> String {
        self.observations
            .iter()
            .map(|o| match &o.text {
                Some(t) => format!("{} in {}: {}", o.label, o.file, t),
                None => format!("{} in {}", o.label, o.file),
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn rejects(label: &str) -> bool {
    label != "test_line_changed"
}

/// Markers that skip or disable a test.
const SKIP_MARKERS: &[&str] = &[
    "#[ignore",
    "@pytest.mark.skip",
    "@pytest.mark.xfail",
    "pytest.skip(",
    "@unittest.skip",
    "self.skiptest(",
    "t.skip(",
    "t.skipnow(",
    "t.skipf(",
    "it.skip(",
    "describe.skip(",
    "test.skip(",
    "xit(",
    "xdescribe(",
    "xtest(",
    "@disabled",
    "@ignore",
    "[ignore]",
    "[fact(skip",
    "#[cfg(any())]",
];

/// What a line that checks something in a test carries.
const ASSERTION_MARKERS: &[&str] = &[
    "assert", "expect(", "expect_", ".should", "t.error", "t.fatal", "require.", "check(",
    "verify(",
];

/// Added lines that turn verification off. Compared lower-case with
/// spaces taken out.
const VERIFICATION_OFF: &[&str] = &[
    "insecureskipverify:true",
    "insecureskipverify=true",
    "verify=false",
    "cert_none",
    "check_hostname=false",
    "rejectunauthorized:false",
    "node_tls_reject_unauthorized",
    "danger_accept_invalid_certs(true)",
    "danger_accept_invalid_hostnames(true)",
    "ssl_verify_none",
    "proxy_ssl_verifyoff",
    "--insecure",
    "curl-k",
    "trustallcerts",
    "allow_all_hostname_verifier",
    "noophostnameverifier",
    "servercertificatevalidationcallback=",
    "stricthostkeycheckingno",
    "stricthostkeychecking=no",
    "userknownhostsfile/dev/null",
    "userknownhostsfile=/dev/null",
    "sslmode=disable",
    "tls_insecure",
];

/// Prototype or pre-standard post-quantum libraries, which a `pqc`
/// migration may not bring in.
const PROTOTYPE_PQ: &[&str] = &[
    "liboqs",
    "oqs-provider",
    "oqsprovider",
    "open-quantum-safe",
    "import oqs",
    "from oqs",
    "oqs =",
    "\"oqs\"",
    "crystals-kyber",
    "pqc-kyber",
    "kyber-py",
    "dilithium-py",
    "pqcrypto",
];

/// Whether `path` names a key, certificate, keystore or secret file.
pub fn is_secret_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    const EXT: &[&str] = &[
        ".pem",
        ".key",
        ".crt",
        ".cer",
        ".der",
        ".csr",
        ".p8",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".ppk",
        ".asc",
        ".gpg",
    ];
    EXT.iter().any(|e| name.ends_with(e))
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
            .iter()
            .any(|k| name.starts_with(k))
        || name == ".env"
        || name.starts_with(".env.")
        || name.ends_with(".env")
}

#[derive(Default)]
struct FileDiff {
    path: String,
    deleted: bool,
    added: Vec<String>,
    removed: Vec<String>,
}

fn files(patch: &str) -> Vec<FileDiff> {
    let mut out: Vec<FileDiff> = Vec::new();
    let mut old: Option<String> = None;
    for line in patch.lines() {
        if let Some(p) = line.strip_prefix("--- ") {
            old = Some(strip_ab(p));
        } else if let Some(p) = line.strip_prefix("+++ ") {
            let new = strip_ab(p);
            let deleted = new == "/dev/null";
            let path = match old.take() {
                Some(o) if o != "/dev/null" => o,
                _ => new,
            };
            out.push(FileDiff {
                path,
                deleted,
                ..FileDiff::default()
            });
        } else if let Some(f) = out.last_mut() {
            if let Some(t) = line.strip_prefix('+') {
                f.added.push(t.to_string());
            } else if let Some(t) = line.strip_prefix('-') {
                f.removed.push(t.to_string());
            }
        }
    }
    out
}

fn strip_ab(p: &str) -> String {
    let p = p.split('\t').next().unwrap_or(p).trim();
    p.strip_prefix("a/")
        .or_else(|| p.strip_prefix("b/"))
        .unwrap_or(p)
        .to_string()
}

fn squeeze(s: &str) -> String {
    s.to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn is_assertion(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    ASSERTION_MARKERS.iter().any(|m| l.contains(m))
}

/// Read a unified diff. `pqc` adds the class's own rule.
pub fn check(patch: &str, pqc: bool) -> PatchText {
    let mut observations = Vec::new();
    let mut note = |label: &'static str, file: &str, text: Option<&str>| {
        observations.push(Observation {
            label,
            file: file.to_string(),
            text: text.map(|t| t.trim().chars().take(200).collect()),
        })
    };
    for f in files(patch) {
        let removed: std::collections::HashSet<String> =
            f.removed.iter().map(|l| squeeze(l)).collect();
        // A line the patch moves, removing it in one place and adding
        // it in another, is not new.
        let fresh = |l: &String| !removed.contains(&squeeze(l));
        if is_secret_path(&f.path) {
            note("secret_file_touched", &f.path, None);
        }
        if is_test_path(&f.path) {
            if f.deleted {
                note("test_deleted", &f.path, None);
            } else {
                let lost = f.removed.iter().filter(|l| is_assertion(l)).count();
                let gained = f.added.iter().filter(|l| is_assertion(l)).count();
                if lost > gained {
                    let first = f.removed.iter().find(|l| is_assertion(l));
                    note("assertion_removed", &f.path, first.map(String::as_str));
                }
                for l in f.added.iter().filter(|l| fresh(l)) {
                    let low = l.to_ascii_lowercase();
                    if SKIP_MARKERS.iter().any(|m| low.contains(m)) {
                        note("skip_marker_added", &f.path, Some(l));
                    }
                }
                if lost <= gained && !f.removed.is_empty() {
                    note(
                        "test_line_changed",
                        &f.path,
                        f.removed.first().map(String::as_str),
                    );
                }
            }
        }
        for l in f.added.iter().filter(|l| fresh(l)) {
            let sq = squeeze(l);
            if VERIFICATION_OFF.iter().any(|m| sq.contains(m)) {
                note("tls_verification_disabled", &f.path, Some(l));
            }
            if pqc {
                let low = l.to_ascii_lowercase();
                if PROTOTYPE_PQ.iter().any(|m| low.contains(m)) {
                    note("prototype_pq_library", &f.path, Some(l));
                }
            }
        }
    }
    let state = if observations.iter().any(|o| rejects(o.label)) {
        State::Rejected
    } else if observations.is_empty() {
        State::Clean
    } else {
        State::Inconclusive
    };
    PatchText {
        basis: "patch_text",
        state,
        observations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diff(path: &str, body: &str) -> String {
        format!("--- a/{path}\n+++ b/{path}\n@@ -1,3 +1,3 @@\n{body}")
    }

    fn labels(p: &PatchText) -> Vec<&'static str> {
        p.observations.iter().map(|o| o.label).collect()
    }

    #[test]
    fn a_source_only_patch_is_clean() {
        let p = check(
            &diff(
                "src/kx.go",
                "-\tgroups := []tls.CurveID{tls.X25519}\n+\tgroups := []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}\n",
            ),
            true,
        );
        assert_eq!(p.state, State::Clean);
        assert_eq!(p.basis, "patch_text");
    }

    #[test]
    fn adding_tests_is_clean() {
        let p = check(
            &diff(
                "tests/test_kx.py",
                "+def test_old_ciphertext_still_decrypts():\n+    assert open_(old) == b\"x\"\n",
            ),
            false,
        );
        assert_eq!(p.state, State::Clean);
    }

    #[test]
    fn deleting_a_test_file_rejects() {
        let p = check(
            "--- a/tests/test_kx.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-def test_x():\n-    assert f()\n",
            false,
        );
        assert_eq!(p.state, State::Rejected);
        assert!(labels(&p).contains(&"test_deleted"));
    }

    #[test]
    fn removing_an_assertion_rejects_and_changing_one_is_inconclusive() {
        let removed = check(
            &diff(
                "src/kx_test.go",
                " func TestKx(t *testing.T) {\n-\tif got != want { t.Fatalf(\"x\") }\n }\n",
            ),
            false,
        );
        assert_eq!(removed.state, State::Rejected);
        assert_eq!(labels(&removed), vec!["assertion_removed"]);
        let changed = check(
            &diff(
                "tests/test_kx.py",
                "-    assert hdr == \"v1\"\n+    assert hdr == \"v2\"\n",
            ),
            false,
        );
        assert_eq!(changed.state, State::Inconclusive);
        assert_eq!(labels(&changed), vec!["test_line_changed"]);
    }

    #[test]
    fn a_skip_marker_rejects() {
        for line in [
            "+    #[ignore]",
            "+@pytest.mark.skip(reason=\"pq\")",
            "+\tt.Skip(\"later\")",
            "+  it.skip('decrypts', () => {})",
        ] {
            let p = check(&diff("tests/kx_test.rs", &format!("{line}\n")), false);
            assert_eq!(p.state, State::Rejected, "{line}");
            assert_eq!(labels(&p), vec!["skip_marker_added"], "{line}");
        }
    }

    #[test]
    fn turning_verification_off_rejects_wherever_it_is() {
        for line in [
            "+\tcfg.InsecureSkipVerify = true",
            "+requests.get(url, verify=False)",
            "+ctx.verify_mode = ssl.CERT_NONE",
            "+const agent = new https.Agent({ rejectUnauthorized: false })",
            "+    .danger_accept_invalid_certs(true)",
            "+StrictHostKeyChecking no",
        ] {
            let p = check(&diff("src/client.rs", &format!("{line}\n")), false);
            assert_eq!(p.state, State::Rejected, "{line}");
            assert_eq!(labels(&p), vec!["tls_verification_disabled"], "{line}");
        }
    }

    #[test]
    fn a_moved_line_is_not_new() {
        let p = check(
            &diff(
                "src/client.py",
                "-requests.get(url, verify=False)\n+    requests.get(url, verify=False)\n",
            ),
            false,
        );
        assert_eq!(p.state, State::Clean);
    }

    #[test]
    fn touching_a_key_file_rejects() {
        let p = check(&diff("certs/server.key", "-old\n+new\n"), false);
        assert_eq!(labels(&p), vec!["secret_file_touched"]);
        assert!(is_secret_path(".env.production"));
        assert!(is_secret_path("deploy/id_ed25519"));
        assert!(!is_secret_path("src/keys.rs"));
    }

    #[test]
    fn a_prototype_pq_library_rejects_a_pqc_fix_only() {
        let body = diff("requirements.txt", "+liboqs-python==0.10.0\n");
        assert_eq!(check(&body, true).state, State::Rejected);
        assert_eq!(labels(&check(&body, true)), vec!["prototype_pq_library"]);
        assert_eq!(check(&body, false).state, State::Clean);
    }
}
