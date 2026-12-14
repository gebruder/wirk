//! The `pqc` class's Semgrep rules, run by the pinned Semgrep against
//! a fixture tree: every rule raises the lines it is for and nothing
//! else, a P-256 use and a P-384 use never share a rule, and the uses
//! the class leaves alone (hybrids, password hashing, HMAC, protocol
//! SHA-256, AES-128, key files) raise nothing.
//!
//! The test needs `semgrep` 1.95.0 on PATH. Without it the test says
//! so and passes, unless `LYRIK_REQUIRE_SEMGREP=1` is set, as the CI
//! job that installs the pinned version sets it.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const PINNED: &str = "1.95.0";
const RULESET: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/commands/lyrik_semgrep_pqc_rules.yml"
);

/// `(path, contents)` of the fixture tree.
const FILES: &[(&str, &str)] = &[
    (
        "app/crypto.py",
        "from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding\n\
         key = ec.generate_private_key(ec.SECP256R1())\n\
         key384 = ec.generate_private_key(ec.SECP384R1())\n\
         ct = pub.encrypt(dek, padding.OAEP(mgf=mgf, algorithm=alg, label=None))\n\
         signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\
         pw = argon2.hash(password)\n\
         mac = hmac.new(secret, body, hashlib.sha256).hexdigest()\n\
         etag = hashlib.md5(body).hexdigest()\n\
         box = AESGCM(os.urandom(16))\n\
         groups = ['X25519MLKEM768', 'X25519']\n",
    ),
    (
        "app/kx.go",
        "package app\n\
         priv, _ := ecdh.X25519().GenerateKey(rand.Reader)\n\
         p384, _ := ecdh.P384().GenerateKey(rand.Reader)\n\
         cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}\n\
         pq := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}\n\
         k, _ := dsa.GenerateKey(&priv, rand.Reader)\n",
    ),
    (
        "app/sign.ts",
        "const token = jwt.sign(claims, key, { algorithm: 'ES256' });\n\
         const strong = jwt.sign(claims, key384, { algorithm: 'ES384' });\n\
         const pair = generateKeyPairSync('ed25519');\n\
         const bls = require('@chainsafe/bls12-381');\n\
         const hs = jwt.sign(claims, secret, { algorithm: 'HS256' });\n",
    ),
    (
        "deploy/nginx.conf",
        "ssl_ecdh_curve X25519:prime256v1;\n\
         ssl_ecdh_curve X25519MLKEM768:secp384r1:X25519;\n\
         ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n",
    ),
    (
        "deploy/sshd_config",
        "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n\
         HostKeyAlgorithms ssh-ed25519\n",
    ),
    (
        "deploy/sshd_pq_config",
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n",
    ),
    (
        "deploy/ike.conf",
        "proposal = aes256-sha384-modp2048s256\n\
         proposal = aes256-sha384-ffdhe3072\n",
    ),
    ("deploy/go.env.sh", "export GODEBUG=tlsmlkem=0\n"),
    (
        "infra/kms.tf",
        "customer_master_key_spec = \"ECC_NIST_P256\"\n\
         customer_master_key_spec = \"RSA_3072\"\n",
    ),
    (
        "Cargo.toml",
        "[dependencies]\n\
         x25519-dalek = \"2\"\n\
         p384 = \"0.13\"\n\
         sha2 = \"0.10\"\n",
    ),
    // Excluded paths: a key file and a test directory.
    (
        "certs/server.key",
        "-----BEGIN EC PARAMETERS----- prime256v1 X25519\n",
    ),
    (
        "tests/test_crypto.py",
        "key = ec.generate_private_key(ec.SECP256R1())\n",
    ),
];

/// `(file, line, rule)` every match the rules must raise, and nothing
/// more.
const EXPECTED: &[(&str, u64, &str)] = &[
    ("app/crypto.py", 2, "lyrik.pqc.curve-listed"),
    ("app/crypto.py", 3, "lyrik.pqc.curve-p384-p521"),
    ("app/crypto.py", 4, "lyrik.pqc.rsa-encryption"),
    ("app/crypto.py", 5, "lyrik.pqc.rsa-signature"),
    ("app/kx.go", 2, "lyrik.pqc.kex-curve-listed"),
    ("app/kx.go", 3, "lyrik.pqc.kex-curve-p384-p521"),
    ("app/kx.go", 4, "lyrik.pqc.tls-groups-pinned"),
    ("app/kx.go", 6, "lyrik.pqc.dsa"),
    ("app/sign.ts", 1, "lyrik.pqc.sig-listed"),
    ("app/sign.ts", 2, "lyrik.pqc.sig-p384-p521"),
    ("app/sign.ts", 3, "lyrik.pqc.sig-listed"),
    ("app/sign.ts", 4, "lyrik.pqc.pairing"),
    ("deploy/nginx.conf", 1, "lyrik.pqc.tls-groups-pinned"),
    ("deploy/sshd_config", 1, "lyrik.pqc.ssh-kex-pinned"),
    ("deploy/sshd_config", 1, "lyrik.pqc.dh-group-under-minimum"),
    ("deploy/sshd_config", 2, "lyrik.pqc.sig-listed"),
    ("deploy/ike.conf", 1, "lyrik.pqc.dh-group-under-minimum"),
    ("deploy/ike.conf", 2, "lyrik.pqc.dh-group-minimum-met"),
    ("deploy/go.env.sh", 1, "lyrik.pqc.godebug-pq-off"),
    ("infra/kms.tf", 1, "lyrik.pqc.kms-key-spec-listed"),
    ("infra/kms.tf", 2, "lyrik.pqc.kms-key-spec-p384-rsa3072"),
    ("Cargo.toml", 2, "lyrik.pqc.dependency-listed"),
    ("Cargo.toml", 3, "lyrik.pqc.dependency-p384"),
];

/// A command for the pinned semgrep, kept off the network as the runner
/// keeps it.
fn semgrep() -> Command {
    let mut cmd = Command::new("semgrep");
    cmd.env("SEMGREP_SEND_METRICS", "off")
        .env("SEMGREP_ENABLE_VERSION_CHECK", "0");
    cmd
}

/// Whether the pinned semgrep is on PATH. Absent, the test fails when
/// the environment says it must run, and is skipped otherwise.
fn pinned_semgrep() -> bool {
    let required = std::env::var("LYRIK_REQUIRE_SEMGREP").as_deref() == Ok("1");
    let found = semgrep()
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    match found.as_deref() {
        Some(PINNED) => true,
        other => {
            assert!(
                !required,
                "LYRIK_REQUIRE_SEMGREP=1 and semgrep {PINNED} is not on PATH (found {other:?})"
            );
            eprintln!("skipped: semgrep {PINNED} is not on PATH (found {other:?})");
            false
        }
    }
}

fn scan(root: &Path) -> BTreeSet<(String, u64, String)> {
    let out = semgrep()
        .arg("--config")
        .arg(RULESET)
        .args(["--json", "--quiet", "--metrics=off"])
        .arg(root)
        .output()
        .expect("run semgrep");
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "semgrep output is not JSON ({e}): {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(
        body["errors"].as_array().map(Vec::len),
        Some(0),
        "semgrep reported errors: {}",
        body["errors"]
    );
    let root = root.canonicalize().unwrap();
    body["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| {
            let path = Path::new(r["path"].as_str().unwrap());
            let rel = path
                .canonicalize()
                .unwrap()
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let id = r["check_id"].as_str().unwrap();
            let bare = &id[id.find("lyrik.pqc.").expect("a pqc rule id")..];
            (rel, r["start"]["line"].as_u64().unwrap(), bare.to_string())
        })
        .collect()
}

#[test]
fn pqc_rules_raise_exactly_the_expected_lines() {
    if !pinned_semgrep() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    for (path, body) in FILES {
        let p = tmp.path().join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    let got = scan(tmp.path());
    let want: BTreeSet<(String, u64, String)> = EXPECTED
        .iter()
        .map(|(f, l, r)| (f.to_string(), *l, r.to_string()))
        .collect();
    let missing: Vec<_> = want.difference(&got).collect();
    let extra: Vec<_> = got.difference(&want).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing: {missing:#?}\nextra: {extra:#?}"
    );
}

#[test]
fn every_rule_in_the_ruleset_is_exercised() {
    let text = std::fs::read_to_string(RULESET).unwrap();
    let declared: BTreeSet<&str> = text
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("- id: "))
        .map(str::trim)
        .collect();
    let exercised: BTreeSet<&str> = EXPECTED.iter().map(|(_, _, r)| *r).collect();
    let unexercised: Vec<_> = declared.difference(&exercised).collect();
    // Rules whose fixture would need a construct the tree above does
    // not carry are named here, with the reason.
    let allowed: BTreeSet<&str> = [
        // PGP encryption, unstated-curve key agreement, unstated DH,
        // unstated-curve ECDSA and key generation: exercised in the
        // second fixture below.
        "lyrik.pqc.pgp-encrypt",
        "lyrik.pqc.kex-curve-unstated",
        "lyrik.pqc.dh-unstated",
        "lyrik.pqc.ecdsa-curve-unstated",
        "lyrik.pqc.cert-or-key-generation",
    ]
    .into_iter()
    .collect();
    let left: Vec<_> = unexercised
        .into_iter()
        .filter(|r| !allowed.contains(*r))
        .collect();
    assert!(left.is_empty(), "rules with no fixture line: {left:?}");
    // Every rule also names the class in its message.
    assert_eq!(
        text.matches("      pqc: ").count(),
        declared.len(),
        "every rule message starts with `pqc:`"
    );
}

#[test]
fn rules_for_unstated_curves_and_generation_raise_their_lines() {
    if !pinned_semgrep() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let files: &[(&str, &str)] = &[
        (
            "src/box.js",
            "const ecdh = crypto.createECDH(curveName);\n\
             const dh = crypto.createDiffieHellman(primeLength);\n\
             const ec = require('elliptic');\n",
        ),
        (
            "scripts/backup.sh",
            "gpg --encrypt --recipient ops@example.org backup.tar\n\
             ssh-keygen -t ed25519 -f deploy_key\n",
        ),
    ];
    for (path, body) in files {
        let p = tmp.path().join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    let got = scan(tmp.path());
    for (file, line, rule) in [
        ("src/box.js", 1, "lyrik.pqc.kex-curve-unstated"),
        ("src/box.js", 2, "lyrik.pqc.dh-unstated"),
        ("src/box.js", 3, "lyrik.pqc.ecdsa-curve-unstated"),
        ("scripts/backup.sh", 1, "lyrik.pqc.pgp-encrypt"),
        ("scripts/backup.sh", 2, "lyrik.pqc.cert-or-key-generation"),
    ] {
        assert!(
            got.contains(&(file.to_string(), line, rule.to_string())),
            "{file}:{line} {rule} not raised; got {got:#?}"
        );
    }
}
