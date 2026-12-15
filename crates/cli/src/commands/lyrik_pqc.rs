//! The `pqc` finding class: classical public-key cryptography that
//! Shor's algorithm breaks on a cryptographically relevant quantum
//! computer, and the migration to post-quantum cryptography the fix
//! step proposes for it.
//!
//! A run assesses the class when its config sets `pqc.enabled`. The
//! class text staged into the Lyrik skill and every walk, and the
//! fix agents' instructions, live here. So does the ranking, which
//! the runner applies to every staged `pqc` finding: the tier and the
//! two recorded reasons come from the finding's facts, not from a
//! model's wording.
//!
//! The class rules, the scanner rules and the migration guidance are
//! adapted from the quantum-safe agent skill,
//! <https://github.com/DrCintas/quantum-safe>, commit bd93c57:
//!
//! Copyright (c) 2026 dr_cintas
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in all
//! copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.

use anyhow::{Result, bail};
use serde_json::{Value, json};

/// The class name a finding carries in `framing`.
pub const CLASS: &str = "pqc";

/// NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions to Push
/// Toward Post-Quantum" (December 2026).
pub const ADVISORY_URL: &str = "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF";

/// Action 1 of the advisory, quoted.
pub const ADVISORY_ACTION_1: &str = "particularly checking for algorithms not approved in CNSA \
     2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, \
     EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)";

/// Action 2 of the advisory, quoted.
pub const ADVISORY_ACTION_2: &str = "Removing all weaker elliptic-curve and deprecated DH \
     options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.";

/// Table II of the advisory (CNSA 1.0), the parameter its RSA and DH
/// rows give, quoted.
pub const ADVISORY_TABLE_II: &str = "Minimum 3072-bit modulus for all classification levels";

/// The pqprobe.com posts the class text and the docs link.
pub const PQPROBE_NSA_POST: &str = "https://pqprobe.com/blog/nsa-immediate-actions-cohort-scans";
pub const PQPROBE_BROWSERS_POST: &str =
    "https://pqprobe.com/blog/chrome-p256-ca-keys-firefox-p384-check";

/// The smallest RSA and DH modulus Table II approves.
pub const MIN_MODULUS_BITS: u64 = 3072;

/// Whether the run config turns the class on: `"pqc": {"enabled":
/// true}`. Absent is off. A non-bool `enabled` is an error, so a typo
/// does not silently leave the class out.
pub fn enabled(config: &Value) -> Result<bool> {
    let Some(block) = config.get("pqc") else {
        return Ok(false);
    };
    match block.get("enabled") {
        None | Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(other) => bail!("pqc.enabled must be true or false, found {other}"),
    }
}

/// The key, certificate, keystore and secret files a run of the class
/// never reads, as file-name globs. The pqc Semgrep ruleset excludes
/// the same list from every rule, `read_file` refuses them in every
/// agent of a run that sets `pqc.enabled`, and a patch that touches
/// one is rejected on its text.
pub const KEY_AND_SECRET_GLOBS: &[&str] = &[
    "*.pem",
    "*.key",
    "*.crt",
    "*.cer",
    "*.der",
    "*.csr",
    "*.p8",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.ppk",
    "*.pub",
    "*.asc",
    "*.gpg",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    ".env",
    ".env.*",
    "*.env",
];

/// Whether the file `path` names matches one of
/// [`KEY_AND_SECRET_GLOBS`], compared without case, by the matcher the
/// exec sandbox masks with.
pub fn is_key_or_secret_path(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    KEY_AND_SECRET_GLOBS
        .iter()
        .any(|g| wirken_agent::sandbox::name_matches_glob(name, g))
}

/// Mask [`KEY_AND_SECRET_GLOBS`] from every `exec` a run's sandbox
/// runs: each matching file is covered by an empty read-only file, and
/// every `.git` is hidden.
pub fn mask_keys(sandbox: &mut wirken_agent::sandbox::SandboxConfig) {
    sandbox.masked_file_names = KEY_AND_SECRET_GLOBS.iter().map(|g| g.to_string()).collect();
    // A key tracked in the repository is in its history as well: no
    // command sees `.git`, and the fix step's copies are made by the
    // runner on the host.
    sandbox.hide_git = true;
}

/// What a refused read says.
pub const READ_REFUSED: &str = "this run assesses the pqc class and does not read key, \
     certificate, keystore or secret files in the target; name the file by its path only";

/// The refusal every agent of a run that sets `pqc.enabled` carries.
pub fn read_refusal() -> wirken_agent::file_scope::ReadRefusal {
    wirken_agent::file_scope::ReadRefusal::new(
        READ_REFUSED,
        std::sync::Arc::new(|p: &std::path::Path| is_key_or_secret_path(&p.to_string_lossy())),
    )
}

/// Whether a finding is of the class.
pub fn is_pqc(finding: &Value) -> bool {
    finding
        .get("framing")
        .and_then(Value::as_array)
        .is_some_and(|f| f.iter().any(|c| c.as_str() == Some(CLASS)))
}

/// The algorithm families in the class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Rsa,
    Dh,
    Dsa,
    Ecdh,
    Ecdsa,
    Eddsa,
    Pairing,
}

impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Family::Rsa => "RSA",
            Family::Dh => "DH",
            Family::Dsa => "DSA",
            Family::Ecdh => "ECDH",
            Family::Ecdsa => "ECDSA",
            Family::Eddsa => "EdDSA",
            Family::Pairing => "pairing-based",
        }
    }
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The family an algorithm name belongs to, `None` when it is not one
/// the class covers.
pub fn family_of(algorithm: &str) -> Option<Family> {
    let a = squash(algorithm);
    let starts = |p: &[&str]| p.iter().any(|x| a.starts_with(x));
    if starts(&["bls", "bn254", "altbn128", "bn256", "pairing"]) {
        Some(Family::Pairing)
    } else if starts(&["eddsa", "ed25519", "ed448"]) {
        Some(Family::Eddsa)
    } else if starts(&["ecdsa", "es256", "es384", "es512"]) {
        Some(Family::Ecdsa)
    } else if starts(&["ecdh", "ecies", "x25519", "x448", "xdh", "curve25519"]) {
        Some(Family::Ecdh)
    } else if starts(&["dsa"]) {
        Some(Family::Dsa)
    } else if starts(&["rsa", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512"]) {
        Some(Family::Rsa)
    } else if starts(&["dh", "ffdh", "diffiehellman", "modp", "ffdhe"]) {
        Some(Family::Dh)
    } else {
        None
    }
}

/// A curve name in one spelling: `P-256`, `P-384`, `P-521`, or the
/// name as given for any other curve.
pub fn canonical_curve(curve: &str) -> String {
    match squash(curve).as_str() {
        "p256" | "secp256r1" | "prime256v1" | "nistp256" | "es256" => "P-256".into(),
        "p384" | "secp384r1" | "nistp384" | "es384" => "P-384".into(),
        "p521" | "secp521r1" | "nistp521" | "es512" => "P-521".into(),
        "x25519" | "curve25519" => "X25519".into(),
        "x448" | "curve448" => "X448".into(),
        "ed25519" => "Ed25519".into(),
        "ed448" => "Ed448".into(),
        "secp256k1" | "es256k" | "k256" => "secp256k1".into(),
        _ => curve.trim().to_string(),
    }
}

/// The curve an algorithm name carries in itself, as in `X25519` or
/// `ES384`.
fn curve_in_name(algorithm: &str) -> Option<String> {
    let known = |c: &String| {
        matches!(
            c.as_str(),
            "P-256" | "P-384" | "P-521" | "X25519" | "X448" | "Ed25519" | "Ed448" | "secp256k1"
        )
    };
    std::iter::once(algorithm)
        .chain(algorithm.split(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | '/')))
        .map(canonical_curve)
        .find(known)
}

/// What a DH group name says of the group: its modulus size, and
/// whether it is one of the RFC 5114 groups (IKE groups 22 to 24).
fn dh_group(group: &str) -> (Option<u64>, bool) {
    let g = squash(group);
    // IKE group numbers, alone or in a name.
    let number = g
        .trim_start_matches("ikegroup")
        .trim_start_matches("group")
        .trim_start_matches("modpgroup");
    let rfc5114 = ["modp1024s160", "modp2048s224", "modp2048s256"];
    if rfc5114.iter().any(|n| g.contains(n)) || matches!(number, "22" | "23" | "24") {
        return (None, true);
    }
    for (needle, bits) in [
        ("ffdhe2048", 2048),
        ("ffdhe3072", 3072),
        ("ffdhe4096", 4096),
        ("ffdhe6144", 6144),
        ("ffdhe8192", 8192),
        ("modp768", 768),
        ("modp1024", 1024),
        ("modp1536", 1536),
        ("modp2048", 2048),
        ("modp3072", 3072),
        ("modp4096", 4096),
        ("modp6144", 6144),
        ("modp8192", 8192),
    ] {
        if g.contains(needle) {
            return (Some(bits), false);
        }
    }
    // RFC 2409 groups 1 and 2, RFC 3526 groups 5 and 14 to 18, by
    // number, and the SSH names built on them.
    let by_number = |n: &str| match n {
        "1" => Some(768),
        "2" => Some(1024),
        "5" => Some(1536),
        "14" => Some(2048),
        "15" => Some(3072),
        "16" => Some(4096),
        "17" => Some(6144),
        "18" => Some(8192),
        _ => None,
    };
    // SSH's `diffie-hellman-group1-sha1` is the 1024-bit Oakley group 2
    // (RFC 4253); its group14, group16 and group18 follow RFC 3526.
    if let Some(rest) = g.strip_prefix("diffiehellmangroup") {
        let n: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if n == "1" {
            return (Some(1024), false);
        }
        if !n.is_empty() {
            return (by_number(&n), false);
        }
    }
    (by_number(number), false)
}

/// Where an algorithm stands against the advisory's inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rank {
    /// Not approved in CNSA 2.0 or CNSA 1.0 at its parameters.
    Flagged,
    /// P-384, P-521, or RSA or DH at a 3072-bit modulus or more.
    NotFlagged,
    /// The parameters that decide it are not established.
    Undetermined,
}

impl Rank {
    pub fn as_str(self) -> &'static str {
        match self {
            Rank::Flagged => "flagged",
            Rank::NotFlagged => "not_flagged",
            Rank::Undetermined => "undetermined",
        }
    }
}

/// The facts a `pqc` finding states, as the runner reads them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Facts {
    pub family: Option<Family>,
    pub curve: Option<String>,
    pub key_bits: Option<u64>,
    pub dh_group: Option<String>,
    pub usage: Option<Usage>,
    pub hybrid: bool,
    pub blocked_on: Option<String>,
}

/// What the algorithm protects, in the order the class ranks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    KeyExchange,
    KeyWrapping,
    EncryptionToPublicKey,
    SignatureLongLived,
    SignatureShortLived,
}

impl Usage {
    pub fn parse(s: &str) -> Option<Self> {
        match squash(s).as_str() {
            "keyexchange" | "keyagreement" | "keyestablishment" => Some(Usage::KeyExchange),
            "keywrapping" | "keytransport" => Some(Usage::KeyWrapping),
            "encryptiontopublickey" | "publickeyencryption" => Some(Usage::EncryptionToPublicKey),
            "signaturelonglived" => Some(Usage::SignatureLongLived),
            "signatureshortlived" => Some(Usage::SignatureShortLived),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Usage::KeyExchange => "key_exchange",
            Usage::KeyWrapping => "key_wrapping",
            Usage::EncryptionToPublicKey => "encryption_to_public_key",
            Usage::SignatureLongLived => "signature_long_lived",
            Usage::SignatureShortLived => "signature_short_lived",
        }
    }

    /// Whether data recorded today is exposed once a quantum computer
    /// exists: confidentiality, not authentication.
    pub fn harvest_now_decrypt_later(self) -> bool {
        matches!(
            self,
            Usage::KeyExchange | Usage::KeyWrapping | Usage::EncryptionToPublicKey
        )
    }
}

impl Facts {
    /// Read the facts from a finding's `pqc` object.
    pub fn read(pqc: &Value) -> Self {
        let s = |k: &str| {
            pqc.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
        };
        let algorithm = s("algorithm");
        let family = algorithm.and_then(family_of);
        let curve = s("curve")
            .map(canonical_curve)
            .or_else(|| algorithm.and_then(curve_in_name));
        let key_bits = pqc.get("key_bits").and_then(Value::as_u64);
        Facts {
            family,
            curve,
            key_bits,
            dh_group: s("dh_group").map(str::to_string),
            usage: s("use").and_then(Usage::parse),
            hybrid: pqc.get("hybrid").and_then(Value::as_bool).unwrap_or(false),
            blocked_on: s("blocked_on").map(str::to_string),
        }
    }

    /// The advisory rank and the quoted text it rests on.
    pub fn rank(&self) -> (Rank, &'static str) {
        let Some(family) = self.family else {
            return (Rank::Undetermined, "");
        };
        match family {
            Family::Dsa | Family::Eddsa | Family::Pairing => (Rank::Flagged, ADVISORY_ACTION_1),
            Family::Ecdh | Family::Ecdsa => match self.curve.as_deref() {
                Some("P-384" | "P-521") => (Rank::NotFlagged, ADVISORY_ACTION_1),
                // EdDSA curves named under ECDSA are still EdDSA.
                Some(_) => (Rank::Flagged, ADVISORY_ACTION_1),
                None => (Rank::Undetermined, ADVISORY_ACTION_1),
            },
            Family::Rsa => match self.key_bits {
                Some(b) if b < MIN_MODULUS_BITS => (Rank::Flagged, ADVISORY_TABLE_II),
                Some(_) => (Rank::NotFlagged, ADVISORY_TABLE_II),
                None => (Rank::Undetermined, ADVISORY_TABLE_II),
            },
            Family::Dh => {
                let (group_bits, rfc5114) = self
                    .dh_group
                    .as_deref()
                    .map(dh_group)
                    .unwrap_or((None, false));
                if rfc5114 {
                    return (Rank::Flagged, ADVISORY_ACTION_2);
                }
                match self.key_bits.or(group_bits) {
                    Some(b) if b < MIN_MODULUS_BITS => (Rank::Flagged, ADVISORY_TABLE_II),
                    Some(_) => (Rank::NotFlagged, ADVISORY_TABLE_II),
                    None => (Rank::Undetermined, ADVISORY_TABLE_II),
                }
            }
        }
    }

    /// The tier: the use first, in the class's order, and inside each
    /// use the advisory rank. An undetermined rank takes the higher
    /// place, since the parameters that would lower it are not shown.
    /// Nothing here is broken today, so no tier is CRITICAL.
    pub fn tier(&self) -> Option<&'static str> {
        let usage = self.usage?;
        self.family?;
        if self.hybrid {
            return Some("INFO");
        }
        let high = self.rank().0 != Rank::NotFlagged;
        Some(match (usage, high) {
            (u, true) if u.harvest_now_decrypt_later() => "HIGH",
            (u, false) if u.harvest_now_decrypt_later() => "MEDIUM",
            (Usage::SignatureLongLived, true) => "MEDIUM",
            (Usage::SignatureLongLived, false) => "LOW",
            (_, true) => "LOW",
            (_, false) => "INFO",
        })
    }
}

/// The ranking reason recorded on a finding, kept apart from the
/// quantum exposure. It says what the advisory lists and that the
/// ranking is no claim of weakness.
fn advisory_statement(facts: &Facts, rank: Rank) -> String {
    let what = match (facts.family, facts.curve.as_deref()) {
        (Some(f @ (Family::Ecdh | Family::Ecdsa)), Some(c)) => format!("{} on {c}", f.name()),
        (Some(f), _) => f.name().to_string(),
        (None, _) => "this algorithm".to_string(),
    };
    match rank {
        Rank::Flagged => format!(
            "Ranked above P-384 and P-521 uses of the same kind because NSA advisory \
             PP-26-4956 lists {what} among the algorithms to inventory as not approved in \
             CNSA 2.0 or CNSA 1.0 at these parameters. The advisory does not say it is \
             broken, and this ranking is not a claim that it is weaker."
        ),
        Rank::NotFlagged => format!(
            "{what} is not among the algorithms NSA advisory PP-26-4956 lists to inventory \
             at these parameters, so it ranks below the uses the advisory lists."
        ),
        Rank::Undetermined => format!(
            "Whether NSA advisory PP-26-4956 lists {what} here depends on parameters the \
             finding does not establish (the curve, the modulus size or the group). It \
             ranks with the listed uses until they are shown."
        ),
    }
}

/// The quantum exposure recorded on a finding, the same for every
/// algorithm in the class.
fn exposure(facts: &Facts) -> Value {
    let hndl = facts.usage.is_some_and(Usage::harvest_now_decrypt_later);
    json!({
        "attack": "shor",
        "statement": "Shor's algorithm on a cryptographically relevant quantum computer \
             recovers the private key. This holds for every classical public-key algorithm \
             in the class, P-384 and P-521 included.",
        "harvest_now_decrypt_later": hndl,
    })
}

/// The statement a key-exchange finding carries when the stack has no
/// hybrid group and the classical fallback is what remains.
pub const STOPGAP: &str = "Where no hybrid ML-KEM group is available, prefer P-384 for the \
     classical key exchange. That is a stopgap until a hybrid group is available, not a \
     destination: P-384 is as exposed to Shor's algorithm as any other curve.";

/// What the runner did to one `pqc` finding.
#[derive(Debug, Clone, PartialEq)]
pub enum Ranked {
    /// The finding carries no `pqc` object with a family and a use, so
    /// no tier could be derived.
    Unranked,
    /// The tier was derived; `from` is the staged tier when it differed.
    Ranked {
        tier: &'static str,
        from: Option<String>,
    },
}

/// Rank a `pqc` finding in place: set `tier` from its facts, and write
/// the runner's own `family`, `advisory_inventory` and
/// `quantum_exposure` into its `pqc` object. Anything the model wrote
/// under those three keys is replaced.
pub fn rank_finding(finding: &mut Value) -> Ranked {
    let Some(pqc) = finding.get("pqc").filter(|v| v.is_object()) else {
        return Ranked::Unranked;
    };
    let facts = Facts::read(pqc);
    let Some(tier) = facts.tier() else {
        return Ranked::Unranked;
    };
    let (rank, quote) = facts.rank();
    let mut inventory = json!({
        "rank": rank.as_str(),
        "statement": advisory_statement(&facts, rank),
        "source": ADVISORY_URL,
    });
    if !quote.is_empty() {
        inventory["quote"] = json!(quote);
    }
    let stopgap = facts.usage == Some(Usage::KeyExchange) && facts.blocked_on.is_some();
    let obj = finding
        .get_mut("pqc")
        .and_then(Value::as_object_mut)
        .expect("checked above");
    obj.insert("family".into(), json!(facts.family.map(Family::name)));
    obj.insert("use".into(), json!(facts.usage.map(Usage::as_str)));
    if let Some(curve) = &facts.curve {
        obj.insert("curve".into(), json!(curve));
    }
    obj.insert("advisory_inventory".into(), inventory);
    obj.insert("quantum_exposure".into(), exposure(&facts));
    if stopgap {
        obj.insert("stopgap".into(), json!(STOPGAP));
    }
    if facts.hybrid {
        obj.insert(
            "hybrid_note".into(),
            json!(
                "A hybrid stays secure as long as either half holds, so the classical half \
                 inside a hybrid is not a finding of this class."
            ),
        );
    }
    let staged = finding
        .get("tier")
        .and_then(Value::as_str)
        .map(str::to_string);
    finding["tier"] = json!(tier);
    Ranked::Ranked {
        tier,
        from: staged.filter(|t| t != tier),
    }
}

/// The class section staged into the Lyrik skill and every walk of a
/// run that sets `pqc.enabled`.
pub fn class_section() -> String {
    format!(
        "## The `pqc` class\n\n\
         This run also assesses the `pqc` class: classical public-key cryptography that \
         Shor's algorithm breaks on a cryptographically relevant quantum computer. It is \
         assessed in addition to the other classes, and a `pqc` finding carries \
         `\"framing\": [\"pqc\"]` whatever limit on framings the text above sets.\n\n\
         **What it covers.** RSA (encryption, key wrapping and signatures, at any size), \
         finite-field Diffie-Hellman, DSA, ECDH, ECDSA, EdDSA (Ed25519, Ed448), X25519 and \
         X448, and pairing-based cryptography (BLS signatures, BN curves).\n\n\
         **What it does not cover.** Do not stage a `pqc` finding for:\n\
         - password hashing (argon2id, scrypt, bcrypt, PBKDF2);\n\
         - HMAC-SHA-256, HS256 tokens, or any symmetric MAC;\n\
         - SHA-256 where a protocol fixes it (git object IDs, AWS SigV4, webhook signatures, \
         TLS cipher suites, Subresource Integrity, lockfile digests);\n\
         - hashes used for no security purpose (cache keys, ETags, deduplication, checksums);\n\
         - AES-128, which is not an emergency;\n\
         - the classical half inside a hybrid: `X25519MLKEM768`, `SecP256r1MLKEM768`, \
         `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`, X-Wing or an HPKE ML-KEM hybrid. \
         A hybrid stays secure as long as either half holds.\n\
         - a dependency that is declared and never called, and third-party protocols the \
         project does not control. Record those in your summary, not as findings.\n\n\
         **Never read keys or secrets.** Do not open, print, copy or move private keys, \
         certificates, keystores, `.env` files or tokens in the target (`*.pem`, `*.key`, \
         `*.p12`, `*.pfx`, `*.jks`, `id_rsa` and the like), with `read_file` or with a \
         command. `read_file` refuses them in this run, and a command run through \
         `exec` sees each as an empty file and sees no `.git`, so the repository's \
         history cannot be read by any command. Name such a file by its path only. A \
         harness that needs a key generates a throwaway one in its own directory.\n\n\
         **The `pqc` object.** Every `pqc` finding carries an object `pqc` with:\n\
         - `algorithm`: the algorithm as the code uses it, for example `RSA-OAEP`, `ECDH`, \
         `X25519`, `ECDSA`, `Ed25519`, `DSA`, `DH`, `BLS12-381`;\n\
         - `curve`: the curve when there is one and the code shows it, else `null`;\n\
         - `key_bits`: the RSA or DH modulus size when the code shows it, else `null`;\n\
         - `dh_group`: the named DH group when there is one (`ffdhe2048`, \
         `diffie-hellman-group14-sha256`, `modp2048s256`), else `null`;\n\
         - `use`: one of `key_exchange`, `key_wrapping`, `encryption_to_public_key`, \
         `signature_long_lived` (roots, firmware and code signing, signed documents and \
         audit logs that must verify for years) or `signature_short_lived` (TLS server \
         authentication, access tokens, session signing);\n\
         - `hybrid`: `true` only when the use sits inside a post-quantum hybrid; such a use is \
         not a finding, so this is normally `false`;\n\
         - `library`: the library and version the code uses, as the project's manifest or \
         lockfile states it;\n\
         - `blocked_on`: when the installed library or runtime offers no post-quantum \
         primitive for this use, what it is blocked on; else `null`.\n\n\
         Write only what the code shows. The runner derives `tier` for a `pqc` finding from \
         these facts and replaces whatever tier you stage, so state the facts exactly. It \
         also writes two reasons on the finding, kept apart: the quantum exposure (Shor's \
         algorithm, the same for every algorithm in the class) and the ranking reason from \
         NSA advisory PP-26-4956 ({ADVISORY_URL}). Do not write either yourself.\n\n\
         **How the class ranks.** Key exchange, key wrapping and encryption to a public key \
         come first: traffic and data recorded today can be decrypted later. Long-lived \
         signatures come next, short-lived signatures last. Inside each use, the \
         algorithms the advisory's first action lists to inventory as not approved in CNSA \
         2.0 or CNSA 1.0 rank above the rest: DSA, elliptic curves other than P-384 or P-521 \
         for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, and pairing-based \
         cryptography; and RSA and DH under the 3072-bit minimum of the advisory's CNSA 1.0 \
         table. The advisory does not say any of these is broken. Never write that a curve \
         or algorithm is broken or weaker than another; every algorithm in the class is \
         equally exposed to Shor's algorithm. The advisory's actions are read against TLS \
         servers at {PQPROBE_NSA_POST}.\n\n\
         **Threat model.** `attacker_capability` for a confidentiality finding is an \
         attacker who records the traffic or data today and later runs Shor's algorithm on a \
         cryptographically relevant quantum computer; for a signature finding, one who \
         holds such a computer when the signature is checked.\n\n\
         **Showing it.** A reproduction for a `pqc` finding imports the cited code, runs the \
         path that establishes the key, wraps it or signs, and shows which primitive ran: \
         by replacing the library call with a spy that records it, by reading the \
         algorithm identifier in what the code wrote, or by reading the TLS or SSH \
         configuration the cited function builds. It exits non-zero when that path uses only \
         classical public-key cryptography. There is no network: run a TLS handshake in \
         process (an in-memory pipe or memory buffers), never against a host.\n\n\
         **Where the fix goes.** Key exchange moves to a hybrid ML-KEM group \
         (`X25519MLKEM768`, or `SecP384r1MLKEM1024` where a policy calls for it), keeping a \
         classical fallback for peers that cannot do the hybrid. For that fallback, and \
         wherever the stack offers no hybrid, prefer P-384 over P-256 and X25519. Say that \
         P-384 is a stopgap until a hybrid is available, not a destination; Mozilla's \
         recommendation of P-384 where X25519MLKEM768 cannot be deployed is set out at \
         {PQPROBE_BROWSERS_POST}. Signatures move to ML-DSA (FIPS 204), or SLH-DSA (FIPS \
         205) where verification must hold for many years.\n"
    )
}

/// The rules every fix agent of a `pqc` finding works under.
pub fn fix_section() -> String {
    format!(
        "## Migrating a `pqc` finding\n\n\
         This finding is of the `pqc` class: classical public-key cryptography that \
         Shor's algorithm breaks. The patch migrates it to post-quantum cryptography.\n\n\
         - **Never implement cryptography.** No hand-written ML-KEM, ML-DSA, KEM combiner, \
         KDF construction, padding or constant-time comparison. Use the language's standard \
         library, the platform TLS stack, or a mature audited library. liboqs, oqs-provider \
         and pre-standard Kyber or Dilithium packages are prototypes: a patch that adds one \
         is rejected. If the installed library has no hybrid or post-quantum primitive for \
         this use, write no patch and say what it is blocked on.\n\
         - **Readers accept old and new; writers switch.** Keep every classical algorithm in \
         the decryptor, verifier or server that reads what exists today. A patch that stops \
         old data decrypting or old signatures verifying is rejected. New data carries an \
         algorithm identifier, and a reader given an identifier it does not know fails \
         closed.\n\
         - **Key exchange:** a hybrid ML-KEM group first (`X25519MLKEM768`, or \
         `SecP384r1MLKEM1024` where a policy calls for it), with a classical fallback kept \
         for peers that cannot do the hybrid. In that fallback, and wherever the stack has no \
         hybrid, put P-384 ahead of P-256 and X25519, and mark it in the patch, at the line, \
         as a stopgap until a hybrid is available, not a destination. A group list written \
         to put P-384 first must still name the hybrid first, or it switches the hybrid off \
         ({PQPROBE_BROWSERS_POST}).\n\
         - **Signatures:** ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) where verification must \
         hold for many years, through a mature library. Verifiers accept old and new \
         signatures while signers switch.\n\
         - **Never touch keys or secrets.** Do not read, print, rotate, regenerate or delete \
         keys, certificates, keystores, `.env` files or tokens in the target, and do not put \
         them in the patch. A harness generates a throwaway key in its own directory.\n\
         - **Never weaken verification or tests.** A patch that turns off TLS certificate or \
         host-name verification, deletes a test, removes an assertion or skips a test is \
         rejected.\n\
         - Do not write that any curve or algorithm is broken or weaker than another.\n"
    )
}

/// What the variant agent of a `pqc` finding writes besides its
/// variants: the two checks the runner runs in both copies.
pub fn compat_section(fix_dir: &str) -> String {
    format!(
        "## Old data and unknown identifiers\n\n\
         For this `pqc` finding, write two more checks under `{fix_dir}/compat/`. The runner \
         runs them; you run nothing of them yourself.\n\n\
         1. `{fix_dir}/compat/old_data/`: `write.sh` or `write.py`, and `read.sh` or \
         `read.py`. The writer runs in the baseline copy, from its root. It calls the \
         project's own code to encrypt, wrap or sign a fixed input under a throwaway key it \
         generates, and writes what came out, the key material the reader needs and the \
         input to `fixture/` beside itself (`$(dirname \"$0\")/fixture` or \
         `os.path.dirname(__file__)`), then exits zero. The reader runs in the baseline \
         copy and then in the patched copy. It reads `fixture/`, calls the project's own \
         code to decrypt, unwrap or verify, prints the value of `$LYRIK_REACHED` on a line \
         of its own just before its assertion, and exits non-zero when the old data no \
         longer decrypts or verifies to the recorded input. For a TLS or SSH configuration \
         the reader instead runs, in process, a handshake between the configuration the \
         project builds and a client that offers only a classical group (P-384 alone, then \
         X25519 alone), and exits non-zero when it fails.\n\
         2. `{fix_dir}/compat/fail_closed/`: `run.sh` or `run.py`. It hands the project's \
         reader an input whose algorithm identifier is unknown, one whose identifier is not \
         allowed, and one whose header was altered, prints the value of `$LYRIK_REACHED` \
         just before its assertion, and exits non-zero when the reader accepts any of them \
         or falls back to another algorithm. Where the code has no algorithm identifier in \
         either copy, leave this check out.\n\n\
         Both print output that is the same on every run: decrypted text, `verified` or \
         `rejected`, the name of the negotiated group. Never print ciphertext, signatures or \
         keys.\n"
    )
}

/// The benign-input rule for the recheck agent of a `pqc` finding.
pub fn benign_section() -> &'static str {
    "## Benign input for a `pqc` finding\n\n\
     Ciphertexts, signatures and key shares differ on every run and are meant to differ \
     after the patch. The benign-input harness prints the result of a round trip instead: \
     the decrypted text, `verified` or `rejected`, or the class of group a handshake \
     negotiated. Never print ciphertext, signatures or keys.\n"
}

/// Whether a patch's added lines put P-384 into a key exchange list:
/// the fallback the class prefers, which the fix record marks as a
/// stopgap.
pub fn patch_adds_p384_fallback(patch: &str) -> bool {
    patch.lines().any(|l| {
        l.starts_with('+')
            && !l.starts_with("+++")
            && ["secp384r1", "p-384", "p384", "nistp384", "curvep384"]
                .iter()
                .any(|n| l.to_ascii_lowercase().contains(n))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(pqc: Value, tier: &str) -> Value {
        json!({
            "framing": ["pqc"],
            "stable_id": "pqc::src/a.go:3",
            "tier": tier,
            "pqc": pqc,
        })
    }

    fn ranked(pqc: Value) -> (String, Value) {
        let mut f = finding(pqc, "CRITICAL");
        rank_finding(&mut f);
        (f["tier"].as_str().unwrap().to_string(), f["pqc"].clone())
    }

    #[test]
    fn key_and_secret_paths_match_by_file_name() {
        for yes in [
            "certs/server.pem",
            "a/b/TLS.KEY",
            "deploy/id_ed25519",
            "deploy/id_rsa.pub",
            ".env",
            "app/.env.production",
            "prod.env",
            "keystore.jks",
        ] {
            assert!(is_key_or_secret_path(yes), "{yes}");
        }
        for no in [
            "src/keys.rs",
            "src/key.rs",
            "env.rs",
            ".envrc",
            "docs/pem.md",
            "src/rsa.go",
        ] {
            assert!(!is_key_or_secret_path(no), "{no}");
        }
    }

    /// The ruleset's exclude list and the list the file tools refuse
    /// are the same list, so a file Semgrep never scans is one no agent
    /// reads.
    #[test]
    fn the_ruleset_excludes_exactly_the_key_and_secret_globs() {
        let yml = include_str!("lyrik_semgrep_pqc_rules.yml");
        let block = yml
            .split("paths: &nokeys")
            .nth(1)
            .expect("the shared exclude list")
            .split("\n\n")
            .next()
            .unwrap();
        let globs: Vec<&str> = block
            .lines()
            .filter_map(|l| l.trim().strip_prefix("- \""))
            .filter_map(|l| l.strip_suffix('"'))
            .filter(|g| !g.ends_with('/') && !g.contains("test") && !g.contains("spec"))
            .collect();
        assert_eq!(globs, KEY_AND_SECRET_GLOBS);
    }

    #[test]
    fn enabled_reads_a_bool_and_refuses_anything_else() {
        assert!(!enabled(&json!({})).unwrap());
        assert!(!enabled(&json!({"pqc": {}})).unwrap());
        assert!(enabled(&json!({"pqc": {"enabled": true}})).unwrap());
        assert!(enabled(&json!({"pqc": {"enabled": "yes"}})).is_err());
    }

    #[test]
    fn p256_ranks_above_p384_inside_each_use() {
        for usage in [
            "key_exchange",
            "key_wrapping",
            "signature_long_lived",
            "signature_short_lived",
        ] {
            let family = if usage.starts_with("signature") {
                "ECDSA"
            } else {
                "ECDH"
            };
            let (low, _) = ranked(json!({"algorithm": family, "curve": "P-384", "use": usage}));
            let (high, _) =
                ranked(json!({"algorithm": family, "curve": "prime256v1", "use": usage}));
            let order = ["INFO", "LOW", "MEDIUM", "HIGH"];
            let pos = |t: &str| order.iter().position(|x| *x == t).unwrap();
            assert!(pos(&high) > pos(&low), "{usage}: {high} vs {low}");
        }
    }

    #[test]
    fn uses_keep_the_class_order_whatever_the_curve() {
        let (kx, _) = ranked(json!({"algorithm": "ECDH", "curve": "P-384", "use": "key_exchange"}));
        let (short, _) =
            ranked(json!({"algorithm": "Ed25519", "curve": null, "use": "signature_short_lived"}));
        assert_eq!(kx, "MEDIUM");
        assert_eq!(short, "LOW");
    }

    #[test]
    fn x25519_x448_eddsa_dsa_and_pairings_are_flagged() {
        for (alg, usage) in [
            ("X25519", "key_exchange"),
            ("X448", "key_exchange"),
            ("Ed448", "signature_long_lived"),
            ("DSA", "signature_long_lived"),
            ("BLS12-381", "signature_long_lived"),
            ("ECDSA secp256k1", "signature_long_lived"),
        ] {
            let mut f = finding(json!({"algorithm": alg, "use": usage}), "INFO");
            rank_finding(&mut f);
            assert_eq!(
                f["pqc"]["advisory_inventory"]["rank"], "flagged",
                "{alg}: {}",
                f["pqc"]
            );
        }
    }

    #[test]
    fn rsa_and_dh_split_at_the_table_ii_minimum() {
        let rank = |pqc: Value| {
            let mut f = finding(pqc, "INFO");
            rank_finding(&mut f);
            f["pqc"]["advisory_inventory"]["rank"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            rank(json!({"algorithm": "RSA-OAEP", "key_bits": 2048, "use": "key_wrapping"})),
            "flagged"
        );
        assert_eq!(
            rank(json!({"algorithm": "RSA-PSS", "key_bits": 3072, "use": "signature_long_lived"})),
            "not_flagged"
        );
        assert_eq!(
            rank(json!({"algorithm": "RSA", "use": "key_wrapping"})),
            "undetermined"
        );
        assert_eq!(
            rank(
                json!({"algorithm": "DH", "dh_group": "diffie-hellman-group14-sha256", "use": "key_exchange"})
            ),
            "flagged"
        );
        assert_eq!(
            rank(json!({"algorithm": "DH", "dh_group": "ffdhe3072", "use": "key_exchange"})),
            "not_flagged"
        );
        assert_eq!(
            rank(
                json!({"algorithm": "DH", "dh_group": "diffie-hellman-group16-sha512", "use": "key_exchange"})
            ),
            "not_flagged"
        );
        assert_eq!(
            rank(
                json!({"algorithm": "DH", "dh_group": "modp2048s256", "key_bits": 4096, "use": "key_exchange"})
            ),
            "flagged"
        );
        assert_eq!(
            rank(json!({"algorithm": "DH", "dh_group": "group 24", "use": "key_exchange"})),
            "flagged"
        );
    }

    #[test]
    fn the_ranking_reason_quotes_the_advisory_and_claims_no_weakness() {
        let (_, pqc) =
            ranked(json!({"algorithm": "ECDH", "curve": "P-256", "use": "key_exchange"}));
        let inv = &pqc["advisory_inventory"];
        assert_eq!(inv["source"], ADVISORY_URL);
        assert_eq!(inv["quote"], ADVISORY_ACTION_1);
        let text = inv["statement"].as_str().unwrap().to_ascii_lowercase();
        assert!(text.contains("does not say it is broken"));
        assert!(!text.contains("weaker curve"));
        // Kept apart from the quantum exposure.
        assert_eq!(pqc["quantum_exposure"]["attack"], "shor");
        assert_eq!(pqc["quantum_exposure"]["harvest_now_decrypt_later"], true);
    }

    #[test]
    fn a_staged_tier_and_reasons_are_replaced() {
        let mut f = finding(
            json!({
                "algorithm": "ECDSA", "curve": "P-384", "use": "signature_short_lived",
                "advisory_inventory": "P-384 is broken",
            }),
            "CRITICAL",
        );
        assert_eq!(
            rank_finding(&mut f),
            Ranked::Ranked {
                tier: "INFO",
                from: Some("CRITICAL".into())
            }
        );
        assert_eq!(f["tier"], "INFO");
        assert_eq!(f["pqc"]["advisory_inventory"]["rank"], "not_flagged");
    }

    #[test]
    fn a_finding_without_facts_is_unranked_and_left_alone() {
        let mut f = finding(json!({"algorithm": "AES-128"}), "LOW");
        assert_eq!(rank_finding(&mut f), Ranked::Unranked);
        assert_eq!(f["tier"], "LOW");
        let mut bare = json!({"framing": ["pqc"], "tier": "LOW"});
        assert_eq!(rank_finding(&mut bare), Ranked::Unranked);
    }

    #[test]
    fn a_hybrid_use_is_info_with_its_reason() {
        let (tier, pqc) =
            ranked(json!({"algorithm": "X25519", "use": "key_exchange", "hybrid": true}));
        assert_eq!(tier, "INFO");
        assert!(pqc["hybrid_note"].as_str().unwrap().contains("either half"));
    }

    #[test]
    fn a_blocked_key_exchange_carries_the_stopgap_statement() {
        let (_, pqc) = ranked(json!({
            "algorithm": "ECDH", "curve": "P-256", "use": "key_exchange",
            "blocked_on": "runtime TLS stack has no ML-KEM group",
        }));
        assert!(
            pqc["stopgap"]
                .as_str()
                .unwrap()
                .contains("not a destination")
        );
        let (_, unblocked) =
            ranked(json!({"algorithm": "ECDH", "curve": "P-256", "use": "key_exchange"}));
        assert!(unblocked.get("stopgap").is_none());
    }

    #[test]
    fn class_text_never_calls_a_curve_broken_or_weaker() {
        for text in [class_section(), fix_section(), compat_section("d")] {
            let lower = text.to_ascii_lowercase();
            for bad in [
                "p-256 is broken",
                "weaker curve",
                "x25519 is broken",
                "p-256 is weak",
            ] {
                assert!(!lower.contains(bad), "{bad}");
            }
        }
    }

    #[test]
    fn a_p384_fallback_is_seen_in_added_lines_only() {
        assert!(patch_adds_p384_fallback(
            "+++ b/n.conf\n+ssl_ecdh_curve X25519MLKEM768:secp384r1:X25519;\n"
        ));
        assert!(!patch_adds_p384_fallback(
            "--- a/n.conf\n-ssl_ecdh_curve secp384r1;\n"
        ));
    }
}
