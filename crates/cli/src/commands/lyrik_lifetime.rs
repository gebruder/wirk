//! Lifetime review: the sites in a run's scoped C files where an
//! object's lifetime is at stake, each put to the model with the
//! documented expectation for that construct.
//!
//! The runner finds the sites itself, lexically, with no model involved:
//!
//! - a call through a function pointer (a callback or hook), which can
//!   re-enter the caller's module while the caller still holds pointers;
//! - a free or release;
//! - an insert into a cache, hash, table, list or other structure that
//!   outlives the call;
//! - an allocation from a pool or arena whose result is stored into a
//!   holder (a member or a dereferenced pointer) that may outlive it.
//!
//! Sites are grouped by enclosing function and handed to a walk the
//! runner writes, [`LIFETIME_WALK`], which runs like any other walk:
//! its findings are staged and go through the same gates. The
//! expectations are general class knowledge (CWE, CERT C, an
//! allocator's own lifetime rule) and name no project, product or line.

use std::path::Path;

use super::lyrik_coverage::ScopedFile;

/// The walk the runner writes for a run whose scoped C files have
/// lifetime sites.
pub const LIFETIME_WALK: &str = "lifetime-review";

/// The most functions one run's lifetime review is given. Sites are
/// grouped by function and the groups are taken in [`SiteKind`] order.
pub const MAX_GROUPS: usize = 24;

/// Lines of a function's code a group carries: the whole function when
/// it is this short, otherwise this many lines around its sites.
const EXCERPT_LINES: usize = 80;

/// What is at stake at a site, in the order a group is prioritised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteKind {
    /// A call through a function pointer.
    HeldAcrossCall,
    /// An insert into a structure that outlives the call.
    LongLivedInsert,
    /// A pool or arena allocation stored into a holder.
    ShortLivedAlloc,
    /// A free or release.
    Release,
}

impl SiteKind {
    fn words(self) -> &'static str {
        match self {
            SiteKind::HeldAcrossCall => "call through a function pointer",
            SiteKind::LongLivedInsert => "insert into a longer-lived structure",
            SiteKind::ShortLivedAlloc => "pool or arena allocation stored into a holder",
            SiteKind::Release => "free or release",
        }
    }
}

/// One site.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Site {
    pub file: String,
    pub line: usize,
    pub kind: SiteKind,
    /// The function called at the site.
    pub callee: String,
    /// The enclosing function, when one was found.
    pub function: Option<String>,
}

/// The sites of one function, with its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub file: String,
    pub function: Option<String>,
    pub sites: Vec<Site>,
    /// First line of `code`.
    pub first_line: usize,
    /// The code, one source line per line.
    pub code: Vec<String>,
}

/// `text` with comments, string and character literals blanked to
/// spaces, newlines kept, so a line's number and columns hold.
fn mask(text: &str) -> String {
    #[derive(PartialEq)]
    enum S {
        Code,
        Line,
        Block,
        Str(char),
    }
    let mut out = String::with_capacity(text.len());
    let mut s = S::Code;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match s {
            S::Code => match c {
                '/' if chars.peek() == Some(&'/') => {
                    s = S::Line;
                    out.push(' ');
                }
                '/' if chars.peek() == Some(&'*') => {
                    s = S::Block;
                    out.push(' ');
                }
                '"' | '\'' => {
                    s = S::Str(c);
                    out.push(' ');
                }
                _ => out.push(c),
            },
            S::Line => {
                if c == '\n' {
                    s = S::Code;
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            S::Block => {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    out.push_str("  ");
                    s = S::Code;
                } else {
                    out.push(if c == '\n' { '\n' } else { ' ' });
                }
            }
            S::Str(q) => {
                if c == '\\' {
                    out.push(' ');
                    if let Some(n) = chars.next() {
                        out.push(if n == '\n' { '\n' } else { ' ' });
                    }
                } else if c == q {
                    s = S::Code;
                    out.push(' ');
                } else {
                    out.push(if c == '\n' { '\n' } else { ' ' });
                }
            }
        }
    }
    out
}

/// A function definition: its name, the first line of its header, the
/// line of its opening brace and its last line, 1-based.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Function {
    name: String,
    start: usize,
    body: usize,
    end: usize,
}

/// Each function definition in masked text. A definition is a `{` at
/// depth zero whose header ends in `)`. Preprocessor lines are not part
/// of any header.
fn functions(masked: &str) -> Vec<Function> {
    let code: String = masked
        .lines()
        .map(|l| {
            if l.trim_start().starts_with('#') {
                " ".repeat(l.len())
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut line = 1usize;
    let mut header = String::new();
    let mut header_start: Option<usize> = None;
    let mut current: Option<(String, usize, usize)> = None;
    for c in code.chars() {
        match c {
            '\n' => {
                line += 1;
                if depth == 0 {
                    header.push(' ');
                }
            }
            '{' => {
                if depth == 0 {
                    let h = header.trim_end();
                    if h.ends_with(')')
                        && let Some(name) = header_name(h)
                    {
                        current = Some((name, header_start.unwrap_or(line), line));
                    }
                }
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some((name, start, body)) = current.take() {
                        out.push(Function {
                            name,
                            start,
                            body,
                            end: line,
                        });
                    }
                    header.clear();
                    header_start = None;
                }
            }
            ';' if depth == 0 => {
                header.clear();
                header_start = None;
            }
            _ if depth == 0 => {
                if !c.is_whitespace() && header_start.is_none() {
                    header_start = Some(line);
                }
                header.push(c);
            }
            _ => {}
        }
    }
    out
}

/// The function name in a definition header: the identifier before the
/// header's first `(`.
fn header_name(header: &str) -> Option<String> {
    let before = header.get(..header.find('(')?)?;
    let name: String = before
        .trim_end()
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    let keyword = ["if", "for", "while", "switch", "return", "sizeof"];
    (!name.is_empty()
        && !keyword.contains(&name.as_str())
        && !name.starts_with(|c: char| c.is_ascii_digit()))
    .then_some(name)
}

/// Each call on a masked line: the callee, whether it is called through
/// `->` or `.`, and the text before the callee.
fn calls(line: &str) -> Vec<(String, bool, String)> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let mut j = i;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            if j < b.len() && b[j] == b'(' {
                let before = line.get(..start).unwrap_or_default().trim_end();
                let member = before.ends_with("->") || before.ends_with('.');
                out.push((
                    line.get(start..i).unwrap_or_default().to_string(),
                    member,
                    line.get(..start).unwrap_or_default().to_string(),
                ));
            }
        } else {
            i += 1;
        }
    }
    out
}

fn ends_with_any(name: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| name.ends_with(s))
}

/// What `callee`, called as given on a line, puts at stake, if
/// anything.
fn classify(callee: &str, member: bool, before: &str) -> Option<SiteKind> {
    let n = callee.to_ascii_lowercase();
    if member
        && (ends_with_any(
            &n,
            &["cb", "callback", "func", "fn", "hook", "handler", "notify"],
        ) || n.contains("callback"))
    {
        return Some(SiteKind::HeldAcrossCall);
    }
    let structure = [
        "cache", "hash", "table", "map", "list", "tree", "store", "registry",
    ];
    let insert = [
        "insert", "add", "set", "put", "push", "append", "store", "register",
    ];
    let parts: Vec<&str> = n.split('_').collect();
    if parts.len() >= 2 {
        let last = parts[parts.len() - 1];
        let has_structure = parts[..parts.len() - 1]
            .iter()
            .any(|p| structure.iter().any(|s| p.contains(s)));
        if has_structure && insert.contains(&last) {
            return Some(SiteKind::LongLivedInsert);
        }
    }
    let pool_alloc = n.contains("palloc")
        || n.contains("pcalloc")
        || n.contains("pstrdup")
        || n.contains("pstrndup")
        || n.contains("pmemdup")
        || n.contains("psprintf")
        || n.contains("pstrcat")
        || (n.contains("arena") && n.contains("alloc"))
        || (n.contains("pool") && n.contains("alloc"));
    if pool_alloc {
        // Only where the result goes into a holder: a member, an element
        // or a dereferenced pointer on the left of the assignment.
        let lhs = before.rsplit_once('=').map(|(l, _)| l.trim_end());
        let held = lhs.is_some_and(|l| {
            !l.ends_with(['=', '!', '<', '>'])
                && (l.contains("->")
                    || l.contains('.')
                    || l.contains('[')
                    || l.trim_start().starts_with('*'))
        });
        return held.then_some(SiteKind::ShortLivedAlloc);
    }
    if !member
        && (n == "free"
            || ends_with_any(
                &n,
                &[
                    "free", "_destroy", "_release", "_done", "_unref", "_dtor", "_delete", "_kill",
                ],
            ))
    {
        return Some(SiteKind::Release);
    }
    None
}

/// The lifetime sites of one C source, `path` being its name in the
/// target.
pub fn sites_in(path: &str, text: &str) -> Vec<Site> {
    let masked = mask(text);
    let funcs = functions(&masked);
    let mut out = Vec::new();
    for (idx, line) in masked.lines().enumerate() {
        let n = idx + 1;
        if line.trim_start().starts_with('#') {
            continue;
        }
        let Some(f) = funcs.iter().find(|f| f.start <= n && n <= f.end) else {
            continue;
        };
        for (callee, member, before) in calls(line) {
            // The definition's own header names the function: not a call.
            if n <= f.body && callee == f.name {
                continue;
            }
            if let Some(kind) = classify(&callee, member, &before) {
                out.push(Site {
                    file: path.to_string(),
                    line: n,
                    kind,
                    callee,
                    function: Some(f.name.clone()),
                });
            }
        }
    }
    out
}

/// Whether `path` is C source the review reads.
pub fn is_c(path: &str) -> bool {
    path.ends_with(".c") || path.ends_with(".h")
}

/// The sites of the scoped C files in `target`, grouped by function and
/// taken up to [`MAX_GROUPS`], groups with a call through a function
/// pointer first, then inserts, then pool allocations, then releases.
/// The second value is every site found, kept or not.
pub fn review(target: &Path, files: &[ScopedFile]) -> (Vec<Group>, Vec<Site>) {
    let mut groups: Vec<Group> = Vec::new();
    let mut all = Vec::new();
    for f in files.iter().filter(|f| is_c(&f.path)) {
        let Ok(text) = std::fs::read_to_string(target.join(&f.path)) else {
            continue;
        };
        let source: Vec<&str> = text.lines().collect();
        let funcs = functions(&mask(&text));
        let sites = sites_in(&f.path, &text);
        all.extend(sites.iter().cloned());
        for Function {
            name, start, end, ..
        } in &funcs
        {
            let mine: Vec<Site> = sites
                .iter()
                .filter(|s| {
                    s.function.as_deref() == Some(name.as_str())
                        && *start <= s.line
                        && s.line <= *end
                })
                .cloned()
                .collect();
            if mine.is_empty() {
                continue;
            }
            // A short function whole; a long one from a little before its
            // first site to a little after its last, at most twice the
            // short length.
            let (lo, hi) = if end - start < EXCERPT_LINES {
                (*start, *end)
            } else {
                let pad = EXCERPT_LINES / 4;
                let first = mine.iter().map(|s| s.line).min().unwrap_or(*start);
                let last = mine.iter().map(|s| s.line).max().unwrap_or(*end);
                let lo = first.saturating_sub(pad).max(*start);
                let hi = (last + pad).min(*end).min(lo + 2 * EXCERPT_LINES);
                (lo, hi)
            };
            let code = source
                .get(lo.saturating_sub(1)..hi.min(source.len()))
                .unwrap_or_default()
                .iter()
                .map(|s| s.to_string())
                .collect();
            groups.push(Group {
                file: f.path.clone(),
                function: Some(name.clone()),
                sites: mine,
                first_line: lo,
                code,
            });
        }
    }
    groups.sort_by_key(|g| g.sites.iter().map(|s| s.kind).min());
    groups.truncate(MAX_GROUPS);
    (groups, all)
}

/// The documented expectation for a kind of site: what has to hold,
/// the CWE entries and CERT C rules that state it, and, for a pool or
/// arena, the allocator's own lifetime rule.
pub fn expectation(kind: SiteKind) -> &'static str {
    match kind {
        SiteKind::HeldAcrossCall => {
            "A pointer to an object, or an entry of a structure, obtained before a call that can \
             run code the caller does not control (a callback, a hook, any call through a function \
             pointer) is not used after that call unless something guarantees the object is still \
             alive: a reference held across the call, a fresh lookup after it, destruction deferred \
             while the call is in progress, or a documented rule that the called code may not free \
             or remove it. The called code may re-enter the caller's module and free or remove the \
             object. CWE-416 (use after free), CWE-825 (expired pointer dereference); CERT C \
             MEM30-C (do not access freed memory)."
        }
        SiteKind::LongLivedInsert => {
            "Data put into a structure that outlives the current call or request (a cache, a hash, \
             a shared table or list) is owned by that structure or is guaranteed to live at least as \
             long: copied into the structure's own storage, deeply where it holds pointers, or \
             reference-counted. A shallow copy that keeps pointers into storage released at the end \
             of the call or request leaves the structure holding expired pointers. CWE-416, \
             CWE-825, CWE-672 (operation on a resource after expiration or release); CERT C DCL30-C \
             (declare objects with appropriate storage durations), MEM30-C."
        }
        SiteKind::ShortLivedAlloc => {
            "Memory allocated from a pool or arena is released all at once when that pool or arena \
             is cleared or destroyed, not object by object. A pointer to it must not be stored in \
             anything that outlives the pool: an object allocated from a longer-lived or parent \
             pool, a global, a process-wide or cross-request cache. In the Apache Portable Runtime \
             the rule is stated for every apr_palloc, apr_pcalloc, apr_pstrdup, apr_pmemdup and \
             apr_psprintf: the result lives exactly as long as the pool passed in, so data that \
             must outlive a request is allocated from a pool that lives as long as its holder. \
             CWE-825, CWE-672; CERT C DCL30-C."
        }
        SiteKind::Release => {
            "After a free or release, no copy of the pointer is used or released again: the holder \
             is cleared or goes out of scope, and every other path that releases the same object, \
             a cleanup routine or a destructor included, either cannot run afterwards or sees the \
             cleared holder. CWE-415 (double free), CWE-416, CWE-825; CERT C MEM30-C, MEM31-C \
             (free dynamically allocated memory when no longer needed, exactly once)."
        }
    }
}

/// The text of the [`LIFETIME_WALK`] skill for `groups`. The runner's
/// wrapper goes ahead of it as for every walk.
pub fn skill_text(groups: &[Group]) -> String {
    let mut kinds: Vec<SiteKind> = groups
        .iter()
        .flat_map(|g| g.sites.iter().map(|s| s.kind))
        .collect();
    kinds.sort();
    kinds.dedup();
    let mut out = format!(
        "---\nname: {LIFETIME_WALK}\ndescription: Review each site in the scoped C files where an \
         object's lifetime is at stake against the documented expectation for it\n---\n\n\
         # {LIFETIME_WALK}\n\n\
         The runner found, in the C files this run is scoped to, the sites below where an object's \
         lifetime is at stake, and grouped them by function. For each group:\n\n\
         1. Read the code given, and more of the file with `read_file` (passing `offset` and \
         `limit`) when the excerpt does not show where a pointer comes from or what else can \
         release it, including the code a callback or a cleanup routine runs.\n\
         2. For each site, state the expectation below that applies to its kind, and answer two \
         questions from the code: does it show the expectation holding, and what guarantees it?\n\
         3. Write one step record per group: the claim names each site and the answer, and the \
         evidence quotes the lines that show what guarantees it, or that nothing does.\n\
         4. A site where nothing in the code guarantees the expectation, and a path exists that \
         breaks it, is a finding. Stage it with the class that fits (`use_after_free`, \
         `double_free`, `dangling_reference`, `memory_safety`), the site's file and line, and a \
         threat model whose harm path follows that path. Where a harness can show it, write one \
         as the reproduction contract says. A site whose guarantee the code shows is not a \
         finding: the step record says what guarantees it.\n\n\
         Apply what is known about each class of defect site by site; do not stop at the first \
         group.\n\n## Expectations\n\n"
    );
    for k in &kinds {
        out.push_str(&format!("- **{}**: {}\n", k.words(), expectation(*k)));
    }
    out.push_str("\n## Sites\n");
    for (i, g) in groups.iter().enumerate() {
        let func = g.function.as_deref().unwrap_or("(file scope)");
        out.push_str(&format!("\n### {}. `{}`, `{}()`\n\n", i + 1, g.file, func));
        for s in &g.sites {
            out.push_str(&format!(
                "- line {}: {} (`{}`)\n",
                s.line,
                s.kind.words(),
                s.callee
            ));
        }
        out.push_str("\n```c\n");
        for (k, l) in g.code.iter().enumerate() {
            out.push_str(&format!("{:>5}  {}\n", g.first_line + k, l));
        }
        out.push_str("```\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = r#"
#include <stdlib.h>
/* a comment naming free(x) and cb(y) */
static void update(struct ctx *m, struct entry *e)
{
  const char *s = "free(z) in a string";
  m->socket_cb(m, e->fd, e->user);
  e->announced = 1;
}

static void forget(struct ctx *m, struct entry *e)
{
  hash_table_delete(&m->entries, e->fd);
  free(e->buf);
  e->buf = NULL;
}

static int remember(apr_pool_t *p, struct cache *c, struct conf *cf)
{
  cf->name = apr_pstrdup(p, "x");
  char *tmp = apr_pstrdup(p, "y");
  util_cache_insert(c, cf);
  if (x == apr_palloc(p, 4)) return 0;
  return 0;
}
"#;

    #[test]
    fn comments_and_strings_do_not_make_sites() {
        let sites = sites_in("a.c", SRC);
        assert!(
            !sites.iter().any(|s| s.line == 3 || s.line == 6),
            "{sites:#?}"
        );
    }

    #[test]
    fn each_kind_of_site_is_found_with_its_function() {
        let sites = sites_in("a.c", SRC);
        let got: Vec<(usize, SiteKind, &str, Option<&str>)> = sites
            .iter()
            .map(|s| (s.line, s.kind, s.callee.as_str(), s.function.as_deref()))
            .collect();
        assert_eq!(
            got,
            vec![
                (7, SiteKind::HeldAcrossCall, "socket_cb", Some("update")),
                (13, SiteKind::Release, "hash_table_delete", Some("forget")),
                (14, SiteKind::Release, "free", Some("forget")),
                (
                    20,
                    SiteKind::ShortLivedAlloc,
                    "apr_pstrdup",
                    Some("remember")
                ),
                (
                    22,
                    SiteKind::LongLivedInsert,
                    "util_cache_insert",
                    Some("remember")
                ),
            ]
        );
    }

    #[test]
    fn a_pool_allocation_counts_only_when_stored_into_a_holder() {
        let sites = sites_in("a.c", SRC);
        assert!(
            !sites.iter().any(|s| s.line == 21 || s.line == 23),
            "{sites:#?}"
        );
    }

    #[test]
    fn groups_are_by_function_and_ordered_by_what_is_at_stake() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.c"), SRC).unwrap();
        std::fs::write(tmp.path().join("b.py"), "free(x)\n").unwrap();
        let files = vec![
            ScopedFile {
                path: "a.c".into(),
                lines: SRC.lines().count(),
            },
            ScopedFile {
                path: "b.py".into(),
                lines: 1,
            },
        ];
        let (groups, all) = review(tmp.path(), &files);
        assert_eq!(all.len(), 5);
        let order: Vec<&str> = groups
            .iter()
            .map(|g| g.function.as_deref().unwrap())
            .collect();
        assert_eq!(order, vec!["update", "remember", "forget"]);
        assert_eq!(groups[0].first_line, 4);
        assert!(groups[0].code.iter().any(|l| l.contains("m->socket_cb(")));
    }

    #[test]
    fn the_walk_text_carries_each_site_its_code_and_the_expectations() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.c"), SRC).unwrap();
        let files = vec![ScopedFile {
            path: "a.c".into(),
            lines: 25,
        }];
        let (groups, _) = review(tmp.path(), &files);
        let text = skill_text(&groups);
        assert!(text.starts_with("---\nname: lifetime-review\n"), "{text}");
        assert!(
            text.contains("- line 7: call through a function pointer (`socket_cb`)"),
            "{text}"
        );
        assert!(
            text.contains("    7    m->socket_cb(m, e->fd, e->user);"),
            "{text}"
        );
        for rule in ["CWE-416", "MEM30-C", "DCL30-C", "CWE-415", "apr_palloc"] {
            assert!(text.contains(rule), "{rule}");
        }
    }

    /// The expectations are class knowledge: no CVE identifier and no
    /// line reference.
    #[test]
    fn the_expectations_name_no_cve_and_no_line() {
        for k in [
            SiteKind::HeldAcrossCall,
            SiteKind::LongLivedInsert,
            SiteKind::ShortLivedAlloc,
            SiteKind::Release,
        ] {
            let e = expectation(k);
            assert!(!e.contains("CVE"), "{e}");
            assert!(!e.contains("line "), "{e}");
            assert!(!e.contains(".c:"), "{e}");
        }
    }
}
