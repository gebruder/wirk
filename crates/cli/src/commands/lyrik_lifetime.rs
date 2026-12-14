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
//! - a store of a pointer, or of a shallow copy of a container that
//!   holds pointers, into a field of an object, from storage that object
//!   does not own (another object, a pool passed in, the stack).
//!
//! Sites are grouped by enclosing function and handed to a walk the
//! runner writes, [`LIFETIME_WALK`], which runs like any other walk:
//! its findings are staged and go through the same gates. The
//! expectations are general class knowledge (CWE, CERT C, an
//! allocator's own lifetime rule) and name no project, product or line.

use std::collections::{HashMap, HashSet};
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
    /// A pointer, or a shallow copy of a container of pointers, stored
    /// into a holder from storage the holder does not own.
    StoredReference,
    /// A free or release.
    Release,
}

impl SiteKind {
    fn words(self) -> &'static str {
        match self {
            SiteKind::HeldAcrossCall => "call through a function pointer",
            SiteKind::LongLivedInsert => "insert into a longer-lived structure",
            SiteKind::StoredReference => {
                "pointer stored into a holder from storage it does not own"
            }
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
    /// For a store: what is stored into.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    /// For a store: the objects the stored value comes from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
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
fn classify(callee: &str, member: bool) -> Option<SiteKind> {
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

/// Names declared in C text, by what the declaration makes them.
#[derive(Debug, Default, Clone)]
pub struct Decls {
    /// Declared as a pointer, a function pointer or an array.
    pointers: HashSet<String>,
    /// Declared as an array.
    arrays: HashSet<String>,
    /// Declared as neither: a scalar, a struct or a union object.
    others: HashSet<String>,
}

impl Decls {
    fn extend(&mut self, other: &Decls) {
        self.pointers.extend(other.pointers.iter().cloned());
        self.arrays.extend(other.arrays.iter().cloned());
        self.others.extend(other.others.iter().cloned());
    }
}

/// Words that start a statement and never a declaration.
const NOT_A_TYPE: &[&str] = &[
    "return", "goto", "case", "break", "continue", "else", "do", "if", "while", "for", "switch",
    "sizeof", "default",
];

#[derive(Debug, PartialEq)]
enum Tok {
    Ident(String),
    Star,
    Index,
    Other,
}

/// `text` as declaration tokens: identifiers, `*`, a bracketed index
/// (skipped whole) and anything else.
fn decl_tokens(text: &str) -> Vec<Tok> {
    let b: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(b[start..i].iter().collect()));
            continue;
        }
        match c {
            '*' => out.push(Tok::Star),
            '[' => {
                let mut depth = 0;
                while i < b.len() {
                    match b[i] {
                        '[' => depth += 1,
                        ']' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                out.push(Tok::Index);
            }
            c if c.is_whitespace() => {}
            _ => out.push(Tok::Other),
        }
        i += 1;
    }
    out
}

/// `text` split at `sep` where no bracket or parenthesis is open.
fn split_top(text: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            c if c == sep && depth == 0 => {
                out.push(text.get(start..i).unwrap_or_default());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(text.get(start..).unwrap_or_default());
    out
}

/// The position of the first assignment `=` in `text` where no bracket
/// or parenthesis is open: not part of `==`, `!=`, `<=`, `>=` or a
/// compound assignment.
fn assignment_at(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    let mut depth = 0i32;
    for i in 0..b.len() {
        match b[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'=' if depth == 0 => {
                let prev = if i > 0 { b[i - 1] } else { b' ' };
                let next = b.get(i + 1).copied().unwrap_or(b' ');
                if next != b'=' && !b"=!<>+-*/%&|^".contains(&prev) {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether `text` reads as a declaration: a type and a name, nothing
/// but identifiers, `*` and indexes.
fn is_declaration(text: &str) -> bool {
    let toks = decl_tokens(text);
    let idents = toks.iter().filter(|t| matches!(t, Tok::Ident(_))).count();
    idents >= 2
        && !toks.contains(&Tok::Other)
        && !matches!(toks.first(), Some(Tok::Ident(w)) if NOT_A_TYPE.contains(&w.as_str()))
}

/// Record the names one declaration-shaped piece of text declares.
fn declare(text: &str, d: &mut Decls) {
    let head = match assignment_at(text) {
        Some(i) => text.get(..i).unwrap_or_default(),
        None => text,
    };
    if head.contains('(') {
        // A function pointer, `type (*name)(...)`.
        let compact: String = head.chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(at) = compact.find("(*") {
            let name: String = compact
                .get(at + 2..)
                .unwrap_or_default()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                d.pointers.insert(name);
            }
        }
        return;
    }
    let parts = split_top(head, ',');
    let Some(first) = parts.first() else {
        return;
    };
    if !is_declaration(first) {
        return;
    }
    let one = |toks: &[Tok], d: &mut Decls| {
        let Some(at) = toks.iter().rposition(|t| matches!(t, Tok::Ident(_))) else {
            return;
        };
        let Tok::Ident(name) = &toks[at] else {
            return;
        };
        let star = toks[..at].contains(&Tok::Star);
        let array = toks[at + 1..].contains(&Tok::Index);
        if array {
            d.arrays.insert(name.clone());
        }
        if star || array {
            d.pointers.insert(name.clone());
        } else {
            d.others.insert(name.clone());
        }
    };
    one(&decl_tokens(first), d);
    for p in parts.iter().skip(1) {
        let toks = decl_tokens(p);
        if toks.iter().filter(|t| matches!(t, Tok::Ident(_))).count() == 1
            && !toks.contains(&Tok::Other)
        {
            one(&toks, d);
        }
    }
}

/// The pieces of masked text between `;`, `{` and `}`, each with the
/// 1-based line of every character, `first_line` being the line `text`
/// starts on. A `;` inside parentheses (a `for` header) does not end a
/// piece.
fn pieces(text: &str, first_line: usize) -> Vec<(String, Vec<usize>)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lines = Vec::new();
    let mut line = first_line;
    let mut depth = 0i32;
    for c in text.chars() {
        let ends = match c {
            '(' => {
                depth += 1;
                false
            }
            ')' => {
                depth -= 1;
                false
            }
            ';' => depth <= 0,
            '{' | '}' => {
                depth = 0;
                true
            }
            _ => false,
        };
        if ends {
            out.push((std::mem::take(&mut cur), std::mem::take(&mut lines)));
        } else {
            cur.push(c);
            lines.push(line);
        }
        if c == '\n' {
            line += 1;
        }
    }
    out.push((cur, lines));
    out
}

/// Every declaration in masked text, function parameters included.
fn declarations(masked: &str) -> Decls {
    let mut d = Decls::default();
    for (piece, _) in pieces(&blank_preprocessor(masked), 1) {
        if piece.contains('(') && !piece.contains("(*") {
            // A function header or prototype: its parameters.
            if let Some(open) = piece.find('(')
                && let Some(close) = piece.rfind(')')
                && close > open
            {
                for p in split_top(piece.get(open + 1..close).unwrap_or_default(), ',') {
                    declare(p, &mut d);
                }
            }
            continue;
        }
        declare(&piece, &mut d);
    }
    d
}

/// Masked text with every preprocessor line blanked.
fn blank_preprocessor(masked: &str) -> String {
    masked
        .lines()
        .map(|l| {
            if l.trim_start().starts_with('#') {
                " ".repeat(l.len())
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// An lvalue or rvalue path: `root`, `root->a.b[i]`, `*root`.
#[derive(Debug)]
struct PathExpr {
    root: String,
    deref: bool,
    members: usize,
    indexed: bool,
    leaf: String,
}

/// `s` as a path, when the whole of it is one.
fn path_of(s: &str) -> Option<PathExpr> {
    let s: String = {
        let mut out = String::new();
        let mut depth = 0;
        for c in s.chars() {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            if depth > 0 || !c.is_whitespace() {
                out.push(c);
            }
        }
        out
    };
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut deref = false;
    while i < b.len() && b[i] == '*' {
        deref = true;
        i += 1;
    }
    let ident = |i: &mut usize| -> Option<String> {
        let start = *i;
        if *i < b.len() && (b[*i].is_ascii_alphabetic() || b[*i] == '_') {
            while *i < b.len() && (b[*i].is_ascii_alphanumeric() || b[*i] == '_') {
                *i += 1;
            }
            Some(b[start..*i].iter().collect())
        } else {
            None
        }
    };
    let root = ident(&mut i)?;
    let mut leaf = root.clone();
    let mut members = 0;
    let mut indexed = false;
    while i < b.len() {
        if b[i] == '.' || (b[i] == '-' && b.get(i + 1) == Some(&'>')) {
            i += if b[i] == '.' { 1 } else { 2 };
            leaf = ident(&mut i)?;
            members += 1;
        } else if b[i] == '[' {
            let mut depth = 0;
            while i < b.len() {
                match b[i] {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            if i >= b.len() {
                return None;
            }
            i += 1;
            indexed = true;
        } else {
            return None;
        }
    }
    Some(PathExpr {
        root,
        deref,
        members,
        indexed,
        leaf,
    })
}

/// The path that ends the left-hand side `lhs` of an assignment, past
/// any `if (...)` or `else` ahead of it.
fn lvalue(lhs: &str) -> Option<(PathExpr, String)> {
    let b: Vec<char> = lhs.chars().collect();
    let mut start = b.len();
    let mut depth = 0;
    while start > 0 {
        let c = b[start - 1];
        match c {
            ']' => depth += 1,
            '[' => depth -= 1,
            _ if depth > 0 => {}
            c if c.is_ascii_alphanumeric() || "_.>-* \t\n".contains(c) => {}
            _ => break,
        }
        start -= 1;
    }
    let tail: String = b[start..].iter().collect();
    // Join `a -> b` and `a . b`, then take the last word.
    let mut joined = tail.clone();
    for op in ["->", "."] {
        while joined.contains(&format!(" {op}")) || joined.contains(&format!("{op} ")) {
            joined = joined
                .replace(&format!(" {op}"), op)
                .replace(&format!("{op} "), op);
        }
    }
    let word = joined.split_whitespace().last()?.to_string();
    path_of(&word).map(|p| (p, word))
}

/// `s` with leading casts, `(type *)`, removed.
fn strip_casts(s: &str) -> &str {
    let mut s = s.trim();
    while s.starts_with('(') {
        let mut depth = 0;
        let mut close = None;
        for (i, c) in s.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            break;
        };
        let inner = s.get(1..close).unwrap_or_default();
        let rest = s.get(close + 1..).unwrap_or_default().trim();
        let toks = decl_tokens(inner);
        let idents = toks.iter().filter(|t| matches!(t, Tok::Ident(_))).count();
        let cast = !rest.is_empty()
            && !toks.contains(&Tok::Other)
            && !toks.contains(&Tok::Index)
            && idents >= 1
            && (toks.contains(&Tok::Star) || idents >= 2);
        if !cast {
            break;
        }
        s = rest;
    }
    s
}

/// A constant by convention: `NULL`, `TRUE`, a macro in capitals.
fn is_constant(name: &str) -> bool {
    name.chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// An allocator whose result lives as long as a pool or arena passed
/// in. The store rule reads a store from one as a pointer whatever the
/// declarations say; it does not depend on this list.
fn pool_alloc(callee: &str) -> bool {
    let n = callee.to_ascii_lowercase();
    [
        "palloc", "pcalloc", "pstrdup", "pstrndup", "pmemdup", "psprintf", "pstrcat",
    ]
    .iter()
    .any(|w| n.contains(w))
        || ((n.contains("arena") || n.contains("pool")) && n.contains("alloc"))
}

/// What one right-hand side stores: whether the value is a pointer by
/// its own shape, the objects it comes from, and the callee, if any.
fn rhs_sources(rhs: &str, known: &Decls) -> Option<(bool, Vec<String>, Option<String>)> {
    let rhs = strip_casts(rhs);
    if let Some(rest) = rhs.strip_prefix('&') {
        let p = path_of(strip_casts(rest))?;
        return Some((true, vec![p.root], None));
    }
    if let Some(p) = path_of(rhs) {
        let pointer = known.pointers.contains(&p.leaf);
        return Some((pointer, vec![p.root], None));
    }
    // A call, `callee(args)`, with nothing after it.
    let open = rhs.find('(')?;
    if !rhs.ends_with(')') {
        return None;
    }
    let callee_path = path_of(rhs.get(..open).unwrap_or_default())?;
    let inner = rhs.get(open + 1..rhs.len() - 1).unwrap_or_default();
    // The argument list must close at the end.
    let mut depth = 0i32;
    for c in inner.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    let mut sources = Vec::new();
    for arg in split_top(inner, ',') {
        let arg = strip_casts(arg);
        let (p, addr) = match arg.strip_prefix('&') {
            Some(rest) => (path_of(strip_casts(rest)), true),
            None => (path_of(arg), false),
        };
        let Some(p) = p else {
            continue;
        };
        // An argument a declaration says is not a pointer carries
        // nothing into the result.
        if !addr && known.others.contains(&p.leaf) && !known.pointers.contains(&p.leaf) {
            continue;
        }
        sources.push(p.root);
    }
    Some((
        pool_alloc(&callee_path.leaf),
        sources,
        Some(callee_path.leaf),
    ))
}

/// The stores of one function: a pointer, or a container that may hold
/// pointers, stored into a field of an object (or through a pointer, or
/// into an element) from storage rooted in another object.
fn stores_in(path: &str, f: &Function, code: &str, header: &str, known: &Decls) -> Vec<Site> {
    let mut local = Decls::default();
    let mut params = Decls::default();
    if let (Some(open), Some(close)) = (header.find('('), header.rfind(')'))
        && close > open
    {
        for p in split_top(header.get(open + 1..close).unwrap_or_default(), ',') {
            declare(p, &mut params);
        }
    }
    let body = pieces(code, f.body);
    for (piece, _) in &body {
        if !piece.contains('(') || piece.contains("(*") {
            declare(piece, &mut local);
        }
    }
    let mut all = known.clone();
    all.extend(&params);
    all.extend(&local);
    let mut out = Vec::new();
    for (piece, lines) in &body {
        let Some(eq) = assignment_at(piece) else {
            continue;
        };
        let lhs = piece.get(..eq).unwrap_or_default();
        let rhs = piece.get(eq + 1..).unwrap_or_default().trim();
        if is_declaration(lhs) {
            continue;
        }
        let Some((holder, holder_text)) = lvalue(lhs) else {
            continue;
        };
        // A holder is a field, an element or a pointee: not a variable
        // of this function's own frame.
        let on_stack = local.others.contains(&holder.root) || local.arrays.contains(&holder.root);
        if !(holder.members > 0 || holder.deref || holder.indexed) || on_stack {
            continue;
        }
        let leaf_pointer = holder.members > 0 && all.pointers.contains(&holder.leaf);
        let leaf_scalar = holder.members > 0 && !leaf_pointer && all.others.contains(&holder.leaf);
        if leaf_scalar {
            continue;
        }
        let Some((pointer, sources, callee)) = rhs_sources(rhs, &all) else {
            continue;
        };
        let stack_source = sources.iter().any(|s| local.arrays.contains(s));
        if !(leaf_pointer || pointer || stack_source || rhs.trim_start().starts_with('&')) {
            continue;
        }
        let mut sources: Vec<String> = sources
            .into_iter()
            .filter(|s| *s != holder.root && !is_constant(s))
            .collect();
        sources.dedup();
        if sources.is_empty() {
            continue;
        }
        let line = lines.get(eq).copied().unwrap_or(f.body);
        let shown: String = rhs.split_whitespace().collect::<Vec<_>>().join(" ");
        out.push(Site {
            file: path.to_string(),
            line,
            kind: SiteKind::StoredReference,
            callee: callee.unwrap_or_else(|| shown.chars().take(48).collect()),
            function: Some(f.name.clone()),
            holder: Some(holder_text),
            sources,
        });
    }
    out
}

/// The lifetime sites of one C source, `path` being its name in the
/// target, with no header's declarations.
#[cfg(test)]
fn sites_in(path: &str, text: &str) -> Vec<Site> {
    sites_with(path, text, &Decls::default())
}

/// The lifetime sites of one C source, `headers` being what the headers
/// it includes declare.
pub fn sites_with(path: &str, text: &str, headers: &Decls) -> Vec<Site> {
    let masked = mask(text);
    let funcs = functions(&masked);
    let mut out = Vec::new();
    let mut known = declarations(&masked);
    known.extend(headers);
    let code = blank_preprocessor(&masked);
    let code_lines: Vec<&str> = code.lines().collect();
    for f in &funcs {
        let header = code_lines
            .get(f.start.saturating_sub(1)..f.body)
            .unwrap_or_default()
            .join("\n");
        let header = header
            .get(..header.rfind('{').unwrap_or(header.len()))
            .unwrap_or_default();
        let body = code_lines
            .get(f.body.saturating_sub(1)..f.end.min(code_lines.len()))
            .unwrap_or_default()
            .join("\n");
        // The body from just past its opening brace.
        let first = body.find('{').map(|i| i + 1).unwrap_or(0);
        let skipped_lines = body.get(..first).unwrap_or_default().matches('\n').count();
        out.extend(stores_in(
            path,
            &Function {
                body: f.body + skipped_lines,
                ..f.clone()
            },
            body.get(first..).unwrap_or_default(),
            header,
            &known,
        ));
    }
    for (idx, line) in masked.lines().enumerate() {
        let n = idx + 1;
        if line.trim_start().starts_with('#') {
            continue;
        }
        let Some(f) = funcs.iter().find(|f| f.start <= n && n <= f.end) else {
            continue;
        };
        for (callee, member, _) in calls(line) {
            // The definition's own header names the function: not a call.
            if n <= f.body && callee == f.name {
                continue;
            }
            if let Some(kind) = classify(&callee, member) {
                out.push(Site {
                    file: path.to_string(),
                    line: n,
                    kind,
                    callee,
                    function: Some(f.name.clone()),
                    holder: None,
                    sources: Vec::new(),
                });
            }
        }
    }
    out.sort_by_key(|s| (s.line, s.kind));
    out.dedup_by(|a, b| a.line == b.line && a.kind == b.kind);
    out
}

/// The most entries of a target walked to find the headers a scoped
/// file includes.
const HEADER_INDEX_ENTRIES: usize = 200_000;

/// The most bytes of one header read for its declarations.
const HEADER_BYTES: u64 = 4 << 20;

/// Every `.h` file in `target` by file name, dot directories skipped.
fn header_index(target: &Path) -> HashMap<String, Vec<std::path::PathBuf>> {
    let mut out: HashMap<String, Vec<std::path::PathBuf>> = HashMap::new();
    let mut stack = vec![target.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            seen += 1;
            if seen > HEADER_INDEX_ENTRIES {
                return out;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(kind) = e.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if !name.starts_with('.') {
                    stack.push(e.path());
                }
            } else if kind.is_file() && name.ends_with(".h") {
                out.entry(name).or_default().push(e.path());
            }
        }
    }
    out
}

/// What the headers `text` includes with `#include "..."` declare. A
/// header is looked for next to `path`, at the target's root, under its
/// `include/`, and failing those by file name anywhere in the target.
fn header_decls(
    target: &Path,
    path: &str,
    text: &str,
    index: &mut Option<HashMap<String, Vec<std::path::PathBuf>>>,
) -> Decls {
    let mut d = Decls::default();
    let dir = Path::new(path).parent().unwrap_or(Path::new(""));
    for line in text.lines() {
        let l = line.trim_start();
        let Some(rest) = l.strip_prefix('#') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix("include") else {
            continue;
        };
        let Some(name) = rest
            .trim()
            .strip_prefix('"')
            .and_then(|r| r.split('"').next())
        else {
            continue;
        };
        if name.is_empty() || name.contains("..") || name.starts_with('/') {
            continue;
        }
        let mut found: Vec<std::path::PathBuf> = [
            target.join(dir).join(name),
            target.join(name),
            target.join("include").join(name),
        ]
        .into_iter()
        .filter(|p| p.is_file())
        .take(1)
        .collect();
        if found.is_empty() {
            let base = Path::new(name)
                .file_name()
                .map(|b| b.to_string_lossy().to_string())
                .unwrap_or_default();
            found = index
                .get_or_insert_with(|| header_index(target))
                .get(&base)
                .map(|v| v.iter().take(4).cloned().collect())
                .unwrap_or_default();
        }
        for h in found {
            let small = std::fs::metadata(&h).is_ok_and(|m| m.len() <= HEADER_BYTES);
            if let Ok(t) = std::fs::read_to_string(&h)
                && small
            {
                d.extend(&declarations(&mask(&t)));
            }
        }
    }
    d
}

/// Whether `path` is C source the review reads.
pub fn is_c(path: &str) -> bool {
    path.ends_with(".c") || path.ends_with(".h")
}

/// The sites of the scoped C files in `target`, grouped by function and
/// taken up to [`MAX_GROUPS`], groups with a call through a function
/// pointer first, then inserts, then stores, then releases.
/// The second value is every site found, kept or not.
pub fn review(target: &Path, files: &[ScopedFile]) -> (Vec<Group>, Vec<Site>) {
    let mut groups: Vec<Group> = Vec::new();
    let mut all = Vec::new();
    let mut index = None;
    for f in files.iter().filter(|f| is_c(&f.path)) {
        let Ok(text) = std::fs::read_to_string(target.join(&f.path)) else {
            continue;
        };
        let source: Vec<&str> = text.lines().collect();
        let funcs = functions(&mask(&text));
        let headers = header_decls(target, &f.path, &text, &mut index);
        let sites = sites_with(&f.path, &text, &headers);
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
        SiteKind::StoredReference => {
            "A pointer stored into a field of an object, into an element, or through a pointer, \
             and a shallow copy of a container that holds pointers (one that copies the container's \
             header or array of pointers but not what they point to), keeps pointing into storage \
             the holder does not own. The holder must not outlive that storage: a stack frame that \
             returns, a request or a call that ends, a pool or arena that is cleared or destroyed. \
             Where the holder can outlive it, the data is copied, deeply, into storage that lives \
             as long as the holder, or the holder is cleared before the storage goes. Memory from a \
             pool or arena is released all at once when the pool is cleared or destroyed; in the \
             Apache Portable Runtime the rule is stated for every apr_palloc, apr_pcalloc, \
             apr_pstrdup, apr_pmemdup and apr_psprintf, and for the arrays and tables made from a \
             pool: the result lives exactly as long as the pool passed in, and a copy that shares \
             elements lives no longer than the pool that holds them. CWE-416, CWE-825, CWE-672; \
             CERT C DCL30-C (declare objects with appropriate storage durations), MEM30-C."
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
            let what = match &s.holder {
                Some(h) => format!("`{}` from `{}`, `{}`", h, s.sources.join("`, `"), s.callee),
                None => format!("`{}`", s.callee),
            };
            out.push_str(&format!("- line {}: {} ({what})\n", s.line, s.kind.words()));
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
                    SiteKind::StoredReference,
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

    const HEADER: &str = "\
struct conn { apr_array_header_t *certs; int port; const char *name; void *r; };
struct dir { apr_array_header_t *certs; int port; };
";

    const STORES: &str = r#"#include "conn.h"
static void make(struct dir *dc, struct conn *l, void *r, int port, const char *h)
{
  l->certs = copy_header_only(l->pool,
                              dc->certs);
  l->port = dc->port;
  l->r = r;
  l->name = (const char *)l->pool;
  char buf[8];
  l->name = buf;
  struct conn tmp;
  tmp.certs = dc->certs;
  if (port) l->name = h;
  l->port = port;
  l->certs = NULL;
}
"#;

    fn stores(sites: &[Site]) -> Vec<(usize, String, Vec<String>)> {
        sites
            .iter()
            .filter(|s| s.kind == SiteKind::StoredReference)
            .map(|s| (s.line, s.holder.clone().unwrap(), s.sources.clone()))
            .collect()
    }

    /// A store is a site by its effect: a pointer, or a container of
    /// them, stored into a field from storage rooted in another object,
    /// the request or the stack, whatever the function called.
    #[test]
    fn a_store_from_storage_the_holder_does_not_own_is_a_site_by_its_effect() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("include")).unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("include/conn.h"), HEADER).unwrap();
        std::fs::write(tmp.path().join("src/make.c"), STORES).unwrap();
        let (_, all) = review(
            tmp.path(),
            &[ScopedFile {
                path: "src/make.c".into(),
                lines: STORES.lines().count(),
            }],
        );
        let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            stores(&all),
            vec![
                (4, "l->certs".to_string(), owned(&["l", "dc"]).split_off(1)),
                (7, "l->r".to_string(), owned(&["r"])),
                (10, "l->name".to_string(), owned(&["buf"])),
                (13, "l->name".to_string(), owned(&["h"])),
            ],
            "{all:#?}"
        );
        let copy = all.iter().find(|s| s.line == 4).unwrap();
        assert_eq!(copy.callee, "copy_header_only");
        assert_eq!(copy.function.as_deref(), Some("make"));
    }

    /// Without the header the field types are unknown: a copy into a
    /// field is still a store when the value's own shape says pointer,
    /// and a pool allocator's name adds the rest.
    #[test]
    fn without_declarations_a_store_needs_a_pointer_by_shape_or_an_allocator() {
        let src = "\
static void f(struct a *x, struct b *y, struct r *r)
{
  x->p = &y->q;
  x->s = apr_pstrdup(r->pool, y->name);
  x->n = y->count;
}
";
        let got = stores(&sites_in("f.c", src));
        assert_eq!(
            got,
            vec![
                (3, "x->p".to_string(), vec!["y".to_string()]),
                (
                    4,
                    "x->s".to_string(),
                    vec!["r".to_string(), "y".to_string()]
                ),
            ],
            "{got:?}"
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
            SiteKind::StoredReference,
            SiteKind::Release,
        ] {
            let e = expectation(k);
            assert!(!e.contains("CVE"), "{e}");
            assert!(!e.contains("line "), "{e}");
            assert!(!e.contains(".c:"), "{e}");
        }
    }
}
