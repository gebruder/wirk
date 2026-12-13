//! Line coverage of a run's scoped files.
//!
//! A run is scoped to files when its config's `scope.include` names
//! files of the target: an entry with no glob character that names a
//! regular file. For each walk the runner records which lines of those
//! files the walk's `read_file` calls showed, read off the run's chain:
//! a result's page header names the lines it carried, and a result with
//! no header and success carried the whole file. When a walk's turn ends
//! with scoped lines unread, the runner sends it the unread ranges and
//! lets it read on within its tool rounds (`drive_walk_turns`,
//! [`super::lyrik_walks`]). What each walk read is recorded per scoped
//! file in `findings.json` under `scope_coverage`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// A file the run is scoped to, and its line count as `read_file`
/// counts lines.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ScopedFile {
    pub path: String,
    pub lines: usize,
}

/// The files `include` names in `target`. An entry with a glob
/// character (`*`, `?`, `[`, `{`) names a set, not a file, and is left
/// out, as is one that is absolute, leaves the target, sits under
/// `.git/` or `.lyrik/`, is not a regular file, is not text `read_file`
/// can read, or is empty. Order is kept and repeats dropped.
pub fn scoped_files(target: &Path, include: &[String]) -> Vec<ScopedFile> {
    let mut out: Vec<ScopedFile> = Vec::new();
    for entry in include {
        let path = entry.trim().trim_start_matches("./");
        if path.is_empty()
            || path.contains(['*', '?', '[', '{'])
            || path.starts_with('/')
            || path.split('/').any(|c| c == "..")
            || path.starts_with(".git/")
            || path.starts_with(".lyrik/")
            || out.iter().any(|f| f.path == path)
        {
            continue;
        }
        let full = target.join(path);
        if !std::fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&full) else {
            continue;
        };
        let lines = content.lines().count();
        if lines > 0 {
            out.push(ScopedFile {
                path: path.to_string(),
                lines,
            });
        }
    }
    out
}

/// `path` as a walk passed it, as the scoped file it names: a leading
/// `./` dropped, and an absolute path under `target` made relative.
pub fn normalize(path: &str, target: &Path) -> String {
    let p = Path::new(path);
    let rel = p
        .strip_prefix(target)
        .map(|r| r.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string());
    rel.trim_start_matches("./").to_string()
}

/// The lines of a file of `total` lines one `read_file` result showed,
/// `called` being the path as the call passed it. A page's header
/// (`[read_file <path>: lines A-B of N, ...`) names them; a line longer
/// than a page (`... line A of N is ...`) shows line A; a successful
/// result with no header is the whole file. A failed call, or a header
/// that names no line, showed none.
pub fn lines_shown(
    called: &str,
    output: &str,
    success: bool,
    total: usize,
) -> Option<(usize, usize)> {
    if !success || total == 0 {
        return None;
    }
    let Some(rest) = output.strip_prefix(&format!("[read_file {called}: ")) else {
        // No header: the file came back whole. Anything else starting
        // with the bracket names a different path and is not counted.
        return (!output.starts_with("[read_file ")).then_some((1, total));
    };
    let first = rest.lines().next().unwrap_or("");
    let number = |s: &str| s.parse::<usize>().ok();
    if let Some(range) = first.strip_prefix("lines ") {
        let (a, rest) = range.split_once('-')?;
        let (b, _) = rest.split_once(' ')?;
        let (a, b) = (number(a)?, number(b)?);
        return (a >= 1 && a <= b && b <= total).then_some((a, b));
    }
    if let Some(line) = first.strip_prefix("line ") {
        let (a, _) = line.split_once(' ')?;
        let a = number(a)?;
        return (a >= 1 && a <= total).then_some((a, a));
    }
    None
}

/// The lines of each scoped file one walk has read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Coverage {
    read: BTreeMap<String, BTreeSet<usize>>,
}

/// One scoped file's unread lines, as inclusive ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub path: String,
    pub ranges: Vec<(usize, usize)>,
}

impl Gap {
    pub fn lines(&self) -> usize {
        self.ranges.iter().map(|(a, b)| b - a + 1).sum()
    }
}

impl Coverage {
    /// Record that lines `lo..=hi` of `path` were shown.
    pub fn record(&mut self, path: &str, lo: usize, hi: usize) {
        self.read
            .entry(path.to_string())
            .or_default()
            .extend(lo..=hi);
    }

    /// The lines of `path` read, as inclusive ranges in order.
    pub fn intervals(&self, path: &str) -> Vec<(usize, usize)> {
        let mut out: Vec<(usize, usize)> = Vec::new();
        for &n in self.read.get(path).into_iter().flatten() {
            match out.last_mut() {
                Some(last) if last.1 + 1 == n => last.1 = n,
                _ => out.push((n, n)),
            }
        }
        out
    }

    pub fn lines_read(&self, path: &str) -> usize {
        self.read.get(path).map_or(0, BTreeSet::len)
    }

    /// Each scoped file with lines not yet read, and those lines.
    pub fn gaps(&self, files: &[ScopedFile]) -> Vec<Gap> {
        files
            .iter()
            .filter_map(|f| {
                let mut ranges = Vec::new();
                let mut start = None;
                let read = self.read.get(&f.path);
                for n in 1..=f.lines {
                    let seen = read.is_some_and(|r| r.contains(&n));
                    match (seen, start) {
                        (false, None) => start = Some(n),
                        (true, Some(s)) => {
                            ranges.push((s, n - 1));
                            start = None;
                        }
                        _ => {}
                    }
                }
                if let Some(s) = start {
                    ranges.push((s, f.lines));
                }
                (!ranges.is_empty()).then(|| Gap {
                    path: f.path.clone(),
                    ranges,
                })
            })
            .collect()
    }
}

/// The most unread ranges a coverage prompt lists per file; the rest
/// are counted.
const MAX_RANGES_LISTED: usize = 20;

/// What a walk is sent when its turn ended with scoped lines unread.
pub fn coverage_prompt(walk_name: &str, run_id: &str, gaps: &[Gap], rounds_left: usize) -> String {
    let files: Vec<String> = gaps
        .iter()
        .map(|g| {
            let listed: Vec<String> = g
                .ranges
                .iter()
                .take(MAX_RANGES_LISTED)
                .map(|(a, b)| {
                    if a == b {
                        a.to_string()
                    } else {
                        format!("{a}-{b}")
                    }
                })
                .collect();
            let more = g.ranges.len().saturating_sub(MAX_RANGES_LISTED);
            let more = if more > 0 {
                format!(" and {more} more range(s)")
            } else {
                String::new()
            };
            format!(
                "`{}` lines {}{more} ({} lines)",
                g.path,
                listed.join(", "),
                g.lines()
            )
        })
        .collect();
    format!(
        "This run is scoped to files, and your read_file calls for {walk_name} have not \
         covered these lines of them: {}. Read them with read_file, passing offset (the \
         first line) and limit (the number of lines), and carry the walk on over what they \
         hold. A finding there is written to `.lyrik/state/runs/{run_id}/staging/{walk_name}/\
         findings/` like any other, with its step records. You have {rounds_left} tool \
         round(s) left. End with a summary of a few lines.",
        files.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_files_are_the_named_files_of_the_target() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        std::fs::create_dir_all(t.join("src")).unwrap();
        std::fs::write(t.join("src/a.c"), "1\n2\n3\n").unwrap();
        std::fs::write(t.join("src/b.c"), "x").unwrap();
        std::fs::write(t.join("empty.c"), "").unwrap();
        std::fs::create_dir_all(t.join(".lyrik")).unwrap();
        std::fs::write(t.join(".lyrik/x"), "1\n").unwrap();
        // A link is not a regular file, so it is not scoped.
        #[cfg(unix)]
        std::os::unix::fs::symlink(t.join("src/a.c"), t.join("link.c")).unwrap();
        let include: Vec<String> = [
            "src/a.c",
            "./src/b.c",
            "src/*.c",
            "apps/**",
            "missing.c",
            "empty.c",
            ".lyrik/x",
            "../etc/passwd",
            "/etc/hostname",
            "link.c",
            "src",
            "src/a.c",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            scoped_files(t, &include),
            vec![
                ScopedFile {
                    path: "src/a.c".into(),
                    lines: 3
                },
                ScopedFile {
                    path: "src/b.c".into(),
                    lines: 1
                },
            ]
        );
    }

    #[test]
    fn a_page_header_names_the_lines_it_carried() {
        let page = "[read_file big.c: lines 401-1300 of 3275, 32536 of 115911 bytes; next page offset=1301]\nbody";
        assert_eq!(lines_shown("big.c", page, true, 3275), Some((401, 1300)));
        let last =
            "[read_file big.c: lines 2301-3275 of 3275, 35143 of 115911 bytes; end of file]\n";
        assert_eq!(lines_shown("big.c", last, true, 3275), Some((2301, 3275)));
        let long = "[read_file m.js: line 7 of 9 is 90000 bytes, longer than one page; showing its first 44000 bytes; file is 91000 bytes; next page offset=8]\n";
        assert_eq!(lines_shown("m.js", long, true, 9), Some((7, 7)));
    }

    #[test]
    fn a_whole_file_read_carries_every_line_and_a_failed_one_none() {
        assert_eq!(lines_shown("a.c", "int x;\n", true, 1), Some((1, 1)));
        assert_eq!(
            lines_shown("a.c", "Error reading a.c: no such file", false, 3),
            None
        );
        let past = "offset 9 is past the end of a.c: it has 3 lines, 6 bytes";
        assert_eq!(lines_shown("a.c", past, false, 3), None);
        // A header for another path, or out of range, counts nothing.
        let other = "[read_file b.c: lines 1-2 of 2, 4 of 4 bytes; end of file]\n";
        assert_eq!(lines_shown("a.c", other, true, 3), None);
        let wrong = "[read_file a.c: lines 2-9 of 9, 9 of 9 bytes; end of file]\n";
        assert_eq!(lines_shown("a.c", wrong, true, 3), None);
    }

    #[test]
    fn gaps_are_the_unread_ranges_of_each_scoped_file() {
        let files = vec![
            ScopedFile {
                path: "a.c".into(),
                lines: 10,
            },
            ScopedFile {
                path: "b.c".into(),
                lines: 4,
            },
        ];
        let mut c = Coverage::default();
        c.record("a.c", 1, 3);
        c.record("a.c", 6, 7);
        c.record("b.c", 1, 4);
        assert_eq!(c.intervals("a.c"), vec![(1, 3), (6, 7)]);
        assert_eq!(c.lines_read("a.c"), 5);
        let gaps = c.gaps(&files);
        assert_eq!(
            gaps,
            vec![Gap {
                path: "a.c".into(),
                ranges: vec![(4, 5), (8, 10)]
            }]
        );
        assert_eq!(gaps[0].lines(), 5);
        c.record("a.c", 4, 10);
        assert!(c.gaps(&files).is_empty());
    }

    #[test]
    fn the_coverage_prompt_lists_the_gaps_and_the_rounds_left() {
        let gaps = vec![Gap {
            path: "f.php".into(),
            ranges: vec![(1370, 3009), (4100, 4482)],
        }];
        let p = coverage_prompt("sink-walk", "r1", &gaps, 12);
        assert!(
            p.contains("`f.php` lines 1370-3009, 4100-4482 (2023 lines)"),
            "{p}"
        );
        assert!(p.contains("12 tool round(s) left"), "{p}");
        assert!(
            p.contains(".lyrik/state/runs/r1/staging/sink-walk/findings/"),
            "{p}"
        );
        let many = vec![Gap {
            path: "g.c".into(),
            ranges: (0..25).map(|i| (i * 10 + 1, i * 10 + 2)).collect(),
        }];
        assert!(coverage_prompt("w", "r", &many, 1).contains("and 5 more range(s)"));
    }

    #[test]
    fn a_path_is_normalized_to_the_scoped_form() {
        let t = Path::new("/work/target");
        assert_eq!(normalize("./src/a.c", t), "src/a.c");
        assert_eq!(normalize("/work/target/src/a.c", t), "src/a.c");
        assert_eq!(normalize("src/a.c", t), "src/a.c");
    }
}
