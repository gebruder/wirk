//! Paging for `read_file`.
//!
//! A file is read in pages of whole lines. `offset` is the 1-based line a
//! page starts at and `limit` the most lines it holds; both may arrive as
//! integers or as strings of digits, the form models send them in. Every
//! result is at most [`READ_PAGE_BYTES`] bytes, header included. A page
//! that does not reach the end of the file opens with a header naming the
//! lines shown, the file's line count and size, and the offset of the
//! next page. A file that fits in one page, read without `offset` or
//! `limit`, comes back as it is on disk, with no header.

use serde_json::Value;

/// The most bytes one `read_file` result carries, header included.
///
/// A model run as a child process may keep a large tool result out of
/// its context, leaving a preview and a copy outside the workspace that
/// the run cannot read back. The smallest result seen kept out was
/// 51,341 bytes and the largest passed whole 45,212; a page stays under
/// both.
pub const READ_PAGE_BYTES: usize = 45_000;

/// Room kept for the header, out of [`READ_PAGE_BYTES`].
const HEADER_RESERVE: usize = 512;

/// The `offset` and `limit` of a `read_file` call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageRequest {
    /// 1-based line to start at. `0` reads as `1`.
    pub offset: Option<u64>,
    /// Most lines to return; at least 1.
    pub limit: Option<u64>,
}

impl PageRequest {
    /// Parse `offset` and `limit` from a `read_file` call's arguments.
    pub fn from_args(args: &Value) -> Result<Self, String> {
        let offset = line_arg(args, "offset")?;
        let limit = line_arg(args, "limit")?;
        if limit == Some(0) {
            return Err("'limit' must be at least 1".into());
        }
        Ok(Self { offset, limit })
    }

    fn is_whole_file(&self) -> bool {
        self.offset.is_none() && self.limit.is_none()
    }
}

/// A non-negative whole number, as a JSON integer or a string of digits.
fn line_arg(args: &Value, name: &str) -> Result<Option<u64>, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("'{name}' must be a whole number of lines, 0 or more; got {n}")),
        Some(Value::String(s)) => {
            let t = s.trim();
            if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
                t.parse::<u64>()
                    .map(Some)
                    .map_err(|_| format!("'{name}' is too large: {t}"))
            } else {
                Err(format!(
                    "'{name}' must be a whole number of lines, 0 or more; got {s:?}"
                ))
            }
        }
        Some(other) => Err(format!(
            "'{name}' must be a whole number of lines, 0 or more; got {other}"
        )),
    }
}

/// The page of `content` that `req` asks for, ready to return to the
/// model. `Err` carries the message for an offset past the end.
pub fn page(path: &str, content: &str, req: PageRequest) -> Result<String, String> {
    if req.is_whole_file() && content.len() <= READ_PAGE_BYTES {
        return Ok(content.to_string());
    }

    // Byte offset at which each line starts. A trailing newline ends the
    // last line rather than opening an empty one.
    let mut starts = vec![0usize];
    starts.extend(
        content
            .match_indices('\n')
            .map(|(i, _)| i + 1)
            .filter(|&i| i < content.len()),
    );
    let total_lines = if content.is_empty() { 0 } else { starts.len() };
    let total_bytes = content.len();

    let first = req.offset.unwrap_or(1).max(1);
    if total_lines == 0 {
        if first == 1 {
            return Ok(format!("[read_file {path}: empty file, 0 bytes]\n"));
        }
        return Err(past_end(path, first, total_lines, total_bytes));
    }
    if first > total_lines as u64 {
        return Err(past_end(path, first, total_lines, total_bytes));
    }
    let first_idx = (first - 1) as usize;
    let max_lines = req
        .limit
        .map_or(usize::MAX, |l| l.min(usize::MAX as u64) as usize);
    // The header names the path, so its length comes out of the page.
    let budget = READ_PAGE_BYTES
        .saturating_sub(HEADER_RESERVE + path.len())
        .max(1);
    let line_end = |idx: usize| starts.get(idx + 1).copied().unwrap_or(total_bytes);

    let page_start = starts[first_idx];
    let mut idx = first_idx;
    while idx < total_lines && idx - first_idx < max_lines && line_end(idx) - page_start <= budget {
        idx += 1;
    }

    if idx == first_idx {
        // One line longer than a page: show its head, cut on a character
        // boundary, and move on to the next line.
        let cut = floor_char_boundary(content, page_start + budget);
        let line_len = line_end(idx) - page_start;
        let next = if first_idx + 1 < total_lines {
            format!("next page offset={}", first + 1)
        } else {
            "end of file".to_string()
        };
        return Ok(format!(
            "[read_file {path}: line {first} of {total_lines} is {line_len} bytes, longer than \
             one page; showing its first {shown} bytes; file is {total_bytes} bytes; {next}]\n{body}",
            shown = cut - page_start,
            body = content.get(page_start..cut).unwrap_or_default(),
        ));
    }

    let last = idx;
    let body = content
        .get(page_start..line_end(idx - 1))
        .unwrap_or_default();
    let next = if last < total_lines {
        format!("next page offset={}", last + 1)
    } else {
        "end of file".to_string()
    };
    Ok(format!(
        "[read_file {path}: lines {first}-{last} of {total_lines}, {shown} of {total_bytes} \
         bytes; {next}]\n{body}",
        shown = body.len(),
    ))
}

fn past_end(path: &str, first: u64, total_lines: usize, total_bytes: usize) -> String {
    format!(
        "offset {first} is past the end of {path}: it has {total_lines} lines, {total_bytes} bytes"
    )
}

/// The largest character boundary at or below `i`.
fn floor_char_boundary(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// `read_file` as it was before paging: the whole file, cut at 64,000
/// bytes with a marker. Kept so `sessions verify` re-executes a read
/// recorded under that tool the way it ran.
pub fn legacy_whole_file(content: &str) -> String {
    const LEGACY_CAP: usize = 64_000;
    if content.len() <= LEGACY_CAP {
        return content.to_string();
    }
    let mut out = content
        .get(..floor_char_boundary(content, LEGACY_CAP))
        .unwrap_or_default()
        .to_string();
    out.push_str("\n... (truncated)");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(offset: Option<u64>, limit: Option<u64>) -> PageRequest {
        PageRequest { offset, limit }
    }

    /// `n` lines, each `width` bytes before its newline.
    fn lines(n: usize, width: usize) -> String {
        (1..=n)
            .map(|i| format!("{:0>w$}\n", i, w = width))
            .collect()
    }

    fn header(out: &str) -> &str {
        out.split_once('\n').unwrap().0
    }

    fn body(out: &str) -> &str {
        out.split_once('\n').unwrap().1
    }

    #[test]
    fn a_small_file_read_whole_is_returned_as_it_is() {
        let c = lines(10, 5);
        assert_eq!(page("f", &c, req(None, None)).unwrap(), c);
        assert_eq!(page("f", "", req(None, None)).unwrap(), "");
    }

    #[test]
    fn every_page_stays_under_the_page_size_and_pages_cover_the_file_once() {
        // 3,000 lines of 99 bytes: about 300,000 bytes.
        let c = lines(3000, 99);
        let mut rebuilt = String::new();
        let mut offset = None;
        loop {
            let out = page("big.c", &c, req(offset, None)).unwrap();
            assert!(out.len() <= READ_PAGE_BYTES, "page of {} bytes", out.len());
            assert!(header(&out).contains("of 3000"), "{}", header(&out));
            assert!(header(&out).contains(&format!("{} bytes", c.len())));
            rebuilt.push_str(body(&out));
            match header(&out).split_once("next page offset=") {
                Some((_, n)) => offset = Some(n.trim_end_matches(']').parse().unwrap()),
                None => {
                    assert!(header(&out).ends_with("end of file]"));
                    break;
                }
            }
        }
        assert_eq!(rebuilt, c, "the pages, joined, are the file");
    }

    #[test]
    fn a_page_boundary_falls_between_lines() {
        let c = lines(3000, 99);
        let out = page("f", &c, req(None, None)).unwrap();
        assert!(body(&out).ends_with('\n'));
        let shown = body(&out).lines().count();
        assert!(header(&out).starts_with(&format!("[read_file f: lines 1-{shown} of 3000,")));
        assert!(header(&out).ends_with(&format!("next page offset={}]", shown + 1)));
    }

    #[test]
    fn offset_and_limit_select_lines_and_the_header_names_the_next() {
        let c = lines(100, 3);
        let out = page("f", &c, req(Some(10), Some(5))).unwrap();
        assert_eq!(body(&out), "010\n011\n012\n013\n014\n");
        assert_eq!(
            header(&out),
            "[read_file f: lines 10-14 of 100, 20 of 400 bytes; next page offset=15]"
        );
    }

    #[test]
    fn the_last_page_says_end_of_file() {
        let c = lines(100, 3);
        let out = page("f", &c, req(Some(98), Some(50))).unwrap();
        assert_eq!(body(&out), "098\n099\n100\n");
        assert!(header(&out).ends_with("end of file]"));
    }

    #[test]
    fn offset_zero_reads_as_the_first_line() {
        let c = lines(5, 1);
        let a = page("f", &c, req(Some(0), Some(2))).unwrap();
        let b = page("f", &c, req(Some(1), Some(2))).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn an_offset_past_the_end_is_an_error_naming_the_size() {
        let c = lines(5, 1);
        let err = page("f", &c, req(Some(6), None)).unwrap_err();
        assert_eq!(
            err,
            "offset 6 is past the end of f: it has 5 lines, 10 bytes"
        );
        assert!(page("f", &c, req(Some(u64::MAX), None)).is_err());
        assert!(page("f", "", req(Some(2), None)).is_err());
        assert!(
            page("f", "", req(Some(1), None))
                .unwrap()
                .contains("empty file")
        );
    }

    #[test]
    fn a_last_line_without_a_newline_is_a_line() {
        let out = page("f", "a\nb", req(Some(2), None)).unwrap();
        assert_eq!(body(&out), "b");
        assert!(header(&out).contains("lines 2-2 of 2"));
    }

    #[test]
    fn a_line_longer_than_a_page_is_cut_on_a_character_boundary() {
        // One line of three-byte characters, then a short one. No cut of
        // the long line may fall inside a character.
        for pad in 0..3 {
            let long: String = "x".repeat(pad) + &"€".repeat(20_000);
            let c = format!("{long}\nshort\n");
            let out = page("m.js", &c, req(None, None)).unwrap();
            assert!(out.len() <= READ_PAGE_BYTES);
            let shown = body(&out);
            assert!(
                long.starts_with(shown),
                "the head of the line, whole characters"
            );
            assert!(header(&out).contains(&format!("line 1 of 2 is {} bytes", long.len() + 1)));
            assert!(header(&out).ends_with("next page offset=2]"));
            let next = page("m.js", &c, req(Some(2), None)).unwrap();
            assert!(next.ends_with("short\n"));
        }
    }

    #[test]
    fn pages_split_cleanly_through_multi_byte_text() {
        // Lines of four-byte characters, so a byte budget lands inside a
        // character unless pages split on lines.
        let c: String = (0..5000).map(|i| format!("{i} 😀😀😀😀😀\n")).collect();
        let mut rebuilt = String::new();
        let mut offset = None;
        loop {
            let out = page("emoji.txt", &c, req(offset, None)).unwrap();
            assert!(out.len() <= READ_PAGE_BYTES);
            rebuilt.push_str(body(&out));
            match header(&out).split_once("next page offset=") {
                Some((_, n)) => offset = Some(n.trim_end_matches(']').parse().unwrap()),
                None => break,
            }
        }
        assert_eq!(rebuilt, c);
    }

    #[test]
    fn arguments_arrive_as_integers_or_digit_strings() {
        let r =
            PageRequest::from_args(&json!({"path": "f", "offset": "70", "limit": "400"})).unwrap();
        assert_eq!(r, req(Some(70), Some(400)));
        let r = PageRequest::from_args(&json!({"path": "f", "offset": 70, "limit": 400})).unwrap();
        assert_eq!(r, req(Some(70), Some(400)));
        let r = PageRequest::from_args(&json!({"path": "f", "offset": null})).unwrap();
        assert_eq!(r, req(None, None));
    }

    #[test]
    fn hostile_arguments_are_refused() {
        for bad in [
            json!({"offset": -1}),
            json!({"offset": 1.5}),
            json!({"offset": "-3"}),
            json!({"offset": "1e9"}),
            json!({"offset": "../../etc/passwd"}),
            json!({"offset": ""}),
            json!({"offset": [1]}),
            json!({"offset": {"line": 1}}),
            json!({"offset": true}),
            json!({"limit": 0}),
            json!({"limit": "0"}),
            json!({"limit": "99999999999999999999999"}),
        ] {
            assert!(PageRequest::from_args(&bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn the_legacy_read_cuts_at_64000_bytes_on_a_character_boundary() {
        let small = "a".repeat(64_000);
        assert_eq!(legacy_whole_file(&small), small);
        let big = "a".repeat(70_000);
        let out = legacy_whole_file(&big);
        assert_eq!(out.len(), 64_016);
        assert!(out.ends_with("\n... (truncated)"));
        // A character straddling byte 64,000 is dropped whole.
        let straddle = "a".repeat(63_999) + "€" + &"b".repeat(10);
        let out = legacy_whole_file(&straddle);
        assert!(out.starts_with(&"a".repeat(63_999)));
        assert_eq!(out.len(), 63_999 + "\n... (truncated)".len());
    }
}
