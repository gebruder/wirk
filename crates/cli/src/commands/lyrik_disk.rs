//! Disk for a Lyrik run: records written whole or not at all, and the
//! free space a build needs before it starts.

use std::io::Write;
use std::path::Path;

/// The free space, in GB, a full build or a test build needs before it
/// starts, unless the operator sets another (`build_space_floor_gb`).
pub const BUILD_SPACE_FLOOR_GB_DEFAULT: u64 = 20;

/// Write a record whole or not at all: into a temporary file beside it,
/// then renamed over it. A write the disk cannot take fails and leaves
/// the record as it was, never a truncated file that parses.
pub fn write_record(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    let path = path.as_ref();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    let written = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents.as_ref())?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Bytes free to an unprivileged writer on the filesystem holding `path`.
/// `None` where it cannot be read, or off Unix.
#[cfg(unix)]
pub fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` is a plain C struct of integers, for which all-zero
    // bytes are a valid value; the call below fills it.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `s` a valid out
    // parameter for the call's duration.
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    Some(s.f_bavail as u64 * s.f_frsize as u64)
}

/// Bytes free on the filesystem holding `path`: not read off Unix.
#[cfg(not(unix))]
pub fn free_bytes(_path: &Path) -> Option<u64> {
    None
}

/// Why a build at `path` does not start: the free space there is below
/// `floor_gb`. `None` when there is enough, or when it cannot be read.
pub fn below_floor(path: &Path, floor_gb: u64) -> Option<String> {
    let free = free_bytes(path)?;
    let floor = floor_gb.saturating_mul(1 << 30);
    (free < floor).then(|| {
        format!(
            "not run: {:.1} GB free on the disk, below the floor of {floor_gb} GB \
             (`build_space_floor_gb`)",
            free as f64 / (1u64 << 30) as f64
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn a_record_is_written_whole_and_replaces_the_old_one() {
        let t = tempdir().unwrap();
        let p = t.path().join("findings.json");
        std::fs::write(&p, "{\"old\":1}").unwrap();
        write_record(&p, "{\"new\":2}").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"new\":2}");
        assert_eq!(
            std::fs::read_dir(t.path()).unwrap().count(),
            1,
            "no temporary file left"
        );
        // A write that fails leaves the record as it was.
        let missing = t.path().join("gone/findings.json");
        assert!(write_record(&missing, "x").is_err());
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_build_below_the_floor_does_not_start_and_says_why() {
        let t = tempdir().unwrap();
        assert!(free_bytes(t.path()).is_some_and(|b| b > 0));
        assert!(below_floor(t.path(), 0).is_none());
        let why = below_floor(t.path(), u64::MAX / (1 << 31)).unwrap();
        assert!(
            why.starts_with("not run: ") && why.contains("below the floor"),
            "{why}"
        );
    }
}
