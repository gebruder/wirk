//! Disk for a Lyrik run: records written whole or not at all.

use std::io::Write;
use std::path::Path;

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
}
