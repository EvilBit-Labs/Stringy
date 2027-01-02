use super::*;

#[test]
fn warning_format_both_zero_returns_none() {
    assert!(format_processing_warnings(0, 0).is_none());
}

#[test]
fn warning_format_demangle_only() {
    let msg = format_processing_warnings(3, 0).expect("must produce warning");
    assert!(msg.starts_with("Warning:"));
    assert!(msg.contains("3 symbol(s) could not be demangled"));
    assert!(!msg.contains("classification"));
}

#[test]
fn warning_format_classify_only() {
    let msg = format_processing_warnings(0, 7).expect("must produce warning");
    assert!(msg.starts_with("Warning:"));
    assert!(msg.contains("7 string(s) failed semantic classification"));
    assert!(!msg.contains("demangled"));
}

#[test]
fn warning_format_both_nonzero() {
    let msg = format_processing_warnings(2, 5).expect("must produce warning");
    assert!(msg.starts_with("Warning:"));
    assert!(msg.contains("2 symbol(s) could not be demangled"));
    assert!(msg.contains("5 string(s) failed semantic classification"));
}

#[test]
fn load_file_happy_path() {
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new().expect("create temp file");
    tmp.write_all(b"hello world").expect("write bytes");
    tmp.flush().expect("flush");

    let data = load_file(tmp.path()).expect("load_file must succeed");
    let bytes: &[u8] = &data;
    assert!(!bytes.is_empty(), "loaded data must be non-empty");
    assert_eq!(bytes, b"hello world");
}

#[test]
fn load_file_empty_file_returns_empty_buffer() {
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    // File exists but has zero bytes written

    let data = load_file(tmp.path()).expect("load_file must succeed for empty file");
    let bytes: &[u8] = &data;
    assert!(bytes.is_empty(), "empty file must produce empty buffer");
}

#[test]
#[cfg(unix)]
fn load_file_zero_size_device_returns_io_error() {
    // A device reports size zero but is not an empty regular file; it must
    // not be reported as a successfully loaded empty input.
    let result = load_file(std::path::Path::new("/dev/null"));
    assert!(
        matches!(result, Err(StringyError::IoError(_))),
        "a zero-size device must return IoError"
    );
}

#[test]
fn load_file_missing_file_returns_io_error() {
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let path = tmp.path().to_path_buf();
    drop(tmp); // delete the file

    let result = load_file(&path);
    assert!(result.is_err(), "missing file must return an error");
    let err = result.unwrap_err();
    assert!(
        matches!(err, StringyError::IoError(_)),
        "error must be IoError, got: {err:?}"
    );
}

#[test]
#[cfg(unix)]
fn load_file_permission_denied_returns_io_error() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let mut tmp = tempfile::NamedTempFile::new().expect("create temp file");
    tmp.write_all(b"secret content").expect("write bytes");
    tmp.flush().expect("flush");

    let path = tmp.path().to_path_buf();

    // Remove all permissions to trigger a permission-denied error.
    let no_perms = std::fs::Permissions::from_mode(0o000);
    std::fs::set_permissions(&path, no_perms).expect("set permissions");

    let result = load_file(&path);

    // Restore permissions before assertions so cleanup always succeeds.
    let restored = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(&path, restored).expect("restore permissions");

    assert!(result.is_err(), "permission-denied must return an error");
    let err = result.unwrap_err();
    assert!(
        matches!(err, StringyError::IoError(_)),
        "error must be IoError, got: {err:?}"
    );
}

#[test]
fn version_row_is_not_tagged_ipv4_but_plain_row_is() {
    use crate::types::{Encoding, StringSource};

    let dotted = |source| FoundString::new("1.0.0.0".to_string(), Encoding::Utf8, 0, 7, source);
    let mut strings = vec![
        dotted(StringSource::ResourceString).with_tags(vec![Tag::Version, Tag::Resource]),
        dotted(StringSource::SectionData),
    ];
    let container = ContainerInfo::new(BinaryFormat::Pe, vec![], vec![], vec![], None);

    classify_strings(&mut strings, &container);

    assert!(!strings[0].tags.contains(&Tag::IPv4));
    assert!(strings[1].tags.contains(&Tag::IPv4));
}

#[test]
fn version_row_with_a_port_is_still_tagged_ipv4() {
    use crate::types::{Encoding, StringSource};

    let mut strings = vec![
        FoundString::new(
            "185.220.101.45:443".to_string(),
            Encoding::Utf8,
            0,
            18,
            StringSource::ResourceString,
        )
        .with_tags(vec![Tag::Version, Tag::Resource]),
    ];
    let container = ContainerInfo::new(BinaryFormat::Pe, vec![], vec![], vec![], None);

    classify_strings(&mut strings, &container);

    assert!(strings[0].tags.contains(&Tag::IPv4));
}

#[test]
fn test_apply_row_limit_boundaries() {
    use crate::types::{Encoding, StringSource};

    let row = |text: &str| {
        FoundString::new(
            text.to_string(),
            Encoding::Utf8,
            0,
            4,
            StringSource::SectionData,
        )
    };
    let rows = [row("one1"), row("two2"), row("thr3")];
    let cut = |limit| {
        let (shown, hidden) = apply_row_limit(&rows, limit);
        (shown.len(), hidden)
    };

    assert_eq!(cut(None), (3, 0));
    assert_eq!(cut(Some(4)), (3, 0));
    assert_eq!(cut(Some(3)), (3, 0));
    assert_eq!(cut(Some(2)), (2, 1));
    assert_eq!(apply_row_limit(&rows, Some(2)).0[0].text, "one1");
}

#[test]
fn test_output_view_counts_summary_tags_over_hidden_rows() {
    use crate::types::{Encoding, StringSource, Tag};

    let row = |text: &str| {
        FoundString::new(
            text.to_string(),
            Encoding::Utf8,
            0,
            4,
            StringSource::SectionData,
        )
        .with_tags(vec![Tag::Url])
    };
    let rows = [row("one1"), row("two2"), row("thr3")];
    let config = PipelineConfig::new("bin".to_string())
        .with_show_summary(true)
        .with_row_limit(1);

    let (shown, metadata) = output_view(
        &rows,
        &config,
        BinaryFormat::Elf,
        3,
        std::time::Duration::ZERO,
    );

    assert_eq!(shown.len(), 1);
    assert_eq!(metadata.filtered_strings, 1);
    assert_eq!(metadata.hidden_strings, 2);
    assert_eq!(metadata.top_tags, vec![(Tag::Url, 3)]);
}
