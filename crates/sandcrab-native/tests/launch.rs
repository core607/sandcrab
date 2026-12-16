use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

const PLUGIN: &str = env!("CARGO_BIN_EXE_sandcrab-native");

#[test]
fn probe_and_launch_have_disjoint_versioned_invocations() {
    let probe = Command::new(PLUGIN).arg("--protocol").output().unwrap();
    assert!(probe.status.success());
    assert_eq!(probe.stdout, b"sandcrab-native launch-v1 shell-v1\n");
    for args in [
        &["launch-v2", "/record"][..],
        &["launch-v1"],
        &["launch-v1", "/record", "extra"],
        &["--protocol", "/record"],
    ] {
        let output = Command::new(PLUGIN).args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Expected launch-v1 RECORD"));
    }
}

#[test]
fn malformed_or_unprotected_records_are_rejected_before_setup() {
    let path = Path::new("/source").join(sandcrab_core::new_uuid().unwrap());
    let rejected = |message: &str| {
        let output = Command::new(PLUGIN)
            .arg("launch-v1")
            .arg(&path)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains(message), "{diagnostic}");
    };
    fs::write(&path, vec![0; 65537]).unwrap();
    rejected("protected root-owned regular file");
    fs::write(&path, br#"{"uid":1,"uid":2}"#).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    rejected("protected root-owned regular file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o440)).unwrap();
    rejected("Invalid launch JSON");
    fs::write(&path, br#"{"unsupported":true}"#).unwrap();
    rejected("unknown field");
    fs::remove_file(path).unwrap();
}
