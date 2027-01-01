use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Guest(PathBuf);

impl Drop for Guest {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Guest {
    fn new(commands: Value) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "sb-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let guest = Guest(path);
        guest.write(&json!({"version":1,"commands":commands}).to_string());
        guest
    }

    fn write(&self, data: &str) {
        fs::write(self.0.join("manifest.json"), data).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sb"))
            .current_dir(&self.0)
            .args(["--manifest", "manifest.json"])
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn reject(&self, args: &[&str]) {
        let out = self.run(args);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty() && out.stderr.starts_with(b"sb:"));
    }
}

#[test]
fn help_never_invokes_the_target() {
    let guest = Guest::new(json!([
        {"name":"games list","description":"List titles","args":[
            {"name":"max_count","kind":"int","default":10}
        ],"exec":["touch","invoked"]},
        {"name":"save","host":true}
    ]));
    assert!(guest.ok(&["--help"]).contains("games"));
    assert!(guest.ok(&["games", "--help"]).contains("list  List titles"));
    let help = guest.ok(&["games", "list", "-h"]);
    assert!(help.contains("--max-count") && help.contains("default=10"));
    guest.reject(&["games", "not-found"]);
    guest.reject(&["games", "list", "--max-count", "x"]);
    assert!(!guest.0.join("invoked").exists());
}

#[test]
fn direct_argv_typed_stdin_and_status() {
    let guest = Guest::new(json!([
        {"name":"games list","args":[
            {"name":"title","kind":"str","required":true,"positional":true},
            {"name":"include_all","kind":"bool","default":true},
            {"name":"visible","kind":"bool"},
            {"name":"limit","kind":"int","default":10},
            {"name":"labels","kind":"str","multiple":true}
        ],"exec":["cat"]},
        {"name":"echo","exec":["sh","-c","cat >/dev/null && printf %s \"$1\"","_","$(touch invoked)"]},
        {"name":"fail","exec":["sh","-c","exit 7"]}
    ]));
    let call = |args: &[&str]| serde_json::from_str::<Value>(&guest.ok(args)).unwrap();
    assert_eq!(
        call(&["games", "list", "--", "--help"]),
        json!({"title":"--help","include_all":true,"visible":false,"limit":10,"labels":[]})
    );
    assert_eq!(
        call(&[
            "games",
            "list",
            "🐾",
            "--no-include-all",
            "--visible",
            "--limit",
            "-1",
            "--labels",
            "x",
            "--labels",
            "y"
        ]),
        json!({"title":"🐾","include_all":false,"visible":true,"limit":-1,"labels":["x","y"]})
    );
    assert_eq!(guest.ok(&["echo"]), "$(touch invoked)");
    assert!(!guest.0.join("invoked").exists());
    assert_eq!(guest.run(&["fail"]).status.code(), Some(7));
    for args in [
        &[][..],
        &["--wat"],
        &["a", "b"],
        &["a", "--limit"],
        &["a", "--title", "b"],
        &["a", "--visible", "--no-visible"],
        &["a", "--limit", "9223372036854775808"],
        &[&"x".repeat(65536)],
    ] {
        guest.reject(&[&["games", "list"][..], args].concat());
    }
}

#[test]
fn file_lists_hash_only_bounded_regular_workspace_files() {
    let guest = Guest::new(json!([{"name":"save","args":[
        {"name":"files","kind":"file","positional":true,"multiple":true,"required":true}
    ],"exec":["cat"]}]));
    let dir = guest.0.join("dir");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("x"), b"abc").unwrap();
    symlink("dir", guest.0.join("link")).unwrap();
    symlink("dir/x", guest.0.join("alias")).unwrap();
    fs::File::create(dir.join("large"))
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let file = json!({"path":"dir/x","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"});
    assert_eq!(
        serde_json::from_str::<Value>(&guest.ok(&["save", "dir/x", "dir/x"])).unwrap(),
        json!({"files":[file,file]})
    );
    guest.reject(&["save"]);
    guest.reject(&["save", "dir/x", "dir/large"]);
    for name in [
        "dir",
        "alias",
        "link/x",
        "../x",
        "dir/../dir/x",
        "./dir/x",
        "/etc/passwd",
        "missing",
    ] {
        guest.reject(&["save", name]);
    }
}

#[test]
fn manifest_fails_closed_before_dispatch() {
    let guest = Guest::new(json!([]));
    for data in [
        "{",
        &" ".repeat(262145),
        r#"{"version":2,"commands":[]}"#,
        r#"{"version":1,"commands":[],"extra":true}"#,
    ] {
        guest.write(data);
        guest.reject(&["--help"]);
    }
    for command in [
        json!({"name":"a","exec":[]}),
        json!({"name":"a","host":true,"exec":["cat"]}),
        json!({"name":"a","host":false}),
        json!({"name":"b","host":true}),
        json!({"name":"b c","host":true}),
        json!({"name":"a","host":true,"args":[{"name":"q","kind":"int","default":"x"}]}),
        json!({"name":"a","host":true,"args":[{"name":"q","kind":"blob"}]}),
        json!({"name":"a","host":true,"args":[{"name":"q","kind":"bool"},{"name":"no_q","kind":"str"}]}),
        json!({"name":"a","host":true,"args":[{"name":"a","kind":"str","positional":true,"multiple":true},{"name":"b","kind":"str","positional":true}]}),
    ] {
        guest.write(
            &json!({"version":1,"commands":[{"name":"b","exec":["cat"]},command]}).to_string(),
        );
        guest.reject(&["b"]);
    }
}

#[test]
fn group_descriptions_follow_real_prefixes_only() {
    let cases: Value = serde_json::from_str(include_str!("sb.json")).unwrap();
    let guest = Guest::new(json!([]));
    let mut manifest = cases["manifest"].clone();
    guest.write(&manifest.to_string());
    assert!(guest.ok(&["--help"]).contains("media  Manage media"));
    assert!(guest.ok(&["media", "-h"]).contains("games  Browse games"));
    assert!(guest.ok(&["media", "games"]).contains("list"));
    assert!(
        guest
            .ok(&["media", "games", "list", "--help"])
            .contains("default=10")
    );
    for groups in cases["badGroups"].as_array().unwrap() {
        manifest["groups"] = groups.clone();
        guest.write(&manifest.to_string());
        guest.reject(&["--help"]);
    }
    manifest["groups"] = json!([{"name":"media","description":"x","host":true}]);
    guest.write(&manifest.to_string());
    guest.reject(&["--help"]);
}
