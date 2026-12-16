use sandcrab_core::command::{Channel, Request};
use std::{
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
    time::Duration,
};

const AGENT: &str = env!("CARGO_BIN_EXE_sandcrab-agent");

#[test]
fn incompatible_or_ambiguous_invocations_fail_without_greeting() {
    for args in [
        &["shell-v2", "/"][..],
        &["shell-v1", "."],
        &["shell-v1", "/", "extra"],
    ] {
        let output = Command::new(AGENT).args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn host_channel_drives_the_standalone_agent() {
    let child = Command::new(AGENT)
        .args(["shell-v1", "/"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut channel = Channel::new(child).unwrap();
    let mut run = |command: &str| {
        let execution = sandcrab_core::new_uuid().unwrap();
        let result = channel.execute(
            Request {
                execution: &execution,
                command,
                timeout: Duration::from_secs(5),
                output_limit: 1024,
            },
            &AtomicBool::new(false),
            || {},
            |_, _| {},
        );
        assert_eq!(result.reason, None);
        (execution, result)
    };
    let (first_id, first) = run(r#"state=$PWD; printf '%s' "$SANDBOX_EXECUTION_ID"; false"#);
    assert_eq!(first.exit_code, 1);
    assert!(!first.shell_exited);
    assert_eq!(first.captured.output[0], first_id.as_bytes());
    let (second_id, second) = run(r#"printf '%s%s' "$state" "$SANDBOX_EXECUTION_ID" >&2; exit 7"#);
    assert_eq!(
        second.captured.output[1],
        format!("/{second_id}").as_bytes()
    );
    assert_eq!(second.exit_code, 7);
    assert!(second.shell_exited);
}
