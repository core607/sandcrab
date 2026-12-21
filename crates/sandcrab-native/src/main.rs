#![forbid(unsafe_code)]
//! Single-use namespace launcher. The supervisor owns the cgroup and all cleanup.
use rustix::fs::OFlags;
use sandcrab_core::{cgroup::Cgroup, fs::protected_directory};
use sandcrab_native::{Record, bridge};
use serde_json::Value;
use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::ExitCode,
};

fn execute() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode] if mode == "--protocol" => {
            println!("{}", sandcrab_native::PROTOCOL);
            Ok(())
        }
        [mode, path] if mode == sandcrab_native::LAUNCH => launch(Path::new(path)),
        _ => Err(io::Error::other("Expected launch-v1 RECORD")),
    }
}

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sandcrab-native: {error}");
            ExitCode::FAILURE
        }
    }
}

fn launch_file(path: &Path) -> io::Result<Vec<u8>> {
    protected_directory(
        path.parent()
            .ok_or_else(|| io::Error::other("Record needs a parent"))?,
    )?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != 0
        || info.mode() & 0o022 != 0
        || info.nlink() != 1
        || info.len() > 65536
    {
        return Err(io::Error::other(
            "Launch record must be a protected root-owned regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(io::Error::other("Launch record too large"));
    }
    Ok(bytes)
}

/// Verify clone-time placement and drop identity before sandbox setup.
fn launch(path: &Path) -> io::Result<()> {
    let value = sandcrab_core::parse(&launch_file(path)?)
        .map_err(|_| io::Error::other("Invalid launch JSON"))?;
    let record: Record = serde_json::from_value(value)?;
    if record.uid == 0 || record.gid == 0 {
        return Err(io::Error::other("Wrong execution account"));
    }
    if record.shell != record.command.is_empty() {
        return Err(io::Error::other("Expected one command or a shell"));
    }
    if record.network {
        bridge::export(&record.root)?;
    }
    sandcrab_core::process::enter(
        &Cgroup::open(&record.cgroup)?,
        record.uid,
        record.gid,
        record.parent_pid,
    )?;
    let binary = std::env::current_exe()?.canonicalize()?;
    let sb = sandcrab_launch::guest_program(&binary, "sb").map_err(io::Error::other)?;
    let bwrap = sandcrab_launch::verify_bundled_bwrap(&binary).map_err(io::Error::other)?;
    let seccomp = if record.reduce_host_metadata {
        sandcrab_launch::Seccomp::for_reduced_metadata()
    } else {
        sandcrab_launch::Seccomp::new()
    }
    .map_err(io::Error::other)?;
    let policy: Value = sandcrab_core::parse(&launch_file(&record.settings)?)
        .map_err(|_| io::Error::other("Invalid policy JSON"))?;
    sandcrab_launch::enter_bootstrap(&record.root).map_err(io::Error::other)?;
    let command = if record.shell {
        vec![
            "/sandcrab-driver".into(),
            "shell-v1".into(),
            "/workspace".into(),
        ]
    } else {
        record.command
    };
    let namespaces = if record.network {
        // export() already established the disconnected namespace and its proxy.
        sandcrab_launch::NamespaceMode::ProxyNetwork
    } else {
        sandcrab_launch::NamespaceMode::Workload
    };
    let mut args =
        sandcrab_launch::sandbox_arguments(&bwrap, &seccomp, &policy, &command, namespaces)
            .map_err(io::Error::other)?;
    if let Some(rootfs) = &record.rootfs {
        if record.workspace != rootfs.join("workspace") {
            return Err(io::Error::other("Rootfs workspace identity changed"));
        }
        mount(&mut args, rootfs)?;
    }
    let separator = args
        .iter()
        .position(|s| {
            s == if record.rootfs.is_some() {
                "--seccomp"
            } else {
                "--remount-ro"
            }
        })
        .ok_or_else(|| io::Error::other("Missing sandbox root protection"))?;
    if record.shell {
        let binary = sandcrab_launch::guest_program(&binary, sandcrab_native::AGENT)
            .map_err(io::Error::other)?;
        args.splice(
            separator..separator,
            [
                "--ro-bind".into(),
                binary.to_string_lossy().into(),
                "/sandcrab-driver".into(),
            ],
        );
    }
    if record.host_calls {
        let binary =
            sandcrab_launch::guest_program(&binary, "sandcrab").map_err(io::Error::other)?;
        args.splice(
            separator..separator,
            [
                "--ro-bind".into(),
                binary.to_string_lossy().into(),
                "/sandcrab/sandcrab".into(),
                "--bind".into(),
                record.root.join("calls").to_string_lossy().into(),
                sandcrab_native::CALLS.into(),
            ],
        );
    }
    let mut mounts = vec![
        "--dir".into(),
        "/sandcrab".into(),
        "--ro-bind".into(),
        sb.to_str()
            .ok_or_else(|| io::Error::other("Invalid sb path"))?
            .into(),
        "/sandcrab/sb".into(),
        "--bind".into(),
        record.root.join("tmp").to_string_lossy().into(),
        "/tmp".into(),
    ];
    if record.rootfs.is_none() {
        mounts.extend([
            "--bind".into(),
            record.workspace.to_string_lossy().into(),
            "/workspace".into(),
        ]);
    }
    mounts.extend(["--chdir".into(), "/workspace".into()]);
    args.splice(separator..separator, mounts);
    if record.reduce_host_metadata {
        // Resolve the root remount before adding another. Search only the
        // trusted setup prefix, never the caller's literal command.
        let proc = args[..separator]
            .windows(2)
            .position(|pair| pair == ["--proc", "/proc"])
            .ok_or_else(|| io::Error::other("Missing workload procfs mount"))?;
        let mask = [
            "--size",
            "4096",
            "--tmpfs",
            "/proc",
            "--remount-ro",
            "/proc",
        ];
        args.splice(proc..proc + 2, mask.map(String::from));
    }
    let path = if record.rootfs.is_some() {
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
    } else {
        format!("{}:/usr/bin:/bin", record.tools.display())
    };
    let mut environment = vec![
        ("HOME".into(), "/workspace".into()),
        ("TMPDIR".into(), "/tmp".into()),
        ("PATH".into(), format!("/sandcrab:{path}")),
        ("SANDBOX_RUNTIME".into(), "1".into()),
    ];
    if record.network {
        environment.extend(proxy_environment());
    }
    if record.host_calls && !record.shell {
        environment.push((
            "SANDBOX_EXECUTION_ID".into(),
            record.root.file_name().unwrap().to_string_lossy().into(),
        ));
    }
    Err(io::Error::other(sandcrab_launch::exec(
        &args,
        &environment,
        &seccomp,
    )))
}

fn proxy_environment() -> Vec<(String, String)> {
    let http = format!("http://127.0.0.1:{}", bridge::PORT);
    let socks = format!("socks5h://127.0.0.1:{}", bridge::PORT);
    [
        ("http_proxy", &http),
        ("https_proxy", &http),
        ("HTTP_PROXY", &http),
        ("HTTPS_PROXY", &http),
        ("all_proxy", &socks),
        ("ALL_PROXY", &socks),
        ("no_proxy", &String::new()),
        ("NO_PROXY", &String::new()),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value.clone()))
    .collect()
}

/// Keep the common isolation and seccomp arguments. The template supplies the
/// filesystem; only the empty-root read-only remount is replaced.
fn mount(arguments: &mut Vec<String>, root: &Path) -> io::Result<()> {
    sandcrab_core::fs::protected_directory(root)?;
    let boundary = arguments
        .iter()
        .position(|arg| arg == "--remount-ro")
        .ok_or_else(|| io::Error::other("Missing rootfs remount boundary"))?;
    if arguments.get(boundary + 1).map(String::as_str) != Some("/") {
        return Err(io::Error::other("Invalid rootfs remount boundary"));
    }
    arguments.drain(boundary..boundary + 2);
    let devices = arguments
        .iter()
        .position(|arg| arg == "--dev")
        .ok_or_else(|| io::Error::other("Missing rootfs device boundary"))?;
    arguments.splice(
        devices..devices,
        ["--bind".into(), root.to_string_lossy().into(), "/".into()],
    );
    Ok(())
}
