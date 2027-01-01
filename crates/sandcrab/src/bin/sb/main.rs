mod manifest;

use manifest::{Arg, Kind, Manifest, Tool};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::process::{Command, ExitCode, Stdio};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_MANIFEST: u64 = 256 * 1024;
const MAX_FILES: u64 = 64 * 1024 * 1024;
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("sb: {error}");
        ExitCode::from(2)
    })
}

fn run() -> Result<ExitCode> {
    let argv = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| "expected UTF-8 arguments"))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let (path, workspace, mut tokens) = match argv.as_slice() {
        [flag, path, rest @ ..] if flag == "--manifest" => (path.as_str(), ".", rest),
        [flag] if flag == "--manifest" => return Err("--manifest requires a path".into()),
        rest => ("/workspace/.sb/commands.json", "/workspace", rest),
    };
    let file = File::from(
        openat2(CWD, path, READ, Mode::empty(), ResolveFlags::NO_SYMLINKS)
            .map_err(|e| format!("cannot open manifest {path:?}: {e}"))?,
    );
    if !file.metadata()?.is_file() {
        return Err("expected a regular manifest file".into());
    }
    let mut data = Vec::new();
    file.take(MAX_MANIFEST + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_MANIFEST {
        return Err("manifest exceeds 256 KiB".into());
    }
    let manifest: Manifest = serde_json::from_slice(&data)?;
    manifest.validate()?;

    let mut prefix = String::new();
    loop {
        if let Some(tool) = manifest.commands.iter().find(|tool| tool.name == prefix) {
            if tokens.iter().take_while(|s| *s != "--").any(|s| help(s)) {
                usage(tool);
                return Ok(ExitCode::SUCCESS);
            }
            let args = parse(tool, tokens, workspace)?;
            return invoke(tool, args);
        }
        if !prefix.is_empty() {
            prefix.push(' ');
        }
        let mut children = std::collections::BTreeMap::new();
        for tool in &manifest.commands {
            if let Some(rest) = tool.name.strip_prefix(&prefix) {
                let (word, description) = rest
                    .split_once(' ')
                    .map_or((rest, tool.description.as_str()), |(word, _)| (word, "..."));
                children.insert(word, description);
            }
        }
        for group in &manifest.groups {
            if let Some(word) = group.name.strip_prefix(&prefix)
                && !word.contains(' ')
            {
                children.insert(word, &group.description);
            }
        }
        if tokens.first().is_none_or(|s| help(s)) {
            println!("Usage: sb [--manifest PATH] {prefix}COMMAND [ARGS]");
            for (name, text) in children {
                println!("  {name}  {text}");
            }
            return Ok(ExitCode::SUCCESS);
        }
        if !children.contains_key(tokens[0].as_str()) {
            return Err(format!("unknown command {prefix}{}", tokens[0]).into());
        }
        prefix.push_str(&tokens[0]);
        tokens = &tokens[1..];
    }
}

fn help(s: &str) -> bool {
    matches!(s, "--help" | "-h")
}

fn usage(tool: &Tool) {
    println!("Usage: sb {} [ARGS]\n{}", tool.name, tool.description);
    for arg in &tool.args {
        let name = arg.name.replace('_', "-");
        let negation = if arg.kind == Kind::Bool { "[no-]" } else { "" };
        let kind = format!("{:?}", arg.kind).to_lowercase();
        print!("  --{negation}{name}  {kind}");
        if arg.positional {
            print!(" positional");
        }
        if arg.multiple {
            print!(" multiple");
        }
        if arg.required {
            print!(" required");
        }
        if let Some(value) = &arg.default {
            print!(" default={value}");
        }
        println!("  {}", arg.description);
    }
}

fn parse(tool: &Tool, tokens: &[String], workspace: &str) -> Result<Value> {
    let mut args = Map::new();
    let mut options = true;
    let mut tokens = tokens.iter();
    while let Some(token) = tokens.next() {
        if options && token == "--" {
            options = false;
            continue;
        }
        let (arg, value) =
            if let Some(flag) = token.strip_prefix("--").filter(|_| options) {
                let key = flag.replace('-', "_");
                if let Some(arg) = tool.args.iter().find(|arg| arg.name == key) {
                    let value = if arg.kind == Kind::Bool {
                        "true"
                    } else {
                        tokens
                            .next()
                            .filter(|s| !s.starts_with("--"))
                            .ok_or_else(|| format!("{token} requires a value"))?
                    };
                    (arg, value)
                } else if let Some(arg) = tool.args.iter().find(|arg| {
                    arg.kind == Kind::Bool && key.strip_prefix("no_") == Some(&arg.name)
                }) {
                    (arg, "false")
                } else {
                    return Err(format!("unknown option {token}").into());
                }
            } else {
                let arg = tool
                    .args
                    .iter()
                    .find(|arg| arg.positional && (arg.multiple || !args.contains_key(&arg.name)))
                    .ok_or("unexpected positional argument")?;
                (arg, token.as_str())
            };
        let value = match arg.kind {
            Kind::Int => json!(
                value
                    .parse::<i64>()
                    .map_err(|_| format!("{} requires an integer", arg.name))?
            ),
            Kind::Bool => json!(value.parse::<bool>()?),
            Kind::Str | Kind::File => json!(value),
        };
        if arg.multiple {
            args.entry(&arg.name)
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .unwrap()
                .push(value);
        } else if args.insert(arg.name.clone(), value).is_some() {
            return Err(format!("duplicate argument {}", arg.name).into());
        }
    }
    let mut remaining = MAX_FILES;
    for arg in &tool.args {
        if !args.contains_key(&arg.name) {
            if arg.required {
                return Err(format!("missing required argument {}", arg.name).into());
            }
            let default = match arg {
                Arg {
                    default: Some(v), ..
                } => v.clone(),
                Arg { multiple: true, .. } => json!([]),
                Arg {
                    kind: Kind::Bool, ..
                } => json!(false),
                _ => continue,
            };
            args.insert(arg.name.clone(), default);
        }
        if arg.kind == Kind::File {
            let value = args.get_mut(&arg.name).unwrap();
            if let Some(list) = value.as_array_mut() {
                for path in list {
                    *path = digest(workspace, path.as_str().unwrap(), &mut remaining)?;
                }
            } else {
                *value = digest(workspace, value.as_str().unwrap(), &mut remaining)?;
            }
        }
    }
    Ok(Value::Object(args))
}

fn digest(workspace: &str, path: &str, remaining: &mut u64) -> Result<Value> {
    if path.split('/').any(|p| matches!(p, "" | "." | "..")) {
        return Err(format!("expected a workspace-relative path: {path:?}").into());
    }
    let root = openat2(
        CWD,
        workspace,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let file = File::from(
        openat2(
            &root,
            path,
            READ,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(|e| format!("cannot open {path:?}: {e}"))?,
    );
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > *remaining {
        return Err("expected regular files totaling at most 64 MiB".into());
    }
    let mut sha = Sha256::new();
    let size = std::io::copy(&mut file.take(*remaining + 1), &mut sha)?;
    *remaining = remaining.checked_sub(size).ok_or("file limit exceeded")?;
    Ok(json!({"path": path, "sha256": format!("{:x}", sha.finalize())}))
}

fn invoke(tool: &Tool, args: Value) -> Result<ExitCode> {
    let (mut command, payload) = if let Some(argv) = &tool.exec {
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]);
        (cmd, args)
    } else {
        let mut cmd = Command::new("/sandcrab/sandcrab");
        cmd.args(["call", "-"]);
        (cmd, json!({"command": tool.name, "args": args}))
    };
    let bytes = serde_json::to_vec(&payload)?;
    if bytes.len() > 65536 {
        return Err("invocation exceeds 65536 bytes".into());
    }
    let mut child = command
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {command:?}: {e}"))?;
    let sent = child.stdin.take().unwrap().write_all(&bytes);
    let status = child.wait()?;
    if status.success() {
        sent?;
    }
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}
