#![forbid(unsafe_code)]
//! Guest-only command driver. The parent must establish containment before exec.
use std::{io, path::Path};

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, directory] if mode == "shell-v1" && Path::new(directory).is_absolute() => {
            sandcrab_shell::run(Path::new(directory), "SANDBOX_EXECUTION_ID")
        }
        _ => Err(io::Error::other("Expected shell-v1 ABSOLUTE_DIRECTORY")),
    }
}
