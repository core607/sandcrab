#![forbid(unsafe_code)]
//! Native launch-v1 wire types and network descriptor exchange shared with the supervisor.
pub mod bridge;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const PLUGIN: &str = "sandcrab-native";
pub const AGENT: &str = "sandcrab-agent";
pub const CALLS: &str = "/sandcrab-calls";
pub const LAUNCH: &str = "launch-v1";
pub const PROTOCOL: &str = "sandcrab-native launch-v1 shell-v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub root: PathBuf,
    pub tools: PathBuf,
    pub settings: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub parent_pid: u32,
    pub cgroup: PathBuf,
    pub command: Vec<String>,
    pub shell: bool,
    pub workspace: PathBuf,
    pub rootfs: Option<PathBuf>,
    pub host_calls: bool,
    pub reduce_host_metadata: bool,
    pub network: bool,
}
