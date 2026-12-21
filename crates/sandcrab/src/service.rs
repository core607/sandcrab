//! Native run admission and outcomes. A server epoch prevents uncertain requests from being
//! silently executed again after restart; forgetting or result expiry ends its replay lifetime.
use crate::{
    config::{Profile, invalid},
    runtime::Runtime,
};
use sandcrab_core::job;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub id: String,
    pub server_id: String,
    pub profile: String,
    pub command: Vec<String>,
    pub timeout_millis: Option<u64>,
    pub output_limit_bytes: Option<usize>,
    pub resources: Option<crate::config::Resources>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_result: bool,
}
impl Request {
    fn limits(&self, profile: &Profile) -> Result<(u64, usize), &'static str> {
        if !sandcrab_core::uuid(&self.id)
            || !sandcrab_core::uuid(&self.server_id)
            || self.command.is_empty()
            || self.command.len() > 128
            || self.command[0].is_empty()
            || self
                .command
                .iter()
                .any(|s| s.len() > 4096 || s.contains('\0'))
            || self.command.iter().map(String::len).sum::<usize>() > 16384
        {
            return Err("INVALID_REQUEST");
        }
        let timeout = self.timeout_millis.unwrap_or(profile.timeout_millis);
        let limit = self
            .output_limit_bytes
            .unwrap_or(profile.output_limit_bytes);
        if !(1..=profile.timeout_millis).contains(&timeout)
            || !(1..=profile.output_limit_bytes).contains(&limit)
        {
            return Err("PROFILE_LIMIT");
        }
        Ok((timeout, limit))
    }
}

pub(crate) struct Run {
    pub request: Value,
    pub profile: String,
    pub state: String,
    pub result: Option<Value>,
    pub cancelled: Arc<AtomicBool>,
    pub reservation: usize,
    pub output: [Vec<u8>; 2],
    pub stream_id: String,
    pub calls: Option<Arc<crate::host_calls::Calls>>,
    pub completed_at: Option<Instant>,
    pub waiting: Option<crate::queue::Waiting>,
    pub queue_wait_millis: u64,
    pub workspace: Option<crate::workspace_api::Execution>,
}
impl Run {
    fn retire_workspace_result(&self, windows: &mut BTreeMap<String, u64>) {
        if let Some(workspace) = &self.workspace
            && let Some(window) = windows.get_mut(&workspace.generation)
        {
            *window = window.saturating_add(1);
        }
    }
    pub(crate) fn new(
        request: Value,
        profile: String,
        cancelled: Arc<AtomicBool>,
        limit: usize,
        host_calls: bool,
    ) -> io::Result<Self> {
        Ok(Self {
            request,
            profile,
            state: "running".into(),
            result: None,
            calls: host_calls.then(|| crate::host_calls::Calls::new(cancelled.clone())),
            cancelled,
            reservation: limit,
            output: [Vec::new(), Vec::new()],
            stream_id: sandcrab_core::new_uuid()?,
            completed_at: None,
            waiting: None,
            queue_wait_millis: 0,
            workspace: None,
        })
    }
    pub(crate) fn terminal(&self) -> bool {
        !self.in_progress() && self.state != "closing"
    }
    pub(crate) fn in_progress(&self) -> bool {
        matches!(self.state.as_str(), "queued" | "running")
    }
    pub(crate) fn value(&self) -> Value {
        let mut value = self.summary();
        if value["result"].get("exitCode").is_some() {
            value["result"]["stdout"] =
                String::from_utf8_lossy(&self.output[0]).into_owned().into();
            value["result"]["stderr"] =
                String::from_utf8_lossy(&self.output[1]).into_owned().into();
        }
        value
    }
    pub(crate) fn summary(&self) -> Value {
        let mut value = json!({"id":self.request["id"],"serverId":self.request["serverId"],"profile":self.profile,
            "state":self.state,"result":self.result,"keepResult":self.request["keepResult"] == true,
            "queueWaitMillis":self.waiting.map_or(self.queue_wait_millis, |waiting|waiting.elapsed(Instant::now()))});
        if let Some(id) = self.request.get("sessionId") {
            value["sessionId"] = id.clone();
        }
        if let Some(workspace) = &self.workspace {
            value["freshShell"] = json!(workspace.fresh_shell);
            value["workspaceGeneration"] = json!(workspace.generation);
            if workspace.init_failed && self.terminal() {
                value["result"]["code"] = json!("SHELL_INIT_FAILED");
            }
        }
        value
    }
}
pub(crate) struct Registry {
    pub runs: BTreeMap<String, Run>,
    pub workspace_windows: BTreeMap<String, u64>,
    pub sessions: BTreeMap<String, crate::sessions::Session>,
    pub active: usize,
    pub reserved: usize,
    pub finite_queue: VecDeque<crate::queue::Finite>,
    pub queue_completed: Vec<String>,
}
impl Registry {
    pub(crate) fn expire_results(&mut self, ttl: Duration, now: Instant) {
        let mut released = 0;
        self.runs.retain(|_, run| {
            let expired = run.terminal()
                && run.request["keepResult"] != true
                && run
                    .completed_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= ttl);
            if expired {
                released += run.reservation;
                run.retire_workspace_result(&mut self.workspace_windows);
            }
            !expired
        });
        self.reserved -= released;
        self.queue_completed.retain(|id| self.runs.contains_key(id));
        self.sessions
            .retain(|_, session| !session.result_expired(ttl, now));
    }
    fn new() -> Self {
        Self {
            runs: BTreeMap::new(),
            workspace_windows: BTreeMap::new(),
            sessions: BTreeMap::new(),
            active: 0,
            reserved: 0,
            finite_queue: VecDeque::new(),
            queue_completed: Vec::new(),
        }
    }
    pub(crate) fn forget(&mut self, id: &str) -> Result<(), &'static str> {
        let run = self.runs.get(id).ok_or("RUN_NOT_FOUND")?;
        if !run.terminal() {
            return Err("RUN_ACTIVE");
        }
        let reservation = run.reservation;
        run.retire_workspace_result(&mut self.workspace_windows);
        self.runs.remove(id);
        self.reserved -= reservation;
        self.queue_completed.retain(|queued| queued != id);
        Ok(())
    }
}

pub struct Service {
    pub(crate) sdk: crate::opensandbox::Book,
    pub runtime: Runtime,
    pub id: String,
    pub(crate) registry: Mutex<Registry>,
    pub(crate) workspace_shells: Mutex<BTreeMap<String, crate::workspace_api::Shell>>,
    pub stopped: Arc<AtomicBool>,
    pub(crate) file_count: Arc<AtomicUsize>,
    pub(crate) file_cancellations: Mutex<BTreeMap<String, Arc<AtomicBool>>>,
    pub(crate) event_count: Arc<AtomicUsize>,
}
impl Service {
    pub fn new(runtime: Runtime, stopped: Arc<AtomicBool>) -> io::Result<Self> {
        Ok(Self {
            sdk: crate::opensandbox::Book::default(),
            runtime,
            id: sandcrab_core::new_uuid()?,
            registry: Mutex::new(Registry::new()),
            workspace_shells: Mutex::new(BTreeMap::new()),
            stopped,
            file_count: Arc::new(AtomicUsize::new(0)),
            file_cancellations: Mutex::new(BTreeMap::new()),
            event_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn route(self: &Arc<Self>, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
        if method == "GET" && path == "/v1/workspace-tools" {
            return if self.runtime.storage.is_some() {
                (
                    200,
                    json!({"tools":serde_json::from_str::<Value>(include_str!("../workspace-tools.json")).expect("bundled tool schemas")}),
                )
            } else {
                error(404, "WORKSPACES_DISABLED")
            };
        }
        if method == "GET"
            && let Some(response) = crate::inventory::route(self, path)
        {
            return response;
        }
        if method == "GET" && (path == "/v1/openapi" || path.starts_with("/v1/openapi?")) {
            let capability = if path == "/v1/openapi" {
                None
            } else {
                let Some(name) = path.strip_prefix("/v1/openapi?capability=").filter(|s| {
                    [
                        "runs",
                        "sessions",
                        "volumes",
                        "workspaces",
                        "workspace-files",
                        "files",
                        "uploads",
                        "events",
                        "calls",
                        "templates",
                    ]
                    .contains(s)
                }) else {
                    return error(400, "INVALID_REQUEST");
                };
                Some(name)
            };
            return (200, crate::spec::document(capability));
        }
        if method == "GET" && path == "/v1/info" {
            let (active, queued) = {
                let registry = self.registry.lock().unwrap();
                (registry.active, registry.queued())
            };
            let profiles = self.runtime.config.profiles.iter().map(|(name,p)|
                (name.clone(), json!({"timeoutMillis":p.timeout_millis,"outputLimitBytes":p.output_limit_bytes,"sessionTtlMillis":p.session_ttl_millis,"transferBytes":p.transfer_bytes,"network":p.network,"hostCalls":p.host_calls,"hardWorkspaceQuota":p.hard_workspace_quota,
                    "reduceHostMetadata":p.reduce_host_metadata,
                    "memoryBytes":p.memory_bytes,"minimumMemoryBytes":p.minimum_memory(),"cpuQuotaPercent":p.cpu_quota_percent,"cpuWeight":p.cpu_weight})))
                .collect::<serde_json::Map<_,_>>();
            let mut capabilities = vec![
                "runs",
                "sessions",
                "files",
                "uploads",
                "events",
                "calls",
                "templates",
            ];
            let storage=self.runtime.storage.as_ref().map(|s| {
                capabilities.push("volumes");
                capabilities.push("workspaces");
                json!({"maxVolumeBytes":s.config.max_volume_bytes,"maxVolumeInodes":s.config.max_volume_inodes,
                    "maxVolumes":s.config.max_volumes,"maxRecords":s.config.max_records,"available":s.available(),
                    "quotaEnforced":s.quota_enforced(),"poolBytes":s.config.pool_bytes,
                    "poolUsage":s.pool_usage().map(|account|account.value())})
            });
            return (
                200,
                json!({"apiVersion":1,"releaseVersion":env!("CARGO_PKG_VERSION"),"serverId":self.id,"capabilities":capabilities,"profiles":profiles,"storage":storage,
                    "limits":{"maxSandboxes":self.runtime.config.service.max_sandboxes,"maxRecords":self.runtime.config.service.max_records,
                        "resultTtlMillis":self.runtime.config.service.result_ttl_millis,
                        "maxQueued":self.runtime.config.service.max_queued,"queueTimeoutMillis":self.runtime.config.service.queue_timeout_millis,
                        "maxOutputBytes":self.runtime.config.service.max_output_bytes,"maxConnections":self.runtime.config.service.max_connections,
                        "maxEventStreams":self.runtime.config.service.max_event_streams},
                    "admission":{"activeSandboxes":active,"queuedCommands":queued},
                    "events":{"blockBytes":crate::events::BLOCK,"streamTimeoutMillis":crate::events::TIMEOUT.as_millis(),
                        "activeStreams":self.event_count.load(Ordering::SeqCst)},
                    "hostCalls":{"payloadBytes":crate::host_calls::BYTES,"maxCallsPerRun":crate::host_calls::COUNT,"maxPendingCalls":4,"frameBytes":crate::host_calls::FRAME},
                    "files":{"available":self.runtime.files.available(),"maxRecords":self.runtime.config.service.max_file_records,
                    "maxTransfers":self.runtime.config.service.max_file_transfers,"transferTimeoutMillis":30000,"entryLimit":10000}}),
            );
        }
        if method == "POST" && path == "/v1/runs" {
            let request = sandcrab_core::parse(body)
                .ok()
                .and_then(|v| serde_json::from_value(v).ok());
            return request
                .map(|r| self.submit(r))
                .unwrap_or_else(|| error(400, "INVALID_REQUEST"));
        }
        if path == "/v1/uploads"
            || path.starts_with("/v1/uploads/")
            || path.starts_with("/v1/uploads?")
        {
            return self.file_route(method, path, body);
        }
        if crate::template_api::import_path(path) || path.starts_with("/v1/templates/") {
            return self.template_route(method, path, body);
        }
        if let Some(response) = self.session_file_route(method, path, body) {
            return response;
        }
        if path == "/v1/sessions" || path.starts_with("/v1/sessions/") {
            return self.session_route(method, path, body);
        }
        if path.starts_with("/v1/workspaces/") {
            return self.workspace_route(method, path, body);
        }
        if path == "/v1/volumes"
            || path.starts_with("/v1/volumes/")
            || path.starts_with("/v1/volumes?")
        {
            return self.volume_route(method, path, body);
        }
        let Some(path) = path.strip_prefix("/v1/runs/") else {
            return error(404, "NOT_FOUND");
        };
        let (id, action) = path.split_once('/').unwrap_or((path, ""));
        if !sandcrab_core::uuid(id) {
            return error(404, "RUN_NOT_FOUND");
        }
        if action == "calls" || action.starts_with("calls/") {
            return self.call_route(method, id, action, body);
        }
        if method == "POST"
            && ["cancel", "forget"].contains(&action)
            && sandcrab_core::parse(body).ok() != Some(json!({}))
        {
            return error(400, "INVALID_REQUEST");
        }
        let mut registry = self.registry.lock().unwrap();
        if method == "POST" && action == "forget" {
            return match registry.forget(id) {
                Ok(()) => (200, json!({"forgotten":true})),
                Err(code) => error(if code == "RUN_NOT_FOUND" { 404 } else { 409 }, code),
            };
        }
        let Some(run) = registry.runs.get_mut(id) else {
            return error(404, "RUN_NOT_FOUND");
        };
        if method == "POST" && action == "cancel" {
            if run.waiting.is_some() {
                registry.finish_queued(id, "COMMAND_CANCELLED", true, Instant::now());
                return (200, registry.runs[id].value());
            }
            let session = (!run.terminal())
                .then(|| run.request["sessionId"].as_str().map(str::to_owned))
                .flatten();
            if !run.terminal() {
                run.cancelled.store(true, Ordering::SeqCst);
            }
            let value = run.value();
            if let Some(session) = session {
                registry.stop_session(&session, "closed");
            }
            return (200, value);
        }
        if method == "GET" && action.is_empty() {
            return (200, run.value());
        }
        error(404, "NOT_FOUND")
    }

    fn submit(self: &Arc<Self>, request: Request) -> (u16, Value) {
        if request.server_id != self.id {
            return error(409, "SERVER_CHANGED");
        }
        let Some(profile) = self.runtime.config.profiles.get(&request.profile).cloned() else {
            return error(400, "PROFILE_NOT_FOUND");
        };
        let profile = match profile.with_resources(request.resources.as_ref()) {
            Ok(profile) => profile,
            Err(code) => return error(400, code),
        };
        let (timeout, limit) = match request.limits(&profile) {
            Ok(l) => l,
            Err(c) => return error(400, c),
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let id = request.id.clone();
        let mut registry = self.registry.lock().unwrap();
        registry.expire_queue(self.stopped.load(Ordering::SeqCst));
        if let Some(run) = registry.runs.get(&id) {
            return if run.request == serde_json::to_value(&request).unwrap() {
                (200, run.value())
            } else {
                error(409, "ID_CONFLICT")
            };
        }
        if registry.sessions.contains_key(&id) {
            return error(409, "ID_CONFLICT");
        }
        if self.stopped.load(Ordering::SeqCst) {
            return error(503, "STOPPING");
        }
        let limits = &self.runtime.config.service;
        let queued = registry.active >= limits.max_sandboxes || !registry.finite_queue.is_empty();
        if queued && registry.queued() >= limits.max_queued {
            return error(429, "QUEUE_CAPACITY");
        }
        if registry.runs.len() + registry.sessions.len() >= limits.max_records
            || registry.reserved + limit > limits.max_output_bytes
        {
            return error(429, "RESULT_CAPACITY");
        }
        let mut run = match Run::new(
            serde_json::to_value(&request).unwrap(),
            request.profile.clone(),
            cancelled.clone(),
            limit,
            profile.host_calls,
        ) {
            Ok(run) => run,
            Err(_) => return error(503, "RUN_UNAVAILABLE"),
        };
        if queued {
            run.enqueue(limits.queue_timeout_millis);
        } else {
            registry.active += 1;
        }
        registry.reserved += limit;
        let work = crate::queue::Finite {
            request,
            profile,
            timeout,
            limit,
            cancelled,
            calls: run.calls.clone(),
            incarnation: run.stream_id.clone(),
        };
        let accepted = run.value();
        registry.runs.insert(id.clone(), run);
        if queued {
            registry.finite_queue.push_back(work);
        } else if self.spawn_finite(work).is_err() {
            registry.runs.remove(&id);
            registry.active -= 1;
            registry.reserved -= limit;
            return error(503, "RUN_UNAVAILABLE");
        }
        (202, accepted)
    }

    pub(crate) fn spawn_finite(self: &Arc<Self>, work: crate::queue::Finite) -> io::Result<()> {
        let service = self.clone();
        thread::Builder::new()
            .spawn(move || {
                let (finished, cleanup) = service.runtime.run(
                    &work.request.id,
                    &work.profile,
                    &work.request.command,
                    (work.timeout, work.limit),
                    crate::runtime::Control {
                        cancelled: &work.cancelled,
                        calls: work.calls,
                    },
                    |stream, bytes| service.output(&work.request.id, stream, bytes),
                );
                service.complete(&work.request.id, finished, cleanup, true);
            })
            .map(|_| ())
    }

    pub(crate) fn complete(
        &self,
        id: &str,
        finished: io::Result<job::Finished>,
        cleanup: io::Result<()>,
        release_admission: bool,
    ) {
        let mut registry = self.registry.lock().unwrap();
        let run = registry.runs.get_mut(id).unwrap();
        if let Some(calls) = &run.calls {
            calls.close();
        }
        if cleanup.is_err() {
            run.state = "closing".into();
            run.result = Some(json!({"code":"CONTAINMENT_UNCONFIRMED"}));
            return;
        }
        let cancelled = run.cancelled.load(Ordering::SeqCst);
        match finished {
            Ok(finished) => {
                run.output = finished.output;
                run.state = if cancelled {
                    "cancelled"
                } else {
                    match finished.end {
                        job::End::Timeout => "timed_out",
                        job::End::OutputLimit => "output_limit",
                        job::End::Cancelled => "cancelled",
                        job::End::ResourceLimit => "resource_limit",
                        job::End::Normal if finished.exit_code == 0 => "succeeded",
                        job::End::Normal => "failed",
                    }
                }
                .into();
                run.result =
                    Some(json!({"exitCode":finished.exit_code,"truncated":finished.truncated}));
            }
            Err(error) => {
                eprintln!("Run infrastructure failed: {error}");
                run.state = if cancelled { "cancelled" } else { "failed" }.into();
                run.result = Some(json!({"code":"RUN_FAILED"}));
            }
        }
        if let Some(code) = run.calls.as_ref().and_then(|c| c.failure()) {
            run.state = "failed".into();
            run.result = Some(json!({"code":code}));
        }
        run.completed_at = Some(Instant::now());
        if release_admission {
            registry.active -= 1;
        } else if let Some(session_id) = run.request["sessionId"].as_str().map(str::to_owned)
            && let Some(session) = registry.sessions.get_mut(&session_id)
        {
            session.active_run = None;
            if session.state == "busy" {
                session.state = "ready".into();
                session.touch_workspace();
            }
        }
        drop(registry);
        self.sdk_completed(id);
    }

    pub(crate) fn output(&self, id: &str, stream: usize, bytes: &[u8]) {
        let mut registry = self.registry.lock().unwrap();
        let Some(run) = registry.runs.get_mut(id) else {
            return;
        };
        let available = run
            .reservation
            .saturating_sub(run.output.iter().map(Vec::len).sum());
        run.output[stream].extend_from_slice(&bytes[..bytes.len().min(available)]);
    }

    pub fn shutdown(&self) -> io::Result<()> {
        self.stopped.store(true, Ordering::SeqCst);
        {
            let mut registry = self.registry.lock().unwrap();
            let sessions: Vec<_> = registry.sessions.keys().cloned().collect();
            for id in sessions {
                registry.stop_session(&id, "closed");
            }
            for run in registry.runs.values() {
                run.cancelled.store(true, Ordering::SeqCst);
            }
        }
        for flag in self.file_cancellations.lock().unwrap().values() {
            flag.store(true, Ordering::SeqCst);
        }
        self.reap_queue();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(75);
        loop {
            let registry = self.registry.lock().unwrap();
            if registry.runs.values().all(|r| !r.in_progress())
                && self.runtime.storage.as_ref().is_none_or(|s| s.finished())
                && registry
                    .sessions
                    .values()
                    .all(|s| s.terminal() || s.state == "closing")
            {
                if registry.active != 0
                    || self.file_count.load(Ordering::SeqCst) != 0
                    || self
                        .runtime
                        .storage
                        .as_ref()
                        .is_some_and(|s| !s.quiescent())
                {
                    return Err(invalid("Containment unconfirmed; restart required"));
                }
                break;
            }
            drop(registry);
            if std::time::Instant::now() >= deadline {
                return Err(invalid("Shutdown containment deadline exceeded"));
            }
            thread::sleep(std::time::Duration::from_millis(25));
        }
        self.runtime.cleanup()
    }
}
pub fn error(status: u16, code: &str) -> (u16, Value) {
    (status, json!({"error":{"code":code}}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Request {
        serde_json::from_value(json!({"id":"00000000-0000-4000-8000-000000000001","serverId":"00000000-0000-4000-8000-000000000002",
            "profile":"python","command":["python3","-c","print(1)"]})).unwrap()
    }
    #[test]
    fn callers_can_lower_but_not_raise_profile_limits() {
        let config = crate::config::Config::parse(include_str!("../config.example.toml")).unwrap();
        let profile = &config.profiles["python"];
        let mut input = request();
        assert_eq!(input.limits(profile), Ok((30000, 65536)));
        input.timeout_millis = Some(10);
        assert_eq!(input.limits(profile), Ok((10, 65536)));
        input.output_limit_bytes = Some(65537);
        assert_eq!(input.limits(profile), Err("PROFILE_LIMIT"));
        input.output_limit_bytes = Some(1);
        input.command.push("bad\0argument".into());
        assert_eq!(input.limits(profile), Err("INVALID_REQUEST"));
    }
    #[test]
    fn product_fields_and_host_configuration_are_not_request_options() {
        for key in [
            "accountId",
            "backend",
            "workspaceId",
            "uid",
            "mounts",
            "network",
            "memoryBytes",
        ] {
            let mut value = serde_json::to_value(request()).unwrap();
            value[key] = json!(0);
            assert!(serde_json::from_value::<Request>(value).is_err());
        }
    }
    #[test]
    fn running_and_uncontained_results_cannot_be_forgotten() {
        let mut registry = Registry::new();
        let request = request();
        let id = request.id.clone();
        registry.reserved = 123;
        registry.runs.insert(
            id.clone(),
            Run {
                calls: None,
                workspace: None,
                request: serde_json::to_value(&request).unwrap(),
                profile: request.profile.clone(),
                state: "running".into(),
                result: None,
                cancelled: Arc::new(AtomicBool::new(false)),
                reservation: 123,
                output: [Vec::new(), Vec::new()],
                stream_id: sandcrab_core::new_uuid().unwrap(),
                completed_at: None,
                waiting: None,
                queue_wait_millis: 0,
            },
        );
        assert_eq!(registry.forget(&id), Err("RUN_ACTIVE"));
        registry.runs.get_mut(&id).unwrap().state = "closing".into();
        assert_eq!(registry.forget(&id), Err("RUN_ACTIVE"));
        registry.runs.get_mut(&id).unwrap().state = "succeeded".into();
        registry.forget(&id).unwrap();
        assert_eq!(registry.reserved, 0);
        assert!(registry.runs.is_empty());
    }

    #[test]
    fn expiry_releases_only_old_unpinned_terminal_output() {
        let now = Instant::now();
        let ttl = Duration::from_secs(2);
        let mut registry = Registry::new();
        for (index, (state, kept, age)) in [
            ("succeeded", false, 3),
            ("failed", false, 3),
            ("cancelled", false, 3),
            ("succeeded", true, 3),
            ("running", false, 3),
            ("closing", false, 3),
            ("succeeded", false, 1),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("00000000-0000-4000-8000-{index:012}");
            let mut run = Run::new(
                json!({"id":id,"keepResult":kept}),
                "python".into(),
                Arc::new(AtomicBool::new(false)),
                64,
                false,
            )
            .unwrap();
            run.state = state.into();
            run.completed_at = Some(now - Duration::from_secs(age));
            registry.runs.insert(id, run);
            registry.reserved += 64;
        }
        registry.active = 2;
        registry.expire_results(ttl, now);
        assert_eq!(registry.runs.len(), 4);
        assert_eq!(registry.reserved, 4 * 64);
        assert_eq!(registry.active, 2);
        registry.expire_results(ttl, now + Duration::from_secs(2));
        assert_eq!(registry.runs.len(), 3);
        assert_eq!(registry.reserved, 3 * 64);
        assert_eq!(registry.active, 2);
    }
}
