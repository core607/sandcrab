//! Bounded native transport for the existing persistent sandbox shell protocol.
use base64::{Engine, engine::general_purpose::STANDARD};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsFd, OwnedFd},
    process::{Child, ExitStatus},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
const MAX_FRAME: usize = 65536;
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    Cancelled,
    Timeout,
    OutputLimit,
    SandboxFailed,
}
#[derive(Debug)]
pub struct Captured {
    pub output: [Vec<u8>; 2],
    pub truncated: [bool; 2],
    limit: usize,
}
impl Captured {
    fn new(limit: usize) -> Self {
        Self {
            output: [Vec::new(), Vec::new()],
            truncated: [false, false],
            limit,
        }
    }
    fn append(&mut self, stream: usize, bytes: &[u8]) -> Result<(), EndReason> {
        let available = self.limit - self.output.iter().map(Vec::len).sum::<usize>();
        self.output[stream].extend_from_slice(&bytes[..available.min(bytes.len())]);
        if bytes.len() > available {
            self.truncated[stream] = true;
            Err(EndReason::OutputLimit)
        } else {
            Ok(())
        }
    }
    fn observe(
        &mut self,
        stream: usize,
        bytes: &[u8],
        output: &mut impl FnMut(usize, &[u8]),
    ) -> Result<(), EndReason> {
        let start = self.output[stream].len();
        let result = self.append(stream, bytes);
        if self.output[stream].len() != start {
            output(stream, &self.output[stream][start..]);
        }
        result
    }
}
#[derive(Debug)]
pub struct Run {
    pub reason: Option<EndReason>,
    pub exit_code: u8,
    pub shell_exited: bool,
    pub captured: Captured,
    pub ready_ms: u64,
    pub command_ms: Option<u64>,
}
/// A command's deadline includes startup. Output is bounded over both raw streams,
/// from one byte through 4 MiB; an invalid bound fails before sending the command.
pub struct Request<'a> {
    pub execution: &'a str,
    pub command: &'a str,
    pub timeout: Duration,
    pub output_limit: usize,
}
pub trait Process {
    fn take_stdio(&mut self) -> io::Result<(File, File, File)>;
    fn kill(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
}
impl Process for Child {
    fn take_stdio(&mut self) -> io::Result<(File, File, File)> {
        Ok((
            File::from(OwnedFd::from(self.stdin.take().ok_or_else(invalid)?)),
            File::from(OwnedFd::from(self.stdout.take().ok_or_else(invalid)?)),
            File::from(OwnedFd::from(self.stderr.take().ok_or_else(invalid)?)),
        ))
    }
    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }
    fn wait(&mut self) -> io::Result<ExitStatus> {
        Child::wait(self)
    }
}
impl Process for sandcrab_spawn::Child {
    fn take_stdio(&mut self) -> io::Result<(File, File, File)> {
        Ok((
            self.stdin.take().ok_or_else(invalid)?,
            self.stdout.take().ok_or_else(invalid)?,
            self.stderr.take().ok_or_else(invalid)?,
        ))
    }
    fn kill(&mut self) -> io::Result<()> {
        sandcrab_spawn::Child::kill(self)
    }
    fn wait(&mut self) -> io::Result<ExitStatus> {
        sandcrab_spawn::Child::wait(self)
    }
}

pub struct Channel<P: Process = Child> {
    child: P,
    input: File,
    output: File,
    diagnostic: File,
    buffer: Vec<u8>,
    ready: bool,
    output_open: bool,
    diagnostic_open: bool,
}
fn nonblocking(fd: &impl AsFd) -> io::Result<()> {
    Ok(fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?)
}
fn invalid() -> io::Error {
    io::Error::other("Invalid shell protocol")
}
enum Event {
    Frame(Value),
    Diagnostic(Vec<u8>),
}
impl<P: Process> Channel<P> {
    pub fn new(mut child: P) -> io::Result<Self> {
        let (input, output, diagnostic) = child.take_stdio()?;
        nonblocking(&input)?;
        nonblocking(&output)?;
        nonblocking(&diagnostic)?;
        Ok(Self {
            child,
            input,
            output,
            diagnostic,
            buffer: Vec::new(),
            ready: false,
            output_open: true,
            diagnostic_open: true,
        })
    }
    pub fn process(&mut self) -> &mut P {
        &mut self.child
    }
    /// Discard buffered output during unit shutdown; no frame can delay containment checks.
    pub fn drain(&mut self) -> io::Result<()> {
        self.buffer.clear();
        let mut bytes = [0; 8192];
        for stream in [
            &mut self.output as &mut dyn Read,
            &mut self.diagnostic as &mut dyn Read,
        ] {
            match stream.read(&mut bytes) {
                Ok(_) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    pub fn ready(&self) -> bool {
        self.ready
    }
    fn events(&mut self, wait: Duration) -> io::Result<Vec<Event>> {
        if !self.output_open && !self.diagnostic_open {
            return Err(invalid());
        }
        let mut result = Vec::new();
        let (output_ready, diagnostic_ready) = {
            let mut pollers = Vec::new();
            if self.output_open {
                pollers.push(PollFd::new(&self.output, PollFlags::IN));
            }
            if self.diagnostic_open {
                pollers.push(PollFd::new(&self.diagnostic, PollFlags::IN));
            }
            let timeout = Timespec::try_from(wait).map_err(|_| invalid())?;
            poll(&mut pollers, Some(&timeout))?;
            let ready = |value: &PollFd<'_>| {
                value
                    .revents()
                    .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            };
            (
                self.output_open && ready(&pollers[0]),
                self.diagnostic_open && ready(&pollers[usize::from(self.output_open)]),
            )
        };
        if output_ready {
            let mut bytes = [0; 8192];
            match self.output.read(&mut bytes) {
                Ok(0) => self.output_open = false,
                Ok(size) => self.buffer.extend_from_slice(&bytes[..size]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error),
            }
            while let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
                if end > MAX_FRAME {
                    return Err(invalid());
                }
                let value = super::parse(&self.buffer[..end]).map_err(|_| invalid())?;
                self.buffer.drain(..end + 1);
                result.push(Event::Frame(value));
            }
            if self.buffer.len() > MAX_FRAME {
                return Err(invalid());
            }
        }
        if diagnostic_ready {
            let mut bytes = [0; 8192];
            match self.diagnostic.read(&mut bytes) {
                Ok(0) => self.diagnostic_open = false,
                Ok(size) => result.push(Event::Diagnostic(bytes[..size].to_vec())),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error),
            }
        }
        if result.is_empty() && !self.output_open && !self.diagnostic_open {
            return Err(invalid());
        }
        Ok(result)
    }
    /// Observers receive only bytes retained under the combined output limit, before the
    /// final outcome is known. They run synchronously and must not wait for command completion.
    pub fn execute(
        &mut self,
        request: Request<'_>,
        cancelled: &AtomicBool,
        on_ready: impl FnOnce(),
        mut on_output: impl FnMut(usize, &[u8]),
    ) -> Run {
        let Request {
            execution,
            command,
            timeout,
            output_limit,
        } = request;
        let started = Instant::now();
        let deadline = started + timeout;
        let mut command_started = self.ready.then(Instant::now);
        let mut captured = Captured::new(output_limit.min(MAX_OUTPUT));
        let check = || {
            if cancelled.load(Ordering::SeqCst) {
                Err(EndReason::Cancelled)
            } else if Instant::now() >= deadline {
                Err(EndReason::Timeout)
            } else {
                Ok(())
            }
        };
        let result = (|| -> Result<(u8, bool), EndReason> {
            if !(1..=MAX_OUTPUT).contains(&output_limit) {
                return Err(EndReason::SandboxFailed);
            }
            while !self.ready {
                check()?;
                for event in self
                    .events(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50)),
                    )
                    .map_err(|_| EndReason::SandboxFailed)?
                {
                    match event {
                        Event::Diagnostic(bytes) => captured.observe(1, &bytes, &mut on_output)?,
                        Event::Frame(value)
                            if !self.ready
                                && value == json!({"kind":"ready","protocol":"shell-v1"}) =>
                        {
                            self.ready = true;
                            command_started = Some(Instant::now());
                        }
                        Event::Frame(_) => return Err(EndReason::SandboxFailed),
                    }
                }
            }
            on_ready();
            let mut frame = serde_json::to_vec(&json!({"executionId":execution,"command":command}))
                .map_err(|_| EndReason::SandboxFailed)?;
            frame.push(b'\n');
            let mut position = 0;
            while position < frame.len() {
                check()?;
                let mut pollers = [PollFd::new(&self.input, PollFlags::OUT)];
                poll(
                    &mut pollers,
                    Some(&Timespec::try_from(Duration::from_millis(50)).unwrap()),
                )
                .map_err(|_| EndReason::SandboxFailed)?;
                if pollers[0]
                    .revents()
                    .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
                {
                    return Err(EndReason::SandboxFailed);
                }
                if !pollers[0].revents().contains(PollFlags::OUT) {
                    continue;
                }
                match self.input.write(&frame[position..]) {
                    Ok(0) => return Err(EndReason::SandboxFailed),
                    Ok(size) => position += size,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                    Err(_) => return Err(EndReason::SandboxFailed),
                }
            }
            loop {
                check()?;
                for event in self
                    .events(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50)),
                    )
                    .map_err(|_| EndReason::SandboxFailed)?
                {
                    let value = match event {
                        Event::Diagnostic(bytes) => {
                            captured.observe(1, &bytes, &mut on_output)?;
                            continue;
                        }
                        Event::Frame(value) => value,
                    };
                    let object = value.as_object().ok_or(EndReason::SandboxFailed)?;
                    if value["executionId"] != execution {
                        return Err(EndReason::SandboxFailed);
                    }
                    match value["kind"].as_str() {
                        Some("output") => {
                            if object.len() != 4 || !object.contains_key("data") {
                                return Err(EndReason::SandboxFailed);
                            }
                            let index = match value["stream"].as_str() {
                                Some("stdout") => 0,
                                Some("stderr") => 1,
                                _ => return Err(EndReason::SandboxFailed),
                            };
                            let bytes = STANDARD
                                .decode(value["data"].as_str().ok_or(EndReason::SandboxFailed)?)
                                .map_err(|_| EndReason::SandboxFailed)?;
                            if bytes.len() > 8192 {
                                return Err(EndReason::SandboxFailed);
                            }
                            captured.observe(index, &bytes, &mut on_output)?;
                        }
                        Some("complete") => {
                            if object.len() != 4 {
                                return Err(EndReason::SandboxFailed);
                            }
                            let code = value["exitCode"]
                                .as_u64()
                                .filter(|v| *v <= 255)
                                .ok_or(EndReason::SandboxFailed)?;
                            let exited = value["shellExited"]
                                .as_bool()
                                .ok_or(EndReason::SandboxFailed)?;
                            return Ok((code as u8, exited));
                        }
                        _ => return Err(EndReason::SandboxFailed),
                    }
                }
            }
        })();
        let ended = Instant::now();
        let (reason, exit_code, shell_exited) = match result {
            Ok((code, exited)) => (None, code, exited),
            Err(reason) => (
                Some(reason),
                if reason == EndReason::Timeout {
                    124
                } else {
                    137
                },
                true,
            ),
        };
        Run {
            reason,
            exit_code,
            shell_exited,
            captured,
            ready_ms: command_started
                .unwrap_or(ended)
                .duration_since(started)
                .as_millis() as u64,
            command_ms: command_started.map(|time| ended.duration_since(time).as_millis() as u64),
        }
    }
}
impl<P: Process> Drop for Channel<P> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Command, Stdio},
        sync::Arc,
        thread,
    };
    const EXEC: &str = "11111111-1111-1111-1111-111111111111";
    fn execute(
        channel: &mut Channel,
        execution: &str,
        command: &str,
        timeout: Duration,
        cancelled: &AtomicBool,
        on_ready: impl FnOnce(),
    ) -> Run {
        channel.execute(
            Request {
                execution,
                command,
                timeout,
                output_limit: MAX_OUTPUT,
            },
            cancelled,
            on_ready,
            |_, _| {},
        )
    }
    fn helper(body: &str) -> Channel {
        let child = Command::new("/bin/sh")
            .args(["-c", body])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Channel::new(child).unwrap()
    }
    #[test]
    fn mismatched_ready_fails_before_dispatch() {
        for greeting in [
            r#"{"kind":"ready"}"#,
            r#"{"kind":"ready","protocol":"shell-v2"}"#,
            r#"{"kind":"ready","protocol":"shell-v1","other":1}"#,
        ] {
            let mut channel = helper(&format!(r#"printf '%s\n' '{greeting}'; read -r ignored"#));
            let result = execute(
                &mut channel,
                EXEC,
                "true",
                Duration::from_secs(1),
                &AtomicBool::new(false),
                || panic!("incompatible agent accepted"),
            );
            assert_eq!(result.reason, Some(EndReason::SandboxFailed));
            assert!(!channel.ready());
        }
    }

    #[test]
    fn completion_captures_output_and_exit_status() {
        let mut channel = helper(
            r#"printf '%s\n' '{"kind":"ready","protocol":"shell-v1"}'; read -r request; printf '%s\n' '{"kind":"output","executionId":"11111111-1111-1111-1111-111111111111","stream":"stdout","data":"aGVsbG8="}' '{"kind":"complete","executionId":"11111111-1111-1111-1111-111111111111","exitCode":17,"shellExited":false}'; read -r ignored"#,
        );
        let result = execute(
            &mut channel,
            EXEC,
            "true",
            Duration::from_secs(1),
            &AtomicBool::new(false),
            || {},
        );
        assert_eq!(result.reason, None);
        assert_eq!(result.exit_code, 17);
        assert!(!result.shell_exited);
        assert_eq!(result.captured.output[0], b"hello");
        assert!(!result.captured.truncated[0]);
        assert!(result.ready_ms < 1000 && result.command_ms.is_some());
        assert!(channel.ready());
        assert!(channel.process().try_wait().unwrap().is_none());
    }
    #[test]
    fn a_smaller_request_limit_bounds_both_streams() {
        let mut channel = helper(
            r#"printf '%s\n' '{"kind":"ready","protocol":"shell-v1"}'; read -r request; printf '%s\n' '{"kind":"output","executionId":"11111111-1111-1111-1111-111111111111","stream":"stdout","data":"YWJj"}' '{"kind":"output","executionId":"11111111-1111-1111-1111-111111111111","stream":"stderr","data":"ZGVm"}'; read -r ignored"#,
        );
        let mut observed = [Vec::new(), Vec::new()];
        let result = channel.execute(
            Request {
                execution: EXEC,
                command: "true",
                timeout: Duration::from_secs(1),
                output_limit: 5,
            },
            &AtomicBool::new(false),
            || {},
            |stream, bytes| observed[stream].extend_from_slice(bytes),
        );
        assert_eq!(result.reason, Some(EndReason::OutputLimit));
        assert_eq!(result.captured.output, [b"abc".to_vec(), b"de".to_vec()]);
        assert_eq!(result.captured.truncated, [false, true]);
        assert_eq!(observed, result.captured.output);
    }

    #[test]
    fn output_observer_can_cancel_before_completion() {
        // The helper never completes: observing its first byte must interrupt the wait.
        let mut channel = helper(
            r#"printf '%s\n' '{"kind":"ready","protocol":"shell-v1"}'; read -r request; printf '%s\n' '{"kind":"output","executionId":"11111111-1111-1111-1111-111111111111","stream":"stdout","data":"eA=="}'; read -r ignored"#,
        );
        let cancelled = AtomicBool::new(false);
        let result = channel.execute(
            Request {
                execution: EXEC,
                command: "true",
                timeout: Duration::from_secs(1),
                output_limit: 8,
            },
            &cancelled,
            || {},
            |stream, bytes| {
                assert_eq!((stream, bytes), (0, &b"x"[..]));
                cancelled.store(true, Ordering::SeqCst);
            },
        );
        assert_eq!(result.reason, Some(EndReason::Cancelled));
        assert_eq!(result.captured.output[0], b"x");
    }

    #[test]
    fn a_foreign_execution_frame_fails_closed() {
        let mut channel = helper(
            r#"printf '%s\n' '{"kind":"ready","protocol":"shell-v1"}'; read -r request; printf '%s\n' '{"kind":"complete","executionId":"wrong","exitCode":0,"shellExited":false}'; read -r ignored"#,
        );
        let result = execute(
            &mut channel,
            EXEC,
            "true",
            Duration::from_secs(1),
            &AtomicBool::new(false),
            || {},
        );
        assert_eq!(result.reason, Some(EndReason::SandboxFailed));
    }
    #[test]
    fn a_closed_shell_input_does_not_wait_for_the_command_timeout() {
        let mut channel = helper(
            r#"printf '%s\n' '{"kind":"ready","protocol":"shell-v1"}'; sleep 0.05; exec 0<&-; sleep 2"#,
        );
        // Escaping keeps the command within 64 KiB while its frame fills the Linux pipe.
        let command = "\n".repeat(65536);
        let started = Instant::now();
        let result = execute(
            &mut channel,
            EXEC,
            &command,
            Duration::from_millis(800),
            &AtomicBool::new(false),
            || {},
        );
        assert_eq!(result.reason, Some(EndReason::SandboxFailed));
        assert!(started.elapsed() < Duration::from_millis(500));
    }
    #[test]
    fn cancellation_and_timeout_interrupt_a_wait() {
        for cancel in [false, true] {
            let mut channel = helper(
                r#"printf '%s\n' '{"kind":"ready","protocol":"shell-v1"}'; read -r request; read -r ignored"#,
            );
            let flag = Arc::new(AtomicBool::new(false));
            let signaller = flag.clone();
            let update = thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                signaller.store(cancel, Ordering::SeqCst);
            });
            let result = execute(
                &mut channel,
                EXEC,
                "true",
                Duration::from_millis(100),
                &flag,
                || {},
            );
            update.join().unwrap();
            assert_eq!(
                result.reason,
                Some(if cancel {
                    EndReason::Cancelled
                } else {
                    EndReason::Timeout
                })
            );
        }
    }
    #[test]
    fn output_never_exceeds_the_combined_bound() {
        let mut capture = Captured::new(MAX_OUTPUT);
        capture.append(0, &vec![b'x'; MAX_OUTPUT - 2]).unwrap();
        assert_eq!(capture.append(1, b"more"), Err(EndReason::OutputLimit));
        assert_eq!(
            capture.output[0].len() + capture.output[1].len(),
            MAX_OUTPUT
        );
        assert!(capture.truncated[1]);
    }
}
