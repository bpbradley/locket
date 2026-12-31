//! Process lifecycle management and signal proxying.
//!
//! Implements the `ProcessManager`, which spawns and manages
//! a child process with a dynamically resolved environment.
//! It listens for filesystem events via the `EventHandler` trait,
//! and restarts the child process when relevant changes occur.

use crate::{
    binding::EnvKey,
    env::{EnvError, EnvManager},
    events::{Changes, EventHandler, Handled, HandlerError, Watches},
    provider::ProviderError,
};
use async_trait::async_trait;
use futures::future::{self, BoxFuture};
use nix::sys::{
    signal::{self, Signal},
    termios::{SetArg, Termios, tcgetattr, tcsetattr},
};
use nix::unistd::Pid;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::process::ExitStatus;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// Errors specific to process lifecycle management.
#[derive(Debug, Error)]
pub enum ProcessError {
    #[error(transparent)]
    Env(#[from] EnvError),

    #[error("process I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("child process exited with status {0}")]
    Exited(ExitStatus),

    #[error("child process terminated by signal")]
    Signaled,

    #[error("invalid command: {0}")]
    InvalidCommand(String),
}

impl ProcessError {
    pub fn from_status(status: ExitStatus) -> Result<(), Self> {
        if status.success() {
            Ok(())
        } else {
            Err(Self::Exited(status))
        }
    }
}

/// Represents a shell command to be executed, including the program and its arguments.
/// The arguments may be empty, but at least a program must be specified.
#[derive(Debug, Clone)]
pub struct ShellCommand {
    program: String,
    args: Vec<String>,
}

impl ShellCommand {
    pub fn new(program: String, args: Vec<String>) -> Self {
        Self { program, args }
    }

    pub fn try_from_vec(mut raw: Vec<String>) -> Result<Self, ProcessError> {
        if raw.is_empty() {
            return Err(ProcessError::InvalidCommand(
                "No program specified".to_string(),
            ));
        }
        let program = raw.remove(0);
        Ok(Self { program, args: raw })
    }
}

impl TryFrom<Vec<String>> for ShellCommand {
    type Error = ProcessError;

    fn try_from(value: Vec<String>) -> Result<Self, Self::Error> {
        Self::try_from_vec(value)
    }
}

impl From<ShellCommand> for Vec<String> {
    fn from(cmd: ShellCommand) -> Self {
        let mut v = vec![cmd.program];
        v.extend(cmd.args);
        v
    }
}

impl std::fmt::Display for ShellCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.program, self.args.join(" "))
    }
}

/// Default timeout for waiting for a child process to exit gracefully after SIGTERM.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
pub struct ProcessTimeout(pub Duration);

impl Serialize for ProcessTimeout {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl TryFrom<String> for ProcessTimeout {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
            .map_err(|e: humantime::DurationError| e.to_string())
    }
}

/// Defaults to seconds if no unit specified, otherwise uses humantime parsing.
impl FromStr for ProcessTimeout {
    type Err = humantime::DurationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(s) = s.parse::<u64>() {
            return Ok(ProcessTimeout(Duration::from_secs(s)));
        }
        let duration = humantime::parse_duration(s)?;
        Ok(ProcessTimeout(duration))
    }
}

impl std::fmt::Display for ProcessTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", humantime::format_duration(self.0))
    }
}

impl From<ProcessTimeout> for Duration {
    fn from(val: ProcessTimeout) -> Self {
        val.0
    }
}

impl Default for ProcessTimeout {
    fn default() -> Self {
        ProcessTimeout(Duration::from_secs(30))
    }
}

enum ProcessState {
    Idle,
    Running {
        /// The OS PID of the currently running child process.
        pid: Pid,
        /// Indicates whether the child process is still alive.
        alive: Arc<AtomicBool>,
        /// Background task that forwards OS signals to the child.
        forwarder: JoinHandle<()>,
        /// Background task that waits for the child to exit.
        monitor: JoinHandle<()>,
        /// Channel to notify the main loop when the child exits.
        exit_rx: watch::Receiver<Option<ExitStatus>>,
    },
}

/// Manages a child process, restarting it when the environment changes.
///
/// It spawns the child process with the resolved environment
/// from the provided `EnvManager`. When file system events are
/// detected, it checks if the environment has changed, and if so,
/// it restarts the child process with the new environment.
///
/// It also forwards signals received by the parent to the child process, or process group.
/// There are some differences in behavior when running in interactive mode, namely that
/// stdin/stdout/stderr are inherited directly, and signals are sent to the specific child process
/// rather than the process group.
pub struct ProcessManager {
    env: EnvManager,
    cmd: ShellCommand,
    env_hash: u64,
    /// Whether the env files changed and could not be resolved since.
    stale: bool,
    state: ProcessState,
    /// Saved terminal state (for restoring TTY after child exit).
    termios: Option<Mutex<Termios>>,
    interactive: bool,
    timeout: Duration,
    /// No child is started once this is cancelled.
    stopping: CancellationToken,
}

impl ProcessManager {
    pub fn new(
        env: EnvManager,
        cmd: ShellCommand,
        interactive: bool,
        timeout: impl Into<Duration>,
        stopping: CancellationToken,
    ) -> Self {
        let termios = if interactive {
            tcgetattr(std::io::stdin()).ok().map(Mutex::new)
        } else {
            None
        };
        ProcessManager {
            env,
            cmd,
            env_hash: 0,
            stale: false,
            state: ProcessState::Idle,
            termios,
            interactive,
            timeout: timeout.into(),
            stopping,
        }
    }

    fn hash_env(map: &HashMap<EnvKey, secrecy::SecretString>) -> u64 {
        let mut hasher = DefaultHasher::new();
        let mut keys: Vec<_> = map.keys().collect();
        keys.sort();
        for k in keys {
            k.hash(&mut hasher);
            map.get(k).unwrap().expose_secret().hash(&mut hasher);
        }
        hasher.finish()
    }

    fn spawn_forwarder(target: Pid, interactive: bool) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut signals = vec![
                (SignalKind::interrupt(), Signal::SIGINT, "SIGINT"),
                (SignalKind::terminate(), Signal::SIGTERM, "SIGTERM"),
                (SignalKind::hangup(), Signal::SIGHUP, "SIGHUP"),
                (SignalKind::quit(), Signal::SIGQUIT, "SIGQUIT"),
                (SignalKind::user_defined1(), Signal::SIGUSR1, "SIGUSR1"),
                (SignalKind::user_defined2(), Signal::SIGUSR2, "SIGUSR2"),
                (SignalKind::window_change(), Signal::SIGWINCH, "SIGWINCH"),
            ];

            // In interactive mode, we don't forward SIGINT and SIGQUIT
            // as they are handled directly by stdin in interactive mode.
            if interactive {
                signals.retain(|(_, sig, _)| *sig != Signal::SIGINT && *sig != Signal::SIGQUIT);
            }

            let (tx, mut rx) = tokio::sync::mpsc::channel(32);

            for (kind, sig, name) in signals {
                match signal(kind) {
                    Ok(mut stream) => {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            while stream.recv().await.is_some() {
                                if tx.send((sig, name)).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) => tracing::warn!("failed to register listener for {}: {}", name, e),
                }
            }

            // Forwarding Loop
            while let Some((sig, name)) = rx.recv().await {
                debug!("forwarding {} to process {}", name, target);
                if signal::kill(target, sig).is_err() {
                    break;
                }
            }
        })
    }

    fn reset_tty(&self) {
        if let Some(mutex) = &self.termios
            && let Ok(guard) = mutex.lock()
        {
            let _ = tcsetattr(std::io::stdin(), SetArg::TCSANOW, &guard);
        }
    }

    async fn restart(
        &mut self,
        env_map: &HashMap<EnvKey, secrecy::SecretString>,
    ) -> Result<(), ProcessError> {
        self.stop().await;
        if self.stopping.is_cancelled() {
            debug!("asked to stop; the command is not started again");
            return Ok(());
        }

        let mut command = Command::new(&self.cmd.program);
        command.args(&self.cmd.args);
        command.envs(env_map.iter().map(|(k, v)| (k.as_ref(), v.expose_secret())));
        if self.interactive {
            command.stdin(std::process::Stdio::inherit());
            command.stdout(std::process::Stdio::inherit());
            command.stderr(std::process::Stdio::inherit());
        } else {
            command.process_group(0);
            command.stdin(std::process::Stdio::null());
        }

        // We handle killing manually via target in stop() and Drop
        command.kill_on_drop(false);

        info!(cmd = ?self.cmd, "Spawning child process");
        let mut child = command.spawn()?;
        let child_id = child.id();

        let (tx, rx) = watch::channel(None);
        let alive = Arc::new(AtomicBool::new(true));
        let alive_clone = alive.clone();

        let monitor = tokio::spawn(async move {
            match child.wait().await {
                Ok(status) => {
                    alive_clone.store(false, Ordering::SeqCst);
                    info!("Child process exited: {}", status);
                    let _ = tx.send(Some(status));
                }
                Err(e) => {
                    alive_clone.store(false, Ordering::SeqCst);
                    error!("Monitor failed to wait on child: {}", e);
                }
            }
        });

        if let Some(id) = child_id {
            let pid = if self.interactive {
                Pid::from_raw(id as i32)
            } else {
                Pid::from_raw(-(id as i32))
            };
            let forwarder = Self::spawn_forwarder(pid, self.interactive);

            self.state = ProcessState::Running {
                pid,
                alive,
                forwarder,
                monitor,
                exit_rx: rx,
            };
        } else {
            return Err(ProcessError::InvalidCommand(
                "Failed to get child pid (process exited immediately?)".into(),
            ));
        }

        Ok(())
    }

    pub async fn start(&mut self) -> Result<(), ProcessError> {
        let env = self.env.resolve().await?;
        self.env_hash = Self::hash_env(&env);
        self.restart(&env).await?;
        Ok(())
    }

    /// Restarts the child if its environment has changed. One that cannot be
    /// resolved leaves the child as it is.
    async fn refresh(&mut self) {
        let resolved = match self.env.reload().await {
            Ok(resolved) => resolved,
            Err(EnvError::Provider(ProviderError::Interrupted)) => {
                debug!("stopped before the environment was reloaded");
                return;
            }
            Err(e) => {
                error!("Failed to reload environment: {}", e);
                return;
            }
        };
        self.stale = false;

        let new_hash = Self::hash_env(&resolved);
        if new_hash == self.env_hash {
            debug!("Files changed but resolved environment is identical; skipping restart");
            return;
        }
        if self.has_exited() {
            debug!("the command has ended by itself; it is not started again");
            return;
        }
        self.env_hash = new_hash;
        info!("Environment changed, restarting process...");

        if let Err(e) = self.restart(&resolved).await {
            error!("Failed to restart process: {}", e);
        }
    }

    /// Whether [`EventHandler::wait`] has an exit to report.
    fn has_exited(&self) -> bool {
        matches!(&self.state, ProcessState::Running { exit_rx, .. } if exit_rx.borrow().is_some())
    }

    pub async fn stop(&mut self) {
        let old_state = std::mem::replace(&mut self.state, ProcessState::Idle);

        if let ProcessState::Running {
            pid,
            alive,
            forwarder,
            mut monitor,
            ..
        } = old_state
        {
            forwarder.abort();

            if alive.load(Ordering::SeqCst) {
                debug!("Stopping process {:?}", pid);

                if let Err(e) = signal::kill(pid, Signal::SIGTERM) {
                    debug!("Failed to send SIGTERM: {}", e);
                }

                let sleep = tokio::time::sleep(self.timeout);
                tokio::pin!(sleep);

                let mut interrupt =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                        .expect("failed to install interrupt handler");

                let mut finished = false;

                tokio::select! {
                    res = &mut monitor => {
                        match res {
                            Ok(_) => debug!("Child exited gracefully"),
                            Err(e) => error!("Monitor task failed: {}", e),
                        }
                        finished = true;
                    }
                    _ = &mut sleep => {
                        warn!("Child timed out after {:?}, sending SIGKILL", self.timeout);
                        let _ = signal::kill(pid, Signal::SIGKILL);
                    }
                    _ = interrupt.recv() => {
                        warn!("Received Ctrl+C during shutdown, sending SIGKILL");
                        let _ = signal::kill(pid, Signal::SIGKILL);
                    }
                }

                // MUST await it to ensure the zombie is reaped.
                // Since we just sent SIGKILL, this await should return immediately.
                if !finished && let Err(e) = monitor.await {
                    error!("Failed to join monitor task after kill: {}", e);
                }
            } else {
                debug!("Process {:?} already exited, don't need to terminate.", pid);
                if let Err(e) = monitor.await {
                    debug!("Monitor task join error: {:?}", e);
                }
            }

            self.reset_tty();
        }
    }
}

impl Drop for ProcessManager {
    fn drop(&mut self) {
        if let ProcessState::Running {
            pid,
            alive,
            forwarder,
            monitor,
            ..
        } = &mut self.state
        {
            forwarder.abort();
            monitor.abort();

            // Last Resort Kill
            // Since using kill_on_drop(false), aborting the monitor drops the Child
            // but DOES NOT kill the process. We must do it manually.
            if alive.load(Ordering::SeqCst) {
                debug!("ProcessManager dropped, force killing PID {:?}", pid);
                let _ = signal::kill(*pid, Signal::SIGKILL);
            }
            self.reset_tty();
        }
    }
}

#[async_trait]
impl EventHandler for ProcessManager {
    fn watches(&self) -> Watches {
        let mut watches = Watches::default();
        for file in self.env.files() {
            watches.file(file.clone());
        }
        watches
    }

    async fn handle(&mut self, changes: &Changes) -> Result<Handled, HandlerError> {
        if !changes.affects(|path| self.env.tracks(path)) {
            return Ok(Handled::Ignored);
        }
        self.stale = true;
        self.refresh().await;
        Ok(Handled::Acted)
    }

    fn unfinished(&self) -> bool {
        self.stale
    }

    async fn retry(&mut self) -> Result<(), HandlerError> {
        if self.stale {
            self.refresh().await;
        }
        Ok(())
    }

    /// Completes when the child exits.
    fn wait(&self) -> BoxFuture<'static, Result<(), HandlerError>> {
        let ProcessState::Running { exit_rx, .. } = &self.state else {
            return Box::pin(future::pending());
        };
        let mut rx = exit_rx.clone();
        Box::pin(async move {
            let _ = rx.wait_for(|val| val.is_some()).await;
            let status = *rx.borrow();
            match status {
                Some(status) => HandlerError::from_status(status),
                None => future::pending().await,
            }
        })
    }

    async fn cleanup(&mut self) {
        self.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvPlan;
    use crate::events::FsEvent;
    use crate::path::AbsolutePath;
    use crate::testing::{Fixture, MockProvider, wait_for_content};
    use std::path::Path;

    /// Runs `script` with the environment in `env_file`.
    fn command(env_file: &Path, script: String, stopping: CancellationToken) -> ProcessManager {
        let plan = EnvPlan::new(vec![format!("@{}", env_file.display()).parse().unwrap()]).unwrap();
        ProcessManager::new(
            EnvManager::new(plan, Arc::new(MockProvider::default())),
            ShellCommand::new("sh".into(), vec!["-c".into(), script]),
            false,
            Duration::from_secs(5),
            stopping,
        )
    }

    fn touched(path: &Path) -> Changes {
        Changes::from_iter([FsEvent::Changed(AbsolutePath::new(path))])
    }

    #[tokio::test]
    async fn the_child_restarts_only_when_its_environment_changes() {
        let fx = Fixture::new();
        let env_file = fx.write("app.env", "FOO=1\n");
        let starts = fx.root().join("starts");
        let record_start = format!("echo \"$FOO\" >> {}; exec sleep 30", starts.display());
        let mut process = command(&env_file, record_start, CancellationToken::new());
        let changed = touched(&env_file);
        let sibling = touched(&fx.root().join("other.env"));

        process.start().await.unwrap();
        wait_for_content(&starts, Some("1\n")).await;

        std::fs::write(&env_file, "# rewritten, same variables\nFOO=1\n").unwrap();
        process.handle(&changed).await.unwrap();
        std::fs::write(&env_file, "FOO=2\n").unwrap();
        process.handle(&sibling).await.unwrap();
        std::fs::write(&env_file, "FOO=3\n").unwrap();
        process.handle(&changed).await.unwrap();

        // A restart for the unchanged rewrite would have recorded "1" twice,
        // and one for the file beside the env file would have recorded "2".
        wait_for_content(&starts, Some("1\n3\n")).await;
        process.cleanup().await;
    }

    #[tokio::test]
    async fn a_child_that_has_ended_is_not_started_again() {
        let fx = Fixture::new();
        let env_file = fx.write("app.env", "STATUS=42\n");
        let script = "exit $STATUS".to_string();
        let mut process = command(&env_file, script, CancellationToken::new());
        process.start().await.unwrap();
        process.wait().await.unwrap_err();

        std::fs::write(&env_file, "STATUS=0\n").unwrap();
        process.handle(&touched(&env_file)).await.unwrap();

        let ended = process.wait().await;
        assert!(
            matches!(&ended, Err(HandlerError::Exited(status)) if status.code() == Some(42)),
            "{ended:?}"
        );
    }

    #[tokio::test]
    async fn no_child_is_started_after_a_stop_was_asked_for() {
        let fx = Fixture::new();
        let env_file = fx.write("app.env", "FOO=1\n");
        let stopping = CancellationToken::new();
        let mut process = command(&env_file, "exec sleep 30".to_string(), stopping.clone());
        process.start().await.unwrap();

        stopping.cancel();
        std::fs::write(&env_file, "FOO=2\n").unwrap();
        process.handle(&touched(&env_file)).await.unwrap();

        assert!(matches!(process.state, ProcessState::Idle));
    }
}
