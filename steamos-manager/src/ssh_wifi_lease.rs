/*
 * Copyright © 2026 Valve Software
 *
 * SPDX-License-Identifier: MIT
 */

//! Holds a NetworkManager Wi-Fi performance lease while anyone has a terminal
//! open over a remote login, so typing over ssh doesn't stall on Wi-Fi power
//! save. Logins without a terminal (`ssh host cmd`, scp, rsync, port forwards)
//! don't take it.
//!
//! The root daemon takes the lease on the user's behalf because NetworkManager
//! only grants one to a caller in a local session (or root), and ssh logins
//! have none. The lease belongs to the daemon's bus connection, which holds no
//! other.

use anyhow::{Result, bail};
use inotify::{EventStream, Inotify, WatchMask};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::fd::OwnedFd;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::{Sender, channel};
use tokio::task::JoinSet;
use tokio::time::{Instant, interval_at, sleep_until};
use tokio_stream::StreamExt;
use tracing::{debug, info, warn};
use zbus::Connection;
use zbus::fdo::{self, DBusProxy};
use zbus::names::OwnedUniqueName;
use zbus::proxy::CacheProperties;
use zbus::zvariant::{OwnedObjectPath, Value};

use crate::Service;

const LOGIN1: &str = "org.freedesktop.login1";
const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";

const LEASE_MODE: &str = "interactive";
const LEASE_REASON: &str = "remote login session";

const PTS: &str = "/dev/pts";

// A pty appears in /dev/pts during the open() that creates it, before the fd is
// in the opener's table, so a rescan waits this long after any change there
const PTY_SETTLE: Duration = Duration::from_millis(100);

const RESEND_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(10)
};

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
trait LoginManager {
    fn list_sessions(&self) -> zbus::Result<Vec<(String, u32, String, String, OwnedObjectPath)>>;

    #[zbus(signal)]
    fn session_new(&self, id: String, path: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    fn session_removed(&self, id: String, path: OwnedObjectPath) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1"
)]
trait LoginSession {
    #[zbus(property)]
    fn service(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn remote(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn leader(&self) -> zbus::Result<u32>;

    #[zbus(property)]
    fn scope(&self) -> zbus::Result<String>;
}

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait SystemdUnitProcesses {
    fn get_unit_processes(&self, unit: &str) -> zbus::Result<Vec<(String, u32, String)>>;
}

// Valve's NetworkManager patch. Both calls are idempotent, so the call for the
// state we want is always the right one to send.
#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait NetworkManagerLease {
    fn acquire_wifi_performance_lease(
        &self,
        mode: &str,
        reason: &str,
        options: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;

    fn release_wifi_performance_lease(&self) -> zbus::Result<()>;
}

// steamos-manager also ships with NetworkManager builds that don't have
// performance leases. GDBus answers an unknown method on a known interface
// with UnknownMethod.
fn is_missing_lease_api(err: &zbus::Error) -> bool {
    match err {
        zbus::Error::MethodError(name, _, _) => {
            name.as_str() == "org.freedesktop.DBus.Error.UnknownMethod"
        }
        zbus::Error::FDO(err) => matches!(**err, fdo::Error::UnknownMethod(_)),
        _ => false,
    }
}

// Only a pty master's fdinfo has tty-index
async fn holds_pty_master(pid: u32) -> Result<bool> {
    let mut fds = match tokio::fs::read_dir(format!("/proc/{pid}/fdinfo")).await {
        Ok(fds) => fds,
        // Exited since the listing
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    while let Some(fd) = fds.next_entry().await? {
        match tokio::fs::read_to_string(fd.path()).await {
            Ok(info) if info.lines().any(|line| line.starts_with("tty-index:")) => {
                return Ok(true);
            }
            Ok(_) => (),
            // Closed since the listing
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

async fn session_holds_pty_master(connection: &Connection, scope: &str) -> Result<bool> {
    let systemd = SystemdUnitProcessesProxy::new(connection).await?;
    for (_, pid, _) in systemd.get_unit_processes(scope).await? {
        if holds_pty_master(pid).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

// A pidfd for the leader of a remote login that is still connected and, for
// sshd when is_pty_required, has a terminal open; None for any other session
async fn remote_login_leader(
    connection: &Connection,
    path: OwnedObjectPath,
    is_pty_required: bool,
) -> Result<Option<OwnedFd>> {
    let session = LoginSessionProxy::builder(connection)
        .path(path)?
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let is_sshd = session.service().await? == "sshd";
    if !is_sshd && !session.remote().await? {
        return Ok(None);
    }
    // The leader is sshd's process for this connection and exits when the
    // connection ends. The session then stays "closing" for as long as the
    // user left processes running in it (KillUserProcesses=no), and logind
    // sends no PropertiesChanged for that (systemd 257), so the leader's exit
    // is the only prompt sign of a logout.
    let leader_pid = session.leader().await?;
    let Some(leader) = Pid::from_raw(leader_pid.try_into()?) else {
        return Ok(None);
    };
    let pidfd = match pidfd_open(leader, PidfdFlags::NONBLOCK) {
        Ok(pidfd) => pidfd,
        Err(Errno::SRCH) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // Checked after opening the pidfd, so that a reused PID can't stand in for
    // a leader that already exited
    if session.state().await? == "closing" {
        return Ok(None);
    }
    // Open pty masters in the session are what tell a terminal from an idle
    // connection. sshd's privileged process, the leader, holds the master of
    // every pty it allocates until that channel closes; VS Code's Remote-SSH
    // connects without one and its server, in the same session, opens the
    // terminals. With connection sharing, one connection carries every window
    // to the host and outlives them, and logind's TTY names at most one of
    // them (OpenSSH 10, systemd 257).
    if is_sshd
        && is_pty_required
        && !session_holds_pty_master(connection, &session.scope().await?).await?
    {
        return Ok(None);
    }
    Ok(Some(pidfd))
}

async fn wait_for_exit(pidfd: OwnedFd, leader_exited: Sender<()>) {
    match AsyncFd::new(pidfd) {
        Ok(pidfd) => {
            let _ = pidfd.readable().await;
            // A full channel already has a rescan pending
            let _ = leader_exited.try_send(());
        }
        // The session still ends the lease when logind removes it
        Err(e) => warn!("Couldn't watch a remote login's leader: {e}"),
    }
}

async fn send_lease_call(
    connection: &Connection,
    nm_owner: &str,
    is_lease_wanted: bool,
) -> zbus::Result<()> {
    let nm = NetworkManagerLeaseProxy::builder(connection)
        .destination(nm_owner)?
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    if is_lease_wanted {
        nm.acquire_wifi_performance_lease(LEASE_MODE, LEASE_REASON, HashMap::new())
            .await
    } else {
        nm.release_wifi_performance_lease().await
    }
}

fn watch_ptys() -> Result<EventStream<[u8; 512]>> {
    let events = Inotify::init()?.into_event_stream([0; 512])?;
    events
        .watches()
        .add(PTS, WatchMask::CREATE | WatchMask::DELETE)?;
    Ok(events)
}

async fn next_pty_event(events: &mut Option<EventStream<[u8; 512]>>) -> Option<()> {
    match events {
        Some(events) => events.next().await.map(|_| ()),
        None => std::future::pending().await,
    }
}

pub(crate) struct SshWifiLease {
    connection: Connection,
    remote_sessions: Vec<String>,
    leader_watches: JoinSet<()>,
    // NetworkManager has confirmed the state we want: a lease while there are
    // remote sessions, none otherwise
    is_confirmed: bool,
    // Calls go to NetworkManager's unique name rather than its well-known one,
    // so a resend can't reach a new NetworkManager before its NameOwnerChanged
    // is handled, which would send the call a second time
    nm_owner: Option<OwnedUniqueName>,
    // Cleared when NetworkManager turns out not to have leases, until it
    // restarts (possibly updated); there is nothing to resend meanwhile
    has_lease_api: bool,
    is_lease_reported: bool,
    has_failed: bool,
    // Without pty events, a terminal opening on an idle connection would go
    // unnoticed, so then any connected remote login counts
    is_watching_ptys: bool,
}

impl SshWifiLease {
    pub(crate) fn init(connection: Connection) -> SshWifiLease {
        SshWifiLease {
            connection,
            remote_sessions: Vec::new(),
            leader_watches: JoinSet::new(),
            is_confirmed: true,
            nm_owner: None,
            has_lease_api: true,
            is_lease_reported: false,
            has_failed: false,
            is_watching_ptys: false,
        }
    }

    async fn rescan(&mut self, login: &LoginManagerProxy<'_>, leader_exited: &Sender<()>) {
        let sessions = match login.list_sessions().await {
            Ok(sessions) => sessions,
            Err(e) => {
                warn!("Couldn't list logind sessions: {e}");
                return;
            }
        };
        let mut remote_sessions = Vec::new();
        let mut leader_watches = JoinSet::new();
        for (id, _, _, _, path) in sessions {
            match remote_login_leader(&self.connection, path, self.is_watching_ptys).await {
                Ok(Some(pidfd)) => {
                    remote_sessions.push(id);
                    leader_watches.spawn(wait_for_exit(pidfd, leader_exited.clone()));
                }
                Ok(None) => (),
                // Most likely the session ended since ListSessions
                Err(e) => debug!("Couldn't read logind session {id}: {e}"),
            }
        }
        // Dropping the old set stops its watches
        self.leader_watches = leader_watches;
        if remote_sessions.is_empty() != self.remote_sessions.is_empty() {
            self.is_confirmed = false;
        }
        if remote_sessions != self.remote_sessions {
            debug!("Remote login sessions: {remote_sessions:?}");
            self.remote_sessions = remote_sessions;
        }
    }

    // Returns false if the call failed and should be resent
    async fn sync(&mut self) -> bool {
        if self.is_confirmed || !self.has_lease_api {
            return true;
        }
        // Sent when it appears
        let Some(nm_owner) = &self.nm_owner else {
            return true;
        };
        let is_lease_wanted = !self.remote_sessions.is_empty();
        match send_lease_call(&self.connection, nm_owner.as_str(), is_lease_wanted).await {
            Ok(()) => {
                self.is_confirmed = true;
                self.has_failed = false;
                if is_lease_wanted != self.is_lease_reported {
                    if is_lease_wanted {
                        info!(
                            "Holding a Wi-Fi performance lease for remote login sessions {:?}",
                            self.remote_sessions
                        );
                    } else {
                        info!("Released the Wi-Fi performance lease");
                    }
                    self.is_lease_reported = is_lease_wanted;
                }
                true
            }
            Err(e) if is_missing_lease_api(&e) => {
                info!(
                    "NetworkManager has no Wi-Fi performance leases, so remote logins won't take one"
                );
                self.has_lease_api = false;
                self.is_lease_reported = false;
                true
            }
            // Resent every RESEND_INTERVAL, so only the first failure is a
            // warning
            Err(e) if self.has_failed => {
                debug!("Wi-Fi performance lease call failed again: {e}");
                false
            }
            Err(e) => {
                let call = if is_lease_wanted { "take" } else { "release" };
                warn!("Couldn't {call} a Wi-Fi performance lease, will retry: {e}");
                self.has_failed = true;
                false
            }
        }
    }
}

impl Service for SshWifiLease {
    const NAME: &'static str = "ssh-wifi-lease";

    async fn run(&mut self) -> Result<()> {
        // Subscribe before the first scan so no change slips in between
        let login = LoginManagerProxy::new(&self.connection).await?;
        let mut session_new = login.receive_session_new().await?;
        let mut session_removed = login.receive_session_removed().await?;
        let (leader_exited_tx, mut leader_exited) = channel(1);
        let dbus = DBusProxy::new(&self.connection).await?;
        let mut login_owner = dbus
            .receive_name_owner_changed_with_args(&[(0, LOGIN1)])
            .await?;
        let mut nm_owner_changes = dbus
            .receive_name_owner_changed_with_args(&[(0, NETWORK_MANAGER)])
            .await?;
        self.nm_owner = dbus.get_name_owner(NETWORK_MANAGER.try_into()?).await.ok();
        let mut resend = interval_at(Instant::now() + RESEND_INTERVAL, RESEND_INTERVAL);
        let mut pty_events = match watch_ptys() {
            Ok(events) => Some(events),
            Err(e) => {
                warn!(
                    "Couldn't watch {PTS}, so remote logins without a terminal will take a Wi-Fi performance lease too: {e}"
                );
                None
            }
        };
        self.is_watching_ptys = pty_events.is_some();
        let mut pty_rescan_at = None;

        self.rescan(&login, &leader_exited_tx).await;
        self.sync().await;
        loop {
            let is_resend = tokio::select! {
                Some(_) = session_new.next() => {
                    self.rescan(&login, &leader_exited_tx).await;
                    false
                }
                Some(_) = session_removed.next() => {
                    self.rescan(&login, &leader_exited_tx).await;
                    false
                }
                Some(()) = leader_exited.recv() => {
                    self.rescan(&login, &leader_exited_tx).await;
                    false
                }
                Some(()) = next_pty_event(&mut pty_events) => {
                    pty_rescan_at.get_or_insert_with(|| Instant::now() + PTY_SETTLE);
                    false
                }
                () = sleep_until(pty_rescan_at.unwrap_or_else(Instant::now)), if pty_rescan_at.is_some() => {
                    pty_rescan_at = None;
                    self.rescan(&login, &leader_exited_tx).await;
                    false
                }
                Some(_) = login_owner.next() => {
                    self.rescan(&login, &leader_exited_tx).await;
                    false
                }
                // A restarted NetworkManager restores its leases, and one that
                // was stopped never got our last call; either way, send it again
                Some(change) = nm_owner_changes.next() => {
                    if let Ok(args) = change.args() {
                        self.nm_owner = args.new_owner().as_ref().map(|owner| owner.to_owned().into());
                        if self.nm_owner.is_some() {
                            self.is_confirmed = false;
                            self.has_lease_api = true;
                        }
                    }
                    false
                }
                _ = resend.tick(), if !self.is_confirmed && self.has_lease_api && self.nm_owner.is_some() => true,
                else => bail!("Lost the logind and NetworkManager signal streams"),
            };
            // The interval doesn't tick while confirmed, so start a new period
            // rather than resend at once for ticks missed in the meantime
            if !self.sync().await && !is_resend {
                resend.reset();
            }
        }
    }

    async fn shutdown(&mut self) -> Result<()> {
        if !self.remote_sessions.is_empty() || !self.is_confirmed {
            self.remote_sessions.clear();
            self.is_confirmed = false;
            self.sync().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::testing;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::AsyncWriteExt;
    use tokio::process::{Child, Command};
    use tokio::sync::Mutex;
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout};
    use tokio_util::sync::CancellationToken;
    use zbus::MessageStream;
    use zbus::message::{Header, Type as MessageType};
    use zbus::object_server::{InterfaceRef, SignalEmitter};
    use zbus::zvariant::{ObjectPath, OwnedValue};

    const LOGIN1_PATH: &str = "/org/freedesktop/login1";
    const NM_PATH: &str = "/org/freedesktop/NetworkManager";

    #[derive(Default)]
    struct MockLoginManager {
        sessions: Vec<(String, u32, String, String, OwnedObjectPath)>,
    }

    #[zbus::interface(name = "org.freedesktop.login1.Manager")]
    impl MockLoginManager {
        fn list_sessions(&self) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
            self.sessions.clone()
        }

        #[zbus(signal)]
        async fn session_new(
            signal_emitter: &SignalEmitter<'_>,
            id: &str,
            path: ObjectPath<'_>,
        ) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn session_removed(
            signal_emitter: &SignalEmitter<'_>,
            id: &str,
            path: ObjectPath<'_>,
        ) -> zbus::Result<()>;
    }

    struct MockSession {
        service: String,
        remote: bool,
        state: String,
        leader: u32,
        scope: String,
    }

    #[zbus::interface(name = "org.freedesktop.login1.Session")]
    impl MockSession {
        #[zbus(property)]
        fn service(&self) -> String {
            self.service.clone()
        }

        #[zbus(property)]
        fn remote(&self) -> bool {
            self.remote
        }

        #[zbus(property)]
        fn state(&self) -> String {
            self.state.clone()
        }

        #[zbus(property)]
        fn leader(&self) -> u32 {
            self.leader
        }

        #[zbus(property)]
        fn scope(&self) -> String {
            self.scope.clone()
        }
    }

    // The processes in each session's scope
    #[derive(Default)]
    struct MockSystemd {
        processes: HashMap<String, Vec<u32>>,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl MockSystemd {
        fn get_unit_processes(&self, unit: &str) -> fdo::Result<Vec<(String, u32, String)>> {
            let pids = self
                .processes
                .get(unit)
                .ok_or_else(|| fdo::Error::Failed(format!("Unit {unit} not loaded")))?;
            Ok(pids
                .iter()
                .map(|pid| {
                    (
                        format!("/user.slice/user-1000.slice/{unit}"),
                        *pid,
                        String::new(),
                    )
                })
                .collect())
        }
    }

    // logind, and systemd for the sessions' scopes, on their own connection,
    // as in the real system. Each session's leader is a real process, standing
    // in for sshd's: a shell that runs the commands written to it, so that it
    // can open and close a pty master as sshd does for each window. Other
    // processes in a session stand in for a VS Code server's terminals.
    struct MockLogind {
        connection: Connection,
        leaders: Mutex<HashMap<String, Child>>,
        others: Mutex<HashMap<String, Vec<Child>>>,
    }

    fn session_path(id: &str) -> OwnedObjectPath {
        ObjectPath::try_from(format!("{LOGIN1_PATH}/session/_3{id}"))
            .unwrap()
            .into()
    }

    fn session_scope(id: &str) -> String {
        format!("session-{id}.scope")
    }

    fn spawn_shell() -> Child {
        Command::new("sh")
            .args(["-c", "while read -r command; do eval \"$command\"; done"])
            .stdin(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn")
    }

    async fn run_in_shell(shell: &mut Child, command: &[u8]) {
        let stdin = shell.stdin.as_mut().expect("stdin");
        stdin.write_all(command).await.expect("write_all");
        stdin.flush().await.expect("flush");
    }

    const OPEN_PTY: &[u8] = b"exec 3<>/dev/ptmx\n";
    const CLOSE_PTY: &[u8] = b"exec 3>&-\n";

    impl MockLogind {
        async fn start(h: &testing::TestHandle) -> MockLogind {
            let connection = h.new_connection().await.expect("new_connection");
            connection.request_name(LOGIN1).await.expect("request_name");
            connection
                .request_name("org.freedesktop.systemd1")
                .await
                .expect("request_name");
            let object_server = connection.object_server();
            object_server
                .at(LOGIN1_PATH, MockLoginManager::default())
                .await
                .expect("at");
            object_server
                .at("/org/freedesktop/systemd1", MockSystemd::default())
                .await
                .expect("at");
            MockLogind {
                connection,
                leaders: Mutex::new(HashMap::new()),
                others: Mutex::new(HashMap::new()),
            }
        }

        async fn systemd(&self) -> InterfaceRef<MockSystemd> {
            self.connection
                .object_server()
                .interface::<_, MockSystemd>("/org/freedesktop/systemd1")
                .await
                .expect("interface")
        }

        // With a terminal open, as for an interactive login
        async fn add_session(&self, id: &str, service: &str, is_remote: bool) {
            self.add_session_in_state(id, service, is_remote, "active")
                .await;
        }

        async fn add_session_in_state(
            &self,
            id: &str,
            service: &str,
            is_remote: bool,
            state: &str,
        ) {
            self.add_leader_session(id, service, is_remote, state).await;
            self.set_pty(id, true).await;
        }

        // A remote login with no terminal: for sshd, `ssh host cmd`, scp, or a
        // shared connection with no window open
        async fn add_session_without_pty(&self, id: &str, service: &str) {
            self.add_leader_session(id, service, true, "active").await;
        }

        // Opening one after logind announced the session leaves the service
        // only the /dev/pts event to notice it by
        async fn set_pty(&self, id: &str, is_open: bool) {
            let mut leaders = self.leaders.lock().await;
            let leader = leaders.get_mut(id).expect("leader");
            run_in_shell(leader, if is_open { OPEN_PTY } else { CLOSE_PTY }).await;
        }

        // A process in the session other than its leader, with a terminal open
        async fn add_process_with_pty(&self, id: &str) {
            let mut process = spawn_shell();
            let pid = process.id().expect("id");
            self.systemd()
                .await
                .get_mut()
                .await
                .processes
                .entry(session_scope(id))
                .or_default()
                .push(pid);
            run_in_shell(&mut process, OPEN_PTY).await;
            self.others
                .lock()
                .await
                .entry(String::from(id))
                .or_default()
                .push(process);
        }

        // The processes stay in the session
        async fn close_other_ptys(&self, id: &str) {
            for process in self.others.lock().await.get_mut(id).expect("others") {
                run_in_shell(process, CLOSE_PTY).await;
            }
        }

        async fn add_leader_session(&self, id: &str, service: &str, is_remote: bool, state: &str) {
            let leader = spawn_shell();
            let path = session_path(id);
            let session = MockSession {
                service: String::from(service),
                remote: is_remote,
                state: String::from(state),
                leader: leader.id().expect("id"),
                scope: session_scope(id),
            };
            self.systemd()
                .await
                .get_mut()
                .await
                .processes
                .insert(session_scope(id), vec![session.leader]);
            self.leaders.lock().await.insert(String::from(id), leader);
            let object_server = self.connection.object_server();
            object_server.at(&path, session).await.expect("at");
            let manager = object_server
                .interface::<_, MockLoginManager>(LOGIN1_PATH)
                .await
                .expect("interface");
            manager.get_mut().await.sessions.push((
                String::from(id),
                1000,
                String::from("steamos"),
                String::new(),
                path.clone(),
            ));
            MockLoginManager::session_new(manager.signal_emitter(), id, path.as_ref())
                .await
                .expect("session_new");
        }

        async fn remove_session(&self, id: &str) {
            self.kill_leader(id).await;
            self.others.lock().await.remove(id);
            self.systemd()
                .await
                .get_mut()
                .await
                .processes
                .remove(&session_scope(id));
            let path = session_path(id);
            let object_server = self.connection.object_server();
            object_server
                .remove::<MockSession, _>(&path)
                .await
                .expect("remove");
            let manager = object_server
                .interface::<_, MockLoginManager>(LOGIN1_PATH)
                .await
                .expect("interface");
            manager.get_mut().await.sessions.retain(|s| s.0 != id);
            MockLoginManager::session_removed(manager.signal_emitter(), id, path.as_ref())
                .await
                .expect("session_removed");
        }

        async fn kill_leader(&self, id: &str) {
            if let Some(mut leader) = self.leaders.lock().await.remove(id) {
                leader.kill().await.expect("kill");
            }
        }

        // The ssh connection ends but the session's other processes keep
        // running, so logind keeps the session, "closing", without a signal
        async fn disconnect_leaving_processes(&self, id: &str) {
            self.kill_leader(id).await;
            let session = self
                .connection
                .object_server()
                .interface::<_, MockSession>(session_path(id))
                .await
                .expect("interface");
            session.get_mut().await.state = String::from("closing");
        }
    }

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.NetworkManager")]
    enum MockNmError {
        #[zbus(error)]
        ZBus(zbus::Error),
        Failed(String),
        PermissionDenied(String),
    }

    // Leases are keyed by the caller's unique name, as in NetworkManager. The
    // real one drops a lease when its holder leaves the bus; lease_holder()
    // checks for that instead.
    #[derive(Default)]
    struct MockNetworkManager {
        holders: Vec<String>,
        acquires: u32,
        releases: u32,
        failures_left: u32,
        is_refusing: bool,
    }

    #[zbus::interface(name = "org.freedesktop.NetworkManager")]
    impl MockNetworkManager {
        fn acquire_wifi_performance_lease(
            &mut self,
            mode: &str,
            reason: &str,
            options: HashMap<String, OwnedValue>,
            #[zbus(header)] header: Header<'_>,
        ) -> Result<(), MockNmError> {
            self.acquires += 1;
            assert_eq!(mode, LEASE_MODE);
            assert_eq!(reason, LEASE_REASON);
            assert!(options.is_empty());
            if self.is_refusing {
                return Err(MockNmError::PermissionDenied(String::from(
                    "Not authorized",
                )));
            }
            if self.failures_left > 0 {
                self.failures_left -= 1;
                return Err(MockNmError::Failed(String::from("Couldn't save the lease")));
            }
            let sender = header.sender().expect("sender").to_string();
            if !self.holders.contains(&sender) {
                self.holders.push(sender);
            }
            Ok(())
        }

        fn release_wifi_performance_lease(&mut self, #[zbus(header)] header: Header<'_>) {
            self.releases += 1;
            let sender = header.sender().expect("sender").to_string();
            self.holders.retain(|holder| *holder != sender);
        }
    }

    async fn start_nm(h: &testing::TestHandle, nm: MockNetworkManager) -> Connection {
        let connection = h.new_connection().await.expect("new_connection");
        connection
            .object_server()
            .at(NM_PATH, nm)
            .await
            .expect("at");
        connection
            .request_name(NETWORK_MANAGER)
            .await
            .expect("request_name");
        connection
    }

    async fn nm_state(nm: &Connection) -> (Vec<String>, u32) {
        let iface = nm
            .object_server()
            .interface::<_, MockNetworkManager>(NM_PATH)
            .await
            .expect("interface");
        let state = iface.get().await;
        (state.holders.clone(), state.acquires)
    }

    // A NetworkManager build without performance leases
    struct MockOldNetworkManager;

    #[zbus::interface(name = "org.freedesktop.NetworkManager")]
    impl MockOldNetworkManager {
        #[zbus(property)]
        fn version(&self) -> String {
            String::from("1.52.1")
        }
    }

    // Starts it and counts the lease calls that reach it
    async fn start_old_nm(h: &testing::TestHandle) -> (Connection, Arc<AtomicU32>) {
        let connection = h.new_connection().await.expect("new_connection");
        let calls = Arc::new(AtomicU32::new(0));
        let mut messages = MessageStream::from(&connection);
        let counted = calls.clone();
        tokio::spawn(async move {
            while let Some(Ok(message)) = messages.next().await {
                let header = message.header();
                if header.message_type() == MessageType::MethodCall
                    && header
                        .member()
                        .is_some_and(|member| member.contains("WifiPerformanceLease"))
                {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        connection
            .object_server()
            .at(NM_PATH, MockOldNetworkManager)
            .await
            .expect("at");
        connection
            .request_name(NETWORK_MANAGER)
            .await
            .expect("request_name");
        (connection, calls)
    }

    async fn nm_releases(nm: &Connection) -> u32 {
        nm.object_server()
            .interface::<_, MockNetworkManager>(NM_PATH)
            .await
            .expect("interface")
            .get()
            .await
            .releases
    }

    // The holder of a live lease, if any
    async fn lease_holder(nm: &Connection) -> Option<String> {
        let dbus = DBusProxy::new(nm).await.expect("dbus");
        let (holders, _) = nm_state(nm).await;
        let mut live = Vec::new();
        for holder in holders {
            let name = holder.as_str().try_into().unwrap();
            if dbus.name_has_owner(name).await.expect("name_has_owner") {
                live.push(holder);
            }
        }
        assert!(live.len() <= 1, "More than one lease: {live:?}");
        live.pop()
    }

    async fn wait_for_lease(nm: &Connection, is_held: bool) -> Option<String> {
        timeout(Duration::from_secs(5), async {
            loop {
                let holder = lease_holder(nm).await;
                if holder.is_some() == is_held {
                    return holder;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("Lease never became held={is_held}"))
    }

    // Lets the service see and handle anything already sent
    async fn settle() {
        sleep(Duration::from_millis(200)).await;
    }

    struct RunningService {
        token: CancellationToken,
        task: JoinHandle<Result<()>>,
    }

    async fn start_service(h: &mut testing::TestHandle) -> RunningService {
        let connection = h.new_dbus().await.expect("dbus");
        let token = CancellationToken::new();
        let task = tokio::spawn(SshWifiLease::init(connection).start(token.clone()));
        settle().await;
        RunningService { token, task }
    }

    impl RunningService {
        async fn stop(self) {
            self.token.cancel();
            self.task.await.expect("join").expect("service");
        }
    }

    #[tokio::test]
    async fn ssh_session_holds_lease_until_removed() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        assert_eq!(lease_holder(&nm).await, None);
        logind.add_session("4", "sshd", true).await;
        wait_for_lease(&nm, true).await;
        logind.remove_session("4").await;
        wait_for_lease(&nm, false).await;
        assert_eq!(nm_state(&nm).await.1, 1);
        assert_eq!(nm_releases(&nm).await, 1);

        service.stop().await;
        assert_eq!(nm_releases(&nm).await, 1);
    }

    #[tokio::test]
    async fn existing_ssh_session_at_start() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        logind.add_session("4", "sshd", true).await;
        let service = start_service(&mut h).await;

        wait_for_lease(&nm, true).await;

        service.stop().await;
        wait_for_lease(&nm, false).await;
    }

    #[tokio::test]
    async fn local_sessions_ignored() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session("2", "systemd-user", false).await;
        logind.add_session("3", "sddm-autologin", false).await;
        settle().await;
        assert_eq!(nm_state(&nm).await.1, 0);

        service.stop().await;
    }

    #[tokio::test]
    async fn other_remote_session_holds_lease() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        // Only sshd sessions are known to hold their terminals' masters
        logind.add_session_without_pty("5", "login").await;
        wait_for_lease(&nm, true).await;

        service.stop().await;
    }

    #[tokio::test]
    async fn ssh_without_pty_ignored() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session_without_pty("4", "sshd").await;
        settle().await;
        assert_eq!(nm_state(&nm).await.1, 0);

        service.stop().await;
    }

    // A shared connection: windows open and close while the connection, and
    // so the session and its leader, stay
    #[tokio::test]
    async fn lease_follows_pty_on_connection() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session_without_pty("4", "sshd").await;
        settle().await;
        logind.set_pty("4", true).await;
        wait_for_lease(&nm, true).await;
        logind.set_pty("4", false).await;
        wait_for_lease(&nm, false).await;
        logind.set_pty("4", true).await;
        wait_for_lease(&nm, true).await;
        assert_eq!(nm_state(&nm).await.1, 2);
        assert_eq!(nm_releases(&nm).await, 1);

        service.stop().await;
    }

    // VS Code's Remote-SSH: no pty from sshd; its server opens the terminals
    #[tokio::test]
    async fn pty_in_session_process_holds_lease() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session_without_pty("4", "sshd").await;
        settle().await;
        logind.add_process_with_pty("4").await;
        wait_for_lease(&nm, true).await;
        logind.close_other_ptys("4").await;
        wait_for_lease(&nm, false).await;
        assert_eq!(nm_state(&nm).await.1, 1);

        service.stop().await;
    }

    // A detached tmux, say, left behind by the connection
    #[tokio::test]
    async fn pty_left_after_disconnect_releases_lease() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session_without_pty("6", "sshd").await;
        logind.add_process_with_pty("6").await;
        wait_for_lease(&nm, true).await;
        logind.disconnect_leaving_processes("6").await;
        wait_for_lease(&nm, false).await;

        service.stop().await;
    }

    #[tokio::test]
    async fn disconnect_leaving_processes_releases_lease() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session("6", "sshd", true).await;
        wait_for_lease(&nm, true).await;
        logind.disconnect_leaving_processes("6").await;
        wait_for_lease(&nm, false).await;

        service.stop().await;
    }

    #[tokio::test]
    async fn closing_session_at_start_ignored() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        logind
            .add_session_in_state("6", "sshd", true, "closing")
            .await;
        let service = start_service(&mut h).await;

        // Another session's signal makes the service scan again
        logind.add_session("3", "sddm-autologin", false).await;
        settle().await;
        assert_eq!(nm_state(&nm).await.1, 0);

        service.stop().await;
    }

    #[tokio::test]
    async fn exited_leader_at_start_ignored() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        // logind hasn't noticed yet, so the session is still "active"
        logind.add_session("6", "sshd", true).await;
        logind.kill_leader("6").await;
        let service = start_service(&mut h).await;

        logind.add_session("3", "sddm-autologin", false).await;
        settle().await;
        assert_eq!(nm_state(&nm).await.1, 0);

        service.stop().await;
    }

    #[tokio::test]
    async fn one_lease_for_several_sessions() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session("4", "sshd", true).await;
        let holder = wait_for_lease(&nm, true).await;
        logind.add_session("5", "sshd", true).await;
        settle().await;
        logind.remove_session("4").await;
        settle().await;
        assert_eq!(lease_holder(&nm).await, holder);
        assert_eq!(nm_state(&nm).await.1, 1);
        logind.remove_session("5").await;
        wait_for_lease(&nm, false).await;

        service.stop().await;
    }

    #[tokio::test]
    async fn failed_acquire_retries() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = MockNetworkManager {
            failures_left: 2,
            ..MockNetworkManager::default()
        };
        let nm = start_nm(&h, nm).await;
        let service = start_service(&mut h).await;

        logind.add_session("4", "sshd", true).await;
        wait_for_lease(&nm, true).await;
        assert_eq!(nm_state(&nm).await.1, 3);

        service.stop().await;
    }

    #[tokio::test]
    async fn refused_acquire_resent() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = MockNetworkManager {
            is_refusing: true,
            ..MockNetworkManager::default()
        };
        let nm = start_nm(&h, nm).await;
        let service = start_service(&mut h).await;

        logind.add_session("4", "sshd", true).await;
        sleep(RESEND_INTERVAL * 3).await;
        assert!(nm_state(&nm).await.1 > 1);
        nm.object_server()
            .interface::<_, MockNetworkManager>(NM_PATH)
            .await
            .expect("interface")
            .get_mut()
            .await
            .is_refusing = false;
        wait_for_lease(&nm, true).await;

        service.stop().await;
    }

    #[tokio::test]
    async fn release_resent_when_nm_starts() {
        let mut h = testing::start();
        let connection = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session("4", "sshd", true).await;
        let holder = wait_for_lease(&nm, true).await;
        nm.close().await.expect("close");
        logind.remove_session("4").await;
        settle().await;

        // NetworkManager restores the lease it saved in /run
        let nm = MockNetworkManager {
            holders: vec![holder.clone().expect("holder")],
            ..MockNetworkManager::default()
        };
        let nm = start_nm(&h, nm).await;
        assert_eq!(
            connection.unique_name().map(|name| name.to_string()),
            holder
        );
        wait_for_lease(&nm, false).await;
        assert_eq!(nm_releases(&nm).await, 1);

        service.stop().await;
    }

    #[tokio::test]
    async fn nm_missing_then_started() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let service = start_service(&mut h).await;

        logind.add_session("4", "sshd", true).await;
        settle().await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        wait_for_lease(&nm, true).await;
        assert_eq!(nm_state(&nm).await.1, 1);

        service.stop().await;
    }

    #[tokio::test]
    async fn nm_restart_reacquires() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        let service = start_service(&mut h).await;

        logind.add_session("4", "sshd", true).await;
        let holder = wait_for_lease(&nm, true).await;

        // A NetworkManager that lost its saved leases
        nm.close().await.expect("close");
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        assert_eq!(wait_for_lease(&nm, true).await, holder);

        service.stop().await;
    }

    #[tokio::test]
    async fn nm_without_leases_called_once() {
        let mut h = testing::start();
        let _ = h.new_dbus().await.expect("dbus");
        let logind = MockLogind::start(&h).await;
        let (old_nm, calls) = start_old_nm(&h).await;
        let service = start_service(&mut h).await;

        logind.add_session("4", "sshd", true).await;
        settle().await;
        logind.remove_session("4").await;
        logind.add_session("5", "sshd", true).await;
        sleep(RESEND_INTERVAL * 4).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Updated, so it has leases now
        old_nm.close().await.expect("close");
        let nm = start_nm(&h, MockNetworkManager::default()).await;
        wait_for_lease(&nm, true).await;

        service.stop().await;
    }
}
