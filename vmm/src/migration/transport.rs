// Copyright © 2026 Contributors to the Cloud Hypervisor project
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fmt;
use std::fmt::Debug;
use std::fmt::Formatter;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;
use std::io::{self};
use std::mem;
use std::net::TcpListener;
use std::net::TcpStream;
use std::num::NonZeroU32;
use std::num::ParseIntError;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::path::PathBuf;
use std::result::Result;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::RecvError;
use std::sync::mpsc::SendError;
use std::sync::mpsc::Sender;
use std::sync::mpsc::SyncSender;
use std::sync::mpsc::TrySendError;
use std::sync::mpsc::channel;
use std::sync::mpsc::sync_channel;
use std::thread::JoinHandle;
use std::thread::{self};
use std::time::Duration;

use log::debug;
use log::error;
use log::info;
use log::warn;
use seccompiler::BpfProgram;
use seccompiler::SeccompAction;
use seccompiler::apply_filter;
use serde_json;
use socket2::SockRef;
use socket2::TcpKeepalive;
use thiserror::Error;
use util::flatten_error_chain_to_string;
use vm_memory::Bytes;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryError;
use vm_memory::ReadVolatile;
use vm_memory::VolatileMemoryError;
use vm_memory::VolatileSlice;
use vm_memory::WriteVolatile;
use vm_memory::bitmap::BitmapSlice;
use vm_migration::Snapshot;
use vm_migration::protocol::Command;
use vm_migration::protocol::ConnectionRole;
use vm_migration::protocol::MemoryRangeTable;
use vm_migration::protocol::ProtocolError;
use vm_migration::protocol::Request;
use vm_migration::protocol::Response;
use vm_migration::tls::TlsError;
use vm_migration::tls::TlsServerConfig;
use vm_migration::tls::TlsStream;
use vmm_sys_util::eventfd::EventFd;
use zerocopy::IntoBytes;

use crate::GuestMemory;
use crate::VmMigrationConfig;
use crate::migration::MigrationError;
use crate::seccomp_filters::Thread;
use crate::seccomp_filters::get_seccomp_filter;
use crate::sync_utils::Gate;

/// Hard upper bound for migration worker connections on both the sender and
/// receiver side.
pub(crate) const MAX_MIGRATION_CONNECTIONS: u32 = 128;

/// Timeout for each setup step of a new connection on the receive side.
pub(crate) const CONNECTION_SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Time after which a migration peer without progress is considered gone.
/// Applies to the TCP user timeout and to each read and write of the sender,
/// including its TLS handshake.
const UNRESPONSIVE_PEER_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("Received non memory command on migration receive worker: {0:?}")]
    NonMemoryCommand(Command),

    #[error("Error serializing VM migration config")]
    SerializeConfig(#[source] serde_json::Error),

    #[error("Error serializing VM snapshot")]
    SerializeSnapshot(#[source] serde_json::Error),

    #[error("Error transferring memory to socket")]
    WriteMemoryToSocket(#[source] GuestMemoryError),

    #[error("Error accessing guest memory to transfer")]
    ReadGuestMemory(#[source] GuestMemoryError),

    #[error("Error receiving memory from socket")]
    ReadMemoryFromSocket(#[source] GuestMemoryError),

    #[error("Connection closed while receiving memory: EOF")]
    MemoryConnectionClosed,
}

#[derive(Debug, Error)]
pub enum ConnectionError {
    #[error("Failed to accept TCP migration connection")]
    AcceptTcp(#[source] io::Error),

    #[error("Failed to accept Unix migration connection")]
    AcceptUnix(#[source] io::Error),

    #[error("Failed to set socket options")]
    SetSocketOptions(#[source] io::Error),

    #[error("Error while waiting for socket to become readable")]
    WaitForReadable(#[source] io::Error),

    #[error("Failed to clone TCP listener")]
    CloneTcpListener(#[source] io::Error),

    #[error("Failed to clone Unix listener")]
    CloneUnixListener(#[source] io::Error),

    #[error("Failed to clone TLS listener")]
    CloneTlsListener(#[source] io::Error),

    #[error("Received more than {0} additional migration connections")]
    TooManyConnections(u32),

    #[error("Failed to hand off fault connection: receiver is gone")]
    HandOffFaultConnection,

    #[error("Could not extract path from URL {0:?}")]
    UnixSocketUrl(String),

    #[error("Error connecting to TCP socket {address:?}")]
    ConnectTcp {
        address: String,
        #[source]
        source: io::Error,
    },

    #[error("Error connecting to UNIX socket {path:?}")]
    ConnectUnix {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error binding to TCP socket {address:?}")]
    BindTcp {
        address: String,
        #[source]
        source: io::Error,
    },

    #[error("Error creating TLS server config")]
    CreateTlsServerConfig(#[source] TlsError),

    #[error("Error binding to UNIX socket {path:?}")]
    BindUnix {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("Error creating kill_evt fd")]
    CreateKillEvent(#[source] io::Error),

    #[error("Error cloning kill_evt fd")]
    CloneKillEvent(#[source] io::Error),

    #[error("Failed to write to kill eventfd")]
    WriteKillEvent(#[source] io::Error),

    #[error("Error creating migration TCP worker seccomp filter")]
    CreateTcpWorkerSeccompFilter(#[source] seccompiler::Error),

    #[error("Error applying migration TCP worker seccomp filter")]
    ApplyTcpWorkerSeccompFilter(#[source] seccompiler::Error),

    #[error("Error applying migration receive-memory seccomp filter")]
    ApplyReceiveMemorySeccompFilter(#[source] seccompiler::Error),

    #[error("Error applying send-memory worker seccomp filter")]
    ApplySendMemorySeccompFilter(#[source] seccompiler::Error),

    #[error("Error creating connection accept thread")]
    SpawnAcceptThread(#[source] io::Error),

    #[error("Accept thread was already taken")]
    AcceptThreadTaken,

    #[error("Accept connections thread panicked")]
    AcceptThreadPanicked,

    #[error("Error spawning receive-memory worker")]
    SpawnReceiveMemoryWorker(#[source] io::Error),

    #[error("Receive-memory worker #{0} panicked")]
    ReceiveMemoryWorkerPanicked(usize),

    #[error("Error spawning send-memory worker")]
    SpawnSendMemoryWorker(#[source] io::Error),

    #[error("Send-memory worker #{0} panicked")]
    SendMemoryWorkerPanicked(usize),

    #[error("Message receiver mutex is poisoned")]
    MessageReceiverPoisoned,

    #[error("Error receiving message from coordination thread")]
    ReceiveCoordinationMessage(#[source] RecvError),

    #[error("Error sending gate notification to coordination thread")]
    SendGateNotification(#[source] SendError<SendMemoryThreadNotify>),

    #[error("All sending threads disconnected, but none returned an error")]
    SendersDisconnected,

    #[error("Error sending gate message to workers")]
    SendGateMessage(#[source] SendError<SendMemoryThreadMessage>),

    #[error("Error receiving message from workers")]
    ReceiveWorkerNotification(#[source] RecvError),
}

/// Transport-agnostic listener used to receive connections.
#[derive(Debug)]
pub(crate) enum ReceiveListener {
    Tcp(TcpListener),
    Unix(UnixListener),
    Tls(TcpListener, TlsServerConfig),
}

impl ReceiveListener {
    /// Block until a connection is accepted.
    pub(crate) fn accept(&mut self) -> Result<SocketStream, MigrationError> {
        match self {
            ReceiveListener::Tcp(listener) => {
                let (socket, _) = listener
                    .accept()
                    .map_err(ConnectionError::AcceptTcp)
                    .map_err(MigrationError::Connection)?;

                set_migration_tcp_options(&socket)
                    .map_err(ConnectionError::SetSocketOptions)
                    .map_err(MigrationError::Connection)?;

                Ok(SocketStream::Tcp(socket))
            }
            ReceiveListener::Unix(listener) => listener
                .accept()
                .map(|(socket, _)| SocketStream::Unix(socket))
                .map_err(ConnectionError::AcceptUnix)
                .map_err(MigrationError::Connection),
            ReceiveListener::Tls(listener, config) => {
                let (socket, _) = listener
                    .accept()
                    .map_err(ConnectionError::AcceptTcp)
                    .map_err(MigrationError::Connection)?;

                set_migration_tcp_options(&socket)
                    .map_err(ConnectionError::SetSocketOptions)
                    .map_err(MigrationError::Connection)?;

                let stream = tls_handshake(
                    socket,
                    CONNECTION_SETUP_TIMEOUT,
                    |socket| TlsStream::new_server(socket, config),
                )?;

                Ok(SocketStream::Tls(Box::new(stream)))
            }
        }
    }

    /// Same as [`Self::accept`], but returns `None` if the abort event was
    /// signaled.
    fn abortable_accept(
        &mut self,
        abort_event: &impl AsRawFd,
    ) -> Result<Option<SocketStream>, MigrationError> {
        if wait_for_readable(&self, abort_event)
            .map_err(ConnectionError::WaitForReadable)
            .map_err(MigrationError::Connection)?
        {
            // The listener is readable; accept the connection.
            Ok(Some(self.accept()?))
        } else {
            // The abort event was signaled before any connection arrived.
            Ok(None)
        }
    }

    /// Tries to clone a [`ReceiveListener`].
    pub(crate) fn try_clone(&self) -> Result<Self, MigrationError> {
        match self {
            ReceiveListener::Tcp(listener) => listener
                .try_clone()
                .map(ReceiveListener::Tcp)
                .map_err(ConnectionError::CloneTcpListener)
                .map_err(MigrationError::Connection),
            ReceiveListener::Unix(listener) => listener
                .try_clone()
                .map(ReceiveListener::Unix)
                .map_err(ConnectionError::CloneUnixListener)
                .map_err(MigrationError::Connection),
            ReceiveListener::Tls(listener, config) => listener
                .try_clone()
                .map(|listener| ReceiveListener::Tls(listener, config.clone()))
                .map_err(ConnectionError::CloneTlsListener)
                .map_err(MigrationError::Connection),
        }
    }
}

impl AsFd for ReceiveListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            ReceiveListener::Tcp(listener) => listener.as_fd(),
            ReceiveListener::Unix(listener) => listener.as_fd(),
            ReceiveListener::Tls(listener, _) => listener.as_fd(),
        }
    }
}

/// Transport-agnostic stream used by the migration protocol.
pub(crate) enum SocketStream {
    Unix(UnixStream),
    Tcp(TcpStream),
    Tls(Box<TlsStream>),
}

impl Debug for SocketStream {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            SocketStream::Unix(_) => write!(f, "Unix"),
            SocketStream::Tcp(_) => write!(f, "Tcp"),
            SocketStream::Tls(_) => write!(f, "Tls"),
        }
    }
}

impl Read for SocketStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            SocketStream::Unix(stream) => stream.read(buf),
            SocketStream::Tcp(stream) => stream.read(buf),
            SocketStream::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for SocketStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            SocketStream::Unix(stream) => stream.write(buf),
            SocketStream::Tcp(stream) => stream.write(buf),
            SocketStream::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            SocketStream::Unix(stream) => stream.flush(),
            SocketStream::Tcp(stream) => stream.flush(),
            SocketStream::Tls(stream) => stream.flush(),
        }
    }
}

impl SocketStream {
    pub(crate) fn set_read_timeout(
        &self,
        dur: Option<Duration>,
    ) -> io::Result<()> {
        match self {
            SocketStream::Unix(s) => s.set_read_timeout(dur),
            SocketStream::Tcp(s) => s.set_read_timeout(dur),
            SocketStream::Tls(s) => s.tcp_stream().set_read_timeout(dur),
        }
    }

    pub(crate) fn set_write_timeout(
        &self,
        dur: Option<Duration>,
    ) -> io::Result<()> {
        match self {
            SocketStream::Unix(s) => s.set_write_timeout(dur),
            SocketStream::Tcp(s) => s.set_write_timeout(dur),
            SocketStream::Tls(s) => s.tcp_stream().set_write_timeout(dur),
        }
    }

    pub(crate) fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            SocketStream::Unix(_) => Ok(()),
            SocketStream::Tcp(s) => s.set_nodelay(nodelay),
            SocketStream::Tls(s) => s.tcp_stream().set_nodelay(nodelay),
        }
    }
}

impl AsFd for SocketStream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            SocketStream::Unix(s) => s.as_fd(),
            SocketStream::Tcp(s) => s.as_fd(),
            SocketStream::Tls(s) => s.as_fd(),
        }
    }
}

impl ReadVolatile for SocketStream {
    fn read_volatile<B: BitmapSlice>(
        &mut self,
        buf: &mut VolatileSlice<B>,
    ) -> Result<usize, VolatileMemoryError> {
        match self {
            SocketStream::Unix(s) => s.read_volatile(buf),
            SocketStream::Tcp(s) => s.read_volatile(buf),
            SocketStream::Tls(s) => s.read_volatile(buf),
        }
    }
}

impl WriteVolatile for SocketStream {
    fn write_volatile<B: BitmapSlice>(
        &mut self,
        buf: &VolatileSlice<B>,
    ) -> Result<usize, VolatileMemoryError> {
        match self {
            SocketStream::Unix(s) => s.write_volatile(buf),
            SocketStream::Tcp(s) => s.write_volatile(buf),
            SocketStream::Tls(s) => s.write_volatile(buf),
        }
    }
}

// Wait for `fd` to become readable. In this case, we return true. In case
// `abort_event` was signaled, return false.
fn wait_for_readable(
    fd: &impl AsFd,
    abort_event: &impl AsRawFd,
) -> Result<bool, io::Error> {
    let fd = fd.as_fd().as_raw_fd();
    let abort_event = abort_event.as_raw_fd();

    let mut poll_fds = [
        libc::pollfd {
            fd: abort_event,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        // SAFETY: This is safe, because the file descriptors are valid and the
        // poll_fds array is properly initialized.
        let ret = unsafe {
            libc::poll(
                poll_fds.as_mut_ptr(),
                poll_fds.len() as libc::nfds_t,
                -1,
            )
        };

        if ret >= 0 {
            break;
        }

        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }

        return Err(err);
    }

    if poll_fds[0].revents & libc::POLLIN != 0 {
        return Ok(false);
    }

    if poll_fds[1].revents & libc::POLLIN != 0 {
        return Ok(true);
    }

    Err(io::Error::other(
        "Poll returned, but neither file descriptor is readable?",
    ))
}

/// Coordinates the variable number of receive side TCP connections for
/// memory transfer and fault handling.
///
/// VM migration uses one main connection plus a bounded number of additional
/// connections. A dedicated accept thread classifies each auxiliary socket by
/// its [`ConnectionRole`]:
///
/// - fault sockets are handed to the main migration thread through `fault_tx`
/// - precopy memory sockets get a worker thread that receives
///   [`Command::Memory`] requests and writes them into guest memory.
///
/// The accept thread joins all memory workers before exiting when
/// [`Self::cleanup`] is called.
#[derive(Debug)]
pub(crate) struct ReceiveAdditionalConnections {
    accept_thread: Option<JoinHandle<Result<(), MigrationError>>>,

    /// Shared kill eventfd for the accept thread and memory workers.
    kill_evt: EventFd,
}

impl ReceiveAdditionalConnections {
    /// Starts the auxiliary migration receive path.
    ///
    /// The caller must call [`Self::cleanup`] once migration finishes so the
    /// accept thread and its memory workers are signaled and joined.
    pub(crate) fn new(
        listener: ReceiveListener,
        guest_memory: GuestMemory,
        fault_tx: Sender<SocketStream>,
        seccomp_action: &SeccompAction,
    ) -> Result<Self, MigrationError> {
        let event_fd = EventFd::new(0)
            .map_err(WorkerError::CreateKillEvent)
            .map_err(MigrationError::Worker)?;

        let kill_evt = event_fd
            .try_clone()
            .map_err(WorkerError::CloneKillEvent)
            .map_err(MigrationError::Worker)?;

        let seccomp_filter = get_seccomp_filter(
            seccomp_action,
            Thread::MigrationTcpWorker,
            None,
        )
        .map_err(WorkerError::CreateTcpWorkerSeccompFilter)
        .map_err(MigrationError::Worker)?;

        let accept_thread = thread::Builder::new()
            .name("migrate-receive-accept-connections".to_owned())
            .spawn(move || {
                if !seccomp_filter.is_empty() {
                    apply_filter(&seccomp_filter)
                        .map_err(WorkerError::ApplyTcpWorkerSeccompFilter)
                        .map_err(MigrationError::Worker)?;
                }

                Self::accept_connections(
                    listener,
                    &kill_evt,
                    &guest_memory,
                    &fault_tx,
                    &seccomp_filter,
                )
            })
            .map_err(WorkerError::SpawnAcceptThread)
            .map_err(MigrationError::Worker)?;

        Ok(Self {
            accept_thread: Some(accept_thread),
            kill_evt: event_fd,
        })
    }

    /// Accepts any incoming migration connections and dispatches them by
    /// role.
    ///
    /// Runs on the accept thread created by [`Self::new`]. It accepts sockets
    /// until termination is signaled, accepting/classifying a socket fails, or
    /// the memory connection limit is exceeded.
    ///
    /// Each socket must send a [`ConnectionRole`] header soon after connecting.
    /// Invalid sockets are dropped. Fault sockets are sent through `fault_tx`.
    /// Precopy memory sockets get a worker thread that receives memory ranges
    /// until EOF, error, or termination.
    fn accept_connections(
        mut listener: ReceiveListener,
        kill_evt: &EventFd,
        guest_memory: &GuestMemory,
        fault_tx: &Sender<SocketStream>,
        seccomp_filter: &BpfProgram,
    ) -> Result<(), MigrationError> {
        let mut threads = Vec::new();
        let first_err = Self::accept_connections_loop(
            &mut listener,
            kill_evt,
            guest_memory,
            fault_tx,
            &mut threads,
            seccomp_filter,
        );

        // Not every failure path propagates this error, so log it here,
        // accepting a possible duplicate higher up.
        if let Err(e) = &first_err {
            error!(
                "Error while accepting additional connections, signaling termination to receive-memory workers: {}",
                flatten_error_chain_to_string(e)
            );
            let _ = kill_evt.write(1);
        }

        debug!(
            "Stopped accepting additional connections. Cleaning up threads."
        );

        Self::join_memory_threads(threads, first_err)
    }

    /// Runs the accept loop and spawns workers for memory connections.
    ///
    /// This accepts at most [`MAX_MIGRATION_CONNECTIONS`] precopy memory
    /// connections, depending on how many additional connections the migration
    /// sender opens. Fault connections (postcopy) are handed off to the main
    /// migration thread and do not spawn workers.
    fn accept_connections_loop(
        listener: &mut ReceiveListener,
        kill_evt: &EventFd,
        guest_memory: &GuestMemory,
        fault_tx: &Sender<SocketStream>,
        threads: &mut Vec<JoinHandle<Result<(), MigrationError>>>,
        seccomp_filter: &BpfProgram,
    ) -> Result<(), MigrationError> {
        loop {
            let socket = match listener.abortable_accept(kill_evt) {
                // A failed TLS handshake only concerns that connection.
                Err(e @ MigrationError::Tls(_)) => {
                    warn!(
                        "TLS handshake failed, dropping connection: {}",
                        flatten_error_chain_to_string(&e)
                    );
                    continue;
                }
                result => result?,
            };
            let Some(socket) = socket else {
                return Ok(());
            };

            if threads.len() >= MAX_MIGRATION_CONNECTIONS as usize {
                return Err(MigrationError::Connection(
                    ConnectionError::TooManyConnections(
                        MAX_MIGRATION_CONNECTIONS,
                    ),
                ));
            }

            let Some(socket) =
                Self::handle_accepted_connection(socket, fault_tx)?
            else {
                continue;
            };

            let thread = Self::spawn_memory_worker(
                socket,
                threads.len(),
                kill_evt,
                guest_memory.clone(),
                seccomp_filter,
            )?;
            threads.push(thread);
        }
    }

    /// Classifies a newly accepted auxiliary socket.
    ///
    /// Returns `Some(socket)` for precopy memory connections. Invalid sockets
    /// are dropped, and fault sockets (postcopy) are handed to the main
    /// migration thread.
    fn handle_accepted_connection(
        mut socket: SocketStream,
        fault_tx: &Sender<SocketStream>,
    ) -> Result<Option<SocketStream>, MigrationError> {
        // Timeout the role header so one stalled peer cannot block the accept
        // thread from handling other connections.
        socket
            .set_read_timeout(Some(CONNECTION_SETUP_TIMEOUT))
            .map_err(MigrationError::Socket)?;

        let role = match ConnectionRole::read_from(&mut socket) {
            Ok(role) => role,
            Err(e) => {
                warn!(
                    "Dropping connection: failed to read connection role: {}",
                    flatten_error_chain_to_string(&e)
                );
                return Ok(None);
            }
        };

        socket
            .set_read_timeout(None)
            .map_err(MigrationError::Socket)?;

        match role {
            ConnectionRole::Invalid => {
                warn!("Dropping connection: invalid connection role");
                Ok(None)
            }
            ConnectionRole::Fault => {
                fault_tx
                    .send(socket)
                    .map_err(|_| ConnectionError::HandOffFaultConnection)
                    .map_err(MigrationError::Connection)?;
                Ok(None)
            }
            ConnectionRole::PrecopyMemory => Ok(Some(socket)),
        }
    }

    fn spawn_memory_worker(
        mut socket: SocketStream,
        index: usize,
        kill_evt: &EventFd,
        guest_memory: GuestMemory,
        seccomp_filter: &BpfProgram,
    ) -> Result<JoinHandle<Result<(), MigrationError>>, MigrationError> {
        let kill_evt = kill_evt
            .try_clone()
            .map_err(WorkerError::CloneKillEvent)
            .map_err(MigrationError::Worker)?;

        let seccomp_filter_t = seccomp_filter.clone();
        thread::Builder::new()
            .name(format!("migrate-receive-memory-{index}"))
            .spawn(move || {
                if !seccomp_filter_t.is_empty() {
                    apply_filter(&seccomp_filter_t)
                        .map_err(WorkerError::ApplyReceiveMemorySeccompFilter)
                        .map_err(MigrationError::Worker)?;
                }
                Self::worker_receive_memory(
                    &mut socket,
                    &kill_evt,
                    &guest_memory,
                )
            })
            .map_err(WorkerError::SpawnReceiveMemoryWorker)
            .map_err(MigrationError::Worker)
    }

    fn join_memory_threads(
        threads: Vec<JoinHandle<Result<(), MigrationError>>>,
        mut first_err: Result<(), MigrationError>,
    ) -> Result<(), MigrationError> {
        for (idx, thread) in threads.into_iter().enumerate() {
            let err = match thread.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some(MigrationError::Worker(
                    WorkerError::ReceiveMemoryWorkerPanicked(idx),
                )),
            };

            if let Some(e) = err {
                let err_msg = flatten_error_chain_to_string(&e);
                error!("Error in receive-memory worker #{idx}: {err_msg}");

                if first_err.is_ok() {
                    first_err = Err(e);
                }
            }
        }

        first_err
    }

    /// Handles a [`Command::Memory`] request by writing its payload to the VM
    /// memory.
    fn worker_receive_memory(
        mut socket: &mut SocketStream,
        kill_evt: &EventFd,
        guest_memory: &GuestMemory,
    ) -> Result<(), MigrationError> {
        loop {
            // We only check whether we should abort when waiting for a new
            // request. If the sender stops sending data
            // mid-request, we will hang forever.
            if !wait_for_readable(socket, kill_evt)
                .map_err(ConnectionError::WaitForReadable)
                .map_err(MigrationError::Connection)?
            {
                debug!("Got signal to tear down connection.");
                return Ok(());
            }

            let req = match Request::read_from(&mut socket) {
                Ok(req) => req,
                Err(ProtocolError::Socket(io_error))
                    if io_error.kind() == ErrorKind::UnexpectedEof =>
                {
                    // EOF is only handled here while reading the next request
                    // header. Each memory chunk is fully received and acked
                    // before the worker loops back to Request::read_from(), so
                    // EOF at this point means the sender finished sending
                    // memory rather than dropping a chunk mid-transfer (happy
                    // path) or the sender failed (error path).
                    debug!("Connection closed by peer");
                    return Ok(());
                }
                Err(e) => return Err(MigrationError::Protocol(e)),
            };

            if req.command() != Command::Memory {
                return Err(MigrationError::Transport(
                    TransportError::NonMemoryCommand(req.command()),
                ));
            }

            receive_memory_ranges(guest_memory, &req, socket)?;
            Response::ok()
                .write_to(socket)
                .map_err(MigrationError::Protocol)?;
        }
    }

    /// Signals to the worker threads that the migration is finished and joins
    /// them. If any thread encountered an error, this error is returned by
    /// this function.
    pub(crate) fn cleanup(&mut self) -> Result<(), MigrationError> {
        self.kill_evt
            .write(1)
            .map_err(WorkerError::WriteKillEvent)
            .map_err(MigrationError::Worker)?;
        let accept_thread = self.accept_thread.take().ok_or_else(|| {
            MigrationError::Worker(WorkerError::AcceptThreadTaken)
        })?;
        accept_thread
            .join()
            .map_err(|_| WorkerError::AcceptThreadPanicked)
            .map_err(MigrationError::Worker)
            .flatten()
    }
}

impl Drop for ReceiveAdditionalConnections {
    fn drop(&mut self) {
        if let Err(error) = self.kill_evt.write(1) {
            warn!("Failed to write to kill eventfd: {error}");
        }
        if self.accept_thread.is_some() {
            warn!(
                "ReceiveAdditionalConnections was not cleaned up! Either cleanup() was never called (programming error) or it failed before completing."
            );
        }
    }
}

/// The different kinds of messages we can send to memory sending threads.
#[derive(Debug)]
pub enum SendMemoryThreadMessage {
    /// A chunk of memory that the thread should send to the receiving side of
    /// the live migration.
    Memory(MemoryRangeTable),
    /// A synchronization point after each iteration of sending memory. That way
    /// the main thread knows when all memory is sent and acknowledged.
    Gate(Arc<Gate>),
    /// Sending memory is done and the threads are not needed anymore.
    Disconnect,
}

/// The different kinds of messages the main thread can receive from a memory
/// sending thread.
#[derive(Debug)]
pub enum SendMemoryThreadNotify {
    /// A sending thread arrived at the gate. The main thread does not wait at
    /// the gate, otherwise we could miss error messages.
    Gate,
    /// A sending thread encountered an error while sending memory.
    Error,
}

/// This struct keeps track of additional threads we use to send VM memory.
pub(crate) struct SendAdditionalConnections {
    guest_memory: GuestMemory,
    threads: Vec<JoinHandle<Result<(), MigrationError>>>,
    /// Sender to all workers. The receiver is shared by all workers.
    message_tx: SyncSender<SendMemoryThreadMessage>,
    /// If an error occurs in one of the memory sending threads, the main
    /// thread signals this using this flag. Only the main thread checks
    /// this variable, the worker threads will be stopped during cleanup.
    worker_error: Arc<AtomicBool>,
    /// After the main thread sent all memory chunks to the sender threads, it
    /// waits until one of the workers notifies it. Either because an error
    /// occurred, or because they arrived at the gate.
    notify_rx: Receiver<SendMemoryThreadNotify>,
}

impl SendAdditionalConnections {
    /// Number of queued memory send requests per thread in the bounded
    /// [`sync_channel`]. This balances batching performance with timely
    /// backpressure, allowing [`Self::enqueue_chunk`] to detect worker errors
    /// promptly.
    const BUFFERED_REQUESTS_PER_THREAD: usize = 64;

    /// The maximum size of each chunk of memory to send.
    ///
    /// Balances throughput and responsiveness. Benchmarks on real 1G and 100G
    /// networks showed this to be a good trade-off. With eight connections it
    /// saturates a 100G link.
    const CHUNK_SIZE: u64 = 64 /* MiB */ << 20;

    /// Returns a ready-to-use thread pool when multiple connections are
    /// configured, or a threadless instance when only one connection is
    /// required.
    pub(crate) fn new(
        destination: &str,
        connections: NonZeroU32,
        tls_dir: Option<&Path>,
        guest_memory: &GuestMemory,
        seccomp_filter: &BpfProgram,
        cancel_migration: &Arc<AtomicBool>,
    ) -> Result<Self, MigrationError> {
        let mut threads = Vec::new();
        let configured_connections = connections.get();
        let buffer_size = Self::BUFFERED_REQUESTS_PER_THREAD
            * configured_connections as usize;
        let (message_tx, message_rx) =
            sync_channel::<SendMemoryThreadMessage>(buffer_size);
        let worker_error = Arc::new(AtomicBool::new(false));
        let (notify_tx, notify_rx) = channel::<SendMemoryThreadNotify>();

        // If one connection is configured, we don't have to create any
        // additional threads. In this case the main thread does the
        // sending.
        if configured_connections == 1 {
            return Ok(Self {
                guest_memory: guest_memory.clone(),
                threads,
                message_tx,
                worker_error,
                notify_rx,
            });
        }

        let message_rx = Arc::new(Mutex::new(message_rx));
        // If we use multiple threads to send memory, the main thread only
        // distributes the memory chunks to the workers, but does not
        // send memory anymore. Thus in this case we create one
        // additional thread for each connection.
        for n in 0..configured_connections {
            let mut socket = connect_and_setup_socket(destination, tls_dir)?;
            ConnectionRole::PrecopyMemory
                .write_to(&mut socket)
                .map_err(MigrationError::Protocol)?;
            let guest_memory = guest_memory.clone();
            let message_rx = Arc::clone(&message_rx);
            let worker_error = Arc::clone(&worker_error);
            let notify_tx = notify_tx.clone();
            let seccomp_filter = seccomp_filter.clone();
            let cancel_migration = Arc::clone(cancel_migration);

            let thread = thread::Builder::new()
                .name(format!("migrate-send-memory-{n}"))
                .spawn(move || {
                    if !seccomp_filter.is_empty() {
                        apply_filter(&seccomp_filter)
                            .map_err(WorkerError::ApplySendMemorySeccompFilter)
                            .map_err(MigrationError::Worker)?;
                    }

                    Self::worker_send_memory(
                        &mut socket,
                        &guest_memory,
                        &message_rx,
                        &worker_error,
                        &notify_tx,
                        &cancel_migration,
                    )
                })
                .inspect_err(|_| {
                    Self::cleanup_workers_internal(&mut threads, &message_tx)
                        .ok();
                })
                .map_err(WorkerError::SpawnSendMemoryWorker)
                .map_err(MigrationError::Worker)?;
            threads.push(thread);
        }

        Ok(Self {
            guest_memory: guest_memory.clone(),
            threads,
            message_tx,
            worker_error,
            notify_rx,
        })
    }

    /// The lifecycle loop a TCP worker thread executes.
    fn worker_send_memory(
        socket: &mut SocketStream,
        guest_memory: &GuestMemory,
        message_rx: &Mutex<Receiver<SendMemoryThreadMessage>>,
        worker_error: &AtomicBool,
        notify_tx: &Sender<SendMemoryThreadNotify>,
        cancel_migration: &AtomicBool,
    ) -> Result<(), MigrationError> {
        loop {
            // Every memory sending thread receives messages from the main
            // thread through this channel. The lock is necessary to
            // synchronize the multiple consumers. If the
            // workers are very quick, lock contention could become a
            // performance issue.
            let message = message_rx
                .lock()
                .map_err(|_| WorkerError::MessageReceiverPoisoned)
                .map_err(MigrationError::Worker)
                .inspect_err(|_| {
                    worker_error.store(true, Ordering::Release);
                    // We ignore errors during error handling.
                    notify_tx.send(SendMemoryThreadNotify::Error).ok();
                })?
                .recv()
                .map_err(WorkerError::ReceiveCoordinationMessage)
                .map_err(MigrationError::Worker)
                .inspect_err(|_| {
                    worker_error.store(true, Ordering::Release);
                    notify_tx.send(SendMemoryThreadNotify::Error).ok();
                })?;
            match message {
                SendMemoryThreadMessage::Memory(table) => {
                    if worker_error.load(Ordering::Acquire) {
                        continue;
                    }

                    send_memory_ranges(
                        guest_memory,
                        &table,
                        socket,
                        cancel_migration,
                    )
                    .inspect_err(|_| {
                        worker_error.store(true, Ordering::Release);
                        notify_tx.send(SendMemoryThreadNotify::Error).ok();
                    })?;
                }
                SendMemoryThreadMessage::Gate(gate) => {
                    notify_tx
                        .send(SendMemoryThreadNotify::Gate)
                        .map_err(WorkerError::SendGateNotification)
                        .map_err(MigrationError::Worker)
                        .inspect_err(|_| {
                            // Sending via `notify_tx` just failed, so we don't
                            // try to send another
                            // message via it.
                            worker_error.store(true, Ordering::Release);
                        })?;
                    gate.wait();
                }
                SendMemoryThreadMessage::Disconnect => {
                    return Ok(());
                }
            }
        }
    }

    /// Send memory via all connections and wait for it to be received.
    ///
    /// `socket` is the original socket that was used to connect to the
    /// destination. Returns `Ok(true)` if memory was sent and `Ok(false)` if
    /// the given table was empty.
    pub(crate) fn send_memory(
        &mut self,
        table: MemoryRangeTable,
        socket: &mut SocketStream,
        cancel_migration: &AtomicBool,
    ) -> Result<bool, MigrationError> {
        if table.ranges().is_empty() {
            return Ok(false);
        }

        // Single connection: send memory directly and handle cancellation here.
        // Multiple connections handle cancellation in
        // SendAdditionalConnections.
        if self.threads.is_empty() {
            for chunk in table.partition(Self::CHUNK_SIZE) {
                send_memory_ranges(
                    &self.guest_memory,
                    &chunk,
                    socket,
                    cancel_migration,
                )?;
            }
            return Ok(true);
        }

        let chunk_size = table
            .effective_size()
            .div_ceil(self.threads.len() as u64)
            .next_multiple_of(1 << 20 /* MiB */)
            .clamp(4 << 20 /* MiB */, Self::CHUNK_SIZE);
        for chunk in table.partition(chunk_size) {
            self.enqueue_chunk(chunk)?;
        }

        self.wait_for_pending_data()?;
        Ok(true)
    }

    /// Enqueues a request to send a memory range table for the send workers.
    fn enqueue_chunk(
        &mut self,
        chunk: MemoryRangeTable,
    ) -> Result<(), MigrationError> {
        let mut chunk = SendMemoryThreadMessage::Memory(chunk);
        // `message_tx` has a limited size, so we may have to retry sending the
        // chunk
        loop {
            if self.worker_error.load(Ordering::Acquire) {
                return self.cleanup_workers();
            }

            // Use try_send() so we can keep checking worker_error while the
            // workers catch up. A blocking send() could wait forever if a
            // worker failed and stopped making progress.
            match self.message_tx.try_send(chunk) {
                Ok(()) => {
                    return Ok(());
                }
                Err(TrySendError::Full(unsent_chunk)) => {
                    // The channel is full. We wait for a short time and retry.
                    thread::sleep(Duration::from_millis(10));
                    chunk = unsent_chunk;
                }
                Err(TrySendError::Disconnected(_)) => {
                    // The workers didn't disconnect for no reason, thus we do a
                    // cleanup.
                    return Err(self.cleanup_workers().err().unwrap_or(
                        MigrationError::Worker(
                            WorkerError::SendersDisconnected,
                        ),
                    ));
                }
            }
        }
    }

    /// Wait until all data that is in-flight has actually been sent and
    /// acknowledged.
    fn wait_for_pending_data(&mut self) -> Result<(), MigrationError> {
        let gate = Arc::new(Gate::new());
        for _ in 0..self.threads.len() {
            self.message_tx
                .send(SendMemoryThreadMessage::Gate(Arc::clone(&gate)))
                .map_err(WorkerError::SendGateMessage)
                .map_err(MigrationError::Worker)?;
        }

        // We cannot simply wait at the gate, otherwise we might miss it when a
        // sender thread encounters an error. Thus we wait for the
        // workers to notify us that they arrived at the gate.
        let mut seen_threads = 0;
        loop {
            match self
                .notify_rx
                .recv()
                .map_err(WorkerError::ReceiveWorkerNotification)
                .map_err(MigrationError::Worker)?
            {
                SendMemoryThreadNotify::Gate => {
                    seen_threads += 1;
                    if seen_threads == self.threads.len() {
                        gate.open();
                        return Ok(());
                    }
                }
                SendMemoryThreadNotify::Error => {
                    // On worker error, open the gate to unblock all threads.
                    // cleanup_workers() propagates the error.
                    gate.open();
                    return self.cleanup_workers();
                }
            }
        }
    }

    fn cleanup_workers_internal(
        threads: &mut Vec<JoinHandle<Result<(), MigrationError>>>,
        message_tx: &SyncSender<SendMemoryThreadMessage>,
    ) -> Result<(), MigrationError> {
        // Send disconnect messages to all workers.
        for _ in 0..threads.len() {
            // Use send() over try_send() as the bounded queue may be still
            // fully populated with enqueued chunks.
            if message_tx
                .send(SendMemoryThreadMessage::Disconnect)
                .is_err()
            {
                debug!(
                    "Failed to send disconnect message to send-memory worker"
                );
            }
        }

        let mut first_err = None;
        for (idx, thread) in threads.drain(..).enumerate() {
            let err = match thread.join() {
                Ok(Ok(())) => continue,
                Ok(Err(e)) => e,
                Err(_) => MigrationError::Worker(
                    WorkerError::SendMemoryWorkerPanicked(idx),
                ),
            };

            let err_msg = flatten_error_chain_to_string(&err);
            // The first error will also be logged higher up, but log all errors
            // here for better debuggability, accepting a possible duplicate.
            error!("Error in send-memory worker #{idx}: {err_msg}");

            first_err.get_or_insert(err);
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Sends disconnect messages to all workers and joins them.
    ///
    /// Returns the first error that any worker encounters. Calling this is
    /// idempotent.
    pub(crate) fn cleanup_workers(&mut self) -> Result<(), MigrationError> {
        Self::cleanup_workers_internal(&mut self.threads, &self.message_tx)
    }
}

impl Drop for SendAdditionalConnections {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            warn!(
                "SendAdditionalConnections was not cleaned up! Either cleanup_workers() was never called (programming error) or it failed before completing."
            );
        }
    }
}

/// Extract a UNIX socket path from a "unix:" migration URL.
fn socket_url_to_path(url: &str) -> Result<PathBuf, ConnectionError> {
    url.strip_prefix("unix:")
        .ok_or_else(|| ConnectionError::UnixSocketUrl(url.to_owned()))
        .map(|s| s.into())
}

/// Errors that can occur when parsing a TCP address.
#[derive(Debug, Error)]
pub enum TcpAddressParseError {
    #[error("Missing closing ']' for bracketed IPv6 address")]
    MissingIpv6ClosingBracket,

    #[error("Missing port separator after bracketed host")]
    MissingPortSeparatorAfterBracketedHost,

    #[error("Missing TCP port")]
    MissingPort,

    #[error("Host must not be empty")]
    EmptyHost,

    #[error("Port must not be empty")]
    EmptyPort,

    #[error("Invalid TCP port: {port}")]
    InvalidPort {
        port: String,
        #[source]
        source: ParseIntError,
    },
}

/// Extract the server name from a TCP address. This function assumes that
/// `tcp:` has already been stripped.
///
/// The expected format is `<host>:<port>` for hostnames and IPv4 addresses, or
/// `[<ipv6-address>]:<port>` for IPv6 addresses. The host and port must both be
/// present, and the port must parse as a `u16`.
pub(crate) fn tcp_address_to_server_name(
    address: &str,
) -> Result<&str, TcpAddressParseError> {
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or(TcpAddressParseError::MissingIpv6ClosingBracket)?;

        let port = rest.strip_prefix(':').ok_or(
            TcpAddressParseError::MissingPortSeparatorAfterBracketedHost,
        )?;

        (host, port)
    } else {
        address
            .rsplit_once(':')
            .ok_or(TcpAddressParseError::MissingPort)?
    };

    if host.is_empty() {
        return Err(TcpAddressParseError::EmptyHost);
    }

    if port.is_empty() {
        return Err(TcpAddressParseError::EmptyPort);
    }

    port.parse::<u16>().map_err(|source| {
        TcpAddressParseError::InvalidPort {
            port: port.to_owned(),
            source,
        }
    })?;

    Ok(host)
}

/// Sets common TCP socket options (nodelay, timeout handling) shared by all
/// connections.
fn set_migration_tcp_options(tcp_stream: &TcpStream) -> io::Result<()> {
    /// [`TcpKeepalive`] config for migration TCP sockets.
    ///
    /// After 60 seconds, the kernel starts sending keepalive probes.
    /// Every 15 seconds another keepalive probe is sent.
    /// If 4 probes are sent without response, the connection is dropped.
    const MIGRATION_TCP_KEEPALIVE: TcpKeepalive = TcpKeepalive::new()
        .with_retries(4)
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));

    let socket_ref = SockRef::from(&tcp_stream);

    // `TCP_USER_TIMEOUT` overrides `SO_KEEPALIVE` partially as per
    // documentation: "[...] TCP_USER_TIMEOUT will override keepalive to
    // determine when to close a connection due to keepalive failure."
    // https://man7.org/linux/man-pages/man7/tcp.7.html
    //TODO: Look into setting the keepalive via `std` once
    // https://github.com/rust-lang/rust/issues/155889 is stabilized.
    socket_ref.set_tcp_keepalive(&MIGRATION_TCP_KEEPALIVE)?;

    socket_ref.set_tcp_user_timeout(Some(UNRESPONSIVE_PEER_TIMEOUT))?;

    tcp_stream.set_nodelay(true)
}

fn tls_handshake(
    socket: TcpStream,
    timeout: Duration,
    handshake: impl FnOnce(TcpStream) -> Result<TlsStream, TlsError>,
) -> Result<TlsStream, MigrationError> {
    // The keepalive and user timeout from set_migration_tcp_options() only
    // detect dead peers: the kernel of a live peer answers them even if the
    // peer sends no payload. A read and write timeout bounds that case.
    socket
        .set_read_timeout(Some(timeout))
        .and_then(|()| socket.set_write_timeout(Some(timeout)))
        .map_err(MigrationError::Socket)?;

    let stream = handshake(socket).map_err(MigrationError::Tls)?;

    // An established connection can be idle for long, e.g. between pre-copy
    // iterations, so from now on only the keepalive and user timeout apply.
    let socket = stream.tcp_stream();
    socket
        .set_read_timeout(None)
        .and_then(|()| socket.set_write_timeout(None))
        .map_err(MigrationError::Socket)?;

    Ok(stream)
}

pub(crate) fn connect_and_setup_socket(
    destination_url: &str,
    tls_dir: Option<&Path>,
) -> Result<SocketStream, MigrationError> {
    let socket = connect_migration_socket(destination_url, tls_dir)?;

    // A hung destination must not block the sender forever, e.g. while the
    // source VM is paused for the final transfer.
    socket
        .set_read_timeout(Some(UNRESPONSIVE_PEER_TIMEOUT))
        .and_then(|()| {
            socket.set_write_timeout(Some(UNRESPONSIVE_PEER_TIMEOUT))
        })
        .map_err(MigrationError::Socket)?;

    Ok(socket)
}

fn connect_migration_socket(
    destination_url: &str,
    tls_dir: Option<&Path>,
) -> Result<SocketStream, MigrationError> {
    if let Some(address) = destination_url.strip_prefix("tcp:") {
        info!("Connecting to TCP socket at {address}");

        let socket = TcpStream::connect(address)
            .map_err(|source| ConnectionError::ConnectTcp {
                address: address.to_owned(),
                source,
            })
            .map_err(MigrationError::Connection)?;

        set_migration_tcp_options(&socket)
            .map_err(ConnectionError::SetSocketOptions)
            .map_err(MigrationError::Connection)?;

        if let Some(tls_dir) = tls_dir {
            // The address should have been validated by the API using this
            // exact function. Any error here has to be treated as a
            // programming error.
            let server_name = tcp_address_to_server_name(address)
                .expect("TCP address should have been validated by the API");
            // Longer than the receiver's CONNECTION_SETUP_TIMEOUT: the receiver
            // handshakes new connections one at a time, so each foreign
            // connection can delay this handshake by that much.
            tls_handshake(socket, UNRESPONSIVE_PEER_TIMEOUT, |socket| {
                TlsStream::new_client(socket, tls_dir, server_name)
            })
            .map(Box::new)
            .map(SocketStream::Tls)
        } else {
            Ok(SocketStream::Tcp(socket))
        }
    } else {
        let path = socket_url_to_path(destination_url)
            .map_err(MigrationError::Connection)?;
        info!("Connecting to UNIX socket at {path:?}");

        let socket = UnixStream::connect(&path)
            .map_err(|source| ConnectionError::ConnectUnix { path, source })
            .map_err(MigrationError::Connection)?;

        Ok(SocketStream::Unix(socket))
    }
}

/// Open a dedicated fault connection with the destination VM and announce
/// the [`ConnectionRole::Fault`] role. Used by the source to serve `PageFault`
/// requests asynchronously.
pub(crate) fn open_fault_connection(
    destination_url: &str,
    tls_dir: Option<&Path>,
) -> Result<SocketStream, MigrationError> {
    let mut socket = connect_and_setup_socket(destination_url, tls_dir)?;
    ConnectionRole::Fault
        .write_to(&mut socket)
        .map_err(MigrationError::Protocol)?;

    // The destination only sends a request when the guest faults on a page,
    // which can take arbitrarily long.
    socket
        .set_read_timeout(None)
        .map_err(MigrationError::Socket)?;

    Ok(socket)
}

/// Bind a migration listener for the receiver side.
pub(crate) fn receive_migration_listener(
    receiver_url: &str,
    tls_dir: Option<&Path>,
) -> Result<ReceiveListener, MigrationError> {
    if let Some(address) = receiver_url.strip_prefix("tcp:") {
        let listener = TcpListener::bind(address)
            .map_err(|source| ConnectionError::BindTcp {
                address: address.to_owned(),
                source,
            })
            .map_err(MigrationError::Connection)?;

        if let Some(tls_dir) = tls_dir {
            let config = TlsServerConfig::new(tls_dir)
                .map_err(ConnectionError::CreateTlsServerConfig)
                .map_err(MigrationError::Connection)?;
            Ok(ReceiveListener::Tls(listener, config))
        } else {
            Ok(ReceiveListener::Tcp(listener))
        }
    } else {
        let path = socket_url_to_path(receiver_url)
            .map_err(MigrationError::Connection)?;
        UnixListener::bind(&path)
            .map(ReceiveListener::Unix)
            .map_err(|source| ConnectionError::BindUnix { path, source })
            .map_err(MigrationError::Connection)
    }
}

/// Read a response and return Ok(()) if it was a [`Response::Ok`].
pub(crate) fn expect_ok_response(
    socket: &mut SocketStream,
    command: Command,
) -> Result<(), MigrationError> {
    Response::read_from(socket)
        .and_then(|response| response.ok_or_fatal_error(command))
        .map(|_| ())
        .map_err(MigrationError::Protocol)
}

/// Send a request and validate that the peer responds with OK.
pub(crate) fn send_request_expect_ok(
    socket: &mut SocketStream,
    request: Request,
) -> Result<(), MigrationError> {
    request.write_to(socket).map_err(MigrationError::Protocol)?;
    expect_ok_response(socket, request.command())
}

/// Serialize and send the VM configuration payload.
pub(crate) fn send_config(
    socket: &mut SocketStream,
    config: &VmMigrationConfig,
) -> Result<(), MigrationError> {
    let config_data = serde_json::to_vec(config)
        .map_err(TransportError::SerializeConfig)
        .map_err(MigrationError::Transport)?;
    Request::config(config_data.len() as u64)
        .write_to(socket)
        .map_err(MigrationError::Protocol)?;
    socket
        .write_all(&config_data)
        .map_err(MigrationError::Socket)?;

    expect_ok_response(socket, Command::Config)
    .inspect_err(|e| {
        let memory = &config.vm_config.lock().unwrap().memory;
        let prefault = memory.prefault || memory.zones.iter().any(|zone| zone.prefault);
        if prefault
            && let MigrationError::Protocol(ProtocolError::Socket(e)) = e
            && matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        {
            warn!(
                "Timed out ({}s) waiting for the destination to apply the config, likely prefaulting {} GiB of guest memory took unexpectedly long",
                UNRESPONSIVE_PEER_TIMEOUT.as_secs(),
                memory.total_size() >> 30
            );
        }
    })
}

/// Serialize and send the VM snapshot payload.
pub(crate) fn send_state(
    socket: &mut SocketStream,
    snapshot: &Snapshot,
) -> Result<(), MigrationError> {
    let snapshot_data = serde_json::to_vec(snapshot)
        .map_err(TransportError::SerializeSnapshot)
        .map_err(MigrationError::Transport)?;
    Request::state(snapshot_data.len() as u64)
        .write_to(socket)
        .map_err(MigrationError::Protocol)?;
    socket
        .write_all(&snapshot_data)
        .map_err(MigrationError::Socket)?;
    expect_ok_response(socket, Command::State)
}

/// Buffer to significantly speed up transmission of scattered memory ranges.
struct TransmissionBuffer {
    buffer: Vec<u8>,
    filled: usize,
}

impl Default for TransmissionBuffer {
    fn default() -> Self {
        Self {
            buffer: vec![0; Self::SIZE],
            filled: 0,
        }
    }
}

impl TransmissionBuffer {
    /// Spreads the fixed cost of a write (syscall, TLS record) over many
    /// pages. A multiple of the 16 KiB TLS record, so it fills whole records.
    const SIZE: usize = 64 /* KiB */ << 10;

    /// Reserves `len` bytes, sending what is collected if they do not fit.
    fn reserve(
        &mut self,
        socket: &mut SocketStream,
        len: usize,
    ) -> Result<&mut [u8], MigrationError> {
        assert!(len <= Self::SIZE);

        if self.filled + len > Self::SIZE {
            self.flush(socket)?;
        }

        let start = self.filled;
        self.filled += len;
        Ok(&mut self.buffer[start..self.filled])
    }

    fn push(
        &mut self,
        socket: &mut SocketStream,
        bytes: &[u8],
    ) -> Result<(), MigrationError> {
        for chunk in bytes.chunks(Self::SIZE) {
            self.reserve(socket, chunk.len())?.copy_from_slice(chunk);
        }

        Ok(())
    }

    fn flush(
        &mut self,
        socket: &mut SocketStream,
    ) -> Result<(), MigrationError> {
        let filled = mem::take(&mut self.filled);
        socket
            .write_all(&self.buffer[..filled])
            .map_err(MigrationError::Socket)
    }
}

/// Transmits the given [`MemoryRangeTable`] and the corresponding guest memory
/// content over the wire if there is at least one range.
///
/// Sends a memory migration request, the range table, and the corresponding
/// guest memory range over the given socket. Waits for acknowledgment
/// from the destination.
///
/// In case the migration is cancelled, this shortcuts the transfer.
pub(crate) fn send_memory_ranges(
    guest_memory: &GuestMemory,
    range_table: &MemoryRangeTable,
    socket: &mut SocketStream,
    cancel_migration: &AtomicBool,
) -> Result<(), MigrationError> {
    if range_table.ranges().is_empty() {
        return Ok(());
    }

    let mut tx_buffer = TransmissionBuffer::default();
    tx_buffer.push(socket, Request::memory(range_table.length()).as_bytes())?;
    tx_buffer.push(socket, range_table.as_bytes())?;

    let mem = guest_memory.memory();
    for range in range_table.ranges() {
        if cancel_migration.load(Ordering::Acquire) {
            return Err(MigrationError::Cancelled);
        }

        if range.length >= TransmissionBuffer::SIZE as u64 {
            tx_buffer.flush(socket)?;

            let mut offset = 0;
            while offset < range.length {
                if cancel_migration.load(Ordering::Acquire) {
                    return Err(MigrationError::Cancelled);
                }

                let bytes_written = mem
                    .write_volatile_to(
                        GuestAddress(range.gpa + offset),
                        socket,
                        (range.length - offset) as usize,
                    )
                    .map_err(TransportError::WriteMemoryToSocket)
                    .map_err(MigrationError::Transport)?;
                offset += bytes_written as u64;
            }
        } else {
            let target = tx_buffer.reserve(socket, range.length as usize)?;
            mem.read_slice(target, GuestAddress(range.gpa))
                .map_err(TransportError::ReadGuestMemory)
                .map_err(MigrationError::Transport)?;
        }
    }
    tx_buffer.flush(socket)?;

    expect_ok_response(socket, Command::Memory)
}

/// Receive memory contents for the given range table into guest memory.
pub(crate) fn receive_memory_ranges(
    guest_memory: &GuestMemory,
    req: &Request,
    socket: &mut SocketStream,
) -> Result<(), MigrationError> {
    debug_assert_eq!(req.command(), Command::Memory);
    // Read the memory table
    let ranges = MemoryRangeTable::read_from(socket, req.length())
        .map_err(MigrationError::Protocol)?;

    // And then the memory itself
    let mem = guest_memory.memory();

    for range in ranges.ranges() {
        let mut offset: u64 = 0;
        // Here we are manually handling the retry in case we can't read the
        // whole region at once because we can't use the implementation
        // from vm-memory::GuestMemory of read_exact_from() as it is not
        // following the correct behavior. For more info about this issue
        // see: https://github.com/rust-vmm/vm-memory/issues/174
        loop {
            let bytes_read = mem
                .read_volatile_from(
                    GuestAddress(range.gpa + offset),
                    socket,
                    (range.length - offset) as usize,
                )
                .map_err(TransportError::ReadMemoryFromSocket)
                .map_err(MigrationError::Transport)?;

            // EOF: Don't spin forever on closed connection
            if bytes_read == 0 {
                return Err(MigrationError::Transport(
                    TransportError::MemoryConnectionClosed,
                ));
            }

            offset += bytes_read as u64;

            if offset == range.length {
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::net::TcpStream;
    use std::path::Path;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use vm_migration::tls::TlsStream;

    use super::tcp_address_to_server_name;
    use super::tls_handshake;

    #[test]
    fn test_tcp_address_to_server_name() {
        assert_eq!(
            tcp_address_to_server_name("example.com:1234").unwrap(),
            "example.com"
        );
        assert_eq!(
            tcp_address_to_server_name("192.0.2.1:1234").unwrap(),
            "192.0.2.1"
        );
        assert_eq!(
            tcp_address_to_server_name("[2001:db8::1]:1234").unwrap(),
            "2001:db8::1"
        );
    }

    #[test]
    fn test_tcp_address_to_server_name_rejects_invalid_addresses() {
        assert_eq!(
            tcp_address_to_server_name("192.168.1.1")
                .unwrap_err()
                .to_string(),
            "Missing TCP port"
        );
        assert_eq!(
            tcp_address_to_server_name(":8080").unwrap_err().to_string(),
            "Host must not be empty"
        );
        assert_eq!(
            tcp_address_to_server_name("host:").unwrap_err().to_string(),
            "Port must not be empty"
        );
        assert_eq!(
            tcp_address_to_server_name("host:not-a-port")
                .unwrap_err()
                .to_string(),
            "Invalid TCP port: not-a-port"
        );
        assert_eq!(
            tcp_address_to_server_name("[2001:db8::1")
                .unwrap_err()
                .to_string(),
            "Missing closing ']' for bracketed IPv6 address"
        );
        assert_eq!(
            tcp_address_to_server_name("[]:8080")
                .unwrap_err()
                .to_string(),
            "Host must not be empty"
        );
        assert_eq!(
            tcp_address_to_server_name("[2001:db8::1]")
                .unwrap_err()
                .to_string(),
            "Missing port separator after bracketed host"
        );
        assert_eq!(
            tcp_address_to_server_name("[2001:db8::1]:")
                .unwrap_err()
                .to_string(),
            "Port must not be empty"
        );
        assert_eq!(
            tcp_address_to_server_name("[2001:db8::1]:99999")
                .unwrap_err()
                .to_string(),
            "Invalid TCP port: 99999"
        );
    }

    // A peer that accepts the connection but never answers must not block the
    // TLS handshake forever.
    #[test]
    fn test_tls_handshake_with_silent_peer_times_out() {
        const TIMEOUT: Duration = Duration::from_millis(100);

        // The kernel accepts the connection, but nobody answers.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket =
            TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let tls_dir =
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../test_data/tls"));
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = tls_handshake(socket, TIMEOUT, |socket| {
                TlsStream::new_client(socket, tls_dir, "localhost")
            });
            tx.send(result.is_err())
        });

        // The handshake fails instead of blocking.
        let failed = rx
            .recv_timeout(TIMEOUT * 10)
            .expect("the handshake should time out");
        assert!(failed);
    }
}
