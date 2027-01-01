// Copyright © 2021 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fs::File;
use std::io;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::io::RawFd;
use std::panic;
use std::panic::AssertUnwindSafe;
use std::result;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread;
use std::time;

#[cfg(target_arch = "aarch64")]
use devices::legacy::Pl011;
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
use devices::legacy::Serial;
use libc::EFD_NONBLOCK;
use log::error;
use log::info;
use log::warn;
use seccompiler::SeccompAction;
use seccompiler::apply_filter;
use serial_buffer::SerialBuffer;
use serial_buffer::SocketConsole;
use serial_buffer::TeeWriter;
use thiserror::Error;
use vmm_sys_util::errno;
use vmm_sys_util::eventfd::EventFd;

use crate::console_devices::ConsoleTransport;
use crate::seccomp_filters::Thread;
use crate::seccomp_filters::get_seccomp_filter;

#[derive(Debug, Error)]
pub enum Error {
    /// Cannot clone File.
    #[error("Error cloning File")]
    FileClone(#[source] io::Error),

    /// Cannot create epoll context.
    #[error("Error creating epoll context")]
    Epoll(#[source] io::Error),

    /// Cannot handle the VM input stream.
    #[error("Error handling VM input")]
    ReadInput(#[source] io::Error),

    /// Cannot queue input to the serial device.
    #[error("Error queuing input to the serial device")]
    QueueInput(#[source] errno::Error),

    /// Cannot flush output on the serial buffer.
    #[error("Error flushing serial device's output buffer")]
    FlushOutput(#[source] io::Error),

    /// Cannot make the file descriptor non-blocking.
    #[error("Error making input file descriptor non-blocking")]
    SetNonBlocking(#[source] io::Error),

    /// Cannot create EventFd.
    #[error("Error creating EventFd")]
    EventFd(#[source] io::Error),

    /// Cannot spawn SerialManager thread.
    #[error("Error spawning SerialManager thread")]
    SpawnSerialManager(#[source] io::Error),

    /// Cannot accept connection from Unix socket
    #[error("Error accepting connection")]
    AcceptConnection(#[source] io::Error),

    /// Cannot shutdown the connection
    #[error("Error shutting down a connection")]
    ShutdownConnection(#[source] io::Error),

    /// Cannot duplicate file descriptor
    #[error("Error duplicating file descriptor")]
    DupFd(#[source] io::Error),

    /// Cannot create seccomp filter.
    #[error("Error creating seccomp filter")]
    CreateSeccompFilter(#[source] seccompiler::Error),

    /// Cannot apply seccomp filter.
    #[error("Error applying seccomp filter")]
    ApplySeccompFilter(#[source] seccompiler::Error),
}
pub(crate) type Result<T> = result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub(crate) enum EpollDispatch {
    File = 0,
    Kill = 1,
    Socket = 2,
    InBufferEmpty = 3,
    Unknown,
}
const EPOLL_EVENTS_LEN: usize = 4;

impl From<u64> for EpollDispatch {
    fn from(v: u64) -> Self {
        use EpollDispatch::*;
        match v {
            0 => File,
            1 => Kill,
            2 => Socket,
            3 => InBufferEmpty,
            _ => Unknown,
        }
    }
}

pub(crate) struct SerialManager {
    #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
    serial: Arc<Mutex<Serial>>,
    #[cfg(target_arch = "aarch64")]
    serial: Arc<Mutex<Pl011>>,
    epoll_fd: OwnedFd,
    transport: ConsoleTransport,
    kill_evt: EventFd,
    in_buffer_empty_evt: EventFd,
    handle: Option<thread::JoinHandle<()>>,
    pty_write_out: Option<Arc<AtomicBool>>,
    socket_console: Option<SocketConsole>,
}

impl SerialManager {
    pub(crate) fn new(
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        serial: Arc<Mutex<Serial>>,
        #[cfg(target_arch = "aarch64")] serial: Arc<Mutex<Pl011>>,
        mut transport: ConsoleTransport,
        tee: Option<Box<dyn io::Write + Send>>,
    ) -> Result<Option<Self>> {
        let epoll_fd = epoll::create(true).map_err(Error::Epoll)?;
        // SAFETY: epoll::create() returns a new fd that we exclusively own.
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_fd) };
        let kill_evt = EventFd::new(EFD_NONBLOCK).map_err(Error::EventFd)?;

        epoll::ctl(
            epoll_fd.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_ADD,
            kill_evt.as_raw_fd(),
            epoll::Event::new(
                epoll::Events::EPOLLIN,
                EpollDispatch::Kill as u64,
            ),
        )
        .map_err(Error::Epoll)?;

        let in_registration: Option<(RawFd, EpollDispatch)> = match transport {
            ConsoleTransport::Pty(ref fd) => Some((fd.as_raw_fd(), EpollDispatch::File)),
            ConsoleTransport::Tty(_)
                // If running on an interactive TTY then accept input
                // SAFETY: trivially safe
                if unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } =>
            {
                // SAFETY: STDIN_FILENO is a valid fd
                let fd = unsafe { libc::dup(libc::STDIN_FILENO) };
                if fd == -1 {
                    return Err(Error::DupFd(io::Error::last_os_error()));
                }
                // SAFETY: fd is valid and owned by us
                let stdin_clone = unsafe { File::from_raw_fd(fd) };
                // SAFETY: FFI calls with correct arguments
                let ret = unsafe {
                    let mut flags = libc::fcntl(stdin_clone.as_raw_fd(), libc::F_GETFL);
                    flags |= libc::O_NONBLOCK;
                    libc::fcntl(stdin_clone.as_raw_fd(), libc::F_SETFL, flags)
                };

                if ret < 0 {
                    return Err(Error::SetNonBlocking(io::Error::last_os_error()));
                }

                transport = ConsoleTransport::Tty(Arc::new(stdin_clone));
                Some((fd, EpollDispatch::File))
            }
            ConsoleTransport::Tty(_) => {
                return Ok(None);
            }
            ConsoleTransport::Socket(ref listener) => {
                Some((listener.as_raw_fd(), EpollDispatch::Socket))
            }
            ConsoleTransport::TcpListen(ref listener) => {
                Some((listener.as_raw_fd(), EpollDispatch::Socket))
            }
            _ => return Ok(None),
        };

        let in_buffer_empty_evt =
            EventFd::new(EFD_NONBLOCK).map_err(Error::EventFd)?;
        epoll::ctl(
            epoll_fd.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_ADD,
            in_buffer_empty_evt.as_raw_fd(),
            epoll::Event::new(
                epoll::Events::EPOLLIN,
                EpollDispatch::InBufferEmpty as u64,
            ),
        )
        .map_err(Error::Epoll)?;
        if let Some((in_fd, in_event)) = in_registration {
            epoll::ctl(
                epoll_fd.as_raw_fd(),
                epoll::ControlOptions::EPOLL_CTL_ADD,
                in_fd,
                epoll::Event::new(epoll::Events::EPOLLIN, in_event as u64),
            )
            .map_err(Error::Epoll)?;
        }

        let mut pty_write_out = None;
        let mut socket_console = None;
        let out: Option<Box<dyn io::Write + Send>> = match &transport {
            ConsoleTransport::Pty(file) => {
                let write_out = Arc::new(AtomicBool::new(false));
                pty_write_out = Some(Arc::clone(&write_out));
                let writer = file.try_clone().map_err(Error::FileClone)?;
                let buffer = SerialBuffer::new(Box::new(writer), write_out);
                Some(Box::new(buffer))
            }
            ConsoleTransport::Socket(_) | ConsoleTransport::TcpListen(_) => {
                // Install the persistent buffer as the device's sink so output
                // produced before the first client connects is
                // captured rather than dropped.
                let console = SocketConsole::new();
                let out = console.out_sink();
                socket_console = Some(console);
                Some(out)
            }
            _ => None,
        };

        {
            let mut serial = serial.lock().unwrap();
            serial.set_in_buffer_empty_evt(
                in_buffer_empty_evt.try_clone().map_err(Error::EventFd)?,
            );
            if out.is_some() {
                serial.set_out(TeeWriter::combine(out, tee));
            }
        }

        Ok(Some(SerialManager {
            serial,
            epoll_fd,
            transport,
            kill_evt,
            in_buffer_empty_evt,
            handle: None,
            pty_write_out,
            socket_console,
        }))
    }

    fn input_fd(
        transport: &ConsoleTransport,
        socket_console: Option<&SocketConsole>,
    ) -> Option<RawFd> {
        match transport {
            ConsoleTransport::Socket(_) | ConsoleTransport::TcpListen(_) => {
                socket_console.and_then(|c| c.client_fd())
            }
            ConsoleTransport::Pty(file) | ConsoleTransport::Tty(file) => {
                Some(file.as_raw_fd())
            }
            _ => None,
        }
    }

    // This function should be called when the other end of the PTY is
    // connected. It verifies if this is the first time it's been invoked
    // after the connection happened, and if that's the case it flushes
    // all output from the serial to the PTY. Otherwise, it's a no-op.
    fn trigger_pty_flush(
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        serial: &Arc<Mutex<Serial>>,
        #[cfg(target_arch = "aarch64")] serial: &Arc<Mutex<Pl011>>,
        pty_write_out: Option<&Arc<AtomicBool>>,
    ) -> Result<()> {
        if let Some(pty_write_out) = &pty_write_out {
            if pty_write_out.load(Ordering::Acquire) {
                return Ok(());
            }

            pty_write_out.store(true, Ordering::Release);

            serial
                .lock()
                .unwrap()
                .flush_output()
                .map_err(Error::FlushOutput)?;
        }

        Ok(())
    }

    pub(crate) fn start_thread(
        &mut self,
        exit_evt: EventFd,
        seccomp_action: &SeccompAction,
    ) -> Result<()> {
        // Don't allow this to be run if the handle exists
        if self.handle.is_some() {
            warn!("Tried to start multiple SerialManager threads, ignoring");
            return Ok(());
        }

        let seccomp_filter =
            get_seccomp_filter(seccomp_action, Thread::SerialManager, None)
                .map_err(Error::CreateSeccompFilter)?;

        let epoll_fd = self.epoll_fd.try_clone().map_err(Error::Epoll)?;
        let transport = self.transport.clone();
        let serial = Arc::clone(&self.serial);
        let pty_write_out = self.pty_write_out.clone();
        let mut socket_console = self.socket_console.take();
        let in_buffer_empty_evt = self
            .in_buffer_empty_evt
            .try_clone()
            .map_err(Error::EventFd)?;

        let thread = thread::Builder::new()
            .name("serial-manager".to_string())
            .spawn(move || {
                panic::catch_unwind(AssertUnwindSafe(move || {
                    // Apply seccomp filter for serial manager thread.
                    if !seccomp_filter.is_empty() {
                        apply_filter(&seccomp_filter).map_err(Error::ApplySeccompFilter)?;
                    }

                    let mut events =
                        [epoll::Event::new(epoll::Events::empty(), 0); EPOLL_EVENTS_LEN];
                    // Set while input is not read because the receive FIFO is full.
                    let mut input_paused = false;
                    // Set while a client that hung up is kept until its input is read.
                    let mut client_hung_up = false;

                    loop {
                        // In case of PTY, we want to be able to detect a connection on the
                        // other end of the PTY. This is done by detecting there's no event
                        // triggered on the epoll, which is the reason why we want the
                        // epoll_wait() function to return after the timeout expired.
                        // In case of TTY, we don't expect to detect such behavior, which is
                        // why we can afford to block until an actual event is triggered.
                        let timeout = if pty_write_out.is_some() { 500 } else { -1 };

                        let num_events =
                            match epoll::wait(epoll_fd.as_raw_fd(), timeout, &mut events[..]) {
                                Ok(res) => res,
                                Err(e) => {
                                    if e.kind() == io::ErrorKind::Interrupted {
                                        // It's well defined from the epoll_wait() syscall
                                        // documentation that the epoll loop can be interrupted
                                        // before any of the requested events occurred or the
                                        // timeout expired. In both those cases, epoll_wait()
                                        // returns an error of type EINTR, but this should not
                                        // be considered as a regular error. Instead it is more
                                        // appropriate to retry, by calling into epoll_wait().
                                        continue;
                                    }
                                    return Err(Error::Epoll(e));
                                }
                            };

                        if num_events == 0 {
                            if matches!(transport, ConsoleTransport::Pty(_)) {
                                // This very specific case happens when the serial is connected
                                // to a PTY. We know EPOLLHUP is always present when there's nothing
                                // connected at the other end of the PTY. That's why getting no event
                                // means we can flush the output of the serial through the PTY.
                                Self::trigger_pty_flush(&serial, pty_write_out.as_ref())?;
                            }
                            continue;
                        }

                        for event in events.iter().take(num_events) {
                            let dispatch_event: EpollDispatch = event.data.into();
                            match dispatch_event {
                                EpollDispatch::Unknown => {
                                    let event = event.data;
                                    warn!("Unknown serial manager loop event: {event}");
                                }
                                EpollDispatch::Socket => {
                                    if let Some(console) = socket_console.as_mut() {
                                        if let ConsoleTransport::TcpListen(ref listener) = transport {
                                            // A new client replaces one that hung up.
                                            if let Some(fd) = console.client_fd() {
                                                epoll::ctl(
                                                    epoll_fd.as_raw_fd(),
                                                    epoll::ControlOptions::EPOLL_CTL_DEL,
                                                    fd,
                                                    epoll::Event::new(
                                                        epoll::Events::EPOLLIN,
                                                        EpollDispatch::File as u64,
                                                    ),
                                                )
                                                .map_err(Error::Epoll)?;
                                                if let Err(e) = console.shutdown() {
                                                    warn!("Failed to shut down serial socket client: {e}");
                                                }
                                                client_hung_up = false;
                                                input_paused = false;
                                            }
                                            if console.accept_tcp(listener).map_err(Error::AcceptConnection)?
                                                && let Some(fd) = console.client_fd()
                                            {
                                                epoll::ctl(
                                                    epoll_fd.as_raw_fd(),
                                                    epoll::ControlOptions::EPOLL_CTL_DEL,
                                                    listener.as_raw_fd(),
                                                    epoll::Event::new(
                                                        epoll::Events::EPOLLIN,
                                                        EpollDispatch::Socket as u64,
                                                    ),
                                                )
                                                .map_err(Error::Epoll)?;
                                                epoll::ctl(
                                                    epoll_fd.as_raw_fd(),
                                                    epoll::ControlOptions::EPOLL_CTL_ADD,
                                                    fd,
                                                    epoll::Event::new(
                                                        epoll::Events::EPOLLIN,
                                                        EpollDispatch::File as u64,
                                                    ),
                                                )
                                                .map_err(Error::Epoll)?;
                                            }
                                            continue;
                                        }
                                        if let Some(fd) = console.client_fd() {
                                            epoll::ctl(
                                                epoll_fd.as_raw_fd(),
                                                epoll::ControlOptions::EPOLL_CTL_DEL,
                                                fd,
                                                epoll::Event::new(
                                                    epoll::Events::EPOLLIN,
                                                    EpollDispatch::File as u64,
                                                ),
                                            )
                                            .map_err(Error::Epoll)?;
                                            console
                                                .shutdown()
                                                .map_err(Error::ShutdownConnection)?;
                                            client_hung_up = false;
                                        }
                                        match transport {
                                            ConsoleTransport::Socket(ref socket) => console
                                                .accept(socket.listener())
                                                .map_err(Error::AcceptConnection)?,
                                            _ => unreachable!(),
                                        }
                                        if let Some(fd) = console.client_fd() {
                                            epoll::ctl(
                                                epoll_fd.as_raw_fd(),
                                                epoll::ControlOptions::EPOLL_CTL_ADD,
                                                fd,
                                                epoll::Event::new(
                                                    epoll::Events::EPOLLIN,
                                                    EpollDispatch::File as u64,
                                                ),
                                            )
                                            .map_err(Error::Epoll)?;
                                        }
                                        input_paused = false;
                                    }
                                }
                                EpollDispatch::InBufferEmpty => {
                                    in_buffer_empty_evt.read().map_err(Error::EventFd)?;
                                    if input_paused
                                        && let Some(fd) =
                                            Self::input_fd(&transport, socket_console.as_ref())
                                    {
                                        epoll::ctl(
                                            epoll_fd.as_raw_fd(),
                                            epoll::ControlOptions::EPOLL_CTL_MOD,
                                            fd,
                                            epoll::Event::new(
                                                epoll::Events::EPOLLIN,
                                                EpollDispatch::File as u64,
                                            ),
                                        )
                                        .map_err(Error::Epoll)?;
                                    }
                                    input_paused = false;
                                }
                                EpollDispatch::File => {
                                    // A client that hangs up while input is paused is kept until its input
                                    // is read, and a new client can replace it.
                                    if input_paused
                                        && let Some(console) = socket_console.as_ref()
                                        && console.client_fd().is_some()
                                    {
                                        console.detach();
                                        if !client_hung_up
                                            && let ConsoleTransport::TcpListen(ref listener) = transport
                                        {
                                            epoll::ctl(
                                                epoll_fd.as_raw_fd(),
                                                epoll::ControlOptions::EPOLL_CTL_ADD,
                                                listener.as_raw_fd(),
                                                epoll::Event::new(
                                                    epoll::Events::EPOLLIN,
                                                    EpollDispatch::Socket as u64,
                                                ),
                                            )
                                            .map_err(Error::Epoll)?;
                                        }
                                        client_hung_up = true;
                                        continue;
                                    }
                                    if event.events & libc::EPOLLIN as u32 != 0
                                        || matches!(transport, ConsoleTransport::TcpListen(_))
                                            && event.events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0
                                    {
                                        let free_space = serial.lock().unwrap().fifo_free_space();
                                        if free_space == 0 {
                                            // Leave the input with the sender until the guest reads.
                                            // Watch for a hang-up only. A PTY keeps reporting a hang-up until
                                            // it is reopened, which is how a reconnect is seen.
                                            let mut hang_up = epoll::Events::EPOLLRDHUP;
                                            if !matches!(transport, ConsoleTransport::Pty(_)) {
                                                hang_up |= epoll::Events::EPOLLONESHOT;
                                            }
                                            if let Some(fd) =
                                                Self::input_fd(&transport, socket_console.as_ref())
                                            {
                                                epoll::ctl(
                                                    epoll_fd.as_raw_fd(),
                                                    epoll::ControlOptions::EPOLL_CTL_MOD,
                                                    fd,
                                                    epoll::Event::new(hang_up, EpollDispatch::File as u64),
                                                )
                                                .map_err(Error::Epoll)?;
                                            }
                                            input_paused = true;
                                            continue;
                                        }
                                        let mut input = [0u8; 64];
                                        let len = free_space.min(input.len());
                                        let input = &mut input[..len];
                                        let count = match &transport {
                                            ConsoleTransport::Socket(_)
                                            | ConsoleTransport::TcpListen(_) => {
                                                if let Some(console) = socket_console.as_mut() {
                                                    let was_connected = console.client_fd().is_some();
                                                    let count = match console.read(input) {
                                                        Ok(count) => count,
                                                        Err(e) => {
                                                            warn!(
                                                                "Failed to read serial socket input: {e}"
                                                            );
                                                            0
                                                        }
                                                    };
                                                    if was_connected && console.client_fd().is_none() {
                                                        // The listener is registered already if the client hung up.
                                                        if !client_hung_up
                                                            && let ConsoleTransport::TcpListen(ref listener) = transport
                                                        {
                                                            epoll::ctl(
                                                                epoll_fd.as_raw_fd(),
                                                                epoll::ControlOptions::EPOLL_CTL_ADD,
                                                                listener.as_raw_fd(),
                                                                epoll::Event::new(
                                                                    epoll::Events::EPOLLIN,
                                                                    EpollDispatch::Socket as u64,
                                                                ),
                                                            )
                                                            .map_err(Error::Epoll)?;
                                                        }
                                                        client_hung_up = false;
                                                    }
                                                    count
                                                } else {
                                                    0
                                                }
                                            }
                                            ConsoleTransport::Pty(file)
                                            | ConsoleTransport::Tty(file) => (&**file)
                                                .read(input)
                                                .map_err(Error::ReadInput)?,
                                            _ => unreachable!(),
                                        };

                                        serial
                                            .lock()
                                            .unwrap()
                                            .queue_input_bytes(&input[..count])
                                            .map_err(Error::QueueInput)?;
                                    }
                                    if matches!(transport, ConsoleTransport::TcpListen(_)) {
                                        continue;
                                    }
                                    if event.events & libc::EPOLLHUP as u32 != 0 {
                                        if let Some(pty_write_out) = &pty_write_out {
                                            pty_write_out.store(false, Ordering::Release);
                                        }
                                        // It's really important to sleep here as this will prevent
                                        // the current thread from consuming 100% of the CPU cycles
                                        // when waiting for someone to connect to the PTY.
                                        thread::sleep(time::Duration::from_millis(500));
                                    } else {
                                        // If the EPOLLHUP flag is not up on the associated event, we
                                        // can assume the other end of the PTY is connected and therefore
                                        // we can flush the output of the serial to it.
                                        Self::trigger_pty_flush(&serial, pty_write_out.as_ref())?;
                                    }
                                }
                                EpollDispatch::Kill => {
                                    info!("KILL_EVENT received, stopping epoll loop");
                                    return Ok(());
                                }
                            }
                        }
                    }
                }))
                .map_err(|_| {
                    error!("serial-manager thread panicked");
                    exit_evt.write(1).ok()
                })
                .ok();
            })
            .map_err(Error::SpawnSerialManager)?;
        self.handle = Some(thread);
        Ok(())
    }
}

impl Drop for SerialManager {
    fn drop(&mut self) {
        self.kill_evt.write(1).ok();
        if let Some(handle) = self.handle.take() {
            handle.join().ok();
        }
    }
}
