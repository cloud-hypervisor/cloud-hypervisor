// Copyright 2019 Intel Corporation. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::num::Wrapping;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::{cmp, io, result};

use event_monitor::event;
use libc::{EFD_NONBLOCK, TIOCGWINSZ};
use log::{error, info, warn};
use seccompiler::SeccompAction;
use serde::{Deserialize, Serialize};
use serial_buffer::{SerialBuffer, SocketConsole, TeeWriter};
use thiserror::Error;
use virtio_queue::{Queue, QueueT};
use vm_memory::GuestAddressSpace;
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use vm_virtio::checked_descriptor::QueueExt;
use vm_virtio::{AccessPlatform, AccessType};
use vmm_sys_util::eventfd::EventFd;
use zerocopy::{FromBytes, Immutable, IntoBytes};

use super::{
    ActivateResult, EPOLL_HELPER_EVENT_LAST, EpollHelper, EpollHelperError, EpollHelperHandler,
    Error as DeviceError, FeatureResult, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1,
    VirtioCommon, VirtioDevice, VirtioDeviceType, VirtioInterruptType,
};
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;
use crate::{GuestMemory, VirtioInterrupt};

const QUEUE_SIZE: u16 = 256;
const NUM_QUEUES: u16 = 2;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE; NUM_QUEUES as usize];

// New descriptors are pending on the virtio queue.
const INPUT_QUEUE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;
const OUTPUT_QUEUE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 2;
// Console configuration change event is triggered.
const CONFIG_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 3;
// File written to (input ready)
const FILE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 4;
// Console resized
const RESIZE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 5;
// New client on the listening socket
const SOCKET_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 6;

const MAX_INPUT_READ: usize = 4096;

//Console size feature bit
const VIRTIO_CONSOLE_F_SIZE: u64 = 0;

#[derive(Error, Debug)]
enum Error {
    #[error("Failed to add used index to input queue")]
    InputQueueAddUsed(#[source] virtio_queue::Error),
    #[error("Failed to add used index to output queue")]
    OutputQueueAddUsed(#[source] virtio_queue::Error),
    #[error("Failed to get queue event")]
    ReadQueueEvent(#[source] io::Error),
    #[error("Failed to signal used queue")]
    SignalUsedQueue(#[source] DeviceError),
    #[error("Failed to get config event")]
    ReadConfigEvent(#[source] io::Error),
    #[error("Failed to signal console driver")]
    SignalConsoleDriver(#[source] io::Error),
    #[error("Failed to get resize event")]
    ReadResizeEvent(#[source] io::Error),
    #[error("Failed to flush PTY")]
    FlushPty(#[source] io::Error),
}

#[derive(Copy, Clone, Debug, Serialize, Deserialize, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
struct VirtioConsoleConfig {
    cols: u16,
    rows: u16,
    max_nr_ports: u32,
    emerg_wr: u32,
}

impl Default for VirtioConsoleConfig {
    fn default() -> Self {
        VirtioConsoleConfig {
            cols: 0,
            rows: 0,
            max_nr_ports: 1,
            emerg_wr: 0,
        }
    }
}

struct ConsoleEpollHandler {
    mem: GuestMemory,
    input_queue: Queue,
    output_queue: Queue,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    in_buffer: Arc<Mutex<VecDeque<u8>>>,
    resizer: Arc<ConsoleResizer>,
    endpoint: Endpoint,
    input_queue_evt: EventFd,
    output_queue_evt: EventFd,
    config_evt: EventFd,
    resize_pipe: Option<File>,
    kill_evt: EventFd,
    pause_evt: EventFd,
    access_platform: Option<Arc<dyn AccessPlatform>>,
    out: Option<Box<dyn Write + Send>>,
    write_out: Option<Arc<AtomicBool>>,
    socket_console: Option<SocketConsole>,
    file_event_registered: bool,
    // Set while input is not read because the guest has no receive buffers.
    input_paused: bool,
    // Set while a client that hung up is kept until its input is read.
    client_hung_up: bool,
}

#[derive(Clone)]
pub enum Endpoint {
    File(Arc<File>),
    FilePair(Arc<File>, Arc<File>),
    PtyPair(Arc<File>, Arc<File>),
    Socket(Arc<UnixListener>),
    TcpListen(Arc<TcpListener>),
    Null,
}

impl Endpoint {
    fn out_file(&self) -> Option<&File> {
        match self {
            Self::File(f) => Some(f),
            Self::FilePair(f, _) => Some(f),
            Self::PtyPair(f, _) => Some(f),
            Self::Socket(..) => None,
            Self::TcpListen(..) => None,
            Self::Null => None,
        }
    }

    fn in_file(&self) -> Option<&File> {
        match self {
            Self::File(_) => None,
            Self::FilePair(_, f) => Some(f),
            Self::PtyPair(_, f) => Some(f),
            Self::Socket(..) => None,
            Self::TcpListen(..) => None,
            Self::Null => None,
        }
    }

    fn is_pty(&self) -> bool {
        matches!(self, Self::PtyPair(_, _))
    }

    fn is_socket(&self) -> bool {
        matches!(self, Self::Socket(..) | Self::TcpListen(..))
    }
}

impl ConsoleEpollHandler {
    #[expect(clippy::too_many_arguments)]
    fn new(
        mem: GuestMemory,
        input_queue: Queue,
        output_queue: Queue,
        interrupt_cb: Arc<dyn VirtioInterrupt>,
        in_buffer: Arc<Mutex<VecDeque<u8>>>,
        resizer: Arc<ConsoleResizer>,
        endpoint: Endpoint,
        tee: Option<Arc<File>>,
        input_queue_evt: EventFd,
        output_queue_evt: EventFd,
        config_evt: EventFd,
        resize_pipe: Option<File>,
        kill_evt: EventFd,
        pause_evt: EventFd,
        access_platform: Option<Arc<dyn AccessPlatform>>,
    ) -> Self {
        let (socket_console, primary_out, write_out) = if endpoint.is_socket() {
            let console = SocketConsole::new();
            let out = console.out_sink();
            (Some(console), Some(out), None)
        } else if let Some(out_file) = endpoint.out_file() {
            let writer = out_file.try_clone().unwrap();
            if endpoint.is_pty() {
                let pty_write_out = Arc::new(AtomicBool::new(false));
                let write_out = Some(Arc::clone(&pty_write_out));
                let buffer = SerialBuffer::new(Box::new(writer), pty_write_out);
                (
                    None,
                    Some(Box::new(buffer) as Box<dyn Write + Send>),
                    write_out,
                )
            } else {
                (None, Some(Box::new(writer) as Box<dyn Write + Send>), None)
            }
        } else {
            (None, None, None)
        };
        let tee = tee.map(|file| Box::new(file) as Box<dyn Write + Send>);
        let out = TeeWriter::combine(primary_out, tee);

        ConsoleEpollHandler {
            mem,
            input_queue,
            output_queue,
            interrupt_cb,
            in_buffer,
            resizer,
            endpoint,
            input_queue_evt,
            output_queue_evt,
            config_evt,
            resize_pipe,
            kill_evt,
            pause_evt,
            access_platform,
            out,
            write_out,
            socket_console,
            file_event_registered: false,
            input_paused: false,
            client_hung_up: false,
        }
    }

    /*
     * Each port of virtio console device has one receive
     * queue. One or more empty buffers are placed by the
     * driver in the receive queue for incoming data. Here,
     * we place the input data to these empty buffers.
     */
    fn process_input_queue(&mut self) -> Result<bool, Error> {
        let mut in_buffer = self.in_buffer.lock().unwrap();
        let recv_queue = &mut self.input_queue; //receiveq
        let mut used_descs = false;

        if in_buffer.is_empty() {
            return Ok(false);
        }

        while let Some(mut desc_chain) = recv_queue.pop_checked_chain(
            self.mem.memory(),
            self.access_platform.as_deref(),
            AccessType::Write,
        ) {
            let mut total_len = 0;

            while !in_buffer.is_empty()
                && let Some(Ok(desc)) = desc_chain.next()
            {
                let len = cmp::min(desc.len() as usize, in_buffer.len());
                let source: Vec<u8> = in_buffer.range(..len).copied().collect();
                if let Err(e) = desc.write_slice(desc_chain.memory(), &source, 0) {
                    warn!("Failed to write to receiveq descriptor: {e}");
                    break;
                }
                in_buffer.drain(..len);
                total_len += len as u32;
            }

            recv_queue
                .add_used(desc_chain.memory(), desc_chain.head_index(), total_len)
                .map_err(Error::InputQueueAddUsed)?;
            used_descs = true;

            if in_buffer.is_empty() {
                break;
            }
        }

        Ok(used_descs)
    }

    /*
     * Each port of virtio console device has one transmit
     * queue. For outgoing data, characters are placed in
     * the transmit queue by the driver. Therefore, here
     * we read data from the transmit queue and flush them
     * to the referenced address.
     */
    fn process_output_queue(&mut self) -> Result<bool, Error> {
        let trans_queue = &mut self.output_queue; //transmitq
        let mut used_descs = false;

        while let Some(mut desc_chain) = trans_queue.pop_checked_chain(
            self.mem.memory(),
            self.access_platform.as_deref(),
            AccessType::Read,
        ) {
            while let Some(Ok(desc)) = desc_chain.next() {
                if let Some(out) = &mut self.out {
                    let mut buf: Vec<u8> = Vec::new();
                    if let Err(e) = desc.write_all_volatile_to(
                        desc_chain.memory(),
                        &mut buf,
                        desc.len() as usize,
                        0,
                    ) {
                        warn!("Failed to read from transmitq descriptor: {e}");
                        continue;
                    }
                    if let Err(e) = out.write_all(&buf) {
                        warn!("Failed to write console output: {e}");
                    }
                }
            }
            trans_queue
                .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                .map_err(Error::OutputQueueAddUsed)?;
            used_descs = true;
        }

        if used_descs
            && let Some(out) = &mut self.out
            && let Err(e) = out.flush()
        {
            warn!("Failed to flush console output: {e}");
        }

        Ok(used_descs)
    }

    fn signal_used_queue(&self, queue_index: u16) -> result::Result<(), DeviceError> {
        self.interrupt_cb
            .trigger(VirtioInterruptType::Queue(queue_index))
            .map_err(|e| {
                error!("Failed to signal used queue: {e}");
                DeviceError::FailedSignalingUsedQueue(e)
            })
    }

    fn run(&mut self, pause_common: &PauseCommon) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event(self.input_queue_evt.as_raw_fd(), INPUT_QUEUE_EVENT)?;
        helper.add_event(self.output_queue_evt.as_raw_fd(), OUTPUT_QUEUE_EVENT)?;
        helper.add_event(self.config_evt.as_raw_fd(), CONFIG_EVENT)?;
        if let Some(resize_pipe) = self.resize_pipe.as_ref() {
            helper.add_event(resize_pipe.as_raw_fd(), RESIZE_EVENT)?;
        }
        if let Some(in_file) = self.endpoint.in_file() {
            let mut events = epoll::Events::EPOLLIN;
            if self.endpoint.is_pty() {
                events |= epoll::Events::EPOLLONESHOT;
            }
            helper.add_event_custom(in_file.as_raw_fd(), FILE_EVENT, events)?;
            self.file_event_registered = true;
        }
        match &self.endpoint {
            Endpoint::Socket(listener) => {
                helper.add_event(listener.as_raw_fd(), SOCKET_EVENT)?;
            }
            Endpoint::TcpListen(listener) => {
                helper.add_event(listener.as_raw_fd(), SOCKET_EVENT)?;
            }
            _ => {}
        }

        // In case of PTY, we want to be able to detect a connection on the
        // other end of the PTY. This is done by detecting there's no event
        // triggered on the epoll, which is the reason why we want the
        // epoll_wait() function to return after the timeout expired.
        // In case of TTY, we don't expect to detect such behavior, which is
        // why we can afford to block until an actual event is triggered.
        let (timeout, enable_event_list) = if self.endpoint.is_pty() {
            (500, true)
        } else {
            (-1, false)
        };
        helper.run_with_timeout(pause_common, self, timeout, enable_event_list)?;

        Ok(())
    }

    // This function should be called when the other end of the PTY is
    // connected. It verifies if this is the first time it's been invoked
    // after the connection happened, and if that's the case it flushes
    // all output from the console to the PTY. Otherwise, it's a no-op.
    fn trigger_pty_flush(&mut self) -> result::Result<(), Error> {
        if let (Some(pty_write_out), Some(out)) = (&self.write_out, &mut self.out) {
            if pty_write_out.load(Ordering::Acquire) {
                return Ok(());
            }
            pty_write_out.store(true, Ordering::Release);
            out.flush().map_err(Error::FlushPty)
        } else {
            Ok(())
        }
    }

    fn register_file_event(
        &mut self,
        helper: &mut EpollHelper,
    ) -> result::Result<(), EpollHelperError> {
        if self.file_event_registered {
            return Ok(());
        }

        // Re-arm the file event. While input is paused it only reports a hang-up.
        let mut events = epoll::Events::EPOLLONESHOT;
        if !self.input_paused {
            events |= epoll::Events::EPOLLIN;
        }
        helper.mod_event_custom(
            self.endpoint.in_file().unwrap().as_raw_fd(),
            FILE_EVENT,
            events,
        )?;
        self.file_event_registered = true;

        Ok(())
    }

    // Whether the guest has receive buffers for new input.
    fn can_take_input(&self) -> bool {
        if !self.in_buffer.lock().unwrap().is_empty() {
            return false;
        }
        let mem = self.mem.memory();
        self.input_queue
            .avail_idx(&*mem, Ordering::Acquire)
            .is_ok_and(|idx| idx != Wrapping(self.input_queue.next_avail()))
    }

    fn input_fd(&self) -> Option<RawFd> {
        match self.socket_console.as_ref() {
            Some(console) => console.client_fd(),
            None => self.endpoint.in_file().map(|f| f.as_raw_fd()),
        }
    }
}

impl EpollHelperHandler for ConsoleEpollHandler {
    fn handle_event(
        &mut self,
        helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev_type = event.data as u16;

        match ev_type {
            INPUT_QUEUE_EVENT => {
                self.input_queue_evt
                    .read()
                    .map_err(Error::ReadQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                let needs_notification = self
                    .process_input_queue()
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
                if needs_notification {
                    self.signal_used_queue(0)
                        .map_err(Error::SignalUsedQueue)
                        .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                }
                if self.input_paused && self.can_take_input() {
                    self.input_paused = false;
                    if self.endpoint.is_pty() {
                        self.file_event_registered = false;
                        self.register_file_event(helper)?;
                    } else if let Some(fd) = self.input_fd() {
                        helper.mod_event_custom(fd, FILE_EVENT, epoll::Events::EPOLLIN)?;
                    }
                }
            }
            OUTPUT_QUEUE_EVENT => {
                self.output_queue_evt
                    .read()
                    .map_err(Error::ReadQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                let needs_notification = self
                    .process_output_queue()
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
                if needs_notification {
                    self.signal_used_queue(1)
                        .map_err(Error::SignalUsedQueue)
                        .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                }
            }
            CONFIG_EVENT => {
                self.config_evt
                    .read()
                    .map_err(Error::ReadConfigEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                self.interrupt_cb
                    .trigger(VirtioInterruptType::Config)
                    .map_err(Error::SignalConsoleDriver)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
            }
            RESIZE_EVENT => {
                self.resize_pipe
                    .as_ref()
                    .unwrap()
                    .read_exact(&mut [0])
                    .map_err(Error::ReadResizeEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                self.resizer.update_console_size();
            }
            SOCKET_EVENT => {
                if let Some(console) = self.socket_console.as_mut() {
                    if let Endpoint::TcpListen(listener) = &self.endpoint {
                        // A new client replaces one that hung up.
                        if let Some(fd) = console.client_fd() {
                            helper.del_event_custom(fd, FILE_EVENT, epoll::Events::EPOLLIN)?;
                            if let Err(e) = console.shutdown() {
                                warn!("Failed to shut down console socket client: {e}");
                            }
                            self.client_hung_up = false;
                            self.input_paused = false;
                        }
                        if console
                            .accept_tcp(listener)
                            .map_err(EpollHelperError::IoError)?
                            && let Some(fd) = console.client_fd()
                        {
                            helper.del_event_custom(
                                listener.as_raw_fd(),
                                SOCKET_EVENT,
                                epoll::Events::EPOLLIN,
                            )?;
                            helper.add_event_custom(fd, FILE_EVENT, epoll::Events::EPOLLIN)?;
                            self.input_paused = false;
                        }
                        return Ok(());
                    }
                    if let Some(fd) = console.client_fd() {
                        helper.del_event_custom(fd, FILE_EVENT, epoll::Events::EPOLLIN)?;
                        console.shutdown().map_err(EpollHelperError::IoError)?;
                        self.client_hung_up = false;
                    }
                    if let Endpoint::Socket(listener) = &self.endpoint {
                        console
                            .accept(listener)
                            .map_err(EpollHelperError::IoError)?;
                    }
                    if let Some(fd) = console.client_fd() {
                        helper.add_event_custom(fd, FILE_EVENT, epoll::Events::EPOLLIN)?;
                    }
                    self.input_paused = false;
                }
            }
            FILE_EVENT => {
                // A client that hangs up while input is paused is kept until its input
                // is read, and a new client can replace it.
                if self.input_paused
                    && let Some(console) = self.socket_console.as_ref()
                    && console.client_fd().is_some()
                {
                    console.detach();
                    if !self.client_hung_up
                        && let Endpoint::TcpListen(listener) = &self.endpoint
                    {
                        helper.add_event(listener.as_raw_fd(), SOCKET_EVENT)?;
                    }
                    self.client_hung_up = true;
                    return Ok(());
                }
                let readable = event.events & libc::EPOLLIN as u32 != 0
                    || matches!(self.endpoint, Endpoint::TcpListen(_))
                        && event.events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
                if readable && self.can_take_input() {
                    let mut input = [0u8; MAX_INPUT_READ];
                    let count = if let Some(console) = self.socket_console.as_mut() {
                        let was_connected = console.client_fd().is_some();
                        let count = console.read(&mut input).unwrap_or_else(|e| {
                            warn!("Failed to read console input: {e}");
                            0
                        });
                        if was_connected && console.client_fd().is_none() {
                            // The listener is registered already if the client hung up.
                            if !self.client_hung_up
                                && let Endpoint::TcpListen(listener) = &self.endpoint
                            {
                                helper.add_event(listener.as_raw_fd(), SOCKET_EVENT)?;
                            }
                            self.client_hung_up = false;
                        }
                        count
                    } else if let Some(mut in_file) = self.endpoint.in_file() {
                        in_file.read(&mut input).unwrap_or(0)
                    } else {
                        0
                    };
                    if count > 0 {
                        self.in_buffer.lock().unwrap().extend(&input[..count]);
                    }

                    let needs_notification = self
                        .process_input_queue()
                        .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
                    if needs_notification {
                        self.signal_used_queue(0)
                            .map_err(Error::SignalUsedQueue)
                            .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                    }
                }
                // Leave the input with the sender until the guest posts receive buffers.
                if readable && !self.can_take_input() {
                    // Watch for a hang-up only. A PTY is re-armed below.
                    if !self.endpoint.is_pty()
                        && let Some(fd) = self.input_fd()
                    {
                        helper.mod_event_custom(
                            fd,
                            FILE_EVENT,
                            epoll::Events::EPOLLRDHUP | epoll::Events::EPOLLONESHOT,
                        )?;
                    }
                    self.input_paused = true;
                }
                if self.endpoint.is_pty() {
                    self.file_event_registered = false;
                    if event.events & libc::EPOLLHUP as u32 != 0
                        && let Some(pty_write_out) = &self.write_out
                        && pty_write_out.load(Ordering::Acquire)
                    {
                        pty_write_out.store(false, Ordering::Release);
                    } else {
                        // If the EPOLLHUP flag is not up on the associated event, we
                        // can assume the other end of the PTY is connected and therefore
                        // we can flush the output of the serial to it.
                        self.trigger_pty_flush()
                            .map_err(|e| EpollHelperError::HandleTimeout(e.into()))?;

                        self.register_file_event(helper)?;
                    }
                }
            }
            _ => {
                return Err(EpollHelperError::UnexpectedEvent(ev_type));
            }
        }
        Ok(())
    }

    // This function will be invoked whenever the timeout is reached before
    // any other event was triggered while waiting for the epoll.
    fn handle_timeout(&mut self, helper: &mut EpollHelper) -> Result<(), EpollHelperError> {
        if !self.endpoint.is_pty() {
            return Ok(());
        }

        if self.file_event_registered {
            // This very specific case happens when the console is connected
            // to a PTY. We know EPOLLHUP is always present when there's nothing
            // connected at the other end of the PTY. That's why getting no event
            // means we can flush the output of the console through the PTY.
            self.trigger_pty_flush()
                .map_err(|e| EpollHelperError::HandleTimeout(e.into()))?;
        }

        // Every time we hit the timeout, let's register the FILE_EVENT to give
        // us a chance to catch a possible event that might have been triggered.
        self.register_file_event(helper)
    }

    // This function returns the full list of events found on the epoll before
    // iterating through it calling handle_event(). It allows the detection of
    // the PTY connection even when the timeout is not being triggered, which
    // happens when there are other events preventing the timeout from being
    // reached. This is an additional way of detecting a PTY connection.
    fn event_list(
        &mut self,
        helper: &mut EpollHelper,
        events: &[epoll::Event],
    ) -> Result<(), EpollHelperError> {
        if self.file_event_registered {
            for event in events {
                if event.data as u16 == FILE_EVENT && (event.events & libc::EPOLLHUP as u32) != 0 {
                    return Ok(());
                }
            }

            // This very specific case happens when the console is connected
            // to a PTY. We know EPOLLHUP is always present when there's nothing
            // connected at the other end of the PTY. That's why getting no event
            // means we can flush the output of the console through the PTY.
            self.trigger_pty_flush()
                .map_err(|e| EpollHelperError::HandleTimeout(e.into()))?;
        }

        self.register_file_event(helper)
    }
}

/// Resize handler
pub struct ConsoleResizer {
    config_evt: EventFd,
    tty: Option<File>,
    config: Arc<Mutex<VirtioConsoleConfig>>,
    acked_features: AtomicU64,
}

impl ConsoleResizer {
    pub fn update_console_size(&self) {
        if let Some(tty) = self.tty.as_ref() {
            let (cols, rows) = get_win_size(tty);
            self.config.lock().unwrap().update_console_size(cols, rows);
            if self.acked_features.load(Ordering::Acquire) & (1u64 << VIRTIO_CONSOLE_F_SIZE) != 0 {
                // Send the interrupt to the driver
                let _ = self.config_evt.write(1);
            }
        }
    }
}

impl VirtioConsoleConfig {
    pub(crate) fn update_console_size(&mut self, cols: u16, rows: u16) {
        self.cols = cols;
        self.rows = rows;
    }
}

/// Virtio device for exposing console to the guest OS through virtio.
pub struct Console {
    common: VirtioCommon,
    id: String,
    config: Arc<Mutex<VirtioConsoleConfig>>,
    resizer: Arc<ConsoleResizer>,
    resize_pipe: Option<File>,
    endpoint: Endpoint,
    tee: Option<Arc<File>>,
    seccomp_action: SeccompAction,
    in_buffer: Arc<Mutex<VecDeque<u8>>>,
    exit_evt: EventFd,
}

#[derive(Serialize, Deserialize)]
pub struct ConsoleState {
    avail_features: u64,
    acked_features: u64,
    config: VirtioConsoleConfig,
    in_buffer: Vec<u8>,
}

fn get_win_size(tty: &dyn AsRawFd) -> (u16, u16) {
    #[repr(C)]
    #[derive(Default)]
    struct WindowSize {
        rows: u16,
        cols: u16,
        xpixel: u16,
        ypixel: u16,
    }
    let mut ws: WindowSize = WindowSize::default();

    // SAFETY: FFI call with correct arguments
    unsafe {
        libc::ioctl(tty.as_raw_fd(), TIOCGWINSZ, &mut ws);
    }

    (ws.cols, ws.rows)
}

impl Console {
    /// Create a new virtio console device
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        endpoint: Endpoint,
        tee: Option<Arc<File>>,
        resize_pipe: Option<File>,
        access_platform_enabled: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        state: Option<ConsoleState>,
    ) -> io::Result<(Console, Arc<ConsoleResizer>)> {
        let (avail_features, acked_features, config, in_buffer, paused) = if let Some(state) = state
        {
            info!("Restoring virtio-console {id}");
            (
                state.avail_features,
                state.acked_features,
                state.config,
                state.in_buffer.into(),
                true,
            )
        } else {
            let mut avail_features = (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_CONSOLE_F_SIZE);
            if access_platform_enabled {
                avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
            }

            (
                avail_features,
                0,
                VirtioConsoleConfig::default(),
                VecDeque::new(),
                false,
            )
        };

        let config_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let console_config = Arc::new(Mutex::new(config));
        let resizer = Arc::new(ConsoleResizer {
            config_evt,
            config: Arc::clone(&console_config),
            tty: endpoint.out_file().as_ref().map(|t| t.try_clone().unwrap()),
            acked_features: AtomicU64::new(acked_features),
        });

        resizer.update_console_size();

        Ok((
            Console {
                common: VirtioCommon {
                    device_type: VirtioDeviceType::Console as u32,
                    queue_sizes: QUEUE_SIZES.to_vec(),
                    avail_features,
                    acked_features,
                    min_queues: NUM_QUEUES,
                    ..VirtioCommon::new(paused)?
                },
                id,
                config: console_config,
                resizer: Arc::clone(&resizer),
                resize_pipe,
                endpoint,
                tee,
                seccomp_action,
                in_buffer: Arc::new(Mutex::new(in_buffer)),
                exit_evt,
            },
            resizer,
        ))
    }

    fn state(&self) -> ConsoleState {
        ConsoleState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
            config: *(self.config.lock().unwrap()),
            in_buffer: self.in_buffer.lock().unwrap().clone().into(),
        }
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }
}

impl VirtioDevice for Console {
    fn device_type(&self) -> u32 {
        self.common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }

    fn features(&self) -> u64 {
        self.common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }

    fn check_features(&self) -> FeatureResult {
        self.common.check_features()
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.read_config_from_slice(self.config.lock().unwrap().as_bytes(), offset, data);
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            ..
        } = context;
        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;
        self.resizer
            .acked_features
            .store(self.common.acked_features, Ordering::Relaxed);

        if self.common.feature_acked(VIRTIO_CONSOLE_F_SIZE)
            && let Err(e) = interrupt_cb.trigger(VirtioInterruptType::Config)
        {
            error!("Failed to signal console driver: {e}");
        }

        let (kill_evt, pause_evt) = self.common.dup_eventfds()?;

        let (_, input_queue, input_queue_evt) = queues.remove(0);
        let (_, output_queue, output_queue_evt) = queues.remove(0);

        let mut handler = ConsoleEpollHandler::new(
            mem,
            input_queue,
            output_queue,
            Arc::clone(&interrupt_cb),
            Arc::clone(&self.in_buffer),
            Arc::clone(&self.resizer),
            self.endpoint.clone(),
            self.tee.clone(),
            input_queue_evt,
            output_queue_evt,
            self.resizer.config_evt.try_clone().unwrap(),
            self.resize_pipe.as_ref().map(|p| p.try_clone().unwrap()),
            kill_evt,
            pause_evt,
            self.common.access_platform(),
        );

        self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioConsole,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;

        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn reset(&mut self) {
        self.common.reset();
        event!("virtio-device", "reset", "id", &self.id);
    }

    fn set_access_platform(&mut self, access_platform: Arc<dyn AccessPlatform>) {
        self.common.set_access_platform(access_platform);
    }

    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }
}

impl Pausable for Console {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), MigratableError> {
        self.common.resume()
    }
}

impl Snapshottable for Console {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&self.state())
    }
}
impl Transportable for Console {}
impl Migratable for Console {}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Result as IoResult;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use vm_memory::bitmap::Bitmap;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};
    use vm_virtio::AccessType;
    use vm_virtio::queue::testing::{MockAccessPlatform, VirtQueue as GuestQ};

    use super::*;

    struct NoopInterrupt;
    impl VirtioInterrupt for NoopInterrupt {
        fn trigger(&self, _: VirtioInterruptType) -> IoResult<()> {
            Ok(())
        }
    }

    fn setup_handler(
        guest_memory: GuestMemory,
        rx: Queue,
        tx: Queue,
        endpoint: Endpoint,
        tee: Option<Arc<File>>,
    ) -> (ConsoleEpollHandler, EpollHelper) {
        let evt = || EventFd::new(EFD_NONBLOCK).unwrap();
        let resizer = Arc::new(ConsoleResizer {
            config_evt: evt(),
            tty: None,
            config: Arc::new(Mutex::new(VirtioConsoleConfig::default())),
            acked_features: AtomicU64::new(0),
        });
        let handler = ConsoleEpollHandler::new(
            guest_memory,
            rx,
            tx,
            Arc::new(NoopInterrupt),
            Arc::new(Mutex::new(VecDeque::new())),
            resizer,
            endpoint,
            tee,
            evt(),
            evt(),
            evt(),
            None,
            evt(),
            evt(),
            None,
        );
        let helper = EpollHelper::new(&handler.kill_evt, &handler.pause_evt).unwrap();
        (handler, helper)
    }

    #[test]
    fn input_spans_noncontiguous_translated_buffer() {
        let guest_memory = GuestMemory::from_ranges(&[(GuestAddress(0), 0x80000)]).unwrap();
        let mem = guest_memory.memory();
        let rx = GuestQ::new(GuestAddress(0x1000), &*mem, 4);
        let tx = GuestQ::new(GuestAddress(0x2000), &*mem, 4);
        rx.dtable[0].set(0x100000, 16, VRING_DESC_F_WRITE as u16, 0);
        rx.avail.ring[0].set(0);
        rx.avail.idx.set(1);
        for addr in [0x40000, 0x20000] {
            mem.write_slice(&[0xcd; 8], GuestAddress(addr)).unwrap();
        }
        let region = mem.find_region(GuestAddress(0)).unwrap();
        let bitmap = region.bitmap();
        bitmap.reset();
        let (mut handler, _helper) = setup_handler(
            guest_memory.clone(),
            rx.create_queue(),
            tx.create_queue(),
            Endpoint::Null,
            None,
        );
        handler.access_platform = Some(Arc::new(MockAccessPlatform {
            addr: 0x100000,
            len: 16,
            access_type: AccessType::Write,
            ranges: vec![(0x40000, 8), (0x20000, 8)],
        }));
        handler.in_buffer.lock().unwrap().extend(b"abcdefghij");

        assert!(handler.process_input_queue().unwrap());
        assert!(handler.in_buffer.lock().unwrap().is_empty());
        assert_eq!(rx.used.idx.get(), 1);
        assert_eq!(rx.used.ring[0].get().len(), 10);
        let mut bytes = [0; 8];
        mem.read_slice(&mut bytes, GuestAddress(0x40000)).unwrap();
        assert_eq!(&bytes, b"abcdefgh");
        mem.read_slice(&mut bytes, GuestAddress(0x20000)).unwrap();
        assert_eq!(bytes, [b'i', b'j', 0xcd, 0xcd, 0xcd, 0xcd, 0xcd, 0xcd]);
        assert!(bitmap.dirty_at(0x40000));
        assert!(bitmap.dirty_at(0x20000));
        assert!(!bitmap.dirty_at(0x30000));
    }

    #[test]
    fn output_spans_noncontiguous_translated_buffer() {
        let guest_memory = GuestMemory::from_ranges(&[(GuestAddress(0), 0x80000)]).unwrap();
        let mem = guest_memory.memory();
        let rx = GuestQ::new(GuestAddress(0x1000), &*mem, 4);
        let tx = GuestQ::new(GuestAddress(0x2000), &*mem, 4);
        tx.dtable[0].set(0x100000, 16, 0, 0);
        tx.avail.ring[0].set(0);
        tx.avail.idx.set(1);
        mem.write_slice(b"abcdefgh", GuestAddress(0x40000)).unwrap();
        mem.write_slice(b"ijklmnop", GuestAddress(0x20000)).unwrap();
        let (output, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let (mut handler, _helper) = setup_handler(
            guest_memory.clone(),
            rx.create_queue(),
            tx.create_queue(),
            Endpoint::File(Arc::new(File::from(OwnedFd::from(output)))),
            None,
        );
        handler.access_platform = Some(Arc::new(MockAccessPlatform {
            addr: 0x100000,
            len: 16,
            access_type: AccessType::Read,
            ranges: vec![(0x40000, 8), (0x20000, 8)],
        }));

        assert!(handler.process_output_queue().unwrap());
        let mut bytes = [0; 16];
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"abcdefghijklmnop");
        assert_eq!(tx.used.idx.get(), 1);
        assert_eq!(tx.used.ring[0].get().len(), 0);
    }

    #[test]
    fn input_waits_for_receive_buffers() {
        let guest_memory = GuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let mem = guest_memory.memory();
        let rx = GuestQ::new(GuestAddress(0x1000), &*mem, 4);
        let tx = GuestQ::new(GuestAddress(0x2000), &*mem, 4);
        let (mut sender, input) = UnixStream::pair().unwrap();
        let output = OpenOptions::new().write(true).open("/dev/null").unwrap();
        let endpoint =
            Endpoint::FilePair(Arc::new(output), Arc::new(File::from(OwnedFd::from(input))));
        let (mut handler, mut helper) = setup_handler(
            guest_memory.clone(),
            rx.create_queue(),
            tx.create_queue(),
            endpoint,
            None,
        );
        let input_fd = handler.endpoint.in_file().unwrap().as_raw_fd();
        helper.add_event(input_fd, FILE_EVENT).unwrap();
        let file_event = epoll::Event::new(epoll::Events::EPOLLIN, FILE_EVENT.into());
        let queue_event = epoll::Event::new(epoll::Events::EPOLLIN, INPUT_QUEUE_EVENT.into());

        sender.write_all(b"hello").unwrap();
        handler.handle_event(&mut helper, &file_event).unwrap();
        assert!(handler.in_buffer.lock().unwrap().is_empty());
        assert_eq!(rx.used.idx.get(), 0);

        rx.dtable[0].set(0x3000, 16, VRING_DESC_F_WRITE as u16, 0);
        rx.avail.ring[0].set(0);
        rx.avail.idx.set(1);
        handler.input_queue_evt.write(1).unwrap();
        handler.handle_event(&mut helper, &queue_event).unwrap();
        handler.handle_event(&mut helper, &file_event).unwrap();
        assert_eq!(rx.used.idx.get(), 1);
        let mut received = [0u8; 5];
        mem.read_slice(&mut received, GuestAddress(0x3000)).unwrap();
        assert_eq!(&received, b"hello");
    }

    #[test]
    fn tee_duplicates_output_and_keeps_input_on_primary() {
        use std::fs;

        use vmm_sys_util::tempdir::TempDir;

        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.as_path().join("console.sock");
        let tee_path = tmp.as_path().join("console.log");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let tee_file = File::create(&tee_path).unwrap();

        let guest_memory = GuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let mem = guest_memory.memory();
        let rx = GuestQ::new(GuestAddress(0x1000), &*mem, 4);
        let tx = GuestQ::new(GuestAddress(0x2000), &*mem, 4);
        let (mut handler, mut helper) = setup_handler(
            guest_memory.clone(),
            rx.create_queue(),
            tx.create_queue(),
            Endpoint::Socket(Arc::new(listener)),
            Some(Arc::new(tee_file)),
        );
        let output_event = epoll::Event::new(epoll::Events::EPOLLIN, OUTPUT_QUEUE_EVENT.into());
        let socket_event = epoll::Event::new(epoll::Events::EPOLLIN, SOCKET_EVENT.into());
        let file_event = epoll::Event::new(epoll::Events::EPOLLIN, FILE_EVENT.into());

        // Guest output reaches the tee file before any primary client connects.
        mem.write_slice(b"boot\n", GuestAddress(0x4000)).unwrap();
        tx.dtable[0].set(0x4000, 5, 0, 0);
        tx.avail.ring[0].set(0);
        tx.avail.idx.set(1);
        handler.output_queue_evt.write(1).unwrap();
        handler.handle_event(&mut helper, &output_event).unwrap();
        assert_eq!(fs::read(&tee_path).unwrap(), b"boot\n");

        // Primary client connects and receives buffered output.
        let mut client = UnixStream::connect(&sock_path).unwrap();
        handler.handle_event(&mut helper, &socket_event).unwrap();
        let mut got = [0u8; 5];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"boot\n");

        // Live output reaches both the primary socket and the tee file.
        mem.write_slice(b"live\n", GuestAddress(0x4100)).unwrap();
        tx.dtable[1].set(0x4100, 5, 0, 0);
        tx.avail.ring[1].set(1);
        tx.avail.idx.set(2);
        handler.output_queue_evt.write(1).unwrap();
        handler.handle_event(&mut helper, &output_event).unwrap();
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"live\n");
        assert_eq!(fs::read(&tee_path).unwrap(), b"boot\nlive\n");

        // Input from the primary client reaches the guest without touching the tee file.
        rx.dtable[0].set(0x3000, 16, VRING_DESC_F_WRITE as u16, 0);
        rx.avail.ring[0].set(0);
        rx.avail.idx.set(1);
        client.write_all(b"cmd").unwrap();
        client.flush().unwrap();
        handler.handle_event(&mut helper, &file_event).unwrap();
        assert_eq!(rx.used.idx.get(), 1);
        let mut received = [0u8; 3];
        mem.read_slice(&mut received, GuestAddress(0x3000)).unwrap();
        assert_eq!(&received, b"cmd");
        assert_eq!(fs::read(&tee_path).unwrap(), b"boot\nlive\n");
    }
}
