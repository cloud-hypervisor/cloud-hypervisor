// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//

//! `VsockMuxer` is the device-facing component of the Unix domain sockets vsock
//! backend. I.e. by implementing the `VsockBackend` trait, it abstracts away
//! the gory details of translating between AF_VSOCK and AF_UNIX, and presents a
//! clean interface to the rest of the vsock device model.
//!
//! The vsock muxer has two main roles:
//!
//! ## Vsock connection multiplexer
//!
//! It's the muxer's job to create, manage, and terminate `VsockConnection`
//! objects. The muxer also routes packets to their owning connections. It does
//! so via a connection `HashMap`, keyed by what is basically a (host_port,
//! guest_port) tuple.
//!
//! Vsock packet traffic needs to be inspected, in order to detect connection
//! request packets (leading to the creation of a new connection), and
//! connection reset packets (leading to the termination of an existing
//! connection). All other packets, though, must belong to an existing
//! connection and, as such, the muxer simply forwards them.
//!
//! ## Event dispatcher
//!
//! There are three event categories that the vsock backend is interested it:
//! 1. A new host-initiated connection is ready to be accepted from the
//!    listening host Unix socket;
//! 2. Data is available for reading from a newly-accepted host-initiated
//!    connection (i.e. the host is ready to issue a vsock connection request,
//!    informing us of the destination port to which it wants to connect);
//! 3. Some event was triggered for a connected Unix socket, that belongs to a
//!    `VsockConnection`.
//!
//! The muxer gets notified about all of these events, because, as a
//! `VsockEpollListener` implementor, it gets to register a nested epoll FD into
//! the main VMM epoll()ing loop. All other pollable FDs are then registered
//! under this nested epoll FD.
//!
//! To route all these events to their handlers, the muxer uses another
//! `HashMap` object, mapping `RawFd`s to `EpollListener`s.

use std::cmp::max;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fs::File;
use std::io::ErrorKind;
use std::io::{self};
use std::mem;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::io::RawFd;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::str;
use std::time::Instant;

use log::debug;
use log::error;
use log::info;
use log::warn;

use super::super::ConnectionInfo;
use super::super::Result as VsockResult;
use super::super::SocketType;
use super::super::VsockBackend;
use super::super::VsockChannel;
use super::super::VsockEpollListener;
use super::super::VsockError;
use super::super::csm::ConnState;
use super::super::csm::seqpacket::SeqPacketSocket;
use super::super::csm::seqpacket::SeqPacketTransport;
use super::super::csm::stream::StreamTransport;
use super::super::csm::transport::Transport;
use super::super::defs::uapi;
use super::super::packet::VsockPacket;
use super::Error;
use super::MuxerConnection;
use super::Result;
use super::defs;
use super::muxer_rxq::MuxerRxQ;

/// A unique identifier of a `MuxerConnection` object. Connections are stored in
/// a hash map, keyed by a `ConnMapKey` object.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct ConnMapKey {
    socket_type: u16,
    local_port: u32,
    peer_port: u32,
}

/// State of a tracked connection slot in `VsockMuxer::conn_map`.
pub(super) enum ConnectionEntry {
    /// Active connection owning its host-side socket.
    Live(MuxerConnection),
    /// Host socket closed after sending `VSOCK_OP_SHUTDOWN`. Waiting until the
    /// deadline for the guest to reset or shut down its send side.
    HostClosed(Instant),
    /// Host socket closed. Port pair stays reserved until `VSOCK_OP_RST` is
    /// sent or received.
    ResetPending,
}

impl ConnectionEntry {
    pub(super) fn has_pending_rx(&self) -> bool {
        match self {
            Self::Live(conn) => conn.has_pending_rx(),
            Self::HostClosed(_) => false,
            Self::ResetPending => true,
        }
    }

    fn expiry(&self) -> Option<Instant> {
        match self {
            Self::Live(conn) => conn.expiry(),
            Self::HostClosed(deadline) => Some(*deadline),
            Self::ResetPending => None,
        }
    }
}

/// A muxer RX queue item.
#[derive(Clone, Copy, Debug)]
pub(super) enum MuxerRx {
    /// The packet must be fetched from the connection identified by
    /// `ConnMapKey`.
    ConnRx(ConnMapKey),
    /// The muxer must produce an RST packet.
    RstPkt {
        socket_type: u16,
        local_port: u32,
        peer_port: u32,
    },
}

/// An epoll listener, registered under the muxer's nested epoll FD.
enum EpollListener {
    /// The listener is a `MuxerConnection`, identified by `key`, and interested
    /// in the events in `evset`. Since `MuxerConnection` implements
    /// `VsockEpollListener`, notifications will be forwarded to the
    /// listener via `VsockEpollListener::notify()`.
    Connection {
        key: ConnMapKey,
        evset: epoll::Events,
    },
    /// A listener interested in new host-initiated connections.
    HostSock,
    /// A listener interested in reading host "connect \<port>" commands from a
    /// freshly connected host socket.
    LocalStream(Box<dyn Transport + Send + Sync>),
}

enum HostSocket {
    Stream(UnixListener),
    SeqPacket(SeqPacketSocket),
}

impl HostSocket {
    fn bind(path: &str, socket_type: SocketType) -> io::Result<Self> {
        match socket_type {
            SocketType::Stream => {
                let socket = UnixListener::bind(path)?;
                socket.set_nonblocking(true)?;
                Ok(Self::Stream(socket))
            }
            SocketType::SeqPacket => {
                let socket = SeqPacketSocket::new()?;
                socket.bind(Path::new(path))?;
                socket.listen()?;
                Ok(Self::SeqPacket(socket))
            }
        }
    }

    fn accept(&self) -> io::Result<Box<dyn Transport + Send + Sync>> {
        match self {
            Self::Stream(socket) => {
                let (stream, _) = socket.accept()?;
                stream.set_nonblocking(true)?;
                Ok(Box::new(StreamTransport::from(stream)))
            }
            Self::SeqPacket(socket) => {
                Ok(Box::new(SeqPacketTransport::from(socket.accept()?)))
            }
        }
    }
}

impl AsRawFd for HostSocket {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Stream(socket) => socket.as_raw_fd(),
            Self::SeqPacket(socket) => socket.as_raw_fd(),
        }
    }
}

const PARTIALLY_READ_COMMAND_BUF_SIZE: usize = 32;

/// A partially read "CONNECT" command.
#[derive(Default)]
struct PartiallyReadCommand {
    /// The bytes of the command that have been read so far.
    buf: [u8; PARTIALLY_READ_COMMAND_BUF_SIZE],
    /// How much of `buf` has been used.
    len: usize,
}

/// The vsock connection multiplexer.
pub struct VsockMuxer {
    /// Guest CID.
    cid: u64,
    /// A hash map used to store the active connections.
    conn_map: HashMap<ConnMapKey, ConnectionEntry>,
    /// A hash map used to store epoll event listeners / handlers.
    listener_map: HashMap<RawFd, EpollListener>,
    /// A hash map used to store partially read "connect" commands.
    partial_command_map: HashMap<RawFd, PartiallyReadCommand>,
    /// The RX queue. Items in this queue are consumed by
    /// `VsockMuxer::recv_pkt()`, and produced
    /// - by `VsockMuxer::send_pkt()` (e.g. RST in response to a connection
    ///   request packet); and
    /// - in response to EPOLLIN events (e.g. data available to be read from an
    ///   AF_UNIX socket).
    rxq: MuxerRxQ,
    /// Connections with an armed expiry timer, ordered by deadline.
    expiries: BTreeSet<(Instant, ConnMapKey)>,
    /// The Unix socket, through which host-initiated connections are accepted.
    host_sock: HostSocket,
    /// The file system path of the host-side Unix socket. This is used to
    /// figure out the path to Unix sockets listening on specific ports.
    /// I.e. "\<this path>_\<port number>".
    host_sock_path: String,
    /// The nested epoll File, used to register epoll listeners.
    epoll_file: File,
    /// A hash map used to keep track of used host-side ports, in order to
    /// assign local ports to host-initiated connections. Each allocated
    /// port is mapped to the peer port of the connection owning it, so
    /// that a port can only be released by its owner.
    local_port_map: HashMap<u32, u32>,
    /// The last used host-side port.
    local_port_last: u32,
}

impl VsockChannel for VsockMuxer {
    /// Deliver a vsock packet to the guest vsock driver.
    ///
    /// Returns:
    /// - `Ok(())`: `pkt` has been successfully filled in; or
    /// - `Err(VsockError::NoData)`: there was no available data with which to
    ///   fill in the packet.
    fn recv_pkt(&mut self, pkt: &mut VsockPacket) -> VsockResult<()> {
        // We'll look for instructions on how to build the RX packet in the RX
        // queue. If the queue is empty, that doesn't necessarily mean
        // we don't have any pending RX, since the queue might be
        // out-of-sync. If that's the case, we'll attempt to sync it first,
        // and then try to pop something out again.
        loop {
            if self.rxq.is_empty() && !self.rxq.is_synced() {
                self.rxq = MuxerRxQ::from_conn_map(
                    &self.conn_map,
                    self.rxq.next_start(),
                );
            }
            let Some(rx) = self.rxq.peek() else {
                return Err(VsockError::NoData);
            };
            let res = match rx {
                // We need to build an RST packet, going from `local_port` to
                // `peer_port`.
                MuxerRx::RstPkt {
                    socket_type,
                    local_port,
                    peer_port,
                } => {
                    self.fill_rst(pkt, socket_type, local_port, peer_port);
                    self.rxq.pop().unwrap();
                    return Ok(());
                }

                // We'll defer building the packet to this connection, since it
                // has something to say.
                MuxerRx::ConnRx(key) => {
                    let res = match self.conn_map.get(&key) {
                        Some(ConnectionEntry::Live(_)) => {
                            let mut conn_res = Err(VsockError::NoData);
                            self.apply_conn_mutation(key, |conn| {
                                conn_res = conn.recv_pkt(pkt);
                            });
                            conn_res
                        }
                        Some(ConnectionEntry::ResetPending) => {
                            self.fill_rst(
                                pkt,
                                key.socket_type,
                                key.local_port,
                                key.peer_port,
                            );
                            Ok(())
                        }
                        Some(ConnectionEntry::HostClosed(_)) | None => {
                            Err(VsockError::NoData)
                        }
                    };
                    self.rxq.pop().unwrap();
                    if res.is_ok() && pkt.op() == uapi::VSOCK_OP_RST {
                        self.remove_connection(key);
                    } else if self
                        .conn_map
                        .get(&key)
                        .is_some_and(ConnectionEntry::has_pending_rx)
                    {
                        // A connection that stays due goes to the back, so a
                        // batch serves all of them.
                        self.rxq.push(MuxerRx::ConnRx(key));
                    }
                    res
                }
            };

            if res.is_ok() {
                debug!("vsock muxer: RX pkt: {:?}", pkt.hdr());
                return Ok(());
            }
        }
    }

    /// Deliver a guest-generated packet to its destination in the vsock
    /// backend.
    ///
    /// This absorbs unexpected packets, handles RSTs (by dropping connections),
    /// and forwards all the rest to their owning `MuxerConnection`.
    ///
    /// Returns:
    /// always `Ok(())` - the packet has been consumed, and its virtio TX
    /// buffers can be returned to the guest vsock driver.
    fn send_pkt(&mut self, pkt: &VsockPacket) -> VsockResult<()> {
        let conn_key = ConnMapKey {
            socket_type: pkt.type_(),
            local_port: pkt.dst_port(),
            peer_port: pkt.src_port(),
        };

        debug!(
            "vsock: muxer.send[rxq.len={}]: {:?}",
            self.rxq.len(),
            pkt.hdr()
        );

        // If this packet has an unsupported type, we must send back an RST.
        //
        if SocketType::try_from(pkt.type_()).is_err() {
            self.enq_rst(pkt.dst_port(), pkt.src_port(), pkt.type_());
            return Ok(());
        }

        // We don't know how to handle packets addressed to other CIDs. We only
        // handle the host part of the guest - host communication here.
        if pkt.dst_cid() != uapi::VSOCK_HOST_CID {
            info!(
                "vsock: dropping guest packet for unknown CID: {:?}",
                pkt.hdr()
            );
            return Ok(());
        }

        // An RST forcefully terminates the connection it names and no reply
        // should be made.
        if pkt.op() == uapi::VSOCK_OP_RST {
            self.remove_connection(conn_key);
            return Ok(());
        }

        match self.conn_map.get(&conn_key) {
            None => {
                // This packet can't be routed to any active connection (based
                // on its src and dst ports).  The only orphan /
                // unroutable packets we know how to handle are
                // connection requests.
                if pkt.op() == uapi::VSOCK_OP_REQUEST {
                    // Oh, this is a connection request!
                    self.handle_peer_request_pkt(pkt);
                } else {
                    // Send back an RST, to let the drive know we weren't
                    // expecting this packet.
                    self.enq_rst(pkt.dst_port(), pkt.src_port(), pkt.type_());
                }
                return Ok(());
            }
            Some(ConnectionEntry::HostClosed(_)) => {
                if pkt.op() == uapi::VSOCK_OP_SHUTDOWN
                    && pkt.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0
                {
                    self.kill_connection(conn_key);
                }
                return Ok(());
            }
            Some(ConnectionEntry::ResetPending) => return Ok(()),
            Some(ConnectionEntry::Live(_)) => (),
        }

        // Alright, everything looks in order - forward this packet to its
        // owning connection.
        let mut res: VsockResult<()> = Ok(());
        self.apply_conn_mutation(conn_key, |conn| {
            res = conn.send_pkt(pkt);
        });

        res
    }

    /// Check if the muxer has any pending RX data, with which to fill a
    /// guest-provided RX buffer.
    fn has_pending_rx(&self) -> bool {
        self.rxq.iter().any(|rx| match rx {
            MuxerRx::RstPkt { .. } => true,
            MuxerRx::ConnRx(key) => self
                .conn_map
                .get(&key)
                .is_some_and(ConnectionEntry::has_pending_rx),
        }) || (!self.rxq.is_synced()
            && self.conn_map.values().any(ConnectionEntry::has_pending_rx))
    }
}

impl VsockEpollListener for VsockMuxer {
    /// Get the FD to be registered for polling upstream (in the main VMM epoll
    /// loop, in this case).
    ///
    /// This will be the muxer's nested epoll FD.
    fn get_polled_fd(&self) -> RawFd {
        self.epoll_file.as_raw_fd()
    }

    /// Get the epoll events to be polled upstream.
    ///
    /// Since the polled FD is a nested epoll FD, we're only interested in
    /// EPOLLIN events (i.e. some event occurred on one of the FDs
    /// registered under our epoll FD).
    fn get_polled_evset(&self) -> epoll::Events {
        epoll::Events::EPOLLIN
    }

    /// Notify the muxer about a pending event having occurred under its nested
    /// epoll FD.
    fn notify(&mut self, _: epoll::Events) {
        debug!("vsock: muxer received kick");

        let mut epoll_events =
            [epoll::Event::new(epoll::Events::empty(), 0); 32];
        'epoll: loop {
            match epoll::wait(self.epoll_file.as_raw_fd(), 0, &mut epoll_events)
            {
                Ok(ev_cnt) => {
                    for evt in epoll_events.iter().take(ev_cnt) {
                        self.handle_event(
                            evt.data as RawFd,
                            // It's ok to unwrap here, since the `evt.events`
                            // is filled
                            // in by `epoll::wait()`, and therefore contains
                            // only valid epoll
                            // flags.
                            epoll::Events::from_bits(evt.events).unwrap(),
                        );
                    }
                }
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
                    warn!("vsock: failed to consume muxer epoll event: {e}");
                }
            }
            break 'epoll;
        }
    }
}

impl VsockBackend for VsockMuxer {
    fn connections(&self) -> Vec<ConnectionInfo> {
        self.conn_map
            .keys()
            .map(|key| (key.local_port, key.peer_port, key.socket_type))
            .collect()
    }

    fn queue_rst_for_connections(&mut self, conns: Vec<ConnectionInfo>) {
        for (local_port, peer_port, socket_type) in conns {
            self.enq_rst(local_port, peer_port, socket_type);
        }
    }

    fn local_port_last(&self) -> Option<u32> {
        Some(self.local_port_last)
    }

    fn set_local_port_last(&mut self, local_port_last: u32) {
        self.local_port_last = local_port_last;
    }

    fn next_expiry(&self) -> Option<Instant> {
        self.expiries.first().map(|(deadline, _)| *deadline)
    }

    fn expire(&mut self, now: Instant) {
        self.expire_connections(now);
    }
}

impl VsockMuxer {
    /// Muxer constructor.
    pub fn new(
        cid: u32,
        host_sock_path: String,
        socket_type: SocketType,
    ) -> Result<Self> {
        // Create the nested epoll FD. This FD will be added to the VMM
        // `EpollContext`, at device activation time.
        let epoll_fd = epoll::create(true).map_err(Error::EpollFdCreate)?;
        // Use 'File' to enforce closing on 'epoll_fd'
        // SAFETY: epoll_fd is a valid fd
        let epoll_file = unsafe { File::from_raw_fd(epoll_fd) };

        // Open/bind/listen on the host Unix socket, so we can accept
        // host-initiated connections.
        let host_sock = HostSocket::bind(&host_sock_path, socket_type)
            .map_err(|e| Error::UnixBind {
                path: host_sock_path.clone(),
                source: e,
            })?;

        let mut muxer = Self {
            cid: cid.into(),
            host_sock,
            host_sock_path,
            epoll_file,
            rxq: MuxerRxQ::new(),
            conn_map: HashMap::new(),
            listener_map: HashMap::new(),
            partial_command_map: Default::default(),
            expiries: BTreeSet::new(),
            local_port_last: (1u32 << 30) - 1,
            local_port_map: HashMap::new(),
        };

        muxer.add_listener(
            muxer.host_sock.as_raw_fd(),
            EpollListener::HostSock,
        )?;
        Ok(muxer)
    }

    /// Handle/dispatch an epoll event to its listener.
    fn handle_event(&mut self, fd: RawFd, event_set: epoll::Events) {
        debug!(
            "vsock: muxer processing event: fd={fd}, event_set={event_set:?}"
        );

        match self.listener_map.get_mut(&fd) {
            // This event needs to be forwarded to a `MuxerConnection` that is
            // listening for it.
            Some(EpollListener::Connection { key, evset: _ }) => {
                let key_copy = *key;
                // The handling of this event will most probably mutate the
                // state of the receiving connection. We'll need
                // to check for new pending RX, event set
                // mutation, and all that, so we're wrapping the event delivery
                // inside those checks.
                self.apply_conn_mutation(key_copy, |conn| {
                    conn.notify(event_set);
                });
            }

            // A new host-initiated connection is ready to be accepted.
            Some(EpollListener::HostSock) => {
                if self.conn_map.len() == defs::MAX_CONNECTIONS {
                    // If we're already maxed-out on connections, we'll just
                    // accept and immediately discard this
                    // potentially new one.
                    warn!(
                        "vsock: connection limit reached; refusing new host connection"
                    );
                    let _ = self.host_sock.accept();
                    return;
                }
                self.host_sock
                    .accept()
                    .map_err(Error::UnixAccept)
                    .and_then(|stream| {
                        // Before forwarding this connection to a listening
                        // AF_VSOCK socket on
                        // the guest side, we need to know the destination port.
                        // We'll read that port from a
                        // "connect" command received on this socket, so the
                        // next step is to ask to be notified the moment we can
                        // read from it.
                        self.add_listener(
                            stream.as_raw_fd(),
                            EpollListener::LocalStream(stream),
                        )
                    })
                    .unwrap_or_else(|err| {
                        warn!(
                            "vsock: unable to accept local connection: {err}"
                        );
                    });
            }

            // Data is ready to be read from a host-initiated connection. That
            // would be the "connect" command that we're expecting.
            Some(EpollListener::LocalStream(_)) => {
                if let Some(EpollListener::LocalStream(stream)) =
                    self.listener_map.get_mut(&fd)
                {
                    let command = self
                        .partial_command_map
                        .entry(stream.as_raw_fd())
                        .or_default();
                    let socket_type = stream.socket_type();
                    let port = match socket_type {
                        SocketType::Stream => Self::read_local_stream_port(
                            command,
                            stream.as_mut(),
                        ),
                        SocketType::SeqPacket => {
                            Self::read_local_seqpacket_port(
                                command,
                                stream.as_mut(),
                            )
                        }
                    };

                    if let Err(Error::UnixRead(ref e)) = port
                        && e.kind() == ErrorKind::WouldBlock
                    {
                        return;
                    }

                    // either we have `Ok(port)` or a fatal Error such as
                    // Error::InvalidPortRequest, either way we must remove
                    // the command from the map
                    self.partial_command_map.remove(&stream.as_raw_fd());

                    let stream = match self.remove_listener(fd) {
                        Some(EpollListener::LocalStream(s)) => s,
                        _ => unreachable!(),
                    };

                    port.and_then(|peer_port| {
                        let local_port = self.allocate_local_port(peer_port);

                        self.add_connection(
                            ConnMapKey {
                                socket_type: socket_type.into(),
                                local_port,
                                peer_port,
                            },
                            MuxerConnection::new_local_init(
                                stream,
                                uapi::VSOCK_HOST_CID,
                                self.cid,
                                local_port,
                                peer_port,
                            ),
                        )
                    })
                    .unwrap_or_else(|err| {
                        info!(
                            "vsock: error adding local-init connection: {err}"
                        );
                    });
                }
            }

            _ => {
                info!(
                    "vsock: unexpected event: fd={fd:?}, event_set={event_set:?}"
                );
            }
        }
    }

    fn parse_port_from_read_command(
        command: &PartiallyReadCommand,
    ) -> Result<u32> {
        // normally followed by the port and a `\n`
        let connect_prefix: &str = "connect ";

        let opt_new_line_position =
            command.buf[..command.len].iter().position(|x| *x == b'\n');

        // we need to read more to get a `connect ` statement
        if command.len < connect_prefix.len() {
            return match opt_new_line_position {
                Some(_) => Err(Error::InvalidPortRequest),
                None => Err(Error::UnixRead(io::ErrorKind::WouldBlock.into())),
            };
        }

        // check for both upper and lower case connect statements
        if !command.buf[..connect_prefix.len()]
            .eq_ignore_ascii_case(connect_prefix.as_bytes())
        {
            return Err(Error::InvalidPortRequest);
        }

        // we filled our buffer
        if command.buf.len() == command.len && opt_new_line_position.is_none() {
            return Err(Error::InvalidPortRequest);
        }

        // we parsed correctly `connect ` but need to wait for `\n`
        let new_line_position = opt_new_line_position
            .ok_or(Error::UnixRead(io::ErrorKind::WouldBlock.into()))?;

        // we now have the newline, we will treat everything in between as the
        // port
        let port_string_as_bytes =
            &command.buf[connect_prefix.len()..new_line_position];

        str::from_utf8(port_string_as_bytes)
            .map_err(|_| Error::InvalidPortRequest)?
            .trim()
            .parse::<u32>()
            .map_err(|_| Error::InvalidPortRequest)
    }

    /// Parse a host "connect" command, and extract the destination vsock port.
    fn read_local_stream_port(
        command: &mut PartiallyReadCommand,
        stream: &mut dyn Transport,
    ) -> Result<u32> {
        // the minimum connect statement that is still valid
        let connect_min_statement: &str = "connect 0\n";

        // read the amount of bytes that are required for a valid connect
        // with the minimum length (`connect_min_statement`).
        // Then, continue with reading a single byte at a time, this is
        // really inefficient but prevents us to read past the `\n` character
        // which might swallow actual application data
        // alternative: the bytes that might have been read beyond `\n` would
        // need to be sent somehow via `MuxerConnection` prior to
        // reading from `stream` again Another, currently unstable
        // alternative: use UnixStream::peak to read the data without
        // removing it from the queue. Issue: https://github.com/rust-lang/rust/issues/76923
        let read_bytes = stream
            .read_control(
                &mut command.buf[command.len
                    ..max(connect_min_statement.len(), command.len + 1)],
            )
            .map_err(Error::UnixRead)?;

        if read_bytes == 0 {
            return Err(Error::InvalidPortRequest);
        }

        command.len += read_bytes;
        Self::parse_port_from_read_command(command)
    }

    fn read_local_seqpacket_port(
        command: &mut PartiallyReadCommand,
        socket: &mut dyn Transport,
    ) -> Result<u32> {
        command.len = socket
            .read_control(&mut command.buf)
            .map_err(Error::UnixRead)?;
        if command.len == 0
            || command.buf[command.len - 1] != b'\n'
            || command.buf[..command.len - 1].contains(&b'\n')
        {
            return Err(Error::InvalidPortRequest);
        }
        Self::parse_port_from_read_command(command)
    }

    /// Add a new connection to the active connection pool.
    fn add_connection(
        &mut self,
        key: ConnMapKey,
        conn: MuxerConnection,
    ) -> Result<()> {
        if self.conn_map.len() >= defs::MAX_CONNECTIONS {
            info!(
                "vsock: muxer connection limit reached ({})",
                defs::MAX_CONNECTIONS
            );
            return Err(Error::TooManyConnections);
        }

        self.add_listener(
            conn.get_polled_fd(),
            EpollListener::Connection {
                key,
                evset: conn.get_polled_evset(),
            },
        )
        .map(|_| {
            if conn.has_pending_rx() {
                // We can safely ignore any error in adding a connection RX
                // indication. Worst case scenario, the RX queue
                // will get desynchronized, but we'll handle that
                // the next time we need to yield an RX packet.
                self.rxq.push(MuxerRx::ConnRx(key));
            }
            if let Some(deadline) = conn.expiry() {
                self.expiries.insert((deadline, key));
            }
            self.conn_map.insert(key, ConnectionEntry::Live(conn));
        })
    }

    /// Remove a connection from the active connection poll.
    fn remove_connection(&mut self, key: ConnMapKey) {
        if let Some(entry) = self.conn_map.remove(&key) {
            if let Some(deadline) = entry.expiry() {
                self.expiries.remove(&(deadline, key));
            }
            if let ConnectionEntry::Live(conn) = entry {
                self.remove_listener(conn.get_polled_fd());
            }
        }
        self.free_local_port(key);
    }

    /// Close the host socket immediately and keep the port pair reserved until
    /// `VSOCK_OP_RST` is delivered to or received from the guest.
    fn kill_connection(&mut self, key: ConnMapKey) {
        let already_queued = match self.conn_map.get(&key) {
            Some(ConnectionEntry::Live(conn)) => conn.has_pending_rx(),
            Some(ConnectionEntry::HostClosed(_)) => false,
            Some(ConnectionEntry::ResetPending) | None => return,
        };
        self.mark_reset_pending(key, already_queued);
    }

    fn mark_reset_pending(&mut self, key: ConnMapKey, already_queued: bool) {
        let Some(slot) = self.conn_map.get_mut(&key) else {
            return;
        };
        let entry = mem::replace(slot, ConnectionEntry::ResetPending);
        if let Some(deadline) = entry.expiry() {
            self.expiries.remove(&(deadline, key));
        }
        if let ConnectionEntry::Live(conn) = entry {
            self.remove_listener(conn.get_polled_fd());
        }
        if !already_queued {
            // Worst case the RX queue desynchronizes and will be rebuilt from
            // `conn_map`.
            self.rxq.push(MuxerRx::ConnRx(key));
        }
    }

    /// Register a new epoll listener under the muxer's nested epoll FD.
    fn add_listener(
        &mut self,
        fd: RawFd,
        listener: EpollListener,
    ) -> Result<()> {
        let evset = match listener {
            EpollListener::Connection { evset, .. } => evset,
            EpollListener::LocalStream(_) => epoll::Events::EPOLLIN,
            EpollListener::HostSock => epoll::Events::EPOLLIN,
        };

        epoll::ctl(
            self.epoll_file.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_ADD,
            fd,
            epoll::Event::new(evset, fd as u64),
        )
        .map(|_| {
            self.listener_map.insert(fd, listener);
        })
        .map_err(Error::EpollAdd)?;

        Ok(())
    }

    /// Remove (and return) a previously registered epoll listener.
    fn remove_listener(&mut self, fd: RawFd) -> Option<EpollListener> {
        let maybe_listener = self.listener_map.remove(&fd);

        if maybe_listener.is_some() {
            epoll::ctl(
                self.epoll_file.as_raw_fd(),
                epoll::ControlOptions::EPOLL_CTL_DEL,
                fd,
                epoll::Event::new(epoll::Events::empty(), 0),
            )
            .unwrap_or_else(|err| {
                warn!("vsock muxer: error removing epoll listener for fd {fd}: {err}");
            });
        }

        maybe_listener
    }

    /// Allocate a host-side port to be assigned to a new host-initiated
    /// connection.
    fn allocate_local_port(&mut self, peer_port: u32) -> u32 {
        // TODO: this doesn't seem very space-efficient.
        // Maybe rewrite this to limit port range and use a bitmap?
        //

        loop {
            self.local_port_last =
                (self.local_port_last + 1) & !(1 << 31) | (1 << 30);
            if let Entry::Vacant(entry) =
                self.local_port_map.entry(self.local_port_last)
            {
                entry.insert(peer_port);
                break;
            }
        }
        self.local_port_last
    }

    /// Mark the host-side port allocated to `key`, if any, as free.
    fn free_local_port(&mut self, key: ConnMapKey) {
        if self.local_port_map.get(&key.local_port) == Some(&key.peer_port) {
            self.local_port_map.remove(&key.local_port);
        }
    }

    fn connect_to_host(
        path: &str,
        socket_type: SocketType,
    ) -> io::Result<Box<dyn Transport + Send + Sync>> {
        match socket_type {
            SocketType::Stream => {
                let transport = StreamTransport::new()?;
                transport.connect(Path::new(path))?;
                Ok(Box::new(transport))
            }
            SocketType::SeqPacket => {
                let socket = SeqPacketSocket::new()?;
                socket.connect(Path::new(path))?;
                Ok(Box::new(SeqPacketTransport::from(socket)))
            }
        }
    }

    /// Handle a new connection request coming from our peer (the guest vsock
    /// driver).
    ///
    /// This will attempt to connect to a host-side Unix socket, expected to be
    /// listening at the file system path corresponding to the destination
    /// port. If successful, a new connection object will be created and
    /// added to the connection pool. On failure, a new RST packet will be
    /// scheduled for delivery to the guest.
    fn handle_peer_request_pkt(&mut self, pkt: &VsockPacket) {
        let port_path = format!("{}_{}", self.host_sock_path, pkt.dst_port());

        let Ok(socket_type) = SocketType::try_from(pkt.type_()) else {
            self.enq_rst(pkt.dst_port(), pkt.src_port(), pkt.type_());
            return;
        };
        Self::connect_to_host(&port_path, socket_type)
            .map_err(Error::UnixConnect)
            .and_then(|stream| {
                self.add_connection(
                    ConnMapKey {
                        socket_type: pkt.type_(),
                        local_port: pkt.dst_port(),
                        peer_port: pkt.src_port(),
                    },
                    MuxerConnection::new_peer_init(
                        stream,
                        uapi::VSOCK_HOST_CID,
                        self.cid,
                        pkt.dst_port(),
                        pkt.src_port(),
                        pkt.buf_alloc(),
                    ),
                )
            })
            .unwrap_or_else(|_| {
                self.enq_rst(pkt.dst_port(), pkt.src_port(), pkt.type_())
            });
    }

    /// Perform an action that might mutate a connection's state.
    ///
    /// This is used as shorthand for repetitive tasks that need to be performed
    /// after a connection object mutates. E.g.
    /// - update the connection's epoll listener;
    /// - schedule the connection to be queried for RX data;
    /// - kill the connection if an unrecoverable error occurs.
    fn apply_conn_mutation<F>(&mut self, key: ConnMapKey, mut_fn: F)
    where
        F: FnOnce(&mut MuxerConnection),
    {
        let Some(ConnectionEntry::Live(conn)) = self.conn_map.get_mut(&key)
        else {
            return;
        };
        let had_rx = conn.has_pending_rx();
        let prev_expiry = conn.expiry();
        let prev_state = conn.state();

        mut_fn(conn);

        // If this is a host-initiated connection that has just become
        // established, we'll have to send an ack message to the host
        // end.
        if prev_state == ConnState::LocalInit
            && conn.state() == ConnState::Established
        {
            let msg = format!("OK {}\n", key.local_port);
            match conn.send_bytes_raw(msg.as_bytes()) {
                Ok(written) if written == msg.len() => (),
                Ok(_) => {
                    // If we can't write a dozen bytes to a pristine connection
                    // something must be really wrong.
                    // Killing it.
                    conn.kill();
                    warn!("vsock: unable to fully write connection ack msg.");
                }
                Err(err) => {
                    conn.kill();
                    warn!("vsock: unable to ack host connection: {err}");
                }
            }
        }

        let new_expiry = conn.expiry();
        let is_abandoned = conn.is_abandoned_local_init();
        let is_reset_pending = conn.is_reset_pending();
        let is_host_closed = conn.state() == ConnState::LocalClosed(true, true);
        let has_rx = conn.has_pending_rx();
        let fd = conn.get_polled_fd();
        let new_evset = conn.get_polled_evset();

        if prev_expiry != new_expiry {
            if let Some(deadline) = prev_expiry {
                self.expiries.remove(&(deadline, key));
            }
            if let Some(deadline) = new_expiry {
                self.expiries.insert((deadline, key));
            }
        }

        if is_abandoned {
            self.remove_connection(key);
            return;
        }

        if is_reset_pending {
            self.mark_reset_pending(key, had_rx);
            return;
        }

        if is_host_closed && let Some(deadline) = new_expiry {
            self.remove_listener(fd);
            if let Some(slot) = self.conn_map.get_mut(&key) {
                *slot = ConnectionEntry::HostClosed(deadline);
            }
            return;
        }

        // If the connection wasn't previously scheduled for RX, add it to our
        // RX queue.
        if !had_rx && has_rx {
            self.rxq.push(MuxerRx::ConnRx(key));
        }

        if new_evset.is_empty() {
            // If the connection no longer needs epoll notifications, remove its
            // listener from our list.
            self.remove_listener(fd);
            return;
        }
        if let Some(EpollListener::Connection { evset, .. }) =
            self.listener_map.get_mut(&fd)
        {
            if *evset != new_evset {
                // If the set of events that the connection is interested in has
                // changed, we need to update its epoll
                // listener.
                debug!(
                    "vsock: updating listener for (lp={}, pp={}): old={:?}, new={:?}",
                    key.local_port, key.peer_port, *evset, new_evset
                );

                *evset = new_evset;
                epoll::ctl(
                    self.epoll_file.as_raw_fd(),
                    epoll::ControlOptions::EPOLL_CTL_MOD,
                    fd,
                    epoll::Event::new(new_evset, fd as u64),
                )
                .unwrap_or_else(|err| {
                    // This really shouldn't happen, like, ever. However, "famous last
                    // words" and all that, so let's just kill it with fire, and walk away.
                    self.mark_reset_pending(key, had_rx || has_rx);
                    error!(
                        "vsock: error updating epoll listener for (lp={}, pp={}): {err}",
                        key.local_port, key.peer_port
                    );
                });
            }
        } else {
            // The connection had previously asked to be removed from the
            // listener map (by returning an empty event set via
            // `get_polled_fd()`), but now wants back in.
            self.add_listener(
                fd,
                EpollListener::Connection {
                    key,
                    evset: new_evset,
                },
            )
            .unwrap_or_else(|err| {
                self.mark_reset_pending(key, had_rx || has_rx);
                error!(
                    "vsock: error updating epoll listener for (lp={}, pp={}): {err}",
                    key.local_port, key.peer_port
                );
            });
        }
    }

    /// Terminate connections whose expiry deadline has elapsed at `now`.
    fn expire_connections(&mut self, now: Instant) {
        while let Some(&(deadline, key)) = self.expiries.first() {
            if deadline > now {
                break;
            }
            self.expiries.pop_first();
            if let Some(ConnectionEntry::Live(conn)) = self.conn_map.get(&key)
                && conn.is_unsent_local_init()
            {
                self.remove_connection(key);
            } else {
                self.kill_connection(key);
            }
        }
    }

    fn fill_rst(
        &self,
        pkt: &mut VsockPacket,
        socket_type: u16,
        local_port: u32,
        peer_port: u32,
    ) {
        pkt.set_op(uapi::VSOCK_OP_RST)
            .set_src_cid(uapi::VSOCK_HOST_CID)
            .set_dst_cid(self.cid)
            .set_src_port(local_port)
            .set_dst_port(peer_port)
            .set_len(0)
            .set_type(socket_type)
            .set_flags(0)
            .set_buf_alloc(0)
            .set_fwd_cnt(0);
    }

    /// Enqueue an RST packet into `self.rxq`.
    ///
    /// Enqueue errors aren't propagated up the call chain, since there is
    /// nothing we can do to handle them. We do, however, log a warning,
    /// since not being able to enqueue an RST packet means we have to drop
    /// it, which is not normal operation.
    fn enq_rst(&mut self, local_port: u32, peer_port: u32, socket_type: u16) {
        let pushed = self.rxq.push(MuxerRx::RstPkt {
            socket_type,
            local_port,
            peer_port,
        });
        if !pushed {
            warn!(
                "vsock: muxer.rxq full; dropping RST packet for lp={local_port}, pp={peer_port}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::cmp::min;
    use std::fs;
    use std::io::Read;
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::path::PathBuf;
    use std::time::Duration;

    use virtio_queue::QueueOwnedT;

    use super::super::super::tests::TestContext as VsockTestContext;
    use super::*;

    impl PartiallyReadCommand {
        /// used to construct `PartiallyReadCommand` for tests
        fn from_str(s: &str) -> Self {
            let input_bytes = s.as_bytes();
            let mut command = PartiallyReadCommand::default();
            let len_to_copy =
                min(input_bytes.len(), PARTIALLY_READ_COMMAND_BUF_SIZE);
            command.buf[..len_to_copy]
                .copy_from_slice(&input_bytes[..len_to_copy]);
            command.len = len_to_copy;
            command
        }
    }

    const PEER_CID: u32 = 3;
    const PEER_BUF_ALLOC: u32 = 64 * 1024;

    fn assert_peer_closed(stream: &mut UnixStream) {
        // Wait out any parallel test subprocess between fork() and exec()
        // holding a copy of the closed CLOEXEC descriptor.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(stream.read_to_end(&mut Vec::new()).unwrap(), 0);
    }

    fn close_stream(stream: UnixStream) {
        // Shut down both sides before dropping so EPOLLIN and EPOLLHUP are
        // visible to the peer even while a parallel test subprocess
        // still holds an inherited CLOEXEC descriptor.
        stream.shutdown(Shutdown::Both).unwrap();
        drop(stream);
    }

    struct MuxerTestContext {
        _vsock_test_ctx: VsockTestContext,
        pkt: VsockPacket,
        muxer: VsockMuxer,
    }

    impl Drop for MuxerTestContext {
        fn drop(&mut self) {
            fs::remove_file(self.muxer.host_sock_path.as_str()).unwrap();
        }
    }

    impl MuxerTestContext {
        fn new(name: &str) -> Self {
            let vsock_test_ctx = VsockTestContext::new();
            let mut handler_ctx = vsock_test_ctx.create_epoll_handler_context();
            let pkt = VsockPacket::from_rx_virtq_head(
                &mut handler_ctx.handler.queues[0]
                    .iter(&*vsock_test_ctx.map)
                    .unwrap()
                    .next()
                    .unwrap(),
                &handler_ctx.handler.mem,
                None,
            )
            .unwrap();
            let uds_path = format!("test_vsock_{name}.sock");
            // Clear in case it is still there from a previous run
            let _ = fs::remove_file(&uds_path);
            let muxer = VsockMuxer::new(PEER_CID, uds_path, SocketType::Stream)
                .unwrap();

            Self {
                _vsock_test_ctx: vsock_test_ctx,
                pkt,
                muxer,
            }
        }

        fn init_pkt(
            &mut self,
            local_port: u32,
            peer_port: u32,
            op: u16,
        ) -> &mut VsockPacket {
            for b in self.pkt.hdr_mut() {
                *b = 0;
            }
            self.pkt
                .set_type(uapi::VSOCK_TYPE_STREAM)
                .set_src_cid(PEER_CID.into())
                .set_dst_cid(uapi::VSOCK_HOST_CID)
                .set_src_port(peer_port)
                .set_dst_port(local_port)
                .set_op(op)
                .set_buf_alloc(PEER_BUF_ALLOC)
        }

        fn init_data_pkt(
            &mut self,
            local_port: u32,
            peer_port: u32,
            data: &[u8],
        ) -> &mut VsockPacket {
            assert!(data.len() <= self.pkt.buf_capacity().unwrap());
            self.init_pkt(local_port, peer_port, uapi::VSOCK_OP_RW)
                .set_len(data.len() as u32);
            self.pkt.copy_buf_from_slice(0, data).unwrap();
            &mut self.pkt
        }

        fn pkt_data(&self) -> Vec<u8> {
            let mut data = vec![0u8; self.pkt.len() as usize];
            self.pkt.copy_buf_to_slice(0, &mut data).unwrap();
            data
        }

        fn send(&mut self) {
            self.muxer.send_pkt(&self.pkt).unwrap();
        }

        fn recv(&mut self) {
            self.muxer.recv_pkt(&mut self.pkt).unwrap();
        }

        fn notify_muxer(&mut self) {
            self.muxer.notify(epoll::Events::EPOLLIN);
        }

        fn count_epoll_listeners(&self) -> (usize, usize) {
            let mut local_lsn_count = 0usize;
            let mut conn_lsn_count = 0usize;
            for key in self.muxer.listener_map.values() {
                match key {
                    EpollListener::LocalStream(_) => local_lsn_count += 1,
                    EpollListener::Connection { .. } => conn_lsn_count += 1,
                    _ => (),
                }
            }
            (local_lsn_count, conn_lsn_count)
        }

        fn create_local_listener(&self, port: u32) -> LocalListener {
            LocalListener::new(format!(
                "{}_{}",
                self.muxer.host_sock_path, port
            ))
        }

        fn local_connect(&mut self, peer_port: u32) -> (UnixStream, u32) {
            let (init_local_lsn_count, init_conn_lsn_count) =
                self.count_epoll_listeners();

            let mut stream =
                UnixStream::connect(self.muxer.host_sock_path.clone()).unwrap();
            stream.set_nonblocking(true).unwrap();
            // The muxer would now get notified of a new connection having
            // arrived at its Unix socket, so it can accept it.
            self.notify_muxer();

            // Just after having accepted a new local connection, the muxer
            // should've added a new `LocalStream` listener to its
            // `listener_map`.
            let (local_lsn_count, _) = self.count_epoll_listeners();
            assert_eq!(local_lsn_count, init_local_lsn_count + 1);

            let buf = format!("CONNECT {peer_port}\n");
            stream.write_all(buf.as_bytes()).unwrap();
            // The muxer would now get notified that data is available for
            // reading from the locally initiated connection.
            // this needs to happen multiple times because the command may not
            // be read at once
            for _ in 0..buf.len() {
                self.notify_muxer();
            }

            // Successfully reading and parsing the connection request should
            // have removed the LocalStream epoll listener and added
            // a Connection epoll listener.
            let (local_lsn_count, conn_lsn_count) =
                self.count_epoll_listeners();
            assert_eq!(local_lsn_count, init_local_lsn_count);
            assert_eq!(conn_lsn_count, init_conn_lsn_count + 1);

            // A LocalInit connection should've been added to the muxer
            // connection map.  A new local port should also have
            // been allocated for the new LocalInit connection.
            let local_port = self.muxer.local_port_last;
            let key = ConnMapKey {
                socket_type: uapi::VSOCK_TYPE_STREAM,
                local_port,
                peer_port,
            };
            assert!(self.muxer.conn_map.contains_key(&key));
            assert_eq!(
                self.muxer.local_port_map.get(&local_port),
                Some(&peer_port)
            );

            // A connection request for the peer should now be available from
            // the muxer.
            assert!(self.muxer.has_pending_rx());
            self.recv();
            assert_eq!(self.pkt.op(), uapi::VSOCK_OP_REQUEST);
            assert_eq!(self.pkt.dst_port(), peer_port);
            assert_eq!(self.pkt.src_port(), local_port);

            self.init_pkt(local_port, peer_port, uapi::VSOCK_OP_RESPONSE);
            self.send();

            let mut buf = [0u8; 32];
            let len = stream.read(&mut buf[..]).unwrap();
            assert_eq!(&buf[..len], format!("OK {local_port}\n").as_bytes());

            (stream, local_port)
        }
    }

    struct LocalListener {
        path: PathBuf,
        sock: UnixListener,
    }
    impl LocalListener {
        fn new<P: AsRef<Path> + Clone>(path: P) -> Self {
            // Clear in case it is still there from a previous run
            let _ = fs::remove_file(path.as_ref());

            let path_buf = path.as_ref().to_path_buf();
            let sock = UnixListener::bind(path).unwrap();
            sock.set_nonblocking(true).unwrap();
            Self {
                path: path_buf,
                sock,
            }
        }
        fn accept(&mut self) -> UnixStream {
            let (stream, _) = self.sock.accept().unwrap();
            stream.set_nonblocking(true).unwrap();
            stream
        }
    }
    impl Drop for LocalListener {
        fn drop(&mut self) {
            fs::remove_file(&self.path).unwrap();
        }
    }

    #[test]
    fn test_bad_peer_pkt() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;
        const SOCK_DGRAM: u16 = 2;

        let mut ctx = MuxerTestContext::new("bad_peer_pkt");
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST)
            .set_type(SOCK_DGRAM);
        ctx.send();

        // The guest sent a SOCK_DGRAM packet. Per the vsock spec, we need to
        // reply with an RST packet, since vsock only supports stream
        // sockets.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_cid(), uapi::VSOCK_HOST_CID);
        assert_eq!(ctx.pkt.dst_cid(), PEER_CID as u64);
        assert_eq!(ctx.pkt.src_port(), LOCAL_PORT);
        assert_eq!(ctx.pkt.dst_port(), PEER_PORT);

        // Any orphan (i.e. without a connection), non-RST packet, should be
        // replied to with an RST.
        let bad_ops = [
            uapi::VSOCK_OP_RESPONSE,
            uapi::VSOCK_OP_CREDIT_REQUEST,
            uapi::VSOCK_OP_CREDIT_UPDATE,
            uapi::VSOCK_OP_SHUTDOWN,
            uapi::VSOCK_OP_RW,
        ];
        for op in bad_ops.iter() {
            ctx.init_pkt(LOCAL_PORT, PEER_PORT, *op);
            ctx.send();
            assert!(ctx.muxer.has_pending_rx());
            ctx.recv();
            assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
            assert_eq!(ctx.pkt.src_port(), LOCAL_PORT);
            assert_eq!(ctx.pkt.dst_port(), PEER_PORT);
        }

        // Any packet addressed to anything other than VSOCK_VHOST_CID should
        // get dropped.
        assert!(!ctx.muxer.has_pending_rx());
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST)
            .set_dst_cid(uapi::VSOCK_HOST_CID + 1);
        ctx.send();
        assert!(!ctx.muxer.has_pending_rx());

        // An orphan RST, however, must be absorbed silently.
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_RST);
        ctx.send();
        assert!(!ctx.muxer.has_pending_rx());
    }

    // Both ends of a vsock connection can close it at the same instant, in
    // which case their teardown packets cross in flight and the peer's RST
    // arrives after we've already dropped the connection. Answering that
    // orphan RST is not just pointless but dangerous: by the time the reply
    // is delivered, the peer may have reused the port pair, and the reply will
    // kill that innocent connection instead.
    #[test]
    fn test_orphan_rst_does_not_kill_reused_port_pair() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        let mut ctx = MuxerTestContext::new("orphan_rst_reused_port_pair");
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port: LOCAL_PORT,
            peer_port: PEER_PORT,
        };

        // Establish a peer-initiated connection, then tear it down from our
        // end.
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let _stream = listener.accept();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
        ctx.muxer.kill_connection(key);
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert!(!ctx.muxer.conn_map.contains_key(&key));

        // The peer's own RST, sent before it could have seen ours, now arrives
        // for a connection we no longer have.
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_RST);
        ctx.send();
        assert!(!ctx.muxer.has_pending_rx());

        // The peer's ephemeral port allocator hands out the same port again.
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let _stream = listener.accept();
        assert!(ctx.muxer.conn_map.contains_key(&key));

        // The new connection must come up cleanly. A reply to the orphan RST
        // would still be queued ahead of this response, and delivering
        // it would drop the new connection.
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
        assert!(!ctx.muxer.has_pending_rx());
        assert!(ctx.muxer.conn_map.contains_key(&key));
    }

    #[test]
    fn test_peer_connection() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        let mut ctx = MuxerTestContext::new("peer_connection");

        // Test peer connection refused.
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.len(), 0);
        assert_eq!(ctx.pkt.src_cid(), uapi::VSOCK_HOST_CID);
        assert_eq!(ctx.pkt.dst_cid(), PEER_CID as u64);
        assert_eq!(ctx.pkt.src_port(), LOCAL_PORT);
        assert_eq!(ctx.pkt.dst_port(), PEER_PORT);

        // Test peer connection accepted.
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        let mut stream = listener.accept();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.pkt.len(), 0);
        assert_eq!(ctx.pkt.src_cid(), uapi::VSOCK_HOST_CID);
        assert_eq!(ctx.pkt.dst_cid(), PEER_CID as u64);
        assert_eq!(ctx.pkt.src_port(), LOCAL_PORT);
        assert_eq!(ctx.pkt.dst_port(), PEER_PORT);
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port: LOCAL_PORT,
            peer_port: PEER_PORT,
        };
        assert!(ctx.muxer.conn_map.contains_key(&key));

        // Test guest -> host data flow.
        let data = [1, 2, 3, 4];
        ctx.init_data_pkt(LOCAL_PORT, PEER_PORT, &data);
        ctx.send();
        let mut buf = vec![0; data.len()];
        stream.read_exact(buf.as_mut_slice()).unwrap();
        assert_eq!(buf.as_slice(), data);

        // Test host -> guest data flow.
        let data = [5u8, 6, 7, 8];
        stream.write_all(&data).unwrap();

        // When data is available on the local stream, an EPOLLIN event would
        // normally be delivered to the muxer's nested epoll FD. For
        // testing only, we can fake that event notification here.
        ctx.notify_muxer();
        // After being notified, the muxer should've figured out that RX data
        // was available for one of its connections, so it should now be
        // reporting that it can fill in an RX packet.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RW);
        assert_eq!(ctx.pkt_data().as_slice(), data);
        assert_eq!(ctx.pkt.src_port(), LOCAL_PORT);
        assert_eq!(ctx.pkt.dst_port(), PEER_PORT);

        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_peer_connection_full_backlog() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        let mut ctx = MuxerTestContext::new("peer_connection_full_backlog");
        let listener = ctx.create_local_listener(LOCAL_PORT);
        // SAFETY: the descriptor belongs to a bound socket owned by `listener`.
        assert_eq!(unsafe { libc::listen(listener.sock.as_raw_fd(), 0) }, 0);
        let _queued = UnixStream::connect(&listener.path).unwrap();

        // The listener's backlog is full, so the request must be refused at
        // once instead of blocking until the host accepts.
        ctx.init_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_port(), LOCAL_PORT);
        assert_eq!(ctx.pkt.dst_port(), PEER_PORT);
        assert!(ctx.muxer.conn_map.is_empty());
    }

    #[test]
    fn test_local_connection() {
        let mut ctx = MuxerTestContext::new("local_connection");
        let peer_port = 1025;
        let (mut stream, local_port) = ctx.local_connect(peer_port);

        // Test guest -> host data flow.
        let data = [1, 2, 3, 4];
        ctx.init_data_pkt(local_port, peer_port, &data);
        ctx.send();

        let mut buf = vec![0u8; data.len()];
        stream.read_exact(buf.as_mut_slice()).unwrap();
        assert_eq!(buf.as_slice(), &data);

        // Test host -> guest data flow.
        let data = [5, 6, 7, 8];
        stream.write_all(&data).unwrap();
        ctx.notify_muxer();

        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RW);
        assert_eq!(ctx.pkt.src_port(), local_port);
        assert_eq!(ctx.pkt.dst_port(), peer_port);
        assert_eq!(ctx.pkt_data().as_slice(), data);
    }

    #[test]
    fn test_rx_batch_rotates_connections() {
        let mut ctx = MuxerTestContext::new("rx_batch_rotates");
        let cap = ctx.pkt.buf_capacity().unwrap();
        let (mut first, _) = ctx.local_connect(1025);
        let (mut second, _) = ctx.local_connect(1026);
        first.write_all(&vec![1u8; cap * 2]).unwrap();
        second.write_all(&vec![2u8; cap * 2]).unwrap();
        ctx.notify_muxer();

        // Each connection has two buffers of data, and the batch alternates
        // between them.
        for (port, byte) in [(1025, 1u8), (1026, 2u8), (1025, 1u8), (1026, 2u8)]
        {
            ctx.recv();
            assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RW);
            assert_eq!(ctx.pkt.dst_port(), port);
            assert_eq!(ctx.pkt_data(), vec![byte; cap]);
        }
        assert!(ctx.muxer.recv_pkt(&mut ctx.pkt).is_err());
    }

    #[test]
    fn test_rxq_rebuild_rotates_past_served_connections() {
        let size = defs::MUXER_RXQ_SIZE;
        let mut conn_map = HashMap::new();
        // One more connection with pending RX than the RX queue holds.
        for port in 0..=size as u32 {
            let (stream, _peer) = UnixStream::pair().unwrap();
            let conn = MuxerConnection::new_peer_init(
                Box::new(StreamTransport::from(stream)),
                uapi::VSOCK_HOST_CID,
                PEER_CID.into(),
                port,
                port,
                PEER_BUF_ALLOC,
            );
            assert!(conn.has_pending_rx());
            let key = ConnMapKey {
                socket_type: uapi::VSOCK_TYPE_STREAM,
                local_port: port,
                peer_port: port,
            };
            conn_map.insert(key, ConnectionEntry::Live(conn));
        }

        let keys = |mut rxq: MuxerRxQ| {
            let mut keys = Vec::new();
            while let Some(rx) = rxq.pop() {
                if let MuxerRx::ConnRx(key) = rx {
                    keys.push(key);
                }
            }
            keys
        };
        // The rebuild after a full queue starts past the connections it served.
        let first = MuxerRxQ::from_conn_map(&conn_map, 0);
        assert_eq!(first.len(), size);
        assert!(!first.is_synced());
        let next = first.next_start();
        let served = keys(first);
        let skipped = conn_map
            .keys()
            .find(|k| !served.contains(k))
            .copied()
            .unwrap();

        let second = MuxerRxQ::from_conn_map(&conn_map, next);
        assert!(keys(second).contains(&skipped));
    }

    #[test]
    fn test_rxq_rebuilds_after_draining_stale_entries() {
        let mut ctx = MuxerTestContext::new("rxq_stale_rebuild");
        let local_port = 1026;
        let peer_port = 1025;
        let _listener = ctx.create_local_listener(local_port);
        ctx.init_pkt(local_port, peer_port, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        assert!(ctx.muxer.rxq.pop().is_some());

        // Overflow the RX queue with entries for connections that no longer
        // exist.
        for port in 0..=defs::MUXER_RXQ_SIZE as u32 {
            ctx.muxer.rxq.push(MuxerRx::ConnRx(ConnMapKey {
                socket_type: uapi::VSOCK_TYPE_STREAM,
                local_port: 5000 + port,
                peer_port: 5000 + port,
            }));
        }
        assert!(!ctx.muxer.rxq.is_synced());

        // Draining the stale entries rebuilds the queue, so the pending
        // response is still sent.
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.pkt.dst_port(), peer_port);
    }

    #[test]
    fn test_local_close() {
        let peer_port = 1025;
        let mut ctx = MuxerTestContext::new("local_close");
        let (stream, local_port) = ctx.local_connect(peer_port);
        close_stream(stream);
        // After the local stream closes and the muxer gets notified via
        // EPOLLIN, it should attempt to gracefully shutdown the
        // connection, issuing a VSOCK_OP_SHUTDOWN with both
        // no-more-send and no-more-recv indications set.
        ctx.notify_muxer();
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_SHUTDOWN);
        assert_ne!(ctx.pkt.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_SEND, 0);
        assert_ne!(ctx.pkt.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_RCV, 0);
        assert_eq!(ctx.pkt.src_port(), local_port);
        assert_eq!(ctx.pkt.dst_port(), peer_port);

        // The connection should get removed (and its local port freed), after
        // the peer replies with an RST.
        ctx.init_pkt(local_port, peer_port, uapi::VSOCK_OP_RST);
        ctx.send();
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port,
        };
        assert!(!ctx.muxer.conn_map.contains_key(&key));
        assert!(!ctx.muxer.local_port_map.contains_key(&local_port));
    }

    // A guest-initiated connection whose guest-chosen destination port happens
    // to collide with a host-allocated local port must not release that
    // port when it is torn down: the host-initiated connection that
    // actually owns the allocation is still using it
    #[test]
    fn test_peer_init_conn_does_not_free_host_local_port() {
        let host_peer_port = 1111;
        let guest_src_port = 2222;
        let mut ctx = MuxerTestContext::new(
            "peer_init_conn_does_not_free_host_local_port",
        );

        // Establish and take note of the local port allocated to it
        let (_host_stream, local_port) = ctx.local_connect(host_peer_port);
        let host_key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port: host_peer_port,
        };
        assert!(ctx.muxer.conn_map.contains_key(&host_key));
        assert_eq!(
            ctx.muxer.local_port_map.get(&local_port),
            Some(&host_peer_port)
        );

        // open a second connection to that same local port, from a different
        // guest-side port. This needs a host listener at
        // "<host_sock_path>_<local_port>", for the muxer to connect to
        let _listener = ctx.create_local_listener(local_port);
        ctx.init_pkt(local_port, guest_src_port, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let guest_key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port: guest_src_port,
        };
        assert!(ctx.muxer.conn_map.contains_key(&guest_key));

        // breaking down the guest-initiated connection must leave the
        // host-initiated one, and its port allocation alone
        ctx.init_pkt(local_port, guest_src_port, uapi::VSOCK_OP_RST);
        ctx.send();
        assert!(!ctx.muxer.conn_map.contains_key(&guest_key));
        assert!(ctx.muxer.conn_map.contains_key(&host_key));
        assert_eq!(
            ctx.muxer.local_port_map.get(&local_port),
            Some(&host_peer_port)
        );
    }

    #[test]
    fn test_local_send_half_close() {
        let peer_port = 1025;
        let mut ctx = MuxerTestContext::new("local_send_half_close");
        let (mut stream, local_port) = ctx.local_connect(peer_port);

        stream.shutdown(Shutdown::Write).unwrap();
        ctx.notify_muxer();
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_SHUTDOWN);
        assert_ne!(ctx.pkt.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_SEND, 0);
        assert_eq!(ctx.pkt.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_RCV, 0);
        assert_eq!(ctx.pkt.src_port(), local_port);
        assert_eq!(ctx.pkt.dst_port(), peer_port);

        let data = [1, 2, 3, 4];
        ctx.init_data_pkt(local_port, peer_port, &data);
        ctx.send();

        let mut buf = vec![0u8; data.len()];
        stream.read_exact(buf.as_mut_slice()).unwrap();
        assert_eq!(buf.as_slice(), &data);

        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port,
        };
        assert!(ctx.muxer.conn_map.contains_key(&key));
    }

    #[test]
    fn test_peer_close() {
        let peer_port = 1025;
        let local_port = 1026;
        let mut ctx = MuxerTestContext::new("peer_close");

        let mut sock = ctx.create_local_listener(local_port);
        ctx.init_pkt(local_port, peer_port, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let mut stream = sock.accept();

        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.pkt.src_port(), local_port);
        assert_eq!(ctx.pkt.dst_port(), peer_port);
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port,
        };
        assert!(ctx.muxer.conn_map.contains_key(&key));

        // Emulate a full shutdown from the peer (no-more-send + no-more-recv).
        ctx.init_pkt(local_port, peer_port, uapi::VSOCK_OP_SHUTDOWN)
            .set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_SEND)
            .set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_RCV);
        ctx.send();

        // Now, the muxer should remove the connection from its map, and reply
        // with an RST.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_port(), local_port);
        assert_eq!(ctx.pkt.dst_port(), peer_port);
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port,
        };
        assert!(!ctx.muxer.conn_map.contains_key(&key));

        // The muxer should also drop / close the local Unix socket for this
        // connection.
        assert_peer_closed(&mut stream);
    }

    #[test]
    fn test_peer_send_half_close() {
        // Regression test for the systemd sd_notify (vsock-stream) deadlock:
        // the guest writes its message, half-closes its send side, then
        // waits for the host to close. The muxer must surface the
        // guest's half-close as an EOF on the host stream (while keeping the
        // connection alive), otherwise both ends block forever.
        let peer_port = 1025;
        let local_port = 1026;
        let mut ctx = MuxerTestContext::new("peer_send_half_close");

        let mut sock = ctx.create_local_listener(local_port);
        ctx.init_pkt(local_port, peer_port, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let mut stream = sock.accept();

        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);

        // The guest sends its message, then half-closes its send side.
        let data = &[1, 2, 3, 4];
        ctx.init_data_pkt(local_port, peer_port, data);
        ctx.send();
        ctx.init_pkt(local_port, peer_port, uapi::VSOCK_OP_SHUTDOWN)
            .set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_SEND);
        ctx.send();

        // The host should read the message followed by an EOF, and the
        // connection should still be alive (the muxer did not tear it
        // down).
        let mut buf = vec![0u8; 16];
        assert_eq!(stream.read(buf.as_mut_slice()).unwrap(), data.len());
        assert_eq!(&buf[..data.len()], data);
        assert_eq!(stream.read(buf.as_mut_slice()).unwrap(), 0);
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port,
        };
        assert!(ctx.muxer.conn_map.contains_key(&key));
    }

    #[test]
    fn test_muxer_rxq() {
        let mut ctx = MuxerTestContext::new("muxer_rxq");
        let local_port = 1026;
        let peer_port_first = 1025;
        let mut listener = ctx.create_local_listener(local_port);
        let mut streams: Vec<UnixStream> = Vec::new();

        for peer_port in peer_port_first..peer_port_first + defs::MUXER_RXQ_SIZE
        {
            ctx.init_pkt(local_port, peer_port as u32, uapi::VSOCK_OP_REQUEST);
            ctx.send();
            streams.push(listener.accept());
        }

        // The muxer RX queue should now be full (with connection responses),
        // but still synchronized.
        assert!(ctx.muxer.rxq.is_synced());

        // One more queued reply should desync the RX queue.
        ctx.init_pkt(
            local_port,
            (peer_port_first + defs::MUXER_RXQ_SIZE) as u32,
            uapi::VSOCK_OP_REQUEST,
        );
        ctx.send();
        assert!(!ctx.muxer.rxq.is_synced());

        // With an out-of-sync queue, an RST should evict any non-RST packet
        // from the queue, and take its place. We'll check that by
        // making sure that the last packet popped from the queue is an
        // RST.
        ctx.init_pkt(
            local_port + 1,
            peer_port_first as u32,
            uapi::VSOCK_OP_REQUEST,
        );
        ctx.send();

        for peer_port in
            peer_port_first..peer_port_first + defs::MUXER_RXQ_SIZE - 1
        {
            ctx.recv();
            assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
            // The response order should hold. The evicted response should have
            // been the last enqueued.
            assert_eq!(ctx.pkt.dst_port(), peer_port as u32);
        }
        // There should be one more packet in the queue: the RST.
        assert_eq!(ctx.muxer.rxq.len(), 1);
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);

        // The queue should now be empty, but out-of-sync, so the muxer should
        // report it has some pending RX.
        assert!(ctx.muxer.rxq.is_empty());
        assert!(!ctx.muxer.rxq.is_synced());
        assert!(ctx.muxer.has_pending_rx());

        // The next recv should sync the queue back up. It should also yield one
        // of the two responses that are still left:
        // - the one that desynchronized the queue; and
        // - the one that got evicted by the RST.
        ctx.recv();
        assert!(ctx.muxer.rxq.is_synced());
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);

        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
    }

    #[test]
    fn test_muxer_expiries() {
        let mut ctx = MuxerTestContext::new("muxer_expiries");
        let local_port = 1026;
        let peer_port_first = 1025u32;
        let count = 130u32;
        let mut listener = ctx.create_local_listener(local_port);

        for peer_port in peer_port_first..peer_port_first + count {
            ctx.init_pkt(local_port, peer_port, uapi::VSOCK_OP_REQUEST);
            ctx.send();
            ctx.notify_muxer();
            ctx.recv();
            assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
            close_stream(listener.accept());
            ctx.notify_muxer();
            ctx.recv();
            assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_SHUTDOWN);
        }

        assert_eq!(ctx.muxer.expiries.len(), count as usize);
        assert!(!ctx.muxer.has_pending_rx());

        let last_deadline = ctx.muxer.expiries.last().unwrap().0;
        ctx.muxer.expire_connections(last_deadline);

        assert!(ctx.muxer.expiries.is_empty());
        assert!(ctx.muxer.has_pending_rx());
        for _ in 0..count {
            ctx.recv();
            assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
            assert_eq!(ctx.pkt.src_port(), local_port);
        }

        assert!(!ctx.muxer.has_pending_rx());
        assert!(ctx.muxer.conn_map.is_empty());
    }

    #[test]
    fn test_kill_closes_host_socket_before_rst() {
        let mut ctx = MuxerTestContext::new("kill_closes_socket");
        let (mut stream, local_port) = ctx.local_connect(7);
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port: 7,
        };

        for port in 0..defs::MUXER_RXQ_SIZE as u32 {
            ctx.muxer.enq_rst(port, 1, key.socket_type);
        }

        // Killing the connection must drop its host socket and epoll listener
        // right away, even when the RX queue is full and the guest has
        // not provided an RX buffer.
        ctx.muxer.kill_connection(key);
        assert_peer_closed(&mut stream);
        assert_eq!(ctx.count_epoll_listeners(), (0, 0));
        assert_eq!(ctx.muxer.local_port_map.get(&local_port), Some(&7));
        assert!(!ctx.muxer.rxq.is_synced());

        for _ in 0..defs::MUXER_RXQ_SIZE {
            ctx.recv();
            assert_eq!(ctx.pkt.dst_port(), 1);
        }
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_port(), local_port);
        assert!(!ctx.muxer.local_port_map.contains_key(&local_port));
        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_guest_reset_cancels_reset_pending() {
        let mut ctx = MuxerTestContext::new("guest_reset_cancels_pending");
        let mut listener = ctx.create_local_listener(7);
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port: 7,
            peer_port: 8,
        };
        ctx.init_pkt(7, 8, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let mut first = listener.accept();
        ctx.recv();
        ctx.muxer.kill_connection(key);
        assert_peer_closed(&mut first);

        // Guest RST removes the pending reset before a reused port pair is
        // accepted.
        ctx.init_pkt(7, 8, uapi::VSOCK_OP_RST);
        ctx.send();
        ctx.init_pkt(7, 8, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let _second = listener.accept();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);
        assert_matches!(
            ctx.muxer.recv_pkt(&mut ctx.pkt),
            Err(VsockError::NoData)
        );
    }

    #[test]
    fn test_host_closed_releases_socket_immediately() {
        let mut ctx = MuxerTestContext::new("host_closed_releases_socket");
        let (stream_a, port_a) = ctx.local_connect(7);
        let (stream_b, port_b) = ctx.local_connect(8);
        let key_a = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port: port_a,
            peer_port: 7,
        };
        let key_b = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port: port_b,
            peer_port: 8,
        };

        close_stream(stream_a);
        close_stream(stream_b);
        ctx.notify_muxer();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_SHUTDOWN);
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_SHUTDOWN);

        assert_eq!(ctx.count_epoll_listeners(), (0, 0));
        assert!(matches!(
            ctx.muxer.conn_map.get(&key_a),
            Some(ConnectionEntry::HostClosed(_))
        ));
        assert!(matches!(
            ctx.muxer.conn_map.get(&key_b),
            Some(ConnectionEntry::HostClosed(_))
        ));
        assert_eq!(ctx.muxer.expiries.len(), 2);

        // Guest SEND shutdown completes teardown of connection A.
        ctx.init_pkt(port_a, 7, uapi::VSOCK_OP_SHUTDOWN)
            .set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_SEND);
        ctx.send();
        assert_eq!(ctx.muxer.expiries.len(), 1);
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_port(), port_a);
        assert!(!ctx.muxer.conn_map.contains_key(&key_a));

        // Expiry completes teardown of connection B.
        let deadline = ctx.muxer.expiries.first().unwrap().0;
        ctx.muxer.expire_connections(deadline);
        assert!(ctx.muxer.expiries.is_empty());
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_port(), port_b);
        assert!(ctx.muxer.conn_map.is_empty());
    }

    #[test]
    fn test_peer_shutdown_closes_host_socket_before_rst() {
        let mut ctx = MuxerTestContext::new("peer_shutdown_closes_socket");
        let mut listener = ctx.create_local_listener(1026);
        ctx.init_pkt(1026, 1025, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let mut stream = listener.accept();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RESPONSE);

        ctx.init_pkt(1026, 1025, uapi::VSOCK_OP_SHUTDOWN)
            .set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_SEND)
            .set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_RCV);
        ctx.send();

        // Host socket closes immediately, before the guest supplies an RX
        // buffer for RST.
        assert_peer_closed(&mut stream);
        assert_eq!(ctx.count_epoll_listeners(), (0, 0));

        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert!(ctx.muxer.conn_map.is_empty());
    }

    #[test]
    fn test_local_init_hangup_after_request_closes_socket_and_resets() {
        let mut ctx = MuxerTestContext::new("local_init_hangup_after_req");
        let mut stream =
            UnixStream::connect(&ctx.muxer.host_sock_path).unwrap();
        stream.set_nonblocking(true).unwrap();
        ctx.notify_muxer();
        stream.write_all(b"CONNECT 8\n").unwrap();
        ctx.notify_muxer();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_REQUEST);
        let local_port = ctx.pkt.src_port();
        assert_eq!(ctx.count_epoll_listeners(), (0, 1));
        assert_eq!(ctx.muxer.expiries.len(), 1);

        // Host closes while waiting for the guest's VSOCK_OP_RESPONSE.
        close_stream(stream);
        ctx.notify_muxer();
        assert_eq!(ctx.count_epoll_listeners(), (0, 0));
        assert!(ctx.muxer.expiries.is_empty());
        assert_eq!(ctx.muxer.local_port_map.get(&local_port), Some(&8));

        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_port(), local_port);
        assert_eq!(ctx.pkt.dst_port(), 8);
        assert!(ctx.muxer.conn_map.is_empty());
        assert!(!ctx.muxer.local_port_map.contains_key(&local_port));
    }

    #[test]
    fn test_local_init_hangup_before_request_removes_connection() {
        let mut ctx = MuxerTestContext::new("local_init_hangup_before_req");
        let mut stream =
            UnixStream::connect(&ctx.muxer.host_sock_path).unwrap();
        stream.set_nonblocking(true).unwrap();
        ctx.notify_muxer();
        stream.write_all(b"CONNECT 8\n").unwrap();
        ctx.notify_muxer();
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        assert_eq!(ctx.muxer.expiries.len(), 1);

        // Host closes before VSOCK_OP_REQUEST was delivered to the guest.
        close_stream(stream);
        ctx.notify_muxer();
        assert!(ctx.muxer.conn_map.is_empty());
        assert!(ctx.muxer.expiries.is_empty());
        assert!(ctx.muxer.local_port_map.is_empty());
        assert_eq!(ctx.count_epoll_listeners(), (0, 0));
        assert!(!ctx.muxer.has_pending_rx());
        assert_matches!(
            ctx.muxer.recv_pkt(&mut ctx.pkt),
            Err(VsockError::NoData)
        );
    }

    #[test]
    fn test_local_init_expiry_before_and_after_request() {
        let mut ctx = MuxerTestContext::new("local_init_expiry");

        // An unsent request expires without queueing RST and leaves no pending
        // RX, even when the RX queue still holds stale entries or has
        // lost sync.
        let mut unsent =
            UnixStream::connect(&ctx.muxer.host_sock_path).unwrap();
        unsent.set_nonblocking(true).unwrap();
        ctx.notify_muxer();
        unsent.write_all(b"CONNECT 8\n").unwrap();
        ctx.notify_muxer();
        let unsent_port = ctx.muxer.local_port_last;
        assert!(ctx.muxer.has_pending_rx());

        let deadline = ctx.muxer.expiries.first().unwrap().0;
        ctx.muxer.expire_connections(deadline);
        assert_peer_closed(&mut unsent);
        assert_eq!(ctx.count_epoll_listeners(), (0, 0));
        assert!(ctx.muxer.expiries.is_empty());
        assert!(!ctx.muxer.local_port_map.contains_key(&unsent_port));
        assert!(!ctx.muxer.has_pending_rx());

        for port in 0..=defs::MUXER_RXQ_SIZE as u32 {
            ctx.muxer.rxq.push(MuxerRx::ConnRx(ConnMapKey {
                socket_type: uapi::VSOCK_TYPE_STREAM,
                local_port: 5000 + port,
                peer_port: 5000 + port,
            }));
        }
        assert!(!ctx.muxer.rxq.is_synced());
        assert!(!ctx.muxer.has_pending_rx());
        assert_matches!(
            ctx.muxer.recv_pkt(&mut ctx.pkt),
            Err(VsockError::NoData)
        );

        // A sent request keeps its port reserved until VSOCK_OP_RST is
        // delivered.
        let mut sent = UnixStream::connect(&ctx.muxer.host_sock_path).unwrap();
        sent.set_nonblocking(true).unwrap();
        ctx.notify_muxer();
        sent.write_all(b"CONNECT 7\n").unwrap();
        ctx.notify_muxer();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_REQUEST);
        let sent_port = ctx.pkt.src_port();

        let deadline = ctx.muxer.expiries.first().unwrap().0;
        ctx.muxer.expire_connections(deadline);
        assert_peer_closed(&mut sent);
        assert_eq!(ctx.count_epoll_listeners(), (0, 0));
        assert!(ctx.muxer.expiries.is_empty());
        assert_eq!(ctx.muxer.local_port_map.get(&sent_port), Some(&7));
        assert!(ctx.muxer.has_pending_rx());

        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.pkt.src_port(), sent_port);
        assert_eq!(ctx.pkt.dst_port(), 7);
        assert!(ctx.muxer.conn_map.is_empty());
        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_local_init_write_half_close_still_completes() {
        let mut ctx = MuxerTestContext::new("local_init_half_close");
        let mut stream =
            UnixStream::connect(&ctx.muxer.host_sock_path).unwrap();
        stream.set_nonblocking(true).unwrap();
        ctx.notify_muxer();
        stream.write_all(b"CONNECT 9\n").unwrap();
        ctx.notify_muxer();
        ctx.recv();
        assert_eq!(ctx.pkt.op(), uapi::VSOCK_OP_REQUEST);
        let local_port = ctx.pkt.src_port();

        // Half-closing only the host write side must not trigger EPOLLHUP
        // teardown.
        stream.shutdown(Shutdown::Write).unwrap();
        ctx.notify_muxer();
        assert_eq!(ctx.muxer.conn_map.len(), 1);

        ctx.init_pkt(local_port, 9, uapi::VSOCK_OP_RESPONSE);
        ctx.send();
        assert!(ctx.muxer.expiries.is_empty());
        assert_eq!(ctx.muxer.next_expiry(), None);
        let mut buf = [0u8; 32];
        let len = stream.read(&mut buf).unwrap();
        assert_eq!(&buf[..len], format!("OK {local_port}\n").as_bytes());
    }

    #[test]
    fn test_regression_handshake() {
        // Address one of the issues found while fixing the following issue:
        // https://github.com/firecracker-microvm/firecracker/issues/1751
        // This test checks that the handshake message is not accounted for
        let mut ctx = MuxerTestContext::new("regression_handshake");
        let peer_port = 1025;

        // Create a local connection.
        let (_, local_port) = ctx.local_connect(peer_port);

        // Get the connection from the connection map.
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port,
        };
        let Some(ConnectionEntry::Live(conn)) =
            ctx.muxer.conn_map.get_mut(&key)
        else {
            panic!("expected a live connection");
        };

        // Check that fwd_cnt is 0 - "OK ..." was not accounted for.
        assert_eq!(conn.fwd_cnt().0, 0);
    }

    #[test]
    fn test_regression_rxq_pop() {
        // Address one of the issues found while fixing the following issue:
        // https://github.com/firecracker-microvm/firecracker/issues/1751
        // This test checks that a connection is not popped out of the muxer
        // rxq when multiple flags are set
        let mut ctx = MuxerTestContext::new("regression_rxq_pop");
        let peer_port = 1025;
        let (mut stream, local_port) = ctx.local_connect(peer_port);

        // Send some data.
        let data = [5u8, 6, 7, 8];
        stream.write_all(&data).unwrap();
        ctx.notify_muxer();

        // Get the connection from the connection map.
        let key = ConnMapKey {
            socket_type: uapi::VSOCK_TYPE_STREAM,
            local_port,
            peer_port,
        };
        let Some(ConnectionEntry::Live(conn)) =
            ctx.muxer.conn_map.get_mut(&key)
        else {
            panic!("expected a live connection");
        };

        // Forcefully insert another flag.
        conn.insert_credit_update();

        // Call recv twice in order to check that the connection is still
        // in the rxq.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();

        // Since initially the connection had two flags set, now there should
        // not be any pending RX in the muxer.
        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_parse_command() {
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("")
            ),
            Err(Error::UnixRead(_))
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("\n")
            ),
            Err(Error::InvalidPortRequest)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("CONN\n")
            ),
            Err(Error::InvalidPortRequest)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("FOO ")
            ),
            Err(Error::UnixRead(_))
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("FOOFOOX ")
            ),
            Err(Error::InvalidPortRequest)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("CONNECT ")
            ),
            Err(Error::UnixRead(_))
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("connect ")
            ),
            Err(Error::UnixRead(_))
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("connect \n")
            ),
            Err(Error::InvalidPortRequest)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("connect 1337")
            ),
            Err(Error::UnixRead(_))
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("connect -1337\n")
            ),
            Err(Error::InvalidPortRequest)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("connect 8589934592\n")
            ),
            Err(Error::InvalidPortRequest)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("CONNECT 👾\n")
            ),
            Err(Error::InvalidPortRequest)
        );
        let max_buf_length_no_newline = "CONNECT                        1";
        assert_eq!(
            max_buf_length_no_newline.len(),
            PARTIALLY_READ_COMMAND_BUF_SIZE
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str(max_buf_length_no_newline)
            ),
            Err(Error::InvalidPortRequest)
        );
        let max_buf_length_correct = "CONNECT                       1\n";
        assert_eq!(
            max_buf_length_correct.len(),
            PARTIALLY_READ_COMMAND_BUF_SIZE
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str(max_buf_length_correct)
            ),
            Ok(1)
        );

        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("connect 0\n")
            ),
            Ok(0)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("connect 1337\n")
            ),
            Ok(1337)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("CONNECT 1337\n")
            ),
            Ok(1337)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("CONNECT  1337\n")
            ),
            Ok(1337)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("CONNECT 1337 \n")
            ),
            Ok(1337)
        );
        assert_matches!(
            VsockMuxer::parse_port_from_read_command(
                &PartiallyReadCommand::from_str("CONNECT  1337 \n")
            ),
            Ok(1337)
        );
    }
}
