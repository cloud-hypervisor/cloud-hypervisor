// Copyright © 2022, Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;
use std::io::{self};
use std::os::unix::io::AsRawFd;
use std::os::unix::io::OwnedFd;
use std::os::unix::io::RawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::result;

use log::debug;
use thiserror::Error;
use vmm_sys_util::errno::Error as ErrnoError;
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Cannot connect to TPM socket")]
    ConnectToSocket(#[source] io::Error),
    #[error("TPM socket stream is not initialised")]
    NotInitialised,
    #[error("TPM socket is not connected")]
    NotConnected,
    #[error(
        "Buffer too small for socket read: have {have} bytes, need {need}"
    )]
    BufferTooSmall { have: usize, need: usize },
    #[error("Unexpected EOF reading from TPM socket: got {got} bytes, expected {expected}")]
    UnexpectedEof { got: usize, expected: usize },
    #[error("Failed to read from TPM socket")]
    ReadFromSocket(#[source] io::Error),
    #[error("Failed to write to TPM socket")]
    WriteToSocket(#[source] ErrnoError),
}
type Result<T> = result::Result<T, Error>;

#[derive(PartialEq)]
enum SocketDevState {
    Disconnected,
    Connecting,
    Connected,
}

pub struct SocketDev {
    state: SocketDevState,
    stream: Option<UnixStream>,
    // Fd sent to swtpm process for Data Channel
    write_msgfd: Option<OwnedFd>,
    // Data Channel used by Cloud-Hypervisor
    data_fd: RawFd,
    // Control Channel used by Cloud-Hypervisor
    control_fd: RawFd,
}

impl Default for SocketDev {
    fn default() -> Self {
        Self::new()
    }
}

impl SocketDev {
    pub fn new() -> Self {
        Self {
            state: SocketDevState::Disconnected,
            stream: None,
            write_msgfd: None,
            control_fd: -1,
            data_fd: -1,
        }
    }

    pub fn init(&mut self, path: impl AsRef<Path>) -> Result<()> {
        self.connect(path)?;
        Ok(())
    }

    pub fn connect(&mut self, socket_path: impl AsRef<Path>) -> Result<()> {
        let socket_path = socket_path.as_ref();
        self.state = SocketDevState::Connecting;

        let socket_path_s = socket_path.to_str().unwrap();
        let s =
            UnixStream::connect(socket_path).map_err(Error::ConnectToSocket)?;
        self.control_fd = s.as_raw_fd();
        self.stream = Some(s);
        self.state = SocketDevState::Connected;
        debug!("Connected to tpm socket path : {socket_path_s:?}");
        Ok(())
    }

    pub fn set_datafd(&mut self, fd: RawFd) {
        self.data_fd = fd;
    }

    pub fn set_msgfd(&mut self, fd: OwnedFd) {
        self.write_msgfd = Some(fd);
    }

    pub fn send_full(&self, buf: &[u8]) -> Result<usize> {
        let mut stream = self.stream.as_ref().unwrap();
        let Some(fd) = &self.write_msgfd else {
            stream
                .write_all(buf)
                .map_err(|e| Error::WriteToSocket(e.into()))?;
            return Ok(buf.len());
        };
        stream
            .send_with_fd(buf, fd.as_raw_fd())
            .map_err(Error::WriteToSocket)
    }

    pub fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if self.stream.is_none() {
            return Err(Error::NotInitialised);
        }

        if matches!(self.state, SocketDevState::Connected) {
            let ret = self.send_full(buf)?;
            // swtpm will receive data Fd after a successful send
            // Reset cached write_msgfd after a successful send
            // Ideally, write_msgfd is reset after first Ctrl Command
            if ret > 0 {
                self.write_msgfd = None;
            }
            Ok(ret)
        } else {
            Err(Error::NotConnected)
        }
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let Some(mut socket) = self.stream.as_ref() else {
            return Err(Error::NotInitialised);
        };
        let size: usize = socket.read(buf).map_err(Error::ReadFromSocket)?;
        Ok(size)
    }

    /// Read exactly `expected` bytes from the socket into `buf[0..expected]`.
    ///
    /// swtpm may split a control response into multiple writes on the
    /// underlying SOCK_STREAM, so a single `read()` is not guaranteed to
    /// return the full response in one shot. This helper loops until the
    /// expected number of bytes have been collected (or an error is hit).
    pub fn read_exact(
        &mut self,
        buf: &mut [u8],
        expected: usize,
    ) -> Result<usize> {
        let Some(mut socket) = self.stream.as_ref() else {
            return Err(Error::NotInitialised);
        };
        if expected > buf.len() {
            return Err(Error::BufferTooSmall {
                have: buf.len(),
                need: expected,
            });
        }
        let mut total = 0usize;
        while total < expected {
            match socket.read(&mut buf[total..expected]) {
                Ok(0) => {
                    return Err(Error::UnexpectedEof {
                        got: total,
                        expected,
                    });
                }
                Ok(n) => total += n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::ReadFromSocket(e)),
            }
        }
        Ok(total)
    }
}
