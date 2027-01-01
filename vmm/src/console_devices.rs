// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 Intel Corporation
// Copyright © 2024 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//

use std::fs::File;
use std::fs::OpenOptions;
use std::fs::read_link;
use std::io;
use std::io::IsTerminal;
use std::mem::zeroed;
use std::net::SocketAddr;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::RawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::result;
use std::sync::Arc;

use libc::TCSANOW;
use libc::cfmakeraw;
use libc::isatty;
use libc::tcgetattr;
use libc::tcsetattr;
use libc::termios;
use thiserror::Error;
use vmm_sys_util::errno;

use crate::Vmm;
use crate::locked_unix_listener::LockedUnixListener;
use crate::locked_unix_listener::LockedUnixListenerError;
use crate::sigwinch_listener::listen_for_sigwinch_on_tty;
use crate::vm_config::ConsoleOutput;
use crate::vm_config::TcpConsoleConfig;

const TIOCSPTLCK: libc::c_int = 0x4004_5431;
const TIOCGPTPEER: libc::c_int = 0x5441;

/// Errors associated with console devices
#[derive(Debug, Error)]
pub enum ConsoleDeviceError {
    /// Cannot create the console output file
    #[error("Cannot create console output file {path:?}")]
    CreateConsoleFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Cannot bind the console socket
    #[error("Cannot bind console socket {path:?}")]
    BindConsoleSocket {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Cannot create a pty
    #[error("Cannot create pty")]
    CreatePty(#[source] io::Error),

    /// No socket option support for console device
    #[error("No socket option support for console device")]
    NoSocketOptionSupportForConsoleDevice,

    /// The serial socket is already in use by another running instance
    #[error(
        "Serial socket {0:?} is already in use by another running instance"
    )]
    SerialSocketInUse(PathBuf),

    /// The console socket is already in use by another running instance
    #[error(
        "Console socket {0:?} is already in use by another running instance"
    )]
    ConsoleSocketInUse(PathBuf),

    #[error("TCP console address {0} is not loopback")]
    TcpAddressNotLoopback(SocketAddr),

    /// Cannot bind the TCP console listener
    #[error("Cannot bind TCP console listener to {addr}")]
    BindTcpListener {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },

    #[error("Cannot set TCP console listener nonblocking")]
    SetTcpListenerNonblocking(#[source] io::Error),

    /// Error setting pty raw mode
    #[error("Error setting pty raw mode")]
    SetPtyRaw(#[source] errno::Error),

    /// Cannot duplicate file descriptor
    #[error("Cannot duplicate file descriptor")]
    DupFd(#[source] errno::Error),

    /// Error starting sigwinch listener
    #[error("Error starting sigwinch listener")]
    StartSigwinchListener(#[source] io::Error),

    /// Unsupported output inside tee console configuration
    #[error("Unsupported tee console output {0:?}")]
    UnsupportedTeeOutput(ConsoleOutput),
}

type ConsoleDeviceResult<T> = result::Result<T, ConsoleDeviceError>;

#[derive(Clone, Debug)]
pub enum ConsoleTransport {
    File(Arc<File>),
    Pty(Arc<File>),
    Tty(Arc<File>),
    Null,
    Socket(Arc<LockedUnixListener>),
    TcpListen(Arc<TcpListener>),
    Off,
}

fn tcp_console_transport(
    tcp: &TcpConsoleConfig,
    stored: Option<&Arc<TcpListener>>,
) -> ConsoleDeviceResult<ConsoleTransport> {
    let addr = tcp.address;
    if !addr.ip().is_loopback() {
        return Err(ConsoleDeviceError::TcpAddressNotLoopback(addr));
    }
    // Reuse across reboot to avoid binding while sandboxed.
    if let Some(listener) = stored
        && listener.local_addr().is_ok_and(|bound| bound == addr)
    {
        return Ok(ConsoleTransport::TcpListen(Arc::clone(listener)));
    }
    let listener = TcpListener::bind(addr)
        .map_err(|e| ConsoleDeviceError::BindTcpListener { addr, source: e })?;
    listener
        .set_nonblocking(true)
        .map_err(ConsoleDeviceError::SetTcpListenerNonblocking)?;
    Ok(ConsoleTransport::TcpListen(Arc::new(listener)))
}

#[derive(Clone)]
pub struct ConsoleInfo {
    pub console: ConsoleTransport,
    pub console_tee: Option<Arc<File>>,
    pub serial: ConsoleTransport,
    pub serial_tee: Option<Arc<File>>,
    #[cfg(target_arch = "x86_64")]
    pub debug: ConsoleTransport,
    #[cfg(target_arch = "x86_64")]
    pub debug_tee: Option<Arc<File>>,
}

fn modify_mode<F: FnOnce(&mut termios)>(
    fd: RawFd,
    f: F,
    original_termios_opt: &mut Option<termios>,
) -> errno::Result<()> {
    // SAFETY: safe because we check the return value of isatty.
    if unsafe { isatty(fd) } != 1 {
        return Ok(());
    }

    // SAFETY: The following pair are safe because termios gets totally
    // overwritten by tcgetattr and we check the return result.
    let mut termios: termios = unsafe { zeroed() };
    // SAFETY: see above
    let ret = unsafe { tcgetattr(fd, &raw mut termios) };
    if ret < 0 {
        return errno::errno_result();
    }
    if original_termios_opt.is_none() {
        original_termios_opt.replace(termios);
    }

    f(&mut termios);
    // SAFETY: Safe because the syscall will only read the extent of termios and
    // we check the return result.
    let ret = unsafe { tcsetattr(fd, TCSANOW, &raw const termios) };
    if ret < 0 {
        return errno::errno_result();
    }

    Ok(())
}

fn set_raw_mode(
    f: &dyn AsRawFd,
    original_termios_opt: &mut Option<termios>,
) -> ConsoleDeviceResult<()> {
    modify_mode(
        f.as_raw_fd(),
        // SAFETY: FFI call. Variable t is guaranteed to be a valid termios
        // from modify_mode.
        |t| unsafe { cfmakeraw(t) },
        original_termios_opt,
    )
    .map_err(ConsoleDeviceError::SetPtyRaw)
}

fn create_pty() -> io::Result<(File, File, PathBuf)> {
    // Try to use /dev/pts/ptmx first then fall back to /dev/ptmx
    // This is done to try and use the devpts filesystem that
    // could be available for use in the process's namespace first.
    // Ideally these are all the same file though but different
    // kernels could have things setup differently.
    // See https://www.kernel.org/doc/Documentation/filesystems/devpts.txt
    // for further details.

    let custom_flags = libc::O_NONBLOCK;
    let main = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(custom_flags)
        .open("/dev/pts/ptmx")
    {
        Ok(f) => f,
        _ => OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(custom_flags)
            .open("/dev/ptmx")?,
    };
    let mut unlock: libc::c_ulong = 0;
    // SAFETY: FFI call into libc, trivially safe
    unsafe { libc::ioctl(main.as_raw_fd(), TIOCSPTLCK as _, &mut unlock) };

    // SAFETY: FFI call into libc, trivially safe
    let sub_fd = unsafe {
        libc::ioctl(
            main.as_raw_fd(),
            TIOCGPTPEER as _,
            libc::O_NOCTTY | libc::O_RDWR,
        )
    };
    if sub_fd == -1 {
        return errno::errno_result().map_err(|e| e.into());
    }

    let proc_path = PathBuf::from(format!("/proc/self/fd/{sub_fd}"));
    let path = read_link(proc_path)?;

    // SAFETY: sub_fd is checked to be valid before being wrapped in File
    Ok((main, unsafe { File::from_raw_fd(sub_fd) }, path))
}

fn dup_stdout() -> errno::Result<File> {
    // SAFETY: FFI call to dup. Trivially safe.
    let stdout = unsafe { libc::dup(libc::STDOUT_FILENO) };
    if stdout == -1 {
        return errno::errno_result();
    }
    // SAFETY: stdout is valid and owned solely by us.
    Ok(unsafe { File::from_raw_fd(stdout) })
}

#[derive(Clone, Copy)]
enum ConsoleDeviceKind {
    Console,
    Serial,
    #[cfg(target_arch = "x86_64")]
    Debug,
}

fn create_console_transport(
    output: &mut ConsoleOutput,
    kind: ConsoleDeviceKind,
    vmm: &mut Vmm,
    original_termios_opt: &mut Option<termios>,
) -> ConsoleDeviceResult<ConsoleTransport> {
    match output {
        ConsoleOutput::File { file: path } => {
            let file = File::create(&*path).map_err(|e| {
                ConsoleDeviceError::CreateConsoleFile {
                    path: path.clone(),
                    source: e,
                }
            })?;
            Ok(ConsoleTransport::File(Arc::new(file)))
        }
        ConsoleOutput::Pty { file } => {
            let (main_fd, sub_fd, path) =
                create_pty().map_err(ConsoleDeviceError::CreatePty)?;
            set_raw_mode(&sub_fd.as_raw_fd(), original_termios_opt)?;
            *file = Some(path);
            if matches!(kind, ConsoleDeviceKind::Console) {
                vmm.console_resize_pipe = Some(Arc::new(
                    listen_for_sigwinch_on_tty(sub_fd, &vmm.seccomp_action)
                        .map_err(ConsoleDeviceError::StartSigwinchListener)?,
                ));
            }
            Ok(ConsoleTransport::Pty(Arc::new(main_fd)))
        }
        ConsoleOutput::Tty => {
            // Duplicating stdout ensures closing the console device on shutdown
            // or reboot does not close FD 1 and allow it to be reused.
            let stdout = dup_stdout().map_err(ConsoleDeviceError::DupFd)?;

            if matches!(kind, ConsoleDeviceKind::Console)
                && stdout.is_terminal()
            {
                vmm.console_resize_pipe = Some(Arc::new(
                    listen_for_sigwinch_on_tty(
                        stdout.try_clone().unwrap(),
                        &vmm.seccomp_action,
                    )
                    .map_err(ConsoleDeviceError::StartSigwinchListener)?,
                ));
            }

            // Make sure stdout is in raw mode, if it's a terminal.
            set_raw_mode(&stdout, original_termios_opt)?;
            Ok(ConsoleTransport::Tty(Arc::new(stdout)))
        }
        ConsoleOutput::Socket {
            socket: socket_path,
        } => {
            let stored = match kind {
                ConsoleDeviceKind::Console => {
                    vmm.console_socket_listener.as_ref()
                }
                ConsoleDeviceKind::Serial => {
                    vmm.serial_socket_listener.as_ref()
                }
                #[cfg(target_arch = "x86_64")]
                ConsoleDeviceKind::Debug => {
                    return Err(ConsoleDeviceError::NoSocketOptionSupportForConsoleDevice);
                }
            };
            if let Some(listener) = stored
                && listener.path() == socket_path.as_path()
            {
                Ok(ConsoleTransport::Socket(Arc::clone(listener)))
            } else {
                let listener = LockedUnixListener::bind(socket_path).map_err(
                    |e| match e {
                        LockedUnixListenerError::InUse(path) => match kind {
                            ConsoleDeviceKind::Console => {
                                ConsoleDeviceError::ConsoleSocketInUse(path)
                            }
                            _ => ConsoleDeviceError::SerialSocketInUse(path),
                        },
                        LockedUnixListenerError::Io { path, source } => {
                            ConsoleDeviceError::BindConsoleSocket {
                                path,
                                source,
                            }
                        }
                    },
                )?;
                Ok(ConsoleTransport::Socket(Arc::new(listener)))
            }
        }
        ConsoleOutput::Tcp { tcp } => {
            let stored = match kind {
                ConsoleDeviceKind::Console => vmm.console_tcp_listener.as_ref(),
                ConsoleDeviceKind::Serial => vmm.serial_tcp_listener.as_ref(),
                #[cfg(target_arch = "x86_64")]
                ConsoleDeviceKind::Debug => {
                    return Err(ConsoleDeviceError::NoSocketOptionSupportForConsoleDevice);
                }
            };
            tcp_console_transport(tcp, stored)
        }
        ConsoleOutput::Null => Ok(ConsoleTransport::Null),
        ConsoleOutput::Off => Ok(ConsoleTransport::Off),
        ConsoleOutput::Tee { .. } => {
            Err(ConsoleDeviceError::UnsupportedTeeOutput(output.clone()))
        }
    }
}

fn create_console_transport_with_tee(
    output: &mut ConsoleOutput,
    kind: ConsoleDeviceKind,
    vmm: &mut Vmm,
    original_termios_opt: &mut Option<termios>,
) -> ConsoleDeviceResult<(ConsoleTransport, Option<Arc<File>>)> {
    if let ConsoleOutput::Tee { tee } = output {
        let [first, second] = tee.as_mut();
        if matches!(first, ConsoleOutput::Off | ConsoleOutput::Tee { .. }) {
            return Err(ConsoleDeviceError::UnsupportedTeeOutput(
                first.clone(),
            ));
        }
        let ConsoleOutput::File { file: tee_path } = second else {
            return Err(ConsoleDeviceError::UnsupportedTeeOutput(
                second.clone(),
            ));
        };
        let tee_file = File::create(tee_path.as_path()).map_err(|e| {
            ConsoleDeviceError::CreateConsoleFile {
                path: tee_path.clone(),
                source: e,
            }
        })?;
        let primary =
            create_console_transport(first, kind, vmm, original_termios_opt)?;
        return Ok((primary, Some(Arc::new(tee_file))));
    }

    let primary =
        create_console_transport(output, kind, vmm, original_termios_opt)?;
    Ok((primary, None))
}

pub(crate) fn pre_create_console_devices(
    vmm: &mut Vmm,
) -> ConsoleDeviceResult<ConsoleInfo> {
    // Drop the previous VM's console handles. The VMM serial socket listener
    // remains available for reuse across reboot and shutdown followed by boot.
    vmm.console_info = None;

    let vm_config = Arc::clone(vmm.vm_config.as_mut().unwrap());
    let mut vmconfig = vm_config.lock().unwrap();
    let original_termios = Arc::clone(&vmm.original_termios_opt);
    let mut original_termios_opt = original_termios.lock().unwrap();

    let (console, console_tee) = create_console_transport_with_tee(
        &mut vmconfig.console.output,
        ConsoleDeviceKind::Console,
        vmm,
        &mut original_termios_opt,
    )?;
    let (serial, serial_tee) = create_console_transport_with_tee(
        &mut vmconfig.serial.output,
        ConsoleDeviceKind::Serial,
        vmm,
        &mut original_termios_opt,
    )?;
    #[cfg(target_arch = "x86_64")]
    let (debug, debug_tee) = create_console_transport_with_tee(
        &mut vmconfig.debug_console.output,
        ConsoleDeviceKind::Debug,
        vmm,
        &mut original_termios_opt,
    )?;

    let console_info = ConsoleInfo {
        console,
        console_tee,
        serial,
        serial_tee,
        #[cfg(target_arch = "x86_64")]
        debug,
        #[cfg(target_arch = "x86_64")]
        debug_tee,
    };

    vmm.serial_socket_listener = match &console_info.serial {
        ConsoleTransport::Socket(listener) => Some(Arc::clone(listener)),
        _ => None,
    };

    vmm.console_socket_listener = match &console_info.console {
        ConsoleTransport::Socket(listener) => Some(Arc::clone(listener)),
        _ => None,
    };

    vmm.serial_tcp_listener = match &console_info.serial {
        ConsoleTransport::TcpListen(listener) => Some(Arc::clone(listener)),
        _ => None,
    };

    vmm.console_tcp_listener = match &console_info.console {
        ConsoleTransport::TcpListen(listener) => Some(Arc::clone(listener)),
        _ => None,
    };

    Ok(console_info)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::vm_config::parse_tcp_address;

    #[test]
    fn test_tcp_console_loopback_addresses() {
        for address in ["127.0.0.1:0", "127.0.0.2:0", "[::1]:0"] {
            assert!(parse_tcp_address(address).unwrap().ip().is_loopback());
        }
        for address in [
            "0.0.0.0:0",
            "[::]:0",
            "192.0.2.1:0",
            "[2001:db8::1]:0",
            "[::ffff:192.0.2.1]:0",
        ] {
            let tcp = TcpConsoleConfig {
                address: address.parse().unwrap(),
                server: true,
            };
            assert_matches!(
                tcp_console_transport(&tcp, None),
                Err(ConsoleDeviceError::TcpAddressNotLoopback(_))
            );
        }
        parse_tcp_address("not-an-endpoint").unwrap_err();
        parse_tcp_address("localhost:0").unwrap_err();
    }

    #[test]
    fn test_tcp_console_listener_reuse() {
        let mut tcp = TcpConsoleConfig {
            address: "127.0.0.1:0".parse().unwrap(),
            server: true,
        };
        let ConsoleTransport::TcpListen(listener) =
            tcp_console_transport(&tcp, None).unwrap()
        else {
            panic!("Expected TCP listener");
        };
        tcp.address = listener.local_addr().unwrap();
        let ConsoleTransport::TcpListen(reused) =
            tcp_console_transport(&tcp, Some(&listener)).unwrap()
        else {
            panic!("Expected TCP listener");
        };
        assert!(Arc::ptr_eq(&listener, &reused));
    }
}
