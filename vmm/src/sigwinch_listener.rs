// Copyright 2021, 2023 Alyssa Ross <hi@alyssa.is>
// SPDX-License-Identifier: Apache-2.0

use std::assert_matches;
use std::collections::BTreeSet;
use std::fs::File;
use std::fs::read_dir;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;
use std::io::{self};
use std::iter::once;
use std::mem::MaybeUninit;
use std::mem::size_of;
use std::os::unix::prelude::*;
use std::process::exit;
use std::ptr::null_mut;
use std::sync::OnceLock;

use arch::_NSIG;
use libc::EINVAL;
use libc::ENOSYS;
use libc::ENOTTY;
use libc::O_CLOEXEC;
use libc::POLLERR;
use libc::SIG_DFL;
use libc::SIG_SETMASK;
use libc::SIGCHLD;
use libc::SIGWINCH;
use libc::STDERR_FILENO;
use libc::SYS_close_range;
use libc::TIOCSCTTY;
use libc::c_int;
use libc::c_void;
use libc::close;
use libc::fork;
use libc::getpgrp;
use libc::ioctl;
use libc::pipe2;
use libc::poll;
use libc::pollfd;
use libc::setsid;
use libc::sigemptyset;
use libc::siginfo_t;
use libc::signal;
use libc::sigprocmask;
use libc::syscall;
use libc::tcgetpgrp;
use libc::tcsetpgrp;
use seccompiler::BpfProgramRef;
use seccompiler::SeccompAction;
use seccompiler::apply_filter;
use vmm_sys_util::signal::register_signal_handler;

use crate::clone3::CLONE_CLEAR_SIGHAND;
use crate::clone3::clone_args;
use crate::clone3::clone3;
use crate::seccomp_filters::Thread;
use crate::seccomp_filters::get_seccomp_filter;

// The tty file descriptor is stored in a global variable so it
// can be accessed by a signal handler.
static TX: OnceLock<File> = OnceLock::new();

fn with_tx<R, F: FnOnce(&File) -> R>(f: F) -> R {
    f(TX.get().unwrap())
}

// This function has to be safe to call from a signal handler, and
// therefore must not panic.
fn notify() {
    if let Err(e) = with_tx(|mut tx| tx.write_all(b"\n")) {
        if e.kind() == ErrorKind::BrokenPipe {
            exit(0);
        }
        exit(1);
    }
}

extern "C" fn sigwinch_handler(
    _signo: c_int,
    _info: *mut siginfo_t,
    _unused: *mut c_void,
) {
    notify();
}

fn unblock_all_signals() -> io::Result<()> {
    let mut set = MaybeUninit::uninit();
    // SAFETY: set is a correct structure for sigemptyset
    if unsafe { sigemptyset(set.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: set is initialized above
    let set = unsafe { set.assume_init() };

    // SAFETY: all arguments are correct
    if unsafe { sigprocmask(SIG_SETMASK, &set, null_mut()) } == -1 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

/// # Safety
///
/// Caller is responsible for ensuring all file descriptors not listed
/// in `keep_fds` are not accessed after this point, and that no other
/// thread is opening file descriptors while this function is
/// running.
unsafe fn close_fds_fallback(keep_fds: &BTreeSet<RawFd>) {
    // We collect these instead of iterating through them, because we
    // don't want to close the descriptor for /proc/self/fd while
    // we're iterating through it.
    let open_fds: BTreeSet<RawFd> = read_dir("/proc/self/fd")
        .unwrap()
        .map(Result::unwrap)
        .filter_map(|s| s.file_name().into_string().ok()?.parse().ok())
        .collect();

    for fd in open_fds.difference(keep_fds) {
        // SAFETY: The FD is valid
        unsafe { close(*fd) };
    }
}

/// # Safety
///
/// Caller is responsible for ensuring all file descriptors not listed
/// in `keep_fds` are not accessed after this point, and that no other
/// thread is opening file descriptors while this function is
/// running.
#[expect(clippy::panic, reason = "forked child has no error path")]
unsafe fn close_unused_fds(keep_fds: &mut [RawFd]) {
    keep_fds.sort();

    // Iterate over the gaps between descriptors we want to keep.
    let firsts = keep_fds.iter().map(|fd| fd + 1);
    for (i, first) in once(0).chain(firsts).enumerate() {
        // The next fd is the one at i, because the indexes in the
        // iterator are offset by one due to the initial 0.
        let next_keep_fd = keep_fds.get(i);
        let last = next_keep_fd.map_or(RawFd::MAX, |fd| fd - 1);

        if first > last {
            continue;
        }

        // SAFETY: FDs are valid
        if unsafe { syscall(SYS_close_range, first, last, 0) } == -1 {
            // The kernel might be too old to have close_range, in
            // which case we need to fall back to an uglier method.
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ENOSYS) {
                // SAFETY: FDs are valid
                return unsafe {
                    close_fds_fallback(&keep_fds.iter().copied().collect())
                };
            }

            panic!("close_range: {e}");
        }
    }
}

fn set_foreground_process_group(tty: &File) -> io::Result<()> {
    // SAFETY: trivially safe.
    let my_pgrp = unsafe { getpgrp() };
    // SAFETY: we have borrowed tty.
    let tty_pgrp = unsafe { tcgetpgrp(tty.as_raw_fd()) };

    if tty_pgrp == -1 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ENOTTY) {
            return Err(e);
        }
    }
    if tty_pgrp == my_pgrp {
        return Ok(());
    }

    // SAFETY: trivially safe.
    let my_pgrp = unsafe { setsid() };
    if my_pgrp == -1 {
        return Err(io::Error::last_os_error());
    }

    // Set the tty to be this process's controlling terminal.
    // SAFETY: we have borrowed tty.
    if unsafe { ioctl(tty.as_raw_fd(), TIOCSCTTY, 0) } == -1 {
        return Err(io::Error::last_os_error());
    }

    // Become the foreground process group of the tty.
    // SAFETY: we have borrowed tty.
    if unsafe { tcsetpgrp(tty.as_raw_fd(), my_pgrp) } == -1 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn sigwinch_listener_main(
    seccomp_filter: BpfProgramRef,
    tx: File,
    tty: File,
) -> ! {
    // SAFETY: any references to these file descriptors are
    // unreachable, because this function never returns.
    unsafe {
        close_unused_fds(&mut [STDERR_FILENO, tx.as_raw_fd(), tty.as_raw_fd()]);
    }

    TX.set(tx).unwrap();

    unblock_all_signals().unwrap();

    if !seccomp_filter.is_empty() {
        apply_filter(seccomp_filter).unwrap();
    }

    register_signal_handler(SIGWINCH, sigwinch_handler).unwrap();

    set_foreground_process_group(&tty).unwrap();
    drop(tty);

    notify();

    // Wait for the pipe to close, indicating the parent has exited.
    with_tx(|tx| {
        let mut pollfd = pollfd {
            fd: tx.as_raw_fd(),
            events: 0,
            revents: 0,
        };

        // SAFETY: FFI call with valid arguments
        while unsafe { poll(&mut pollfd, 1, -1) } == -1 {
            let e = io::Error::last_os_error();
            assert_matches!(
                e.kind(),
                ErrorKind::Interrupted | ErrorKind::WouldBlock,
                "poll: {e}"
            );
        }

        assert_eq!(pollfd.revents, POLLERR);
    });

    exit(0);
}

/// # Safety
///
/// Same as [`fork`].
unsafe fn clone_clear_sighand() -> io::Result<u64> {
    let mut args = clone_args {
        exit_signal: SIGCHLD as u64,
        ..Default::default()
    };
    args.flags |= CLONE_CLEAR_SIGHAND;
    // SAFETY: parameters are assumed to be valid
    let r = unsafe { clone3(&mut args, size_of::<clone_args>()) };
    if r != -1 {
        return Ok(r.try_into().unwrap());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() != Some(ENOSYS) && e.raw_os_error() != Some(EINVAL) {
        return Err(e);
    }

    // If CLONE_CLEAR_SIGHAND isn't available, fall back to resetting
    // all the signal handlers one by one.
    // SAFETY: trivially safe, and we check the return value.
    let r = unsafe { fork() };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    if r == 0 {
        for signum in 1.._NSIG {
            // SAFETY: trivially safe, we unset the user-space signal handler
            let _ = unsafe { signal(signum, SIG_DFL) };
        }
    }
    Ok(r.try_into().unwrap())
}

fn start_sigwinch_listener(
    seccomp_filter: BpfProgramRef,
    tty_sub: File,
) -> io::Result<File> {
    let mut pipe = [-1; 2];
    // SAFETY: FFI call with valid arguments
    if unsafe { pipe2(pipe.as_mut_ptr(), O_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: pipe[0] is valid
    let mut rx = unsafe { File::from_raw_fd(pipe[0]) };
    // SAFETY: pipe[1] is valid
    let tx = unsafe { File::from_raw_fd(pipe[1]) };

    // SAFETY: FFI call
    if unsafe { clone_clear_sighand() }? == 0 {
        sigwinch_listener_main(seccomp_filter, tx, tty_sub);
    }

    drop(tx);

    // Wait for a notification indicating readiness.
    rx.read_exact(&mut [0])?;

    Ok(rx)
}

pub(crate) fn listen_for_sigwinch_on_tty(
    pty_sub: File,
    seccomp_action: &SeccompAction,
) -> io::Result<File> {
    let seccomp_filter =
        get_seccomp_filter(seccomp_action, Thread::PtyForeground, None)
            .unwrap();

    let console_resize_pipe =
        start_sigwinch_listener(&seccomp_filter, pty_sub)?;

    Ok(console_resize_pipe)
}
