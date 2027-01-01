// Copyright © 2026 The Cloud Hypervisor Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Reference offload daemon for Cloud Hypervisor snapshot/restore.
//!
//! It acts as the local live-migration peer of CH's existing
//! `vm.send-migration` and `vm.receive-migration` endpoints, persisting the
//! migration stream to a directory and replaying it later.
//!
//! Snapshot (daemon receives): writes each guest RAM slot to `memory-<slot>`,
//! the `VmMigrationConfig` to `migration_config.json`, and the device state to
//! `state.json`.
//!
//! Restore (daemon sends): replays those files back to CH. `--resume` resumes
//! the VM, and `--ondemand` serves pages on demand over the postcopy fault
//! connection instead of preloading them.

use std::ffi::CString;
use std::ffi::NulError;
use std::fs::File;
use std::fs::OpenOptions;
use std::fs::{self};
use std::io::Read;
use std::io::Write;
use std::io::{self};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::path::PathBuf;
use std::result;
use std::sync::Arc;
use std::thread;

use clap::Parser;
use clap::Subcommand;
use log::debug;
use log::info;
use thiserror::Error;
use vm_memory::Address;
use vm_memory::Bytes;
use vm_memory::FileOffset;
use vm_memory::GuestAddress;
use vm_memory::GuestMemoryError;
use vm_memory::GuestMemoryRegion;
use vm_memory::GuestRegionMmap;
use vm_memory::MemoryRegionAddress;
use vm_memory::mmap::MmapRegion;
use vm_memory::mmap::MmapRegionError;
use vm_migration::protocol::Command;
use vm_migration::protocol::ConnectionRole;
use vm_migration::protocol::MemoryRange;
use vm_migration::protocol::ProtocolError;
use vm_migration::protocol::Request;
use vm_migration::protocol::Response;
use vm_migration::protocol::Status;
use vmm::VmMigrationConfig;
use vmm::api::MigrationMode;
use vmm::migration::SNAPSHOT_STATE_FILE;
use vmm::sparse::copy_region;
use vmm_sys_util::errno;
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

const MIGRATION_CONFIG_FILENAME: &str = "migration_config.json";
const MAX_FAULT_CONNECTIONS: u32 = 128;

#[derive(Debug, Error)]
enum Error {
    #[error("Creating the output directory {path:?}")]
    CreateOutputDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Opening the socket lock file {path:?}")]
    OpenLockFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Socket {0:?} is already in use by another daemon")]
    SocketInUse(PathBuf),
    #[error("Locking the socket")]
    LockSocket(#[source] io::Error),
    #[error("Binding the UNIX socket {path:?}")]
    BindSocket {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Connecting to the CH socket {path:?}")]
    Connect {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Accepting CH connection")]
    Accept(#[source] io::Error),
    #[error("Migration protocol")]
    Protocol(#[source] ProtocolError),
    #[error("Receiving memory fd")]
    RecvMemoryFd(#[source] errno::Error),
    #[error("MemoryFd command carried no file descriptor")]
    MissingMemoryFd,
    #[error("Sending memory fd")]
    SendMemoryFd(#[source] errno::Error),
    #[error("Reading the snapshot artifact {path:?}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Writing the snapshot artifact {path:?}")]
    WriteFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Reading migration payload")]
    ReadPayload(#[source] io::Error),
    #[error("Sending migration payload")]
    WritePayload(#[source] io::Error),
    #[error("(De)serializing VmMigrationConfig")]
    Config(#[from] serde_json::Error),
    #[error("Unexpected command {0:?} while expecting {1}")]
    UnexpectedCommand(Command, &'static str),
    #[error("CH rejected the {0} command")]
    Rejected(&'static str),
    #[error("Completion received before {0}")]
    PrematureCompletion(&'static str),
    #[error("Creating memfd")]
    MemfdCreate(#[source] io::Error),
    #[error("Invalid memfd name")]
    MemfdName(#[source] NulError),
    #[error("Sizing memfd")]
    MemfdSetLen(#[source] io::Error),
    #[error("Copying snapshot memory")]
    CopyMemory(#[source] io::Error),
    #[error("No MemoryFd received for slot {0}")]
    MissingSlot(u32),
    #[error("Field {0:?} missing from memory_manager_data")]
    MissingField(&'static str),
    #[error("Mapping memfd for the on demand slot")]
    Mmap(#[source] MmapRegionError),
    #[error("Guest region does not match the mapped size")]
    GuestRegion,
    #[error("Cloning memfd for mmap")]
    CloneMemfd(#[source] io::Error),
    #[error("Spawning a fault serve thread")]
    SpawnServeThread(#[source] io::Error),
    #[error("A fault serve thread panicked")]
    ServeThreadPanic,
    #[error("PageFault gpa={0:#x} len={1} is not within any slot")]
    PageFaultUnmapped(u64, u64),
    #[error("Writing a faulted page into guest memory")]
    WriteGuestMemory(#[source] GuestMemoryError),
}

type Result<T> = result::Result<T, Error>;

fn memory_slot_filename(slot: u32) -> String {
    format!("memory-{slot}")
}

#[derive(Parser, Debug)]
#[command(
    version,
    about = "Offload VM snapshots between Cloud Hypervisor and a local directory",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand, Debug)]
enum Mode {
    /// Read a snapshot from disk and stream it to a listening CH instance.
    Restore {
        /// Number of connections used for pagefaults.
        #[arg(
            long,
            requires = "ondemand",
            default_value_t = NonZeroU32::MIN,
            value_parser = parse_connections
        )]
        connections: NonZeroU32,
        /// Directory to read snapshot artifacts from.
        #[arg(long)]
        input_dir: PathBuf,
        /// On demand paging.
        #[arg(long)]
        ondemand: bool,
        /// If set, the restored VM is resumed (Complete) instead of left
        /// paused (CompletePaused).
        #[arg(long)]
        resume: bool,
        /// Path of the UNIX socket that CH is listening on.
        #[arg(long)]
        socket: PathBuf,
    },
    /// Receive a snapshot from CH and persist it to disk.
    Snapshot {
        /// Directory to write snapshot artifacts into.
        #[arg(long)]
        output_dir: PathBuf,
        /// Path to a UNIX socket to bind and listen on.
        #[arg(long)]
        socket: PathBuf,
    },
}

fn parse_connections(value: &str) -> result::Result<NonZeroU32, String> {
    let connections: NonZeroU32 = value.parse().map_err(|e| format!("{e}"))?;
    if connections.get() > MAX_FAULT_CONNECTIONS {
        return Err(format!(
            "{connections} is not in 1..={MAX_FAULT_CONNECTIONS}"
        ));
    }
    Ok(connections)
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info"),
    )
    .init();

    let cli = Cli::parse();
    match cli.mode {
        Mode::Snapshot { socket, output_dir } => {
            run_snapshot(&socket, &output_dir)
        }
        Mode::Restore {
            socket,
            input_dir,
            resume,
            ondemand,
            connections,
        } => run_restore(&socket, &input_dir, resume, ondemand, connections),
    }
}

/// Take an exclusive lock on `<socket>.lock` so two daemons can't bind the same
/// socket, and so removing a stale socket file is safe.
fn acquire_socket_lock(socket_path: &Path) -> Result<File> {
    let lock_path = socket_path.with_added_extension("lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| Error::OpenLockFile {
            path: lock_path,
            source: e,
        })?;

    let flock = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 0,
        l_len: 0, // 0 means the whole file.
        l_pid: 0,
    };
    loop {
        // SAFETY: fcntl() with F_OFD_SETLK and a valid flock pointer on an
        // owned fd.
        if unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_OFD_SETLK, &flock) }
            == 0
        {
            break;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            // Interrupted by a signal before the lock was taken: retry.
            Some(libc::EINTR) => continue,
            // The lock is held by another daemon.
            Some(libc::EACCES) | Some(libc::EAGAIN) => {
                return Err(Error::SocketInUse(socket_path.to_path_buf()));
            }
            _ => return Err(Error::LockSocket(err)),
        }
    }
    Ok(lock)
}

// Snapshot mode (migration receiver).
fn run_snapshot(socket_path: &Path, output_dir: &Path) -> Result<()> {
    fs::create_dir_all(output_dir).map_err(|e| Error::CreateOutputDir {
        path: output_dir.to_path_buf(),
        source: e,
    })?;

    // Hold the lock for the daemon's lifetime. While we hold it, any socket at
    // this path is stale from a crashed run, so removing it before bind is
    // safe.
    let _lock = acquire_socket_lock(socket_path)?;
    let _ = fs::remove_file(socket_path);
    let listener =
        UnixListener::bind(socket_path).map_err(|e| Error::BindSocket {
            path: socket_path.to_path_buf(),
            source: e,
        })?;
    info!("Offload daemon listening at {socket_path:?}");

    let (mut stream, _) = listener.accept().map_err(Error::Accept)?;
    info!("CH connected; starting snapshot receive");

    expect_command(&mut stream, Command::Start, "Start")?;
    Response::ok()
        .write_to(&mut stream)
        .map_err(Error::Protocol)?;

    let mut memory_slots: Vec<(u32, File)> = Vec::new();
    let mut migration_config: Option<VmMigrationConfig> = None;
    let mut state_bytes: Option<Vec<u8>> = None;

    loop {
        let req = Request::read_from(&mut stream).map_err(Error::Protocol)?;
        debug!("snapshot: received command {:?}", req.command());
        match req.command() {
            Command::MemoryFd => {
                let (slot, file) = recv_memory_fd(&stream)?;
                debug!("snapshot: received memory fd for slot {slot}");
                memory_slots.push((slot, file));
                Response::ok()
                    .write_to(&mut stream)
                    .map_err(Error::Protocol)?;
            }
            Command::Config => {
                let mut buf = vec![0u8; req.length() as usize];
                stream.read_exact(&mut buf).map_err(Error::ReadPayload)?;
                migration_config = Some(serde_json::from_slice(&buf)?);
                let path = output_dir.join(MIGRATION_CONFIG_FILENAME);
                fs::write(&path, &buf)
                    .map_err(|e| Error::WriteFile { path, source: e })?;
                Response::ok()
                    .write_to(&mut stream)
                    .map_err(Error::Protocol)?;
            }
            Command::State => {
                let mut buf = vec![0u8; req.length() as usize];
                stream.read_exact(&mut buf).map_err(Error::ReadPayload)?;
                let path = output_dir.join(SNAPSHOT_STATE_FILE);
                fs::write(&path, &buf)
                    .map_err(|e| Error::WriteFile { path, source: e })?;
                state_bytes = Some(buf);
                Response::ok()
                    .write_to(&mut stream)
                    .map_err(Error::Protocol)?;
            }
            Command::CompletePaused | Command::Complete => {
                // Invariant: drain + fsync every memory fd BEFORE ACKing —
                // CH may exit right after and these fds are our only copy.
                let mm = migration_config
                    .as_ref()
                    .ok_or(Error::PrematureCompletion("Config"))?;
                let _ = state_bytes
                    .as_ref()
                    .ok_or(Error::PrematureCompletion("State"))?;
                dump_memory_slots(&memory_slots, mm, output_dir)?;
                Response::ok()
                    .write_to(&mut stream)
                    .map_err(Error::Protocol)?;
                info!("Snapshot persisted to {output_dir:?}");
                break;
            }
            c => return Err(Error::UnexpectedCommand(c, "a snapshot command")),
        }
    }

    Ok(())
}

fn expect_command(
    stream: &mut UnixStream,
    want: Command,
    name: &'static str,
) -> Result<Request> {
    let req = Request::read_from(stream).map_err(Error::Protocol)?;
    if req.command() != want {
        return Err(Error::UnexpectedCommand(req.command(), name));
    }
    Ok(req)
}

fn recv_memory_fd(stream: &UnixStream) -> Result<(u32, File)> {
    let mut buf = [0u8; 4];
    let (_n, file) =
        stream.recv_with_fd(&mut buf).map_err(Error::RecvMemoryFd)?;
    let file = file.ok_or(Error::MissingMemoryFd)?;
    Ok((u32::from_le_bytes(buf), file))
}

fn dump_memory_slots(
    slots: &[(u32, File)],
    config: &VmMigrationConfig,
    output_dir: &Path,
) -> Result<()> {
    let sizes = slot_sizes(config)?;
    for (expected_slot, _, _) in &sizes {
        if !slots.iter().any(|(s, _)| s == expected_slot) {
            return Err(Error::MissingSlot(*expected_slot));
        }
    }
    for (slot, file) in slots {
        let (size, file_offset) = sizes
            .iter()
            .find(|(s, _, _)| s == slot)
            .map(|(_, sz, fo)| (*sz, *fo))
            .ok_or(Error::MissingSlot(*slot))?;
        let path = output_dir.join(memory_slot_filename(*slot));
        dump_fd_to_path(file, file_offset, size, &path)?;
        debug!(
            "dumped {size} bytes from slot {slot} (fd offset {file_offset:#x}) to {path:?}"
        );
    }
    Ok(())
}

fn dump_fd_to_path(
    file: &File,
    src_offset: u64,
    size: u64,
    path: &Path,
) -> Result<()> {
    let out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|e| Error::WriteFile {
            path: path.to_path_buf(),
            source: e,
        })?;
    out.set_len(size).map_err(|e| Error::WriteFile {
        path: path.to_path_buf(),
        source: e,
    })?;
    // Keep `out` sparse: holes are left as holes (read back as zero).
    copy_region(file, src_offset, &out, 0, size).map_err(Error::CopyMemory)?;
    out.sync_all().map_err(|e| Error::WriteFile {
        path: path.to_path_buf(),
        source: e,
    })?;
    Ok(())
}

/// (slot, size, file_offset) per memory slot. `file_offset` is non-zero when a
/// zone spans multiple regions sharing one backing memfd.
fn slot_sizes(config: &VmMigrationConfig) -> Result<Vec<(u32, u64, u64)>> {
    Ok(slot_info(config)?
        .into_iter()
        .map(|(slot, _gpa, size, file_offset)| (slot, size, file_offset))
        .collect())
}

fn slot_info(config: &VmMigrationConfig) -> Result<Vec<(u32, u64, u64, u64)>> {
    parse_guest_ram_region_states(&serde_json::to_value(
        config.memory_manager_data(),
    )?)
}

/// Parse the `guest_ram_region_states` array out of the serialized
/// `MemoryManagerSnapshotData`.
fn parse_guest_ram_region_states(
    value: &serde_json::Value,
) -> Result<Vec<(u32, u64, u64, u64)>> {
    let guest_ram_region_states = value
        .get("guest_ram_region_states")
        .and_then(|v| v.as_array())
        .ok_or(Error::MissingField("guest_ram_region_states"))?;
    let mut out = Vec::new();
    for state in guest_ram_region_states {
        let slot = state
            .get("slot")
            .and_then(|v| v.as_u64())
            .ok_or(Error::MissingField("slot"))? as u32;
        let gpa = state
            .get("gpa")
            .and_then(|v| v.as_u64())
            .ok_or(Error::MissingField("gpa"))?;
        let size = state
            .get("size")
            .and_then(|v| v.as_u64())
            .ok_or(Error::MissingField("size"))?;
        let file_offset = state
            .get("file_offset")
            .and_then(|v| v.as_u64())
            .ok_or(Error::MissingField("file_offset"))?;
        // CH allocates one fresh memslot per GuestRegionMmap, so each
        // (slot, gpa, size, file_offset) appears at most once here.
        out.push((slot, gpa, size, file_offset));
    }
    Ok(out)
}

// Restore mode (migration sender).
fn run_restore(
    socket_path: &Path,
    input_dir: &Path,
    resume: bool,
    ondemand: bool,
    connections: NonZeroU32,
) -> Result<()> {
    let path = input_dir.join(MIGRATION_CONFIG_FILENAME);
    let migration_config_bytes =
        fs::read(&path).map_err(|e| Error::ReadFile { path, source: e })?;
    let mut migration_config: VmMigrationConfig =
        serde_json::from_slice(&migration_config_bytes)?;
    let path = input_dir.join(SNAPSHOT_STATE_FILE);
    let state_bytes =
        fs::read(&path).map_err(|e| Error::ReadFile { path, source: e })?;

    migration_config.set_memory_mode(if ondemand {
        MigrationMode::Postcopy
    } else {
        // Ignored
        MigrationMode::default()
    });
    if ondemand {
        migration_config.set_postcopy_connections(connections);
    }
    let migration_config_bytes = serde_json::to_vec(&migration_config)?;

    let mut stream =
        UnixStream::connect(socket_path).map_err(|e| Error::Connect {
            path: socket_path.to_path_buf(),
            source: e,
        })?;
    info!("Offload daemon connected to {socket_path:?} (ondemand={ondemand})");

    send_request_expect_ok(&mut stream, Request::start(), "Start")?;

    let mut ondemand_slots: Vec<OnDemandSlot> = Vec::new();

    for (slot, gpa, size, file_offset) in slot_info(&migration_config)? {
        let disk_path = input_dir.join(memory_slot_filename(slot));
        let memfd = if ondemand {
            let memfd = create_empty_memfd(
                file_offset + size,
                &format!("offload-slot-{slot}"),
            )?;
            ondemand_slots.push(OnDemandSlot::new(
                &memfd,
                gpa,
                size,
                file_offset,
                &disk_path,
            )?);
            memfd
        } else {
            create_memfd_with_contents(
                &disk_path,
                file_offset,
                size,
                &format!("offload-slot-{slot}"),
            )?
        };
        send_memory_fd(&mut stream, slot, &memfd)?;
        debug!(
            "restore: sent memory fd for slot {slot} ({size} bytes at fd offset \
             {file_offset:#x}, ondemand={ondemand})"
        );
    }

    send_payload_expect_ok(
        &mut stream,
        Request::config(migration_config_bytes.len() as u64),
        &migration_config_bytes,
        "Config",
    )?;

    // For on demand (postcopy) restore the fault connections must be serving
    // before CH processes State, so connect them here and serve each one on its
    // own thread.
    let serve_handles = if ondemand {
        let slots = Arc::new(ondemand_slots);
        let mut handles = Vec::new();
        for _ in 0..connections.get() {
            let mut fault_stream =
                UnixStream::connect(socket_path).map_err(|e| {
                    Error::Connect {
                        path: socket_path.to_path_buf(),
                        source: e,
                    }
                })?;
            ConnectionRole::Fault
                .write_to(&mut fault_stream)
                .map_err(Error::Protocol)?;
            let serve_slots = Arc::clone(&slots);
            let handle = thread::Builder::new()
                .name("offload-fault-serve".to_owned())
                .spawn(move || {
                    serve_page_faults(&mut fault_stream, serve_slots.as_slice())
                })
                .map_err(Error::SpawnServeThread)?;
            handles.push(handle);
        }
        info!(
            "offload daemon: connected {connections} dedicated fault connection(s), serving {} slot(s)",
            slots.len()
        );
        Some(handles)
    } else {
        None
    };

    send_payload_expect_ok(
        &mut stream,
        Request::state(state_bytes.len() as u64),
        &state_bytes,
        "State",
    )?;

    let final_req = if resume {
        Request::complete()
    } else {
        Request::complete_paused()
    };
    send_request_expect_ok(&mut stream, final_req, "Complete")?;

    if let Some(handles) = serve_handles {
        info!("Offload daemon: waiting for fault serving to finish");
        let mut result = Ok(());
        for handle in handles {
            let thread_result = match handle.join() {
                Ok(thread_result) => thread_result,
                Err(_) => Err(Error::ServeThreadPanic),
            };
            if result.is_ok() {
                result = thread_result;
            }
        }
        result?;
    }

    info!("Restore replay finished");
    Ok(())
}

/// Per-slot state for serving PageFault requests in on demand mode.
struct OnDemandSlot {
    region: GuestRegionMmap,
    disk: File,
}

impl OnDemandSlot {
    fn new(
        memfd: &File,
        gpa: u64,
        size: u64,
        file_offset: u64,
        disk_path: &Path,
    ) -> Result<Self> {
        // Map the same memfd CH maps, so our page writes are visible to it.
        let fo = FileOffset::new(
            memfd.try_clone().map_err(Error::CloneMemfd)?,
            file_offset,
        );
        let mmap = MmapRegion::build(
            Some(fo),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
        )
        .map_err(Error::Mmap)?;
        let region = GuestRegionMmap::new(mmap, GuestAddress(gpa))
            .ok_or(Error::GuestRegion)?;
        let disk = File::open(disk_path).map_err(|e| Error::ReadFile {
            path: disk_path.to_path_buf(),
            source: e,
        })?;
        Ok(Self { region, disk })
    }

    fn contains(&self, gpa: u64, len: u64) -> bool {
        let base = self.region.start_addr().raw_value();
        let end = base + self.region.len();
        gpa >= base && gpa.saturating_add(len) <= end
    }
}

fn serve_page_faults(
    stream: &mut UnixStream,
    slots: &[OnDemandSlot],
) -> Result<()> {
    let mut served: u64 = 0;
    loop {
        let req = match Request::read_from(stream) {
            Ok(r) => r,
            Err(e) => {
                info!(
                    "Serve loop: socket closed after {served} PageFault(s) ({e})"
                );
                return Ok(());
            }
        };
        match req.command() {
            Command::PageFault => {
                let range =
                    MemoryRange::read_from(stream).map_err(Error::Protocol)?;
                served += 1;
                if served <= 5 || served.is_power_of_two() {
                    info!(
                        "PageFault #{served}: gpa={:#x} len={}",
                        range.gpa, range.length
                    );
                }
                let slot = slots
                    .iter()
                    .find(|s| s.contains(range.gpa, range.length))
                    .ok_or(Error::PageFaultUnmapped(range.gpa, range.length))?;
                let offset = range.gpa - slot.region.start_addr().raw_value();
                // Reading a sparse hole returns zeros, so a single read+write
                // path covers both data and unwritten pages.
                let mut buf = vec![0u8; range.length as usize];
                slot.disk
                    .read_exact_at(&mut buf, offset)
                    .map_err(Error::CopyMemory)?;
                slot.region
                    .write_slice(&buf, MemoryRegionAddress(offset))
                    .map_err(Error::WriteGuestMemory)?;
                Response::ok().write_to(stream).map_err(Error::Protocol)?;
            }
            c => return Err(Error::UnexpectedCommand(c, "a PageFault")),
        }
    }
}

fn create_empty_memfd(size: u64, name: &str) -> Result<File> {
    let cname = CString::new(name).map_err(Error::MemfdName)?;
    // SAFETY: memfd_create has no preconditions. We check the return value.
    let raw = unsafe { libc::memfd_create(cname.as_ptr(), 0) };
    if raw < 0 {
        return Err(Error::MemfdCreate(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a fresh fd we now own.
    let memfd = unsafe { File::from_raw_fd(raw) };
    memfd.set_len(size).map_err(Error::MemfdSetLen)?;
    Ok(memfd)
}

fn send_request_expect_ok(
    stream: &mut UnixStream,
    req: Request,
    name: &'static str,
) -> Result<()> {
    req.write_to(stream).map_err(Error::Protocol)?;
    expect_ok_response(stream, name)
}

fn send_payload_expect_ok(
    stream: &mut UnixStream,
    req: Request,
    payload: &[u8],
    name: &'static str,
) -> Result<()> {
    req.write_to(stream).map_err(Error::Protocol)?;
    stream.write_all(payload).map_err(Error::WritePayload)?;
    expect_ok_response(stream, name)
}

fn expect_ok_response(
    stream: &mut UnixStream,
    name: &'static str,
) -> Result<()> {
    let resp = Response::read_from(stream).map_err(Error::Protocol)?;
    if resp.status() != Status::Ok {
        return Err(Error::Rejected(name));
    }
    Ok(())
}

fn send_memory_fd(
    stream: &mut UnixStream,
    slot: u32,
    memfd: &File,
) -> Result<()> {
    Request::memory_fd(size_of::<u32>() as u64)
        .write_to(stream)
        .map_err(Error::Protocol)?;
    stream
        .send_with_fd(&slot.to_le_bytes()[..], memfd.as_raw_fd())
        .map_err(Error::SendMemoryFd)?;
    expect_ok_response(stream, "MemoryFd")
}

fn create_memfd_with_contents(
    src_path: &Path,
    file_offset: u64,
    size: u64,
    name: &str,
) -> Result<File> {
    // Size the memfd to cover the range CH maps at `file_offset`.
    let memfd = create_empty_memfd(file_offset + size, name)?;
    let src = File::open(src_path).map_err(|e| Error::ReadFile {
        path: src_path.to_path_buf(),
        source: e,
    })?;
    // Copy sparsely so the memfd keeps the snapshot's holes.
    copy_region(&src, 0, &memfd, file_offset, size)
        .map_err(Error::CopyMemory)?;
    Ok(memfd)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use clap::CommandFactory;
    use serde_json::json;

    use super::*;

    #[test]
    fn test_cli_options_sorted() {
        let command = Cli::command();
        for subcommand in command.get_subcommands() {
            let names: Vec<_> = subcommand
                .get_arguments()
                .map(|arg| {
                    arg.get_long().expect("CLI options should have long names")
                })
                .collect();
            assert!(
                names.is_sorted(),
                "CLI options for {} are not alphabetically sorted",
                subcommand.get_name()
            );
        }
    }

    #[test]
    fn test_cli_commands_sorted() {
        let command = Cli::command();
        let names: Vec<_> = command
            .get_subcommands()
            .map(|cmd| cmd.get_name())
            .collect();
        assert!(
            names.is_sorted(),
            "CLI commands are not alphabetically sorted"
        );
    }

    #[test]
    fn clap_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn test_memory_slot_filename() {
        assert_eq!(memory_slot_filename(0), "memory-0");
        assert_eq!(memory_slot_filename(13), "memory-13");
    }

    #[test]
    fn test_parse_guest_ram_region_states() {
        let value = json!({
            "guest_ram_region_states": [
                { "slot": 0, "gpa": 0u64, "size": 4096u64, "file_offset": 0u64, "virtio_mem": true },
                { "slot": 1, "gpa": 0x4000u64, "size": 8192u64, "file_offset": 4096u64 },
            ]
        });
        assert_eq!(
            parse_guest_ram_region_states(&value).unwrap(),
            vec![(0, 0, 4096, 0), (1, 0x4000, 8192, 4096)]
        );
    }

    #[test]
    fn test_parse_guest_ram_region_states_missing_array() {
        let value = json!({});
        assert_matches!(
            parse_guest_ram_region_states(&value),
            Err(Error::MissingField("guest_ram_region_states"))
        );
    }

    #[test]
    fn test_parse_guest_ram_region_states_missing_field() {
        let value = json!({ "guest_ram_region_states": [{ "slot": 0, "gpa": 0u64, "size": 4096u64 }] });
        assert_matches!(
            parse_guest_ram_region_states(&value),
            Err(Error::MissingField("file_offset"))
        );
    }
}
