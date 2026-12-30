// Copyright © 2019 Intel Corporation
// Copyright 2024 Alyssa Ross <hi@alyssa.is>
//
// SPDX-License-Identifier: Apache-2.0
//

//! The internal VMM API for Cloud Hypervisor.
//!
//! This API is a synchronous, [mpsc](https://doc.rust-lang.org/std/sync/mpsc/)
//! based IPC for sending commands to the VMM thread, from other
//! Cloud Hypervisor threads. The IPC follows a command-response protocol, i.e.
//! each command will receive a response back.
//!
//! The main Cloud Hypervisor thread creates an API event file descriptor
//! to notify the VMM thread about pending API commands, together with an
//! API mpsc channel. The former is the IPC control plane, the latter is the
//! IPC data plane.
//! In order to use the IPC, a Cloud Hypervisor thread needs to have a clone
//! of both the API event file descriptor and the channel Sender. Then it must
//! go through the following steps:
//!
//! 1. The thread creates an mpsc channel for receiving the command response.
//! 2. The thread sends an ApiRequest to the Sender endpoint. The ApiRequest
//!    encapsulates the response channel Sender, for the VMM API server to be
//!    able to send the response back.
//! 3. The thread writes to the API event file descriptor to notify the VMM API
//!    server about a pending command.
//! 4. The thread reads the response back from the VMM API server, from the
//!    response channel Receiver.
//! 5. The thread handles the response and forwards potential errors.

#[cfg(feature = "dbus_api")]
pub mod dbus;
pub mod http;

use std::io;
use std::num::NonZeroU32;
use std::num::NonZeroU64;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::mpsc::RecvError;
use std::sync::mpsc::SendError;
use std::sync::mpsc::Sender;
use std::sync::mpsc::channel;
use std::time::Duration;

use log::debug;
use log::error;
use log::info;
use log::warn;
use micro_http::Body;
use option_parser::OptionParser;
use option_parser::OptionParserError;
use option_parser::Toggle;
use option_parser::Tuple;
use option_parser::TupleList;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use util::flatten_error_chain_to_string;
use vm_migration::tls::TlsConfigError;
use vm_migration::tls::TlsEndpoint;
use vm_migration::tls::validate_tls_dir;
use vmm_sys_util::eventfd::EventFd;

#[cfg(feature = "dbus_api")]
pub use self::dbus::start_dbus_thread;
pub use self::http::start_http_fd_thread;
pub use self::http::start_http_path_thread;
use crate::Error as VmmError;
use crate::config::Error as ConfigError;
use crate::config::RestoreConfig;
use crate::config::RestoredVfioConfig;
use crate::config::Result as ConfigResult;
use crate::config::ValidationError;
use crate::config::VmMemoryZoneUpdateData;
use crate::config::VmSnapshotConfig;
use crate::config::take_inherited_fd;
use crate::config::validate_inherited_fds;
use crate::config::validate_zone_updates;
use crate::device_tree::DeviceTree;
use crate::external_fds::ExternalFds;
use crate::external_fds::Target;
use crate::migration::MigrationError;
use crate::migration::transport::MAX_MIGRATION_CONNECTIONS;
use crate::migration::transport::TcpAddressParseError;
use crate::migration::transport::tcp_address_to_server_name;
use crate::vm::Error as VmError;
use crate::vm::VmState;
use crate::vm_config::ConsoleOutput;
use crate::vm_config::DeviceConfig;
use crate::vm_config::DiskConfig;
use crate::vm_config::ExternalFd;
use crate::vm_config::FsConfig;
use crate::vm_config::GenericVhostUserConfig;
use crate::vm_config::NetConfig;
use crate::vm_config::PmemConfig;
use crate::vm_config::UserDeviceConfig;
use crate::vm_config::VdpaConfig;
use crate::vm_config::VmConfig;
use crate::vm_config::VsockConfig;

/// API errors are sent back from the VMM API server through the ApiResponse.
#[derive(Error, Debug)]
pub enum ApiError {
    /// Cannot write to EventFd.
    #[error("Cannot write to EventFd")]
    EventFdWrite(#[source] io::Error),

    /// API request send error
    #[error("API request send error")]
    RequestSend(#[source] SendError<ApiRequest>),

    /// Wrong response payload type
    #[error("Wrong response payload type")]
    ResponsePayloadType,

    /// API response receive error
    #[error("API response receive error")]
    ResponseRecv(#[source] RecvError),

    /// The VM could not boot.
    #[error("The VM could not boot")]
    VmBoot(#[source] VmError),

    /// The VM could not be created.
    #[error("The VM could not be created")]
    VmCreate(#[source] VmError),

    /// The VM could not be deleted.
    #[error("The VM could not be deleted")]
    VmDelete(#[source] VmError),

    /// The VM info is not available.
    #[error("The VM info is not available")]
    VmInfo(#[source] VmError),

    /// The virtio-balloon statistics are not available.
    #[error("The virtio-balloon statistics are not available")]
    VmBalloonStats(#[source] VmError),

    /// The VM could not be paused.
    #[error("The VM could not be paused")]
    VmPause(#[source] VmError),

    /// The VM could not resume.
    #[error("The VM could not resume")]
    VmResume(#[source] VmError),

    /// The VM could not shutdown.
    #[error("The VM could not shutdown")]
    VmShutdown(#[source] VmError),

    /// The VM could not reboot.
    #[error("The VM could not reboot")]
    VmReboot(#[source] VmError),

    /// The VM could not be snapshotted.
    #[error("The VM could not be snapshotted")]
    VmSnapshot(#[source] VmError),

    /// The VM could not be restored.
    #[error("The VM could not be restored")]
    VmRestore(#[source] VmError),

    /// The VM could not be coredumped.
    #[error("The VM could not be coredumped")]
    VmCoredump(#[source] VmError),

    /// The VMM could not shutdown.
    #[error("The VMM could not shutdown")]
    VmmShutdown(#[source] VmError),

    /// The VM could not be resized
    #[error("The VM could not be resized")]
    VmResize(#[source] VmError),

    /// The disk could not be resized.
    #[error("The disk could not be resized")]
    VmResizeDisk(#[source] VmError),

    /// The memory zone could not be resized.
    #[error("The memory zone could not be resized")]
    VmResizeZone(#[source] VmError),

    /// The device could not be added to the VM.
    #[error("The device could not be added to the VM")]
    VmAddDevice(#[source] VmError),

    /// The user device could not be added to the VM.
    #[error("The user device could not be added to the VM")]
    VmAddUserDevice(#[source] VmError),

    /// The device could not be removed from the VM.
    #[error("The device could not be removed from the VM")]
    VmRemoveDevice(#[source] VmError),

    /// The disk could not be added to the VM.
    #[error("The disk could not be added to the VM")]
    VmAddDisk(#[source] VmError),

    /// The fs could not be added to the VM.
    #[error("The fs could not be added to the VM")]
    VmAddFs(#[source] VmError),

    /// The generic vhost-user device could not be added to the VM.
    #[error("The generic vhost-user device could not be added to the VM")]
    VmAddGenericVhostUser(#[source] VmError),

    /// The pmem device could not be added to the VM.
    #[error("The pmem device could not be added to the VM")]
    VmAddPmem(#[source] VmError),

    /// The network device could not be added to the VM.
    #[error("The network device could not be added to the VM")]
    VmAddNet(#[source] VmError),

    /// The vDPA device could not be added to the VM.
    #[error("The vDPA device could not be added to the VM")]
    VmAddVdpa(#[source] VmError),

    /// The vsock device could not be added to the VM.
    #[error("The vsock device could not be added to the VM")]
    VmAddVsock(#[source] VmError),

    /// Error while receiving a migration, either because the receiver could not
    /// be started or because the migration failed mid-operation.
    #[error("Error receiving migration")]
    VmReceiveMigration(#[source] Box<MigrationError>),

    /// Error while dispatching the migration worker (thread).
    #[error("Error dispatching the migration worker")]
    VmSendMigration(#[source] Box<MigrationError>),

    /// Error cancelling migration
    #[error("Error cancelling migration")]
    VmCancelMigration(#[source] Box<MigrationError>),

    /// Error triggering power button
    #[error("Error triggering power button")]
    VmPowerButton(#[source] VmError),

    /// Error triggering NMI
    #[error("Error triggering NMI")]
    VmNmi(#[source] VmError),
}
pub type ApiResult<T> = Result<T, ApiError>;

#[serde_with::skip_serializing_none]
#[derive(Clone, Deserialize, Serialize)]
pub struct VmInfoResponse {
    pub config: Box<VmConfig>,
    pub state: VmState,
    pub memory_actual_size: u64,
    pub device_tree: Option<DeviceTree>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct BalloonStatsResponse {
    pub balloon_actual: u64,
    pub last_update: u64,
    pub stats: virtio_devices::BalloonStats,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct VmmPingResponse {
    pub build_version: String,
    pub version: String,
    pub pid: i64,
    pub features: Box<[String]>,
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmResizeData {
    #[serde(default)]
    pub desired_vcpus: Option<u32>,
    #[serde(default)]
    pub desired_ram: Option<u64>,
    #[serde(default)]
    pub desired_balloon: Option<u64>,
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmResizeDiskData {
    pub id: String,
    pub desired_size: u64,
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmResizeZoneData {
    pub id: String,
    pub desired_ram: u64,
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmRemoveDeviceData {
    pub id: String,
}

#[derive(Clone, Deserialize, Serialize, Default, Debug)]
pub struct VmCoredumpData {
    /// The coredump destination file
    pub destination_url: String,
}

/// Memory transfer mode for a migration.
#[derive(
    Copy, Clone, Default, Deserialize, Serialize, Debug, PartialEq, Eq,
)]
pub enum MigrationMode {
    /// Transfer memory as memory FDs.
    ///
    /// Only works via a UNIX domain socket. All guest memory must be shared
    /// memory or use hugepage backing.
    MemFDs,
    /// Transfer all guest memory before the destination resumes.
    #[default]
    Precopy,
    /// Resume the destination first and fault guest pages in on demand.
    /// This is an experimental mode. Pages are served on demand, but a
    /// background faulting mechanism also pulls in the remaining pages to
    /// speed up completion.
    Postcopy,
}

impl FromStr for MigrationMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "memfds" => Ok(MigrationMode::MemFDs),
            "precopy" => Ok(MigrationMode::Precopy),
            "postcopy" => Ok(MigrationMode::Postcopy),
            _ => Err(format!("Invalid migration mode: {s}")),
        }
    }
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Deserialize, Serialize, Default, Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub struct VmReceiveMigrationData {
    /// URL for the reception of migration state
    pub receiver_url: String,
    #[serde(default)]
    pub clock_restore_mode: hypervisor::SnapshotClockMode,
    /// Directory containing the TLS server certificate (`server-cert.pem`),
    /// the TLS server key (`server-key.pem`), and the server's TLS root CA
    /// certificate (`ca-cert.pem`).
    ///
    /// If this is `Some`, the migration is instructed to use mTLS.
    #[serde(default)]
    pub tls_dir: Option<PathBuf>,
    /// Optional VFIO device id to cdev FD pairs, used to substitute each
    /// device's saved path or stale FD in the received VmConfig.
    /// Deprecated: use `external_fds` with VFIO targets instead.
    // Optional on purpose: unlike a missing list, an empty one reserves the
    // iommufd slot.
    #[serde(default)]
    pub vfio_fds: Option<Box<[RestoredVfioConfig]>>,
    /// Deprecated: use `external_fds` with an IOMMU target instead.
    // Deserialized FDs are discarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iommufd_fd: ExternalFd,
    /// Optional memory zone update data
    #[serde(default)]
    pub zone_updates: Box<[VmMemoryZoneUpdateData]>,
    /// Enable the background thread for faulting all remaining pages.
    #[serde(default = "default_receive_migration_background_fetch_pages")]
    pub background_fetch_pages: bool,
    /// New output of the serial console, in the mode of the source VM.
    #[serde(default)]
    pub serial: Option<ConsoleOutput>,
    /// New output of the virtio console, in the mode of the source VM.
    #[serde(default)]
    pub console: Option<ConsoleOutput>,
    #[serde(default, flatten)]
    pub(crate) external_fds: ExternalFds,
}

fn default_receive_migration_background_fetch_pages() -> bool {
    true
}

#[derive(Debug, Error)]
pub enum VmReceiveMigrationConfigError {
    // TODO(fd): Remove after the deprecation period for the legacy FD fields.
    #[error("Cannot combine external_fds with legacy FD fields")]
    MixedFdFormats,
    #[error("Invalid inherited file descriptor")]
    InheritedFd(#[from] ConfigError),
    /// Parsing of `VmReceiveMigrationData` failed
    #[error("Error parsing receive migration parameters")]
    ParseError(#[source] OptionParserError),
    /// Variant returned of validation of `receiver_url` failed.
    #[error(
        "Expected receiver_url in the form of either `tcp:<host>:<port>` or `unix:<path>`"
    )]
    MalformedReceiverUrl(#[source] TcpAddressParseError),
    /// TLS encryption cannot be used for UNIX sockets. It is therefore
    /// forbidden to use TLS encryption with UNIX sockets.
    #[error("UNIX sockets and TLS encryption cannot be used at the same time")]
    TlsEncryptionUsedForUnixSocket,
    /// The `receiver_url` does not contain one of the supported
    /// prefixes. Supported prefixes are "tcp" and "unix".
    #[error(
        "Invalid receiver_url {0:?}, expected `tcp:<host>:<port>` or `unix:<path>`"
    )]
    InvalidSocketPrefix(String),
    /// The TLS configuration is invalid.
    #[error("Invalid TLS configuration for receive-migration")]
    InvalidTlsConfiguration(#[source] TlsConfigError),
    /// The memory zone updates are invalid.
    #[error("Invalid memory zone updates for receive-migration")]
    InvalidZoneUpdates(#[source] ValidationError),
    /// A new console output is invalid.
    #[error("Invalid console output for receive-migration")]
    InvalidConsoleOutput(#[source] ConfigError),
}

impl VmReceiveMigrationData {
    pub const SYNTAX: &'static str = "VM receive migration parameters \
        \"<receiver_url>\" or \"receiver_url=<url>[,tls_dir=<path>]\
        [,external_fds=[net(<id>)@[<fd>,...],vfio(<id>)@[<fd>],iommu@[<fd>]]]\
        [,zone_updates=[<id@host_numa_node>]][,background_fetch_pages=on|off]\
        [,clock_restore_mode=advance|preserve]\
        [,serial_file=<path>|serial_socket=<path>|serial_tcp=<ip>:<port>|serial_tee=[<output>,file=<path>]]\
        [,console_file=<path>|console_socket=<path>|console_tcp=<ip>:<port>|console_tee=[<output>,file=<path>]]\"\
        \n`vfio_fds=<list_of_vfio_ids_with_their_associated_fd>` and \
        `iommufd_fd=<fd>` are deprecated; use `external_fds` instead. \
        Do not combine the two formats.";

    /// # Safety
    /// Live FDs named in the input must be exclusively owned by the caller.
    /// Referenced descriptors may be consumed even if parsing fails.
    pub unsafe fn parse(
        migration: &str,
    ) -> Result<Self, VmReceiveMigrationConfigError> {
        validate_inherited_fds([migration])?;
        let mut parser = OptionParser::new();
        parser
            .add("background_fetch_pages")
            .add("clock_restore_mode")
            .add("external_fds")
            .add("iommufd_fd")
            .add("receiver_url")
            .add("tls_dir")
            .add("vfio_fds")
            .add("zone_updates")
            .add_all(ConsoleOutput::UPDATE_OPTIONS);
        parser
            .parse(migration)
            .map_err(VmReceiveMigrationConfigError::ParseError)?;

        for field in ["vfio_fds", "iommufd_fd"] {
            if parser.get(field).is_some() {
                warn!(
                    "The '{field}' option is deprecated; use 'external_fds' instead"
                );
            }
        }

        let receiver_url = parser.get("receiver_url").ok_or_else(|| {
            VmReceiveMigrationConfigError::ParseError(
                OptionParserError::InvalidSyntax(
                    "receiver_url is required".to_string(),
                ),
            )
        })?;
        let tls_dir = parser
            .convert::<String>("tls_dir")
            .map_err(VmReceiveMigrationConfigError::ParseError)?
            .map(|path| PathBuf::from(&path));
        let mut vfio_fds = parser
            .convert::<TupleList<String, u64>>("vfio_fds")
            .map_err(VmReceiveMigrationConfigError::ParseError)?
            .map(|v| {
                v.0.into_iter()
                    .map(|Tuple(id, fd)| {
                        Ok(RestoredVfioConfig {
                            id,
                            // SAFETY: The caller transfers the inherited
                            // descriptor.
                            fd: unsafe { take_inherited_fd(fd) }?,
                        })
                    })
                    .collect::<ConfigResult<Box<[_]>>>()
            })
            .transpose()?;
        let mut iommufd_fd = parser
            .convert::<RawFd>("iommufd_fd")
            .map_err(VmReceiveMigrationConfigError::ParseError)?
            // SAFETY: The caller transfers ownership of the inherited CLI
            // descriptors.
            .map(|fd| unsafe { take_inherited_fd(fd) })
            .transpose()?
            .unwrap_or_default();

        let zone_updates: Box<[VmMemoryZoneUpdateData]> = parser
            .convert::<TupleList<String, u32>>("zone_updates")
            .map_err(VmReceiveMigrationConfigError::ParseError)?
            .map_or(Box::default(), |v| {
                v.0.into_iter()
                    .map(|Tuple(id, host_numa_node)| VmMemoryZoneUpdateData {
                        id,
                        host_numa_node,
                    })
                    .collect()
            });
        let mut external_fds: ExternalFds = parser
            .convert::<TupleList<Target, Box<[u64]>>>("external_fds")
            .map_err(VmReceiveMigrationConfigError::ParseError)?
            .map(|v| {
                // SAFETY: The caller transfers ownership of the inherited CLI
                // descriptors.
                unsafe { ExternalFds::from_cli(v) }
            })
            .transpose()?
            .unwrap_or_default();
        // TODO(fd): Remove after `vfio_fds` and `iommufd_fd` are deprecated and
        // removed.
        if !external_fds.is_empty()
            && (vfio_fds.is_some() || iommufd_fd.is_some())
        {
            return Err(VmReceiveMigrationConfigError::MixedFdFormats);
        }
        external_fds.import_restored_iommufd_fd(&mut iommufd_fd, false);
        external_fds.import_restored_vfio_configs(&mut vfio_fds);

        let background_fetch_pages = parser
            .convert::<Toggle>("background_fetch_pages")
            .map_err(VmReceiveMigrationConfigError::ParseError)?
            .unwrap_or(Toggle(true))
            .0;
        let serial = ConsoleOutput::parse_update(&parser, "serial")
            .map_err(VmReceiveMigrationConfigError::InvalidConsoleOutput)?;
        let console = ConsoleOutput::parse_update(&parser, "console")
            .map_err(VmReceiveMigrationConfigError::InvalidConsoleOutput)?;

        let data = Self {
            receiver_url,
            clock_restore_mode: parser
                .convert("clock_restore_mode")
                .map_err(VmReceiveMigrationConfigError::ParseError)?
                .unwrap_or_default(),
            tls_dir,
            vfio_fds,
            iommufd_fd,
            zone_updates,
            background_fetch_pages,
            serial,
            console,
            external_fds,
        };

        data.validate()?;

        Ok(data)
    }

    pub fn validate(&self) -> Result<(), VmReceiveMigrationConfigError> {
        if let Some(addr) = self.receiver_url.strip_prefix("tcp:") {
            tcp_address_to_server_name(addr)
                .map_err(VmReceiveMigrationConfigError::MalformedReceiverUrl)?;
        } else if self
            .receiver_url
            .strip_prefix("unix:")
            .is_some_and(|path| !path.is_empty())
        {
            if self.tls_dir.is_some() {
                return Err(VmReceiveMigrationConfigError::TlsEncryptionUsedForUnixSocket);
            }
        } else {
            return Err(VmReceiveMigrationConfigError::InvalidSocketPrefix(
                self.receiver_url.clone(),
            ));
        }

        if let Some(tls_dir) = &self.tls_dir {
            validate_tls_dir(tls_dir, TlsEndpoint::Server).map_err(
                VmReceiveMigrationConfigError::InvalidTlsConfiguration,
            )?;
        }

        validate_zone_updates(&self.zone_updates)
            .map_err(VmReceiveMigrationConfigError::InvalidZoneUpdates)
    }
}

#[derive(
    Copy, Clone, Default, Deserialize, Serialize, Debug, PartialEq, Eq,
)]
/// The migration timeout strategy.
///
/// This strategy describes the behavior of the migration when the target
/// downtime can't be reached in the given timeout.
pub enum TimeoutStrategy {
    #[default]
    /// Cancel the migration and keep the VM running on the source.
    Cancel,
    /// Ignore the timeout and migrate anyway.
    Ignore,
}

impl FromStr for TimeoutStrategy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "cancel" => Ok(TimeoutStrategy::Cancel),
            "ignore" => Ok(TimeoutStrategy::Ignore),
            _ => Err(format!("Invalid timeout strategy: {s}")),
        }
    }
}

#[derive(Debug, Error)]
pub enum VmSendMigrationConfigError {
    #[error("Error parsing send migration parameters")]
    ParseError(#[source] OptionParserError),

    #[error(
        "Error validating send migration parameters: destination_url must use tcp:<host>:<port> or unix:<path>."
    )]
    InvalidDestinationUrl(#[source] TcpAddressParseError),

    #[error("Invalid TLS configuration for send-migration")]
    InvalidTlsConfiguration(#[source] TlsConfigError),

    #[error("Error validating send migration parameters: {0}")]
    ValidationError(String),
}

/// Configuration for an outgoing migration.
#[serde_with::skip_serializing_none]
#[derive(Clone, Deserialize, Serialize, Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub struct VmSendMigrationData {
    /// Migration destination, e.g. `tcp:<host>:<port>` or
    /// `unix:/path/to/socket`.
    pub destination_url: String,
    /// Send memory as memory FDs across socket without copying.
    #[deprecated(
        note = "set `memory_mode` to `MigrationMode::MemFDs` instead"
    )]
    #[serde(default)]
    pub local: bool,
    /// Keep the source VM alive in a paused state once the migration is
    /// complete. Only valid when [`Self::effective_memory_mode`] is
    /// [`MigrationMode::MemFDs`].
    #[serde(default)]
    pub preserve_source: bool,
    /// The maximum downtime the migration aims for.
    ///
    /// Usually, on the order of a few hundred milliseconds.
    #[serde(default = "VmSendMigrationData::default_downtime_ms")]
    downtime_ms: NonZeroU64,
    /// The timeout for the migration, i.e., the maximum duration.
    #[serde(default = "VmSendMigrationData::default_timeout_s")]
    timeout_s: NonZeroU64,
    /// The timeout strategy for the migration.
    #[serde(default)]
    pub timeout_strategy: TimeoutStrategy,

    /// The number of parallel TCP connections for migration.
    ///
    /// Must be between 1 and `MAX_MIGRATION_CONNECTIONS` inclusive.
    #[serde(default = "VmSendMigrationData::default_connections")]
    pub connections: NonZeroU32,
    /// Directory containing the TLS client certificate (`client-cert.pem`),
    /// the TLS client key (`client-key.pem`), and the client's TLS root CA
    /// certificate (`ca-cert.pem`).
    ///
    /// If this is `Some`, the migration is instructed to use mTLS.
    #[serde(default)]
    pub tls_dir: Option<PathBuf>,
    /// Requested memory transfer mode.
    #[serde(default)]
    pub memory_mode: MigrationMode,
}

impl VmSendMigrationData {
    pub const SYNTAX: &'static str = "VM send migration parameters \
        \"destination_url=<url>[,preserve_source=on|off,\
        downtime_ms=<milliseconds>,timeout_s=<seconds>,\
        timeout_strategy=cancel|ignore,connections=<amount>,\
        tls_dir=<path>,memory_mode=memfds|precopy|postcopy,\
        local=on|off (deprecated: use memory_mode=memfds)]\"";

    // Same as QEMU.
    pub const DEFAULT_DOWNTIME: Duration = Duration::from_millis(300);
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_hours(1);

    fn default_downtime_ms() -> NonZeroU64 {
        let ms_u64 = u64::try_from(Self::DEFAULT_DOWNTIME.as_millis()).unwrap();
        NonZeroU64::new(ms_u64).unwrap()
    }

    fn default_timeout_s() -> NonZeroU64 {
        NonZeroU64::new(Self::DEFAULT_TIMEOUT.as_secs()).unwrap()
    }

    // Use a single connection as default for backward compatibility.
    fn default_connections() -> NonZeroU32 {
        NonZeroU32::new(1).unwrap()
    }

    pub fn parse(migration: &str) -> Result<Self, VmSendMigrationConfigError> {
        let mut parser = OptionParser::new();
        parser
            .add("destination_url")
            .add("local")
            .add("preserve_source")
            .add("downtime_ms")
            .add("timeout_s")
            .add("timeout_strategy")
            .add("connections")
            .add("tls_dir")
            .add("memory_mode");
        parser
            .parse(migration)
            .map_err(VmSendMigrationConfigError::ParseError)?;

        let destination_url =
            parser.get("destination_url").ok_or_else(|| {
                VmSendMigrationConfigError::ParseError(
                    OptionParserError::InvalidSyntax(
                        "destination_url is required".to_string(),
                    ),
                )
            })?;
        let local = parser
            .convert::<Toggle>("local")
            .map_err(VmSendMigrationConfigError::ParseError)?
            .is_some_and(|Toggle(v)| {
                warn!(
                    "'local' is deprecated: use 'memory_mode=memfds' instead"
                );
                v
            });
        let preserve_source = parser
            .convert::<Toggle>("preserve_source")
            .map_err(VmSendMigrationConfigError::ParseError)?
            .unwrap_or(Toggle(false))
            .0;
        let downtime_ms = match parser
            .convert::<u64>("downtime_ms")
            .map_err(VmSendMigrationConfigError::ParseError)?
        {
            Some(v) => NonZeroU64::new(v).ok_or_else(|| {
                VmSendMigrationConfigError::ParseError(
                    OptionParserError::InvalidValue(
                        "downtime_ms must be non-zero".to_string(),
                    ),
                )
            })?,
            None => Self::default_downtime_ms(),
        };
        let timeout_s = match parser
            .convert::<u64>("timeout_s")
            .map_err(VmSendMigrationConfigError::ParseError)?
        {
            Some(v) => NonZeroU64::new(v).ok_or_else(|| {
                VmSendMigrationConfigError::ParseError(
                    OptionParserError::InvalidValue(
                        "timeout_s must be non-zero".to_string(),
                    ),
                )
            })?,
            None => Self::default_timeout_s(),
        };
        let timeout_strategy = parser
            .convert("timeout_strategy")
            .map_err(VmSendMigrationConfigError::ParseError)?
            .unwrap_or_default();
        let connections = match parser
            .convert::<u32>("connections")
            .map_err(VmSendMigrationConfigError::ParseError)?
        {
            Some(v) => NonZeroU32::new(v).ok_or_else(|| {
                VmSendMigrationConfigError::ParseError(
                    OptionParserError::InvalidValue(
                        "connections must be non-zero".to_string(),
                    ),
                )
            })?,
            None => Self::default_connections(),
        };
        let tls_dir = parser
            .convert::<String>("tls_dir")
            .map_err(VmSendMigrationConfigError::ParseError)?
            .map(|path| PathBuf::from(&path));
        let memory_mode = parser
            .convert::<MigrationMode>("memory_mode")
            .map_err(VmSendMigrationConfigError::ParseError)?
            .unwrap_or_default();

        #[expect(deprecated)]
        let data = Self {
            destination_url,
            local,
            preserve_source,
            downtime_ms,
            timeout_s,
            timeout_strategy,
            connections,
            tls_dir,
            memory_mode,
        };

        data.validate()?;

        Ok(data)
    }

    /// The memory transfer mode with the deprecated `local` flag folded in.
    pub fn effective_memory_mode(&self) -> MigrationMode {
        #[expect(deprecated)]
        if self.local {
            MigrationMode::MemFDs
        } else {
            self.memory_mode
        }
    }

    pub fn downtime(&self) -> Duration {
        Duration::from_millis(self.downtime_ms.get())
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_s.get())
    }

    pub fn validate(&self) -> Result<(), VmSendMigrationConfigError> {
        if let Some(addr) = self.destination_url.strip_prefix("tcp:") {
            tcp_address_to_server_name(addr)
                .map_err(VmSendMigrationConfigError::InvalidDestinationUrl)?;
        } else if self
            .destination_url
            .strip_prefix("unix:")
            .is_some_and(|path| !path.is_empty())
        {
            if self.connections.get() > 1 {
                return Err(VmSendMigrationConfigError::ValidationError(
                    "UNIX sockets and connections option cannot be used at the same time."
                        .to_string(),
                ));
            }
            if self.tls_dir.is_some() {
                return Err(VmSendMigrationConfigError::ValidationError(
                    "UNIX sockets and TLS encryption cannot be used at the same time.".to_string(),
                ));
            }
        } else {
            return Err(VmSendMigrationConfigError::ValidationError(
                "destination_url must use tcp:<host>:<port> or unix:<path>."
                    .to_string(),
            ));
        }

        if self.connections.get() > MAX_MIGRATION_CONNECTIONS {
            return Err(VmSendMigrationConfigError::ValidationError(format!(
                "connections must not exceed {MAX_MIGRATION_CONNECTIONS}."
            )));
        }

        if self.effective_memory_mode() == MigrationMode::MemFDs {
            if !self.destination_url.starts_with("unix:") {
                return Err(VmSendMigrationConfigError::ValidationError(
                    "Memory FD migration is only supported with UNIX sockets."
                        .to_string(),
                ));
            }

            if self.connections.get() > 1 {
                return Err(VmSendMigrationConfigError::ValidationError(
                    "Memory FD migration and connections option cannot be used at the same time."
                        .to_string(),
                ));
            }
        }

        if self.preserve_source
            && self.effective_memory_mode() != MigrationMode::MemFDs
        {
            return Err(VmSendMigrationConfigError::ValidationError(
                "preserve_source option is only supported with memory_mode=memfds.".to_string(),
            ));
        }

        if let Some(tls_dir) = &self.tls_dir {
            validate_tls_dir(tls_dir, TlsEndpoint::Client)
                .map_err(VmSendMigrationConfigError::InvalidTlsConfiguration)?;
        }

        #[expect(deprecated)]
        if self.local && matches!(self.memory_mode, MigrationMode::Postcopy) {
            return Err(VmSendMigrationConfigError::ValidationError(
                "memory_mode=postcopy and the deprecated local option are mutually exclusive."
                    .to_string(),
            ));
        }

        Ok(())
    }
}

pub enum ApiResponsePayload {
    /// No data is sent on the channel.
    Empty,

    /// Virtual machine information
    VmInfo(VmInfoResponse),

    /// Virtio-balloon statistics
    VmBalloonStats(Box<BalloonStatsResponse>),

    /// Vmm ping response
    VmmPing(VmmPingResponse),

    /// Vm action response
    VmAction(Option<Vec<u8>>),
}

/// This is the response sent by the VMM API server through the mpsc channel.
pub type ApiResponse = Result<ApiResponsePayload, ApiError>;

pub trait RequestHandler {
    fn vm_create(&mut self, config: Box<VmConfig>) -> Result<(), VmError>;

    fn vm_boot(&mut self) -> Result<(), VmError>;

    fn vm_pause(&mut self) -> Result<(), VmError>;

    fn vm_resume(&mut self) -> Result<(), VmError>;

    fn vm_snapshot(&mut self, config: &VmSnapshotConfig)
    -> Result<(), VmError>;

    fn vm_restore(&mut self, restore_cfg: RestoreConfig)
    -> Result<(), VmError>;

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    fn vm_coredump(&mut self, destination_url: &str) -> Result<(), VmError>;

    fn vm_shutdown(&mut self) -> Result<(), VmError>;

    fn vm_reboot(&mut self) -> Result<(), VmError>;

    fn vm_info(&self) -> Result<VmInfoResponse, VmError>;

    fn vm_balloon_stats(&self) -> Result<BalloonStatsResponse, VmError>;

    fn vmm_ping(&self) -> VmmPingResponse;

    fn vm_delete(&mut self) -> Result<(), VmError>;

    fn vmm_shutdown(&mut self) -> Result<(), VmError>;

    fn vm_resize(
        &mut self,
        desired_vcpus: Option<u32>,
        desired_ram: Option<u64>,
        desired_balloon: Option<u64>,
    ) -> Result<(), VmError>;

    fn vm_resize_zone(
        &mut self,
        id: String,
        desired_ram: u64,
    ) -> Result<(), VmError>;

    fn vm_resize_disk(
        &mut self,
        id: String,
        desired_size: u64,
    ) -> Result<(), VmError>;

    fn vm_add_device(
        &mut self,
        device_cfg: DeviceConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_add_user_device(
        &mut self,
        device_cfg: UserDeviceConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_remove_device(&mut self, id: String) -> Result<(), VmError>;

    fn vm_add_disk(
        &mut self,
        disk_cfg: DiskConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_add_fs(
        &mut self,
        fs_cfg: FsConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_add_generic_vhost_user(
        &mut self,
        generic_vhost_user_cfg: GenericVhostUserConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_add_pmem(
        &mut self,
        pmem_cfg: PmemConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_add_net(
        &mut self,
        net_cfg: NetConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_add_vdpa(
        &mut self,
        vdpa_cfg: VdpaConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_add_vsock(
        &mut self,
        vsock_cfg: VsockConfig,
    ) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_counters(&mut self) -> Result<Option<Vec<u8>>, VmError>;

    fn vm_power_button(&mut self) -> Result<(), VmError>;

    fn vm_receive_migration(
        &mut self,
        receive_data_migration: VmReceiveMigrationData,
    ) -> Result<(), MigrationError>;

    fn vm_send_migration(
        &mut self,
        send_data_migration: VmSendMigrationData,
    ) -> Result<(), MigrationError>;

    fn vm_cancel_migration(&mut self) -> Result<(), MigrationError>;

    fn vm_nmi(&mut self) -> Result<(), VmError>;
}

/// It would be nice if we could pass around an object like this:
///
/// ```
/// # use vmm::api::ApiAction;
/// struct ApiRequest<Action: ApiAction + 'static> {
///     action: &'static Action,
///     body: Action::RequestBody,
/// }
/// ```
///
/// Unfortunately, it's not possible to use such a type in a trait object,
/// so as a workaround, we instead encapsulate that data in a closure, and have
/// the event loop call that closure to process a request.
pub type ApiRequest = Box<
    dyn FnOnce(&mut dyn RequestHandler) -> Result<bool, VmmError>
        + Send
        + 'static,
>;

#[expect(clippy::needless_pass_by_value)]
fn get_response<Action: ApiAction>(
    action: &Action,
    api_evt: EventFd,
    api_sender: Sender<ApiRequest>,
    data: Action::RequestBody,
) -> ApiResult<ApiResponsePayload> {
    let (response_sender, response_receiver) = channel();

    let request = action.request(data, response_sender);

    // Send the VM request.
    api_sender.send(request).map_err(ApiError::RequestSend)?;
    api_evt.write(1).map_err(ApiError::EventFdWrite)?;

    response_receiver
        .recv()
        .map_err(ApiError::ResponseRecv)?
        .inspect_err(|e| {
            error!("API request failed: {}", flatten_error_chain_to_string(e))
        })
}

fn get_response_body<Action: ApiAction<ResponseBody = Option<Body>>>(
    action: &Action,
    api_evt: EventFd,
    api_sender: Sender<ApiRequest>,
    data: Action::RequestBody,
) -> ApiResult<Option<Body>> {
    let body = match get_response(action, api_evt, api_sender, data)? {
        ApiResponsePayload::VmAction(response) => response.map(Body::new),
        ApiResponsePayload::Empty => None,
        _ => return Err(ApiError::ResponsePayloadType),
    };

    Ok(body)
}

pub trait ApiAction: Send + Sync {
    type RequestBody: Send + Sync + Sized;
    type ResponseBody: Send + Sized;

    fn request(
        &self,
        body: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest;

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody>;
}

pub struct VmAddDevice;

impl ApiAction for VmAddDevice {
    type RequestBody = DeviceConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddDevice {config:?}");

            let response = vmm
                .vm_add_device(config)
                .map_err(ApiError::VmAddDevice)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct AddDisk;

impl ApiAction for AddDisk {
    type RequestBody = DiskConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: AddDisk {config:?}");

            let response = vmm
                .vm_add_disk(config)
                .map_err(ApiError::VmAddDisk)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmAddFs;

impl ApiAction for VmAddFs {
    type RequestBody = FsConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddFs {config:?}");

            let response = vmm
                .vm_add_fs(config)
                .map_err(ApiError::VmAddFs)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmAddGenericVhostUser;

impl ApiAction for VmAddGenericVhostUser {
    type RequestBody = GenericVhostUserConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddGenericVhostUser {config:?}");

            let response = vmm
                .vm_add_generic_vhost_user(config)
                .map_err(ApiError::VmAddGenericVhostUser)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmAddPmem;

impl ApiAction for VmAddPmem {
    type RequestBody = PmemConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddPmem {config:?}");

            let response = vmm
                .vm_add_pmem(config)
                .map_err(ApiError::VmAddPmem)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmAddNet;

impl ApiAction for VmAddNet {
    type RequestBody = NetConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddNet {config:?}");

            let response = vmm
                .vm_add_net(config)
                .map_err(ApiError::VmAddNet)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmAddVdpa;

impl ApiAction for VmAddVdpa {
    type RequestBody = VdpaConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddVdpa {config:?}");

            let response = vmm
                .vm_add_vdpa(config)
                .map_err(ApiError::VmAddVdpa)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmAddVsock;

impl ApiAction for VmAddVsock {
    type RequestBody = VsockConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddVsock {config:?}");

            let response = vmm
                .vm_add_vsock(config)
                .map_err(ApiError::VmAddVsock)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmAddUserDevice;

impl ApiAction for VmAddUserDevice {
    type RequestBody = UserDeviceConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmAddUserDevice {config:?}");

            let response = vmm
                .vm_add_user_device(config)
                .map_err(ApiError::VmAddUserDevice)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmBoot;

impl ApiAction for VmBoot {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmBoot");

            let response = vmm
                .vm_boot()
                .map_err(ApiError::VmBoot)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
pub struct VmCoredump;

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
impl ApiAction for VmCoredump {
    type RequestBody = VmCoredumpData;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        coredump_data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmCoredump {coredump_data:?}");

            let response = vmm
                .vm_coredump(&coredump_data.destination_url)
                .map_err(ApiError::VmCoredump)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmCounters;

impl ApiAction for VmCounters {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            debug!("API request event: VmCounters");

            let response = vmm
                .vm_counters()
                .map_err(ApiError::VmInfo)
                .map(ApiResponsePayload::VmAction);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmBalloonStats;

impl ApiAction for VmBalloonStats {
    type RequestBody = ();
    type ResponseBody = BalloonStatsResponse;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            debug!("API request event: VmBalloonStats");

            let response = vmm
                .vm_balloon_stats()
                .map_err(ApiError::VmBalloonStats)
                .map(Box::new)
                .map(ApiResponsePayload::VmBalloonStats);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        match get_response(self, api_evt, api_sender, data)? {
            ApiResponsePayload::VmBalloonStats(stats) => Ok(*stats),
            _ => Err(ApiError::ResponsePayloadType),
        }
    }
}

pub struct VmCreate;

impl ApiAction for VmCreate {
    type RequestBody = Box<VmConfig>;
    type ResponseBody = ();

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmCreate {config:?}");

            let response = vmm
                .vm_create(config)
                .map_err(ApiError::VmCreate)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<()> {
        get_response(self, api_evt, api_sender, data)?;

        Ok(())
    }
}

pub struct VmDelete;

impl ApiAction for VmDelete {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmDelete");

            let response = vmm
                .vm_delete()
                .map_err(ApiError::VmDelete)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmInfo;

impl ApiAction for VmInfo {
    type RequestBody = ();
    type ResponseBody = VmInfoResponse;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            debug!("API request event: VmInfo");

            let response = vmm
                .vm_info()
                .map_err(ApiError::VmInfo)
                .map(ApiResponsePayload::VmInfo);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: (),
    ) -> ApiResult<VmInfoResponse> {
        let vm_info = get_response(self, api_evt, api_sender, data)?;

        match vm_info {
            ApiResponsePayload::VmInfo(info) => Ok(info),
            _ => Err(ApiError::ResponsePayloadType),
        }
    }
}

pub struct VmPause;

impl ApiAction for VmPause {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmPause");

            let response = vmm
                .vm_pause()
                .map_err(ApiError::VmPause)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmPowerButton;

impl ApiAction for VmPowerButton {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmPowerButton");

            let response = vmm
                .vm_power_button()
                .map_err(ApiError::VmPowerButton)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmReboot;

impl ApiAction for VmReboot {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmReboot");

            let response = vmm
                .vm_reboot()
                .map_err(ApiError::VmReboot)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmReceiveMigration;

impl ApiAction for VmReceiveMigration {
    type RequestBody = VmReceiveMigrationData;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmReceiveMigration {data:?}");

            let response = vmm
                .vm_receive_migration(data)
                .map_err(|e| ApiError::VmReceiveMigration(Box::new(e)))
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmCancelMigration;

impl ApiAction for VmCancelMigration {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmCancelMigration {data:?}");

            let response = vmm
                .vm_cancel_migration()
                .map_err(|e| ApiError::VmCancelMigration(Box::new(e)))
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmRemoveDevice;

impl ApiAction for VmRemoveDevice {
    type RequestBody = VmRemoveDeviceData;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        remove_device_data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmRemoveDevice {remove_device_data:?}");

            let response = vmm
                .vm_remove_device(remove_device_data.id)
                .map_err(ApiError::VmRemoveDevice)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmResize;

impl ApiAction for VmResize {
    type RequestBody = VmResizeData;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        resize_data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmResize {resize_data:?}");

            let response = vmm
                .vm_resize(
                    resize_data.desired_vcpus,
                    resize_data.desired_ram,
                    resize_data.desired_balloon,
                )
                .map_err(ApiError::VmResize)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmResizeDisk;

impl ApiAction for VmResizeDisk {
    type RequestBody = VmResizeDiskData;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        resize_disk_data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            let response = vmm
                .vm_resize_disk(
                    resize_disk_data.id,
                    resize_disk_data.desired_size,
                )
                .map_err(ApiError::VmResizeDisk)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmResizeZone;

impl ApiAction for VmResizeZone {
    type RequestBody = VmResizeZoneData;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        resize_zone_data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmResizeZone {resize_zone_data:?}");

            let response = vmm
                .vm_resize_zone(
                    resize_zone_data.id,
                    resize_zone_data.desired_ram,
                )
                .map_err(ApiError::VmResizeZone)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmRestore;

impl ApiAction for VmRestore {
    type RequestBody = RestoreConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmRestore {config:?}");

            let response = vmm
                .vm_restore(config)
                .map_err(ApiError::VmRestore)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmResume;

impl ApiAction for VmResume {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmResume");

            let response = vmm
                .vm_resume()
                .map_err(ApiError::VmResume)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmSendMigration;

impl ApiAction for VmSendMigration {
    type RequestBody = VmSendMigrationData;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        data: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmSendMigration {data:?}");

            let response = vmm
                .vm_send_migration(data)
                .map_err(|e| ApiError::VmSendMigration(Box::new(e)))
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmShutdown;

impl ApiAction for VmShutdown {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmShutdown {config:?}");

            let response = vmm
                .vm_shutdown()
                .map_err(ApiError::VmShutdown)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmSnapshot;

impl ApiAction for VmSnapshot {
    type RequestBody = VmSnapshotConfig;
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        config: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmSnapshot {config:?}");

            let response = vmm
                .vm_snapshot(&config)
                .map_err(ApiError::VmSnapshot)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

pub struct VmmPing;

impl ApiAction for VmmPing {
    type RequestBody = ();
    type ResponseBody = VmmPingResponse;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            debug!("API request event: VmmPing");

            let response = ApiResponsePayload::VmmPing(vmm.vmm_ping());

            response_sender
                .send(Ok(response))
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: (),
    ) -> ApiResult<VmmPingResponse> {
        let vmm_pong = get_response(self, api_evt, api_sender, data)?;

        match vmm_pong {
            ApiResponsePayload::VmmPing(pong) => Ok(pong),
            _ => Err(ApiError::ResponsePayloadType),
        }
    }
}

pub struct VmmShutdown;

impl ApiAction for VmmShutdown {
    type RequestBody = ();
    type ResponseBody = ();

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmmShutdown");

            let response = vmm
                .vmm_shutdown()
                .map_err(ApiError::VmmShutdown)
                .map(|_| ApiResponsePayload::Empty);

            let shutdown = response.is_ok();

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(shutdown)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: (),
    ) -> ApiResult<()> {
        get_response(self, api_evt, api_sender, data)?;

        Ok(())
    }
}

pub struct VmNmi;

impl ApiAction for VmNmi {
    type RequestBody = ();
    type ResponseBody = Option<Body>;

    fn request(
        &self,
        _: Self::RequestBody,
        response_sender: Sender<ApiResponse>,
    ) -> ApiRequest {
        Box::new(move |vmm| {
            info!("API request event: VmNmi");

            let response = vmm
                .vm_nmi()
                .map_err(ApiError::VmNmi)
                .map(|_| ApiResponsePayload::Empty);

            response_sender
                .send(response)
                .map_err(VmmError::ApiResponseSend)?;

            Ok(false)
        })
    }

    fn send(
        &self,
        api_evt: EventFd,
        api_sender: Sender<ApiRequest>,
        data: Self::RequestBody,
    ) -> ApiResult<Self::ResponseBody> {
        get_response_body(self, api_evt, api_sender, data)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::process;
    use std::time::SystemTime;
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::external_fds::tests::vfio_target;
    use crate::tests::test_fd;
    use crate::vm_config::TcpConsoleConfig;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = env::temp_dir().join(format!(
                "cloud-hypervisor-api-{name}-{}-{unique}",
                process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self { path }
        }

        fn add_file(&self, file_name: &str) {
            fs::write(self.path.join(file_name), b"test").unwrap();
        }

        fn add_receive_tls_files(&self) {
            self.add_file("ca-cert.pem");
            self.add_file("server-cert.pem");
            self.add_file("server-key.pem");
        }

        fn add_send_tls_files(&self) {
            self.add_file("ca-cert.pem");
            self.add_file("client-cert.pem");
            self.add_file("client-key.pem");
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_balloon_stats_response_omits_unsupported_stats() {
        let response = BalloonStatsResponse {
            balloon_actual: 4096,
            last_update: 1234,
            stats: virtio_devices::BalloonStats {
                free_memory: Some(1024),
                ..Default::default()
            },
        };

        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["balloon_actual"], 4096);
        assert_eq!(value["last_update"], 1234);
        assert_eq!(value["stats"]["free_memory"], 1024);
        assert!(value["stats"].get("swap_in").is_none());
    }

    #[test]
    fn test_vm_receive_migration_data_background_fetch_pages() {
        // SAFETY: This test input contains no inherited descriptors.
        let data = unsafe {
            VmReceiveMigrationData::parse("receiver_url=unix:/tmp/sock")
        }
        .unwrap();
        assert!(data.background_fetch_pages);

        // SAFETY: This test input contains no inherited descriptors.
        let data = unsafe {
            VmReceiveMigrationData::parse(
                "receiver_url=unix:/tmp/sock,background_fetch_pages=off",
            )
        }
        .unwrap();
        assert!(!data.background_fetch_pages);

        // SAFETY: This test input contains no inherited descriptors.
        let data = unsafe {
            VmReceiveMigrationData::parse(
                "receiver_url=unix:/tmp/sock,background_fetch_pages=on",
            )
        }
        .unwrap();
        assert!(data.background_fetch_pages);

        // SAFETY: This test input contains no inherited descriptors.
        unsafe {
            VmReceiveMigrationData::parse(
                "receiver_url=unix:/tmp/sock,background_fetch_pages=maybe",
            )
        }
        .unwrap_err();

        let data: VmReceiveMigrationData =
            serde_json::from_str(r#"{"receiver_url":"unix:/tmp/sock"}"#)
                .unwrap();
        assert!(data.background_fetch_pages);
    }

    #[test]
    fn test_vm_receive_migration_data_invalid_console_output() {
        for options in [
            "serial_file=/tmp/a,serial_tcp=127.0.0.1:4444",
            "console_tcp=localhost:4444",
        ] {
            // SAFETY: This test input contains no inherited descriptors.
            let result = unsafe {
                VmReceiveMigrationData::parse(&format!(
                    "receiver_url=tcp:127.0.0.1:1234,{options}"
                ))
            };
            assert_matches!(
                result,
                Err(VmReceiveMigrationConfigError::InvalidConsoleOutput(_))
            );
        }
    }

    #[test]
    fn test_vm_receive_migration_data_parse() {
        let data =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe { VmReceiveMigrationData::parse("receiver_url=tcp:192.168.1.1:8080") }.unwrap();
        assert_eq!(
            data,
            VmReceiveMigrationData {
                receiver_url: "tcp:192.168.1.1:8080".to_string(),
                clock_restore_mode: hypervisor::SnapshotClockMode::Advance,
                tls_dir: None,
                vfio_fds: None,
                iommufd_fd: Default::default(),
                zone_updates: Box::new([]),
                background_fetch_pages: true,
                serial: None,
                console: None,
                external_fds: Default::default(),
            }
        );

        // SAFETY: This test input contains no inherited descriptors.
        let data = unsafe {
            VmReceiveMigrationData::parse("receiver_url=tcp:[2001:db8::1]:8080")
        }
        .unwrap();
        assert_eq!(data.receiver_url, "tcp:[2001:db8::1]:8080");

        let data =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe { VmReceiveMigrationData::parse("receiver_url=tcp:destination.example:8080") }
                .unwrap();
        assert_eq!(data.receiver_url, "tcp:destination.example:8080");

        let data =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe { VmReceiveMigrationData::parse("receiver_url=unix:/tmp/ch=migrate.sock") }
                .unwrap();
        assert_eq!(data.receiver_url, "unix:/tmp/ch=migrate.sock");

        let tls_dir = TestDir::new("receive-tls");
        tls_dir.add_receive_tls_files();
        let tls_dir_path = tls_dir.path.clone();
        // SAFETY: This test input contains no inherited descriptors.
        let data = unsafe {
            VmReceiveMigrationData::parse(&format!(
                "receiver_url=tcp:192.168.1.1:8080,tls_dir={},clock_restore_mode=preserve,serial_tcp=1.2.3.4:6789,console_file=/tmp/c",
                tls_dir_path.display()
            ))
        }
        .unwrap();
        assert_eq!(
            data,
            VmReceiveMigrationData {
                receiver_url: "tcp:192.168.1.1:8080".to_string(),
                clock_restore_mode: hypervisor::SnapshotClockMode::Preserve,
                tls_dir: Some(tls_dir_path),
                vfio_fds: None,
                iommufd_fd: Default::default(),
                zone_updates: Box::new([]),
                background_fetch_pages: true,
                serial: Some(ConsoleOutput::Tcp {
                    tcp: TcpConsoleConfig {
                        address: "1.2.3.4:6789".parse().unwrap(),
                        server: true,
                    },
                }),
                console: Some(ConsoleOutput::File {
                    file: PathBuf::from("/tmp/c"),
                }),
                external_fds: Default::default(),
            }
        );

        let data =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe {
                VmReceiveMigrationData::parse(
                    "receiver_url=tcp:192.168.1.1:8080,serial_tee=[socket=/tmp/s.sock,file=/tmp/s.log],console_tee=[pty,file=/tmp/c.log]",
                )
            }
            .unwrap();
        assert_eq!(
            data.serial,
            Some(ConsoleOutput::Tee {
                tee: Box::new([
                    ConsoleOutput::Socket {
                        socket: PathBuf::from("/tmp/s.sock"),
                    },
                    ConsoleOutput::File {
                        file: PathBuf::from("/tmp/s.log"),
                    },
                ]),
            })
        );
        assert_eq!(
            data.console,
            Some(ConsoleOutput::Tee {
                tee: Box::new([
                    ConsoleOutput::Pty { file: None },
                    ConsoleOutput::File {
                        file: PathBuf::from("/tmp/c.log"),
                    },
                ]),
            })
        );

        let tls_dir = TestDir::new("receive-empty-tls");
        // SAFETY: This test input contains no inherited descriptors.
        unsafe {
            VmReceiveMigrationData::parse(&format!(
                "receiver_url=tcp:192.168.1.1:8080,tls_dir={}",
                tls_dir.path.display()
            ))
        }
        .unwrap_err();

        // SAFETY: This test input contains no inherited descriptors.
        let e = unsafe {
            VmReceiveMigrationData::parse("receiver_url=file:///tmp/migration")
        }
        .unwrap_err();
        assert_matches!(
            e,
            VmReceiveMigrationConfigError::InvalidSocketPrefix(url)
                if url == "file:///tmp/migration"
        );
        let e =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe { VmReceiveMigrationData::parse("receiver_url=tcp:192.168.1.1") }.unwrap_err();
        assert_matches!(
            e,
            VmReceiveMigrationConfigError::MalformedReceiverUrl(
                TcpAddressParseError::MissingPort
            ),
            "Expected \"{:?}\"; got \"{e:?}\"",
            VmReceiveMigrationConfigError::MalformedReceiverUrl(
                TcpAddressParseError::MissingPort
            )
        );
        let e =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe { VmReceiveMigrationData::parse("receiver_url=tcp:[2001:db8::1]") }.unwrap_err();
        assert_matches!(
            e,
            VmReceiveMigrationConfigError::MalformedReceiverUrl(
                TcpAddressParseError::MissingPortSeparatorAfterBracketedHost
            ),
            "Expected \"{:?}\"; got \"{e:?}\"",
            VmReceiveMigrationConfigError::MalformedReceiverUrl(
                TcpAddressParseError::MissingPortSeparatorAfterBracketedHost
            )
        );
        let e =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe { VmReceiveMigrationData::parse("receiver_url=unix:/tmp/sock,tls_dir=/tmp") }
                .unwrap_err();
        assert_matches!(
            e,
            VmReceiveMigrationConfigError::TlsEncryptionUsedForUnixSocket,
            "Expected \"{:?}\"; got \"{e:?}\"",
            VmReceiveMigrationConfigError::TlsEncryptionUsedForUnixSocket
        );

        // SAFETY: This test input contains no inherited descriptors.
        unsafe {
            VmReceiveMigrationData::parse(
                "receiver_url=unix:/tmp/sock,memory_mode=postcopy",
            )
        }
        .unwrap_err();

        // Missing receiver_url in keyed form must fail.
        // SAFETY: This test input contains no inherited descriptors.
        let e = unsafe { VmReceiveMigrationData::parse("tls_dir=/tmp/certs") }
            .unwrap_err();
        assert_matches!(
            e,
            VmReceiveMigrationConfigError::ParseError(_),
            "Expected \"ParseError\"; got \"{e:?}\""
        );

        use std::os::fd::AsRawFd;
        use std::os::fd::IntoRawFd;
        let cdev = test_fd();
        let fd = cdev.into_raw_fd();
        // SAFETY: The file transferred exclusive ownership to us.
        let data = unsafe {
            VmReceiveMigrationData::parse(&format!(
                "receiver_url=tcp:127.0.0.1:1234,vfio_fds=[vfio0@{fd}]"
            ))
        }
        .unwrap();
        assert!(data.iommufd_fd.is_none());

        let cdev0 = test_fd();
        let cdev1 = test_fd();
        let iommu = test_fd();
        let raw_fds = [
            cdev0.into_raw_fd(),
            cdev1.into_raw_fd(),
            iommu.into_raw_fd(),
        ];
        // SAFETY: Owned config fields receive exclusively transferred
        // descriptors.
        let data = unsafe {
            VmReceiveMigrationData::parse(&format!(
                "receiver_url=tcp:127.0.0.1:1234,vfio_fds=[vfio0@{},vfio1@{}],iommufd_fd={}",
                raw_fds[0], raw_fds[1], raw_fds[2]
            ))
        }
        .unwrap();
        assert_eq!(data.external_fds.entries().len(), 3);

        assert!(data.vfio_fds.is_none());
        assert!(data.iommufd_fd.is_none());
        assert_eq!(
            data.external_fds
                .entries()
                .into_iter()
                .map(|(target, count, fds)| (
                    target,
                    count,
                    fds.iter()
                        .map(|fd| fd.as_ref().unwrap().as_raw_fd())
                        .collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>(),
            vec![
                (&vfio_target("vfio0"), 1, vec![raw_fds[0]]),
                (&vfio_target("vfio1"), 1, vec![raw_fds[1]]),
                (&Target::Iommu, 1, vec![raw_fds[2]]),
            ]
        );

        // zone update tests
        let e =
            // SAFETY: This test input contains no inherited descriptors.
            unsafe { VmReceiveMigrationData::parse("receiver_url=unix:/tmp/sock,zone_updates=[]") }
                .unwrap_err();
        assert_matches!(
            e,
            VmReceiveMigrationConfigError::ParseError(_),
            "Expected \"ParseError\"; got \"{e:?}\""
        );
        // SAFETY: This test input contains no inherited descriptors.
        let e = unsafe {
            VmReceiveMigrationData::parse(
                "receiver_url=unix:/tmp/sock,zone_updates=[zone1 3]",
            )
        }
        .unwrap_err();
        assert_matches!(
            e,
            VmReceiveMigrationConfigError::ParseError(_),
            "Expected \"ParseError\"; got \"{e:?}\""
        );
        // SAFETY: This test input contains no inherited descriptors.
        let e = unsafe {
            VmReceiveMigrationData::parse(
                "receiver_url=unix:/tmp/sock,zone_updates=[zone1@1,zone1@2]",
            )
        }
        .unwrap_err();
        assert_matches!(
            &e,
            VmReceiveMigrationConfigError::InvalidZoneUpdates(
                ValidationError::MultipleMemoryZoneUpdates(id)
            ) if id == "zone1",
            "{e:?}"
        );
        //Mind the space before the second zone. If the whitespace isn't
        // trimmed, we end up with two different ID and the error does
        // not trigger SAFETY: This test input contains no inherited
        // descriptors.
        let e = unsafe {
            VmReceiveMigrationData::parse(
                "receiver_url=unix:/tmp/sock,zone_updates=[zone1@1, zone1@2]",
            )
        }
        .unwrap_err();
        assert_matches!(
            &e,
            VmReceiveMigrationConfigError::InvalidZoneUpdates(
                ValidationError::MultipleMemoryZoneUpdates(id)
            ) if id == "zone1",
            "{e:?}"
        );
    }

    #[test]
    // The deprecated `local` flag is still constructed and compared here to
    // cover the compatibility layer.
    #[expect(deprecated)]
    fn test_vm_send_migration_data_parse() {
        // Fully specified
        let data = VmSendMigrationData::parse(
            "destination_url=unix:/tmp/migrate.sock,local=on,downtime_ms=200,timeout_s=3600,timeout_strategy=cancel"
        ).expect("valid migration string should parse");
        assert_eq!(data.destination_url, "unix:/tmp/migrate.sock");
        assert_eq!(data.effective_memory_mode(), MigrationMode::MemFDs);
        assert_eq!(data.downtime_ms.get(), 200);
        assert_eq!(data.timeout_s.get(), 3600);
        assert_eq!(data.timeout_strategy, TimeoutStrategy::Cancel);
        assert_eq!(data.connections.get(), 1);

        // Defaults applied when optional fields are omitted
        let data =
            VmSendMigrationData::parse("destination_url=tcp:192.168.1.1:8080")
                .expect("minimal migration string should parse");
        assert_eq!(data.destination_url, "tcp:192.168.1.1:8080");
        assert_eq!(data.effective_memory_mode(), MigrationMode::Precopy);
        assert_eq!(
            data.downtime_ms,
            VmSendMigrationData::default_downtime_ms()
        );
        assert_eq!(data.timeout_s, VmSendMigrationData::default_timeout_s());
        assert_eq!(data.timeout_strategy, TimeoutStrategy::default());
        assert_eq!(
            data.connections,
            VmSendMigrationData::default_connections()
        );

        let data = VmSendMigrationData::parse(
            "destination_url=tcp:[2001:db8::1]:8080",
        )
        .expect("IPv6 migration string should parse");
        assert_eq!(data.destination_url, "tcp:[2001:db8::1]:8080");

        let data = VmSendMigrationData::parse(
            "destination_url=tcp:destination.example:8080",
        )
        .expect("hostname migration string should parse");
        assert_eq!(data.destination_url, "tcp:destination.example:8080");

        // Missing destination_url is an error
        VmSendMigrationData::parse("local=on,downtime_ms=200").unwrap_err();

        // Zero downtime_ms is rejected
        let _data = VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,downtime_ms=0",
        )
        .expect_err("zero downtime_ms should be rejected");

        // Zero timeout_s is rejected
        let _data = VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,timeout_s=0",
        )
        .expect_err("zero timeout_s should be rejected");

        // Zero connections is rejected
        let _data = VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,connections=0",
        )
        .expect_err("zero connections should be rejected");

        // Excessive numbers of parallel connections are rejected
        let _data = VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,connections=129",
        )
        .expect_err("too many connections should be rejected");

        // Unknown option is an error
        VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,unknown_field=foo",
        )
        .unwrap_err();

        // Invalid toggle value is an error
        VmSendMigrationData::parse("destination_url=unix:/tmp/sock,local=yes")
            .unwrap_err();

        // Timeout strategy
        let _data = VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,timeout_strategy=invalid",
        )
        .expect_err("invalid timeout strategy should be rejected");

        // Invalid destination URL scheme is rejected
        VmSendMigrationData::parse("destination_url=file:///tmp/migration")
            .unwrap_err();
        assert_matches!(
            VmSendMigrationData::parse("destination_url=tcp:192.168.1.1")
                .unwrap_err(),
            VmSendMigrationConfigError::InvalidDestinationUrl(
                TcpAddressParseError::MissingPort
            )
        );
        assert_matches!(
            VmSendMigrationData::parse("destination_url=tcp:[2001:db8::1]")
                .unwrap_err(),
            VmSendMigrationConfigError::InvalidDestinationUrl(
                TcpAddressParseError::MissingPortSeparatorAfterBracketedHost
            )
        );

        // Local migration requires a UNIX socket destination
        VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,local=yes",
        )
        .unwrap_err();

        // Local migration cannot use multiple connections
        VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,local=yes,connections=2",
        )
        .unwrap_err();

        // Happy path with some defaults
        let data = VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,downtime_ms=150",
        )
        .unwrap();
        assert_eq!(
            data,
            VmSendMigrationData {
                destination_url: "tcp:192.168.1.1:8080".to_string(),
                local: false,
                preserve_source: false,
                downtime_ms: NonZeroU64::new(150).unwrap(),
                timeout_s: VmSendMigrationData::default_timeout_s(),
                timeout_strategy: Default::default(),
                connections: VmSendMigrationData::default_connections(),
                tls_dir: None,
                memory_mode: MigrationMode::Precopy,
            }
        );

        // Happy path, fully specified
        let tls_dir = TestDir::new("send-tls");
        tls_dir.add_send_tls_files();
        let tls_dir_path = tls_dir.path.clone();
        let data =
            VmSendMigrationData::parse(&format!("destination_url=tcp:192.168.1.1:8080,downtime_ms=150,timeout_s=900,timeout_strategy=ignore,connections=4,tls_dir={}", tls_dir_path.display()))
                .unwrap();
        assert_eq!(
            data,
            VmSendMigrationData {
                destination_url: "tcp:192.168.1.1:8080".to_string(),
                local: false,
                preserve_source: false,
                downtime_ms: NonZeroU64::new(150).unwrap(),
                timeout_s: NonZeroU64::new(900).unwrap(),
                timeout_strategy: TimeoutStrategy::Ignore,
                connections: NonZeroU32::new(4).unwrap(),
                tls_dir: Some(tls_dir_path),
                memory_mode: MigrationMode::Precopy,
            }
        );

        // Postcopy happy path (TCP only).
        let data = VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,memory_mode=postcopy",
        )
        .unwrap();
        assert_eq!(data.memory_mode, MigrationMode::Postcopy);

        // memory_mode=postcopy + local must be rejected.
        VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,local=on,memory_mode=postcopy",
        )
        .unwrap_err();

        // memory_mode=postcopy + multi-connection is accepted.
        VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,memory_mode=postcopy,connections=4",
        )
        .unwrap();

        // preserve_source is accepted together with local (offload snapshot).
        let data = VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,local=on,preserve_source=on",
        )
        .unwrap();
        assert!(data.preserve_source);
        assert_eq!(data.effective_memory_mode(), MigrationMode::MemFDs);

        // preserve_source defaults to false when unspecified.
        let data = VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,local=on",
        )
        .unwrap();
        assert!(!data.preserve_source);

        // preserve_source without local must be rejected.
        VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,preserve_source=on",
        )
        .unwrap_err();
        VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,preserve_source=on",
        )
        .unwrap_err();
    }

    #[test]
    fn test_vm_send_migration_data_memory_mode_memfds() {
        let data = VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,memory_mode=memfds",
        )
        .unwrap();
        assert_eq!(data.memory_mode, MigrationMode::MemFDs);
        assert_eq!(data.effective_memory_mode(), MigrationMode::MemFDs);

        // Without either setting, the migration is not local.
        let data = VmSendMigrationData::parse("destination_url=unix:/tmp/sock")
            .unwrap();
        assert_eq!(data.effective_memory_mode(), MigrationMode::Precopy);

        // The deprecated flag and the new mode may be combined.
        let data = VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,local=on,memory_mode=memfds",
        )
        .unwrap();
        assert_eq!(data.effective_memory_mode(), MigrationMode::MemFDs);

        // Local migration requires a UNIX socket destination.
        VmSendMigrationData::parse(
            "destination_url=tcp:192.168.1.1:8080,memory_mode=memfds",
        )
        .unwrap_err();

        // Local migration cannot use multiple connections.
        VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,memory_mode=memfds,connections=2",
        )
        .unwrap_err();

        // preserve_source is accepted together with memory_mode=memfds.
        let data = VmSendMigrationData::parse(
            "destination_url=unix:/tmp/sock,memory_mode=memfds,preserve_source=on",
        )
        .unwrap();
        assert!(data.preserve_source);
        assert_eq!(data.effective_memory_mode(), MigrationMode::MemFDs);
    }

    #[test]
    fn test_vm_send_migration_data_local_flag_json_compatibility() {
        // Old clients set the deprecated flag through the HTTP API; the
        // compatibility layer must translate it without going through parse().
        let data: VmSendMigrationData = serde_json::from_str(
            r#"{"destination_url": "unix:/tmp/sock", "local": true}"#,
        )
        .unwrap();
        assert_eq!(data.memory_mode, MigrationMode::Precopy);
        assert_eq!(data.effective_memory_mode(), MigrationMode::MemFDs);
        data.validate().unwrap();

        let data: VmSendMigrationData =
            serde_json::from_str(r#"{"destination_url": "unix:/tmp/sock"}"#)
                .unwrap();
        assert_eq!(data.effective_memory_mode(), MigrationMode::Precopy);

        let data: VmSendMigrationData = serde_json::from_str(
            r#"{"destination_url": "unix:/tmp/sock", "memory_mode": "MemFDs"}"#,
        )
        .unwrap();
        assert_eq!(data.effective_memory_mode(), MigrationMode::MemFDs);
    }
}
