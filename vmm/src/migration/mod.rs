// Copyright © 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::result;

use log::{info, warn};
use thiserror::Error;
use vm_migration::{MigratableError, Snapshot};

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::GuestDebuggableError;
use crate::vm::{SnapshotMetadata, VmSnapshot};
use crate::vm_config::VmConfig;

pub(crate) mod transport;
pub(crate) mod worker;

pub const SNAPSHOT_STATE_FILE: &str = "state.json";
pub const SNAPSHOT_CONFIG_FILE: &str = "config.json";

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("Snapshot URL {0:?} does not start with file://")]
    SnapshotUrlScheme(String),

    #[error("Snapshot path {0:?} is not an existing directory")]
    SnapshotPathNotDirectory(PathBuf),

    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    #[error("Could not extract file from URL {0:?}")]
    CoredumpUrlScheme(String),

    #[error("Error opening VM config snapshot file {path:?}")]
    OpenConfig {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error reading VM config snapshot file {path:?}")]
    ReadConfig {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error deserialising VM config snapshot file {path:?}")]
    DeserializeConfig {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("Error opening VM state snapshot file {path:?}")]
    OpenState {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error reading VM state snapshot file {path:?}")]
    ReadState {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error deserialising VM state snapshot file {path:?}")]
    DeserializeState {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("Could not find VM config snapshot section")]
    MissingVmSnapshot,

    #[error("Error creating VM config snapshot file {path:?}")]
    CreateConfig {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error serializing VM config snapshot")]
    SerializeConfig(#[source] serde_json::Error),

    #[error("Error writing VM config snapshot file {path:?}")]
    WriteConfig {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error creating VM state snapshot file {path:?}")]
    CreateState {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Error serializing VM state snapshot")]
    SerializeState(#[source] serde_json::Error),

    #[error("Error writing VM state snapshot file {path:?}")]
    WriteState {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Missing memory manager snapshot")]
    MissingMemoryManagerSnapshot,

    #[error("Invalid Cloud Hypervisor version {0:?} in the VM state")]
    InvalidStateVersion(String),

    #[error("VM state was created on architecture {state:?} and cannot be restored on {host}")]
    StateArchitectureMismatch { state: String, host: String },

    #[error("VM state was created with hypervisor {state:?} and cannot be restored with {host}")]
    StateHypervisorMismatch { state: String, host: String },
}

const GUARANTEED_PREVIOUS_RELEASES: u32 = 2;

const FIRST_VERSIONED_RELEASE: u32 = 56;

#[derive(Debug, PartialEq, Eq)]
enum VersionCompat {
    Supported,
    /// No version recorded, but the state can still be within "n-2". This
    /// variant goes away once v58 is released.
    Missing,
    TooOld,
    Newer,
}

fn version_compat(source_major: Option<u32>, vmm_major: u32) -> VersionCompat {
    let Some(source_major) = source_major else {
        // State without a version comes from a release before
        // FIRST_VERSIONED_RELEASE.
        return if vmm_major >= FIRST_VERSIONED_RELEASE + GUARANTEED_PREVIOUS_RELEASES {
            VersionCompat::TooOld
        } else {
            VersionCompat::Missing
        };
    };
    if source_major > vmm_major {
        VersionCompat::Newer
    } else if source_major + GUARANTEED_PREVIOUS_RELEASES < vmm_major {
        VersionCompat::TooOld
    } else {
        VersionCompat::Supported
    }
}

/// Logs where restored VM state comes from, and warns about or rejects unsuitable
/// state.
pub(crate) fn check_vm_state_origin(
    source_metadata: Option<&SnapshotMetadata>,
    target_metadata: &SnapshotMetadata,
) -> result::Result<(), MigratableError> {
    let major_version = |version: &str| -> Option<u32> { version.split('.').next()?.parse().ok() };
    let target_major = major_version(&target_metadata.compat.version)
        .expect("should be a valid Cargo package version");
    let source_major = source_metadata
        .map(|source| {
            major_version(&source.compat.version).ok_or_else(|| {
                MigratableError::Restore(
                    Error::InvalidStateVersion(source.compat.version.clone()).into(),
                )
            })
        })
        .transpose()?;

    let source = source_metadata.map_or_else(
        || format!("Cloud Hypervisor v{} or older", FIRST_VERSIONED_RELEASE - 1),
        |source| {
            format!(
                "Cloud Hypervisor v{} (build {})",
                source.compat.version, source.info.build_version
            )
        },
    );
    let target = format!(
        "v{} (build {})",
        target_metadata.compat.version, target_metadata.info.build_version
    );
    let oldest = target_major.saturating_sub(GUARANTEED_PREVIOUS_RELEASES);
    match version_compat(source_major, target_major) {
        VersionCompat::Supported => {
            info!("Restoring VM state from {source} on {target}");
        }
        // TODO: Remove once v58 is released. From then on, state without a
        // version is always older than "n-2".
        VersionCompat::Missing => info!(
            "Restoring VM state without a recorded version ({source}) on {target}: only \
             v{oldest} and newer are guaranteed to work (\"n-2\")"
        ),
        VersionCompat::TooOld => warn!(
            "Restoring VM state from {source} on {target}: only v{oldest} and newer are \
             guaranteed to work (\"n-2\"), so the restore might fail or break the guest. \
             Upgrading through intermediate releases is strongly recommended"
        ),
        VersionCompat::Newer => warn!(
            "Restoring VM state from the newer {source} on {target}: backward migration is NOT \
             supported and can silently break the guest, as the older release drops state it \
             does not know. Only restore or migrate to the same or a newer release"
        ),
    }

    let Some(source) = source_metadata else {
        return Ok(());
    };
    let target = &target_metadata.compat;
    if source.compat.arch != target.arch {
        return Err(MigratableError::Restore(
            Error::StateArchitectureMismatch {
                state: source.compat.arch.clone(),
                host: target.arch.clone(),
            }
            .into(),
        ));
    }
    if source.compat.hypervisor != target.hypervisor {
        return Err(MigratableError::Restore(
            Error::StateHypervisorMismatch {
                state: source.compat.hypervisor.clone(),
                host: target.hypervisor.clone(),
            }
            .into(),
        ));
    }
    Ok(())
}

pub fn url_to_path(url: &str) -> result::Result<PathBuf, MigratableError> {
    let path: PathBuf = url
        .strip_prefix("file://")
        .ok_or_else(|| {
            MigratableError::MigrateSend(Error::SnapshotUrlScheme(url.to_owned()).into())
        })
        .map(|s| s.into())?;

    if !path.is_dir() {
        return Err(MigratableError::MigrateSend(
            Error::SnapshotPathNotDirectory(path).into(),
        ));
    }

    Ok(path)
}

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
pub fn url_to_file(url: &str) -> result::Result<PathBuf, GuestDebuggableError> {
    let file: PathBuf = url
        .strip_prefix("file://")
        .ok_or_else(|| {
            GuestDebuggableError::Coredump(Error::CoredumpUrlScheme(url.to_owned()).into())
        })
        .map(|s| s.into())?;

    Ok(file)
}

pub fn recv_vm_config(source_url: &str) -> result::Result<VmConfig, MigratableError> {
    let mut vm_config_path = url_to_path(source_url)?;

    vm_config_path.push(SNAPSHOT_CONFIG_FILE);

    // Try opening the snapshot file
    let mut vm_config_file = File::open(&vm_config_path)
        .map_err(|source| Error::OpenConfig {
            path: vm_config_path.clone(),
            source,
        })
        .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
    let mut bytes = Vec::new();
    vm_config_file
        .read_to_end(&mut bytes)
        .map_err(|source| Error::ReadConfig {
            path: vm_config_path.clone(),
            source,
        })
        .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

    let mut config: VmConfig = serde_json::from_slice(&bytes)
        .map_err(|source| Error::DeserializeConfig {
            path: vm_config_path.clone(),
            source,
        })
        .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
    // Device paths are invalid on the target host.
    config
        .devices
        .iter_mut()
        .for_each(|device| device.path = None);
    Ok(config)
}

pub fn recv_vm_state(source_url: &str) -> result::Result<Snapshot, MigratableError> {
    let mut vm_state_path = url_to_path(source_url)?;

    vm_state_path.push(SNAPSHOT_STATE_FILE);

    // Try opening the snapshot file
    let mut vm_state_file = File::open(&vm_state_path)
        .map_err(|source| Error::OpenState {
            path: vm_state_path.clone(),
            source,
        })
        .map_err(|e| MigratableError::MigrateReceive(e.into()))?;
    let mut bytes = Vec::new();
    vm_state_file
        .read_to_end(&mut bytes)
        .map_err(|source| Error::ReadState {
            path: vm_state_path.clone(),
            source,
        })
        .map_err(|e| MigratableError::MigrateReceive(e.into()))?;

    serde_json::from_slice(&bytes)
        .map_err(|source| Error::DeserializeState {
            path: vm_state_path,
            source,
        })
        .map_err(|e| MigratableError::MigrateReceive(e.into()))
}

pub fn get_vm_snapshot(snapshot: &Snapshot) -> result::Result<VmSnapshot, MigratableError> {
    if let Some(snapshot_data) = snapshot.snapshot_data.as_ref() {
        return snapshot_data.to_state();
    }

    Err(MigratableError::Restore(Error::MissingVmSnapshot.into()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{VersionCompat, check_vm_state_origin, version_compat};
    use crate::tests::create_dummy_vm_config;
    use crate::vm::{SnapshotCompat, SnapshotMetadata};
    use crate::vm_config::{DeviceConfig, PciDeviceCommonConfig};

    #[test]
    fn version_compat_follows_n_minus_2() {
        let cases = [
            (Some(56), 56, VersionCompat::Supported),
            (Some(54), 56, VersionCompat::Supported),
            (Some(53), 56, VersionCompat::TooOld),
            (Some(57), 56, VersionCompat::Newer),
            // Without a version, the state is from v55 or older.
            (None, 56, VersionCompat::Missing),
            (None, 57, VersionCompat::Missing),
            (None, 58, VersionCompat::TooOld),
        ];
        for (source, vmm_major, expected) in cases {
            assert_eq!(
                version_compat(source, vmm_major),
                expected,
                "{source:?} restored in v{vmm_major}"
            );
        }
    }

    fn metadata(version: &str) -> SnapshotMetadata {
        SnapshotMetadata {
            compat: SnapshotCompat {
                version: version.to_owned(),
                arch: "x86_64".to_owned(),
                hypervisor: "KVM".to_owned(),
            },
            ..Default::default()
        }
    }

    #[test]
    fn check_vm_state_origin_only_rejects_invalid_versions() {
        let target = metadata("56.0.0");
        // Versions outside "n-2" only warn.
        for version in ["56.0.0", "53.0.0", "57.0.0"] {
            check_vm_state_origin(Some(&metadata(version)), &target)
                .expect("should accept a valid version");
        }
        check_vm_state_origin(None, &target).expect("should accept state from v55 and older");
        check_vm_state_origin(Some(&metadata("v56.0.0")), &target)
            .expect_err("should reject an invalid version");
    }

    #[test]
    fn check_vm_state_origin_rejects_other_arch_or_hypervisor() {
        let target = metadata("56.0.0");
        let mut source = metadata("56.0.0");
        source.compat.arch = "aarch64".to_owned();
        check_vm_state_origin(Some(&source), &target).expect_err("should reject another arch");
        let mut source = metadata("56.0.0");
        source.compat.hypervisor = "MSHV".to_owned();
        check_vm_state_origin(Some(&source), &target)
            .expect_err("should reject another hypervisor");
    }

    #[test]
    fn snapshot_metadata_requires_only_compat_fields() {
        serde_json::from_str::<SnapshotMetadata>(
            r#"{"compat":{"version":"56.0.0","arch":"x86_64","hypervisor":"KVM"}}"#,
        )
        .expect("info should be optional");
        serde_json::from_str::<SnapshotMetadata>(
            r#"{"compat":{"version":"56.0.0","arch":"x86_64","hypervisor":"KVM"},"info":{}}"#,
        )
        .expect("info fields should be optional");
        serde_json::from_str::<SnapshotMetadata>(r#"{"compat":{}}"#)
            .expect_err("compat fields should be required");
    }

    #[test]
    fn restore_reads_deprecated_sev_snp_off() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join(super::SNAPSHOT_CONFIG_FILE),
            r#"{"platform":{"sev_snp":false}}"#,
        )
        .unwrap();

        let config =
            super::recv_vm_config(&format!("file://{}", directory.path().display())).unwrap();
        assert_eq!(config.vm_type(), Some(hypervisor::VmType::Default));
        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["platform"]["vm_type"], "Default");
        #[cfg(feature = "sev_snp")]
        assert_eq!(json["platform"]["sev_snp"], false);
    }

    #[test]
    fn recv_vm_config_removes_vfio_paths() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = create_dummy_vm_config();
        config.devices = ["vfio0", "vfio1"]
            .into_iter()
            .map(|id| DeviceConfig {
                pci_common: PciDeviceCommonConfig {
                    id: Some(id.to_owned()),
                    ..Default::default()
                },
                path: Some(format!("/sys/bus/pci/devices/{id}").into()),
                fd: Default::default(),
                x_nv_gpudirect_clique: None,
                x_exclude_mmap_bars: Box::new([]),
                iommufd_dev_id: None,
            })
            .collect();
        fs::write(
            directory.path().join(super::SNAPSHOT_CONFIG_FILE),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();

        let received =
            super::recv_vm_config(&format!("file://{}", directory.path().display())).unwrap();
        let devices = &received.devices;
        assert_eq!(devices.len(), 2);
        for (device, original) in devices.iter().zip(&config.devices) {
            let mut expected = original.clone();
            expected.path = None;
            assert_eq!(device, &expected);
        }
    }
}
