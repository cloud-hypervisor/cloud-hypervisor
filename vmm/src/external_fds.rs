// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

//! External file descriptor handling.

use std::collections::BTreeSet;
use std::fs::File;
use std::str::FromStr;
use std::{fmt, mem};

use option_parser::{Tuple, TupleList};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::api::VmReceiveMigrationData;
use crate::config;
use crate::config::{RestoreConfig, RestoredNetConfig, RestoredVfioConfig};
use crate::vm_config::{CpusConfig, DeviceConfig, ExternalFd, NetConfig, PlatformConfig, VmConfig};

/// A resource that can be backed by one or more file descriptors.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Target {
    Net { id: String },
    Vfio { id: String },
    Iommu,
    CpusCgroup,
}

// Same syntax as the `external_fds` option, to name targets in errors.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Net { id } => write!(f, "net({id})"),
            Target::Vfio { id } => write!(f, "vfio({id})"),
            Target::Iommu => write!(f, "iommu"),
        }
    }
}

/// Errors parsing [`Target`].
#[derive(Debug, Eq, PartialEq)]
pub enum ParseTargetError {
    InvalidValue(String),
    EmptyTarget(String),
}

impl FromStr for Target {
    type Err = ParseTargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let contains_parenthesis = s.contains("(");
        let (target, rest) = s.split_once("(").unwrap_or((s, ""));

        fn parse_id(
            input: &str,
            constructor: fn(String) -> Target,
            original: &str,
        ) -> Result<Target, <Target as FromStr>::Err> {
            if let Some((id, "")) = input.split_once(")") {
                if id.is_empty() {
                    Err(ParseTargetError::EmptyTarget(original.to_owned()))
                } else {
                    Ok(constructor(id.to_owned()))
                }
            } else {
                Err(ParseTargetError::InvalidValue(original.to_owned()))
            }
        }

        fn without_id(
            input: &str,
            contains_parenthesis: bool,
            target: Target,
            original: &str,
        ) -> Result<Target, <Target as FromStr>::Err> {
            if input.is_empty() && !contains_parenthesis {
                Ok(target)
            } else {
                Err(ParseTargetError::InvalidValue(original.to_owned()))
            }
        }

        match target {
            "net" => parse_id(rest, |id| Target::Net { id }, s),
            "vfio" => parse_id(rest, |id| Target::Vfio { id }, s),
            "iommu" => without_id(rest, contains_parenthesis, Target::Iommu, s),
            "cpus_cgroup" => without_id(rest, contains_parenthesis, Target::CpusCgroup, s),
            _ => Err(ParseTargetError::InvalidValue(s.to_owned())),
        }
    }
}

/// Metadata and file descriptors for one [`Target`].
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
struct Entry {
    target: Target,
    expected_fds: usize,
    #[serde(skip)]
    received_fds: Box<[ExternalFd]>,
}

impl Entry {
    /// Updates all file descriptors from the provided `files` list.
    ///
    /// Consumes only as many file descriptors as necessary and leaves remaining file descriptors untouched.
    fn update_from_scm_rights(&mut self, files: &mut Vec<File>) -> Result<(), ScmRightsError> {
        if self.expected_fds <= files.len() {
            self.received_fds = files.drain(..self.expected_fds).map(From::from).collect();
            Ok(())
        } else {
            Err(ScmRightsError::FdCountMismatch {
                targets: self.to_string(),
                count: FdCount {
                    expected: self.expected_fds,
                    actual: files.len(),
                },
            })
        }
    }

    fn take_fds(&mut self) -> Box<[ExternalFd]> {
        mem::take(&mut self.received_fds)
    }

    fn fds(&self) -> &[ExternalFd] {
        &self.received_fds
    }

    fn new(target: Target, files: Box<[ExternalFd]>) -> Self {
        Self {
            target,
            expected_fds: files.len(),
            received_fds: files,
        }
    }

    /// Returns the number of expected file descriptors.
    fn expected_fds(&self) -> usize {
        self.expected_fds
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} x{}", self.target, self.expected_fds)
    }
}

// TODO(fd): Remove after `RestoredNetConfig` is deprecated and removed.
impl From<RestoredNetConfig> for Entry {
    fn from(value: RestoredNetConfig) -> Self {
        Entry {
            target: Target::Net { id: value.id },
            expected_fds: value.num_fds,
            // `RestoredNetConfig` may contain valid file descriptors if passed via CLI.
            received_fds: value.fds,
        }
    }
}

// TODO(fd): Remove after `RestoredVfioConfig` is deprecated and removed.
impl From<RestoredVfioConfig> for Entry {
    fn from(value: RestoredVfioConfig) -> Self {
        Entry {
            target: Target::Vfio { id: value.id },
            expected_fds: 1,
            // `RestoredVfioConfig` may contain valid file descriptors if passed via CLI.
            received_fds: Box::new([value.fd]),
        }
    }
}

/// External file descriptors provided by API or CLI.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) struct ExternalFds {
    #[serde(default)]
    external_fds: Vec<Entry>,
}

impl ExternalFds {
    /// Takes the entry associated with `target` out of `Self`, if present.
    ///
    /// This does not preserve the order of entries.
    fn take_entry(&mut self, target: &Target) -> Option<Entry> {
        let position = self
            .external_fds
            .iter()
            .position(|entry| &entry.target == target)?;
        Some(self.external_fds.swap_remove(position))
    }

    fn entry(&self, target: &Target) -> Option<&Entry> {
        self.external_fds
            .iter()
            .find(|entry| &entry.target == target)
    }

    #[cfg(test)]
    pub(crate) fn entries(&self) -> Vec<(&Target, usize, &[ExternalFd])> {
        self.external_fds
            .iter()
            .map(|entry| (&entry.target, entry.expected_fds, &*entry.received_fds))
            .collect()
    }

    /// Takes all file descriptors out of `Self`.
    ///
    /// Preserves the order to allow ingesting the file descriptors again.
    fn take_fds(&mut self) -> Vec<ExternalFd> {
        self.external_fds
            .iter_mut()
            .flat_map(|fd| mem::take(&mut fd.received_fds))
            .collect()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.external_fds.is_empty()
    }

    /// Returns the number of expected file descriptors, saturating on overflow.
    fn expected_fds(&self) -> usize {
        self.external_fds
            .iter()
            .map(Entry::expected_fds)
            .fold(0, usize::saturating_add)
    }

    /// Lists the targets with their expected number of file descriptors.
    fn targets(&self) -> String {
        if self.external_fds.is_empty() {
            return "no targets".to_owned();
        }
        self.external_fds
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }

    // TODO(fd): Remove after `RestoredNetConfig` is deprecated and removed.
    /// Imports [`RestoredNetConfig`] into `Self`.
    pub(crate) fn import_restored_net_configs(
        &mut self,
        restored_net_configs: &mut Option<Box<[RestoredNetConfig]>>,
    ) {
        if let Some(restored_net_configs) = mem::take(restored_net_configs) {
            self.external_fds
                .splice(0..0, restored_net_configs.into_iter().map(Into::into));
        }
    }

    // TODO(fd): Remove after `RestoredVfioConfig` is deprecated and removed.
    /// Imports [`RestoredVfioConfig`] into `Self`.
    pub(crate) fn import_restored_vfio_configs(
        &mut self,
        restored_vfio_configs: &mut Option<Box<[RestoredVfioConfig]>>,
    ) {
        if let Some(restored_vfio_configs) = mem::take(restored_vfio_configs) {
            self.external_fds
                .splice(0..0, restored_vfio_configs.into_iter().map(Into::into));
        }
    }

    // TODO(fd): Remove after `RestoreConfig::iommufd_fd` is deprecated and removed.
    /// Imports [`RestoreConfig::iommufd_fd`] into `Self`.
    ///
    /// `required` reserves a slot for SCM_RIGHTS even when deserialization
    /// left the descriptor empty.
    pub(crate) fn import_restored_iommufd_fd(
        &mut self,
        iommufd_fd: &mut ExternalFd,
        required: bool,
    ) {
        if iommufd_fd.is_none() && !required {
            return;
        }
        let entry = Entry {
            target: Target::Iommu,
            expected_fds: 1,
            received_fds: Box::new([mem::take(iommufd_fd)]),
        };
        self.external_fds.insert(0, entry);
    }

    /// # Safety
    ///
    /// A live fd must be exclusively owned by the caller, which transfers it here.
    pub(crate) unsafe fn from_cli(
        value: TupleList<Target, Box<[u64]>>,
    ) -> Result<Self, config::Error> {
        Ok(Self {
            external_fds: value
                .0
                .into_iter()
                .map(|Tuple(target, fds)| {
                    let fds = fds
                        .into_iter()
                        .map(|fd| {
                            // SAFETY: The caller transfers ownership of the inherited CLI descriptors.
                            unsafe { config::take_inherited_fd(fd) }
                        })
                        .collect::<Result<_, _>>()?;
                    Ok(Entry::new(target, fds))
                })
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

#[cfg(test)]
impl From<Vec<(Target, Vec<ExternalFd>)>> for ExternalFds {
    fn from(value: Vec<(Target, Vec<ExternalFd>)>) -> Self {
        let external_fds = value
            .into_iter()
            .map(|(target, fds)| Entry::new(target, fds.into()))
            .collect();
        Self { external_fds }
    }
}

/// Errors that can occur when processing `SCM_RIGHTS` provided file descriptors.
#[derive(Error, Debug, Eq, PartialEq)]
pub enum ScmRightsError {
    // TODO(fd): Remove after the deprecation period for the legacy FD fields.
    /// Legacy FD fields cannot be imported alongside `external_fds`.
    #[error("Cannot combine external_fds with legacy FD fields")]
    MixedFdFormats,
    /// The number of provided file descriptors does not match the request.
    #[error("File descriptor count mismatch for {targets}")]
    FdCountMismatch {
        /// The targets with their expected number of file descriptors.
        targets: String,
        #[source]
        count: FdCount,
    },
}

/// Expected and provided number of file descriptors.
#[derive(Error, Debug, Eq, PartialEq)]
#[error("Expected {expected}, received {actual}")]
pub struct FdCount {
    expected: usize,
    actual: usize,
}

/// Trait to process file descriptors provided by `SCM_RIGHTS`.
///
/// After deserialization in the API, internal file descriptors are invalid.
/// The trait allows updating those stale file descriptors with valid ones provided by `SCM_RIGHTS`.
///
/// ## Implementation note
///
/// `ScmRights::take_fds` must provide file descriptors in the same order `ScmRights::consume_fds` expects them.
pub trait ScmRights {
    /// Consumes `files` and updates all internal file descriptors.
    fn consume_fds(&mut self, files: Vec<File>) -> Result<(), ScmRightsError>;

    /// Takes all file descriptors out of `Self`.
    ///
    /// Preserves the order to allow ingesting the file descriptors again.
    fn take_fds(&mut self) -> Vec<ExternalFd>;
}

impl ScmRights for NetConfig {
    fn consume_fds(&mut self, files: Vec<File>) -> Result<(), ScmRightsError> {
        self.fds = files.into_iter().map(From::from).collect();

        Ok(())
    }

    fn take_fds(&mut self) -> Vec<ExternalFd> {
        mem::take(&mut self.fds).into_vec()
    }
}

impl ScmRights for DeviceConfig {
    fn consume_fds(&mut self, files: Vec<File>) -> Result<(), ScmRightsError> {
        if files.len() > 1 {
            let target = self.pci_common.id.as_ref().map_or_else(
                || "VFIO device".to_owned(),
                |id| Target::Vfio { id: id.clone() }.to_string(),
            );
            Err(ScmRightsError::FdCountMismatch {
                targets: format!("{target} x1"),
                count: FdCount {
                    expected: 1,
                    actual: files.len(),
                },
            })
        } else {
            self.fd = files.into_iter().map(From::from).next().unwrap_or_default();
            Ok(())
        }
    }
    fn take_fds(&mut self) -> Vec<ExternalFd> {
        vec![mem::take(&mut self.fd)]
    }
}

impl ScmRights for VmReceiveMigrationData {
    fn consume_fds(&mut self, files: Vec<File>) -> Result<(), ScmRightsError> {
        // TODO(fd): Remove after the deprecation period for the legacy FD fields.
        if !self.external_fds.is_empty() && (self.vfio_fds.is_some() || self.iommufd_fd.is_some()) {
            return Err(ScmRightsError::MixedFdFormats);
        }
        // TODO(fd): Remove after `vfio_fds` is deprecated and removed.
        self.external_fds
            .import_restored_iommufd_fd(&mut self.iommufd_fd, self.vfio_fds.is_some());

        // TODO(fd): Remove after `vfio_fds` is deprecated and removed.
        self.external_fds
            .import_restored_vfio_configs(&mut self.vfio_fds);

        self.external_fds.consume_fds(files)
    }

    fn take_fds(&mut self) -> Vec<ExternalFd> {
        self.external_fds.take_fds()
    }
}

impl ScmRights for RestoreConfig {
    fn consume_fds(&mut self, files: Vec<File>) -> Result<(), ScmRightsError> {
        // TODO(fd): Remove after the deprecation period for the legacy FD fields.
        if !self.external_fds.is_empty()
            && (self.net_fds.is_some() || self.vfio_fds.is_some() || self.iommufd_fd.is_some())
        {
            return Err(ScmRightsError::MixedFdFormats);
        }
        // TODO(fd): Remove after `iommufd_fd` is deprecated and removed.
        self.external_fds
            .import_restored_iommufd_fd(&mut self.iommufd_fd, self.vfio_fds.is_some());

        // TODO(fd): Remove after `vfio_fds` is deprecated and removed.
        self.external_fds
            .import_restored_vfio_configs(&mut self.vfio_fds);

        // TODO(fd): Remove after `net_fds` is deprecated and removed.
        self.external_fds
            .import_restored_net_configs(&mut self.net_fds);

        self.external_fds.consume_fds(files)
    }

    fn take_fds(&mut self) -> Vec<ExternalFd> {
        self.external_fds.take_fds()
    }
}

impl ScmRights for ExternalFds {
    fn consume_fds(&mut self, mut files: Vec<File>) -> Result<(), ScmRightsError> {
        // Check supplied and expected FD amount match before applying to prevent partial updates.
        // FDs are assigned by position, so a mismatch names all targets.
        let count = FdCount {
            expected: self.expected_fds(),
            actual: files.len(),
        };
        if count.expected != count.actual {
            return Err(ScmRightsError::FdCountMismatch {
                targets: self.targets(),
                count,
            });
        }

        self.external_fds
            .iter_mut()
            .try_for_each(|entry| entry.update_from_scm_rights(&mut files))
    }

    fn take_fds(&mut self) -> Vec<ExternalFd> {
        self.take_fds()
    }
}

/// Errors that can occur when updating file descriptors in a [`VmConfig`].
#[derive(Error, Debug, Eq, PartialEq)]
pub enum UpdateFdsError {
    /// Mismatch between number of expected and actual file descriptor.
    #[error(
        "Mismatch between number of expected and actual file descriptor for {target}: actual: {actual}, expected: {expected}"
    )]
    FdAmountMismatch {
        target: Target,
        expected: usize,
        actual: usize,
    },
    /// Target didn't expect file descriptors.
    #[error("{0} didn't expect file descriptors")]
    UnexpectedFds(Target),
    /// Target without id expected file descriptors.
    #[error("Device with file descriptors needs an id to match them")]
    MissingId,
    /// Missing file descriptors for target.
    #[error("Missing file descriptors for {0}")]
    MissingFds(Target),
    /// Unused file descriptors.
    #[error(
        "File descriptors were unused for: {}",
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    )]
    SuperfluousFds(Vec<Target>),
    /// Duplicate entry.
    #[error("Duplicate entry for {0}")]
    DuplicatedTargetEntry(Target),
    /// VFIO file descriptors require an IOMMU file descriptor.
    #[error("VFIO file descriptors require an IOMMU file descriptor")]
    VfioFdsWithoutIommuFd,
    /// IOMMU file descriptor requires VFIO file descriptors.
    #[error("IOMMU file descriptor requires VFIO file descriptors")]
    IommuFdWithoutVfioFds,
    /// `iommufd_fd` was provided without also enabling the iommufd backend.
    #[error("IOMMU file descriptor was provided without enabling the iommufd backend")]
    IommufdFdRequiresIommufdBackend,
    /// A cgroup file descriptor was provided for vCPUs that have a cgroup path.
    #[error("Cgroup file descriptor cannot be combined with a cgroup path")]
    CgroupFdWithPath,
}

impl VmConfig {
    pub(crate) fn validate_fds(&self, external_fds: &ExternalFds) -> Result<(), UpdateFdsError> {
        let mut to_validate = BTreeSet::new();
        external_fds.external_fds.iter().try_for_each(|entry| {
            if to_validate.insert(entry.target.clone()) {
                Ok(())
            } else {
                Err(UpdateFdsError::DuplicatedTargetEntry(entry.target.clone()))
            }
        })?;

        let iommu_fd = to_validate.contains(&Target::Iommu);
        let vfio_fd = to_validate
            .iter()
            .any(|target| matches!(target, Target::Vfio { .. }));

        self.cpus.validate_fds(external_fds, &mut to_validate)?;

        self.net
            .iter()
            .try_for_each(|net_config| net_config.validate_fds(external_fds, &mut to_validate))?;

        self.devices.iter().try_for_each(|device_config| {
            device_config.validate_fds(external_fds, &mut to_validate)
        })?;

        self.platform.iter().try_for_each(|platform_config| {
            platform_config.validate_fds(external_fds, &mut to_validate)
        })?;

        if vfio_fd && !iommu_fd {
            return Err(UpdateFdsError::VfioFdsWithoutIommuFd);
        }

        if iommu_fd && !vfio_fd {
            return Err(UpdateFdsError::IommuFdWithoutVfioFds);
        }

        if to_validate.is_empty() {
            Ok(())
        } else {
            Err(UpdateFdsError::SuperfluousFds(
                to_validate.into_iter().collect(),
            ))
        }
    }

    pub(crate) fn update_fds(
        &mut self,
        mut external_fds: ExternalFds,
    ) -> Result<(), UpdateFdsError> {
        // Validate before updating to avoid TOCTOU issues.
        self.validate_fds(&external_fds)?;

        self.cpus.update_fds(&mut external_fds)?;

        self.net
            .iter_mut()
            .try_for_each(|net_config| net_config.update_fds(&mut external_fds))?;

        self.devices
            .iter_mut()
            .try_for_each(|device_config| device_config.update_fds(&mut external_fds))?;

        self.platform
            .iter_mut()
            .try_for_each(|platform_config| platform_config.update_fds(&mut external_fds))
    }
}

/// Helper trait for updating file descriptors in [`VmConfig`].
///
/// Should be implemented for members of [`VmConfig`] that carry file descriptors.
pub(crate) trait UpdateFdsComponent {
    /// Checks whether all required file descriptors for this component are present and no more.
    fn validate_fds(
        &self,
        external_fds: &ExternalFds,
        to_validate: &mut BTreeSet<Target>,
    ) -> Result<(), UpdateFdsError>;

    /// Updates all file descriptors of this component.
    fn update_fds(&mut self, external_fds: &mut ExternalFds) -> Result<(), UpdateFdsError>;
}

impl UpdateFdsComponent for CpusConfig {
    fn validate_fds(
        &self,
        external_fds: &ExternalFds,
        to_validate: &mut BTreeSet<Target>,
    ) -> Result<(), UpdateFdsError> {
        let target = Target::CpusCgroup;
        let Some(received_fds) = external_fds.entry(&target) else {
            return Ok(());
        };

        if self.cgroup.is_some() {
            return Err(UpdateFdsError::CgroupFdWithPath);
        }

        if received_fds.fds().len() != 1 {
            return Err(UpdateFdsError::FdAmountMismatch {
                target,
                expected: 1,
                actual: received_fds.fds().len(),
            });
        }

        to_validate.remove(&target);

        Ok(())
    }

    fn update_fds(&mut self, external_fds: &mut ExternalFds) -> Result<(), UpdateFdsError> {
        if let Some(mut received_fds) = external_fds.take_entry(&Target::CpusCgroup) {
            self.cgroup_fd = received_fds
                .take_fds()
                .pop()
                .expect("Should be checked during validation");
        }

        Ok(())
    }
}

impl UpdateFdsComponent for NetConfig {
    fn validate_fds(
        &self,
        external_fds: &ExternalFds,
        to_validate: &mut BTreeSet<Target>,
    ) -> Result<(), UpdateFdsError> {
        let Some(id) = &self.pci_common.id else {
            if !self.fds.is_empty() {
                return Err(UpdateFdsError::MissingId);
            }
            return Ok(());
        };

        let target = Target::Net { id: id.clone() };

        if self.fds.is_empty() {
            return if external_fds.entry(&target).is_some() {
                Err(UpdateFdsError::UnexpectedFds(target))
            } else {
                Ok(())
            };
        }

        let Some(received_fds) = external_fds.entry(&target) else {
            return Err(UpdateFdsError::MissingFds(target));
        };

        if self.fds.len() != received_fds.fds().len() {
            return Err(UpdateFdsError::FdAmountMismatch {
                target,
                expected: self.fds.len(),
                actual: received_fds.fds().len(),
            });
        }

        to_validate.remove(&target);

        Ok(())
    }

    fn update_fds(&mut self, external_fds: &mut ExternalFds) -> Result<(), UpdateFdsError> {
        let Some(id) = self.pci_common.id.as_ref() else {
            if !self.fds.is_empty() {
                return Err(UpdateFdsError::MissingId);
            }
            return Ok(());
        };

        let target = Target::Net { id: id.clone() };

        let Some(mut received_fds) = external_fds.take_entry(&target) else {
            return Ok(());
        };

        self.fds = received_fds.take_fds();

        Ok(())
    }
}

impl UpdateFdsComponent for DeviceConfig {
    fn validate_fds(
        &self,
        external_fds: &ExternalFds,
        to_validate: &mut BTreeSet<Target>,
    ) -> Result<(), UpdateFdsError> {
        let Some(id) = &self.pci_common.id else {
            if self.path.is_none() {
                return Err(UpdateFdsError::MissingId);
            }
            return Ok(());
        };

        let target = Target::Vfio { id: id.clone() };

        match (self.path.is_some(), external_fds.entry(&target)) {
            (true, None) => {
                // Path will be used, nothing to do.
            }
            (true, Some(_)) => {
                return Err(UpdateFdsError::SuperfluousFds(vec![target]));
            }
            (false, None) => {
                return Err(UpdateFdsError::MissingFds(target));
            }
            (false, Some(received_fds)) => {
                if received_fds.fds().len() != 1 {
                    return Err(UpdateFdsError::FdAmountMismatch {
                        target,
                        expected: 1,
                        actual: received_fds.fds().len(),
                    });
                }
            }
        }

        to_validate.remove(&target);

        Ok(())
    }

    fn update_fds(&mut self, external_fds: &mut ExternalFds) -> Result<(), UpdateFdsError> {
        let Some(id) = self.pci_common.id.as_ref() else {
            if self.path.is_none() {
                return Err(UpdateFdsError::MissingId);
            }
            return Ok(());
        };

        let target = Target::Vfio { id: id.clone() };

        let Some(mut received_fds) = external_fds.take_entry(&target) else {
            return Ok(());
        };

        self.fd = received_fds
            .take_fds()
            .into_iter()
            .next()
            .expect("Should be checked during validation");
        self.path = None;

        Ok(())
    }
}

impl UpdateFdsComponent for PlatformConfig {
    fn validate_fds(
        &self,
        external_fds: &ExternalFds,
        to_validate: &mut BTreeSet<Target>,
    ) -> Result<(), UpdateFdsError> {
        let target = Target::Iommu;
        let Some(received_fds) = external_fds.entry(&target) else {
            return Ok(());
        };

        if !self.iommufd {
            return Err(UpdateFdsError::IommufdFdRequiresIommufdBackend);
        }

        match received_fds.fds().len() {
            1 => {
                to_validate.remove(&target);
            }
            len => {
                return Err(UpdateFdsError::FdAmountMismatch {
                    target,
                    expected: 1,
                    actual: len,
                });
            }
        }

        Ok(())
    }

    fn update_fds(&mut self, external_fds: &mut ExternalFds) -> Result<(), UpdateFdsError> {
        if let Some(mut received_fds) = external_fds.take_entry(&Target::Iommu) {
            self.iommufd_fd = received_fds
                .take_fds()
                .into_iter()
                .next()
                .expect("Should be checked during validation");
        }

        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::str::FromStr;
    use std::{assert_matches, mem, slice};

    use option_parser::{OptionParser, TupleList};
    use serde::{Deserialize, Serialize};

    use crate::api::{VmReceiveMigrationConfigError, VmReceiveMigrationData};
    use crate::config::tests::{net_fixture, platform_fixture};
    use crate::config::{
        Error as ConfigError, RestoreConfig, RestoredNetConfig, RestoredVfioConfig,
    };
    use crate::external_fds::{
        Entry, ExternalFds, FdCount, ParseTargetError, ScmRights, ScmRightsError, Target,
        UpdateFdsError,
    };
    use crate::tests::{create_dummy_vm_config, test_fd};
    use crate::vm_config::{
        DeviceConfig, ExternalFd, NetConfig, PciDeviceCommonConfig, PlatformConfig, VmConfig,
    };

    pub(crate) fn net_target(id: &str) -> Target {
        Target::Net { id: id.to_owned() }
    }

    pub(crate) fn vfio_target(id: &str) -> Target {
        Target::Vfio { id: id.to_owned() }
    }

    // Targets of the legacy fixtures below, in the order they get FDs.
    const RECEIVE_TARGETS: &str = "vfio(vfio1) x1, vfio(vfio2) x1, iommu x1";
    const RESTORE_TARGETS: &str =
        "net(net1) x1, net(net2) x5, vfio(vfio1) x1, vfio(vfio2) x1, iommu x1";

    fn vfio_vm_config(device_config_fd: ExternalFd, iommufd: bool) -> Box<VmConfig> {
        let mut vm_config = create_dummy_vm_config();
        vm_config.devices = vec![DeviceConfig {
            pci_common: PciDeviceCommonConfig {
                id: Some("vfio1".to_owned()),
                ..Default::default()
            },
            path: device_config_fd.is_none().then(|| "/dev/vfio/1".into()),
            fd: device_config_fd,
            x_nv_gpudirect_clique: None,
            x_exclude_mmap_bars: Box::new([]),
            iommufd_dev_id: None,
        }];
        vm_config.platform = Some(PlatformConfig {
            iommufd,
            ..platform_fixture()
        });
        vm_config
    }

    #[test]
    fn test_parse_external_fd_target() {
        for (input, expected) in [
            ("net(foo)", net_target("foo")),
            ("vfio(foo)", vfio_target("foo")),
            ("iommu", Target::Iommu),
            ("cpus_cgroup", Target::CpusCgroup),
        ] {
            assert_eq!(expected.to_string(), input);
            assert_eq!(Target::from_str(input), Ok(expected), "{input}");
        }

        for input in ["net()", "vfio()"] {
            assert_eq!(
                Target::from_str(input),
                Err(ParseTargetError::EmptyTarget(input.to_owned())),
                "{input}"
            );
        }

        for input in [
            "net((",
            "net",
            "vfio((",
            "vfio",
            "iommu(foo)",
            "iommu(",
            "cpus_cgroup(foo)",
            "cpus_cgroup(",
            "foo",
        ] {
            assert_eq!(
                Target::from_str(input),
                Err(ParseTargetError::InvalidValue(input.to_owned())),
                "{input}"
            );
        }
    }

    #[test]
    fn parse_external_fds() {
        let files: Vec<_> = (0..4).map(|_| test_fd()).collect();
        let raw_fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();
        let mut parser = OptionParser::new();
        parser.add("external_fds");
        parser
            .parse(&format!(
                "external_fds=[net(1)@[{},{}],net(2)@[{},{}]]",
                raw_fds[0], raw_fds[1], raw_fds[2], raw_fds[3],
            ))
            .unwrap();

        // Transfer ownership to the parsed configuration.
        for file in files {
            let _ = file.into_raw_fd();
        }
        let external_fds =
            // SAFETY: We transferred ownership of the fds to the parsed config.
            unsafe{
            ExternalFds::from_cli(
                parser
                    .convert::<TupleList<Target, Box<[u64]>>>("external_fds")
                    .unwrap()
                    .unwrap(),
            )}
                .unwrap();

        assert_eq!(external_fds.external_fds.len(), 2);
        for (entry, (target, fds)) in external_fds.external_fds.iter().zip([
            (net_target("1"), &raw_fds[..2]),
            (net_target("2"), &raw_fds[2..]),
        ]) {
            assert_eq!(entry.target, target);
            assert_eq!(entry.expected_fds(), 2);
            assert_eq!(
                entry
                    .fds()
                    .iter()
                    .map(|fd| fd.as_ref().unwrap().as_raw_fd())
                    .collect::<Vec<_>>(),
                fds,
            );
        }
    }

    #[test]
    fn parse_external_fds_json() {
        #[derive(Serialize, Deserialize)]
        struct Dummy {
            #[serde(default, flatten)]
            external_fds: ExternalFds,
        }

        let serialized = serde_json::to_string(&Dummy {
            external_fds: ExternalFds {
                external_fds: vec![
                    Entry::new(
                        net_target("1"),
                        Box::new([test_fd().into(), test_fd().into()]),
                    ),
                    Entry::new(
                        net_target("2"),
                        Box::new([test_fd().into(), test_fd().into()]),
                    ),
                ],
            },
        })
        .unwrap();

        assert_eq!(
            serialized,
            r#"{"external_fds":[{"target":{"Net":{"id":"1"}},"expected_fds":2},{"target":{"Net":{"id":"2"}},"expected_fds":2}]}"#
        );

        let external_fds: Dummy = serde_json::from_str(&serialized).unwrap();

        assert_eq!(
            external_fds.external_fds,
            ExternalFds {
                external_fds: vec![
                    Entry {
                        target: net_target("1"),
                        expected_fds: 2,
                        received_fds: Box::new([]),
                    },
                    Entry {
                        target: net_target("2"),
                        expected_fds: 2,
                        received_fds: Box::new([]),
                    },
                ]
            }
        );
    }

    #[test]
    fn external_fds_entry_update() {
        let mut entry = Entry::new(Target::Iommu, Box::new([test_fd().into()]));
        let mut files = vec![test_fd(), test_fd()];
        let file_raw = files[0].as_raw_fd();
        let trailing_file_raw = files[1].as_raw_fd();
        entry.update_from_scm_rights(&mut files).unwrap();
        assert_eq!(
            entry.received_fds[0].as_ref().unwrap().as_raw_fd(),
            file_raw
        );
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].as_raw_fd(), trailing_file_raw);

        let fds: Vec<ExternalFd> = (0..6).map(|_| test_fd().into()).collect();
        let mut entry = Entry::new(
            Target::Net {
                id: "net1".to_owned(),
            },
            fds.clone().into(),
        );
        let file = test_fd();

        let mut files = vec![file];
        assert_eq!(
            entry.update_from_scm_rights(&mut files),
            Err(ScmRightsError::FdCountMismatch {
                targets: "net(net1) x6".to_owned(),
                count: FdCount {
                    expected: 6,
                    actual: 1,
                },
            })
        );
        assert_eq!(*entry.received_fds, fds);
        assert_eq!(files.len(), 1);
    }

    #[test]
    fn external_fds_entry_take_fds() {
        let fd: ExternalFd = test_fd().into();
        let mut entry = Entry {
            target: Target::Iommu,
            expected_fds: 1,
            received_fds: Box::new([fd.clone()]),
        };

        assert_eq!(*entry.take_fds(), [fd]);
        assert!(entry.fds().is_empty());
        assert_eq!(entry.expected_fds(), 1);
    }

    #[test]
    fn external_fds_entry_lifecycle() {
        let target = net_target("net1");
        let fds: Vec<ExternalFd> = (0..3).map(|_| test_fd().into()).collect();
        let mut external_fds: ExternalFds = vec![(target.clone(), fds.clone())].into();

        let expected = Entry {
            target: target.clone(),
            expected_fds: 3,
            received_fds: fds.into(),
        };

        assert!(!external_fds.is_empty());
        assert_eq!(external_fds.entry(&target), Some(&expected));
        assert_eq!(external_fds.take_entry(&target), Some(expected));
        assert_eq!(external_fds.entry(&target), None);
        assert_eq!(external_fds.take_entry(&target), None);
        assert!(external_fds.is_empty());
    }

    #[test]
    fn external_fds_take_fds() {
        let trailing_fds: Vec<ExternalFd> = (0..3).map(|_| test_fd().into()).collect();
        let target = net_target("net1");
        let fds: Vec<ExternalFd> = (0..3).map(|_| test_fd().into()).collect();
        let mut external_fds: ExternalFds = vec![
            (target.clone(), fds.clone()),
            (target, trailing_fds.clone()),
        ]
        .into();

        assert_eq!(external_fds.take_fds(), [fds, trailing_fds].concat());
        assert!(
            external_fds
                .external_fds
                .iter()
                .all(|entry| entry.received_fds.is_empty())
        );
    }

    #[test]
    fn scm_rights_external_fds_count_overflow() {
        let mut external_fds: ExternalFds = serde_json::from_value(serde_json::json!({
            "external_fds": [
                {"target": {"Net": {"id": "net0"}}, "expected_fds": usize::MAX},
                {"target": "Iommu", "expected_fds": 1}
            ]
        }))
        .unwrap();

        assert_eq!(
            external_fds.consume_fds(Vec::new()),
            Err(ScmRightsError::FdCountMismatch {
                targets: format!("net(net0) x{0}, iommu x1", usize::MAX),
                count: FdCount {
                    expected: usize::MAX,
                    actual: 0,
                },
            })
        );
    }

    #[test]
    fn scm_rights_external_fds() {
        let mut external_fds = ExternalFds {
            external_fds: vec![
                Entry::new(Target::Iommu, Box::new([test_fd().into()])),
                Entry::new(
                    net_target("net1"),
                    Box::new([test_fd().into(), test_fd().into()]),
                ),
            ],
        };
        let files = vec![test_fd(), test_fd(), test_fd()];
        let raw_fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();

        external_fds.consume_fds(files).unwrap();
        assert_eq!(
            external_fds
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
                (&Target::Iommu, 1, vec![raw_fds[0]]),
                (&net_target("net1"), 2, vec![raw_fds[1], raw_fds[2]]),
            ]
        );

        let mut external_fds = ExternalFds {
            external_fds: vec![
                Entry::new(
                    net_target("net1"),
                    Box::new([test_fd().into(), test_fd().into(), test_fd().into()]),
                ),
                Entry::new(net_target("net2"), Box::new([])),
                Entry::new(
                    net_target("net3"),
                    Box::new([test_fd().into(), test_fd().into()]),
                ),
            ],
        };
        let files = vec![test_fd(), test_fd(), test_fd(), test_fd(), test_fd()];
        let raw_fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();

        external_fds.consume_fds(files).unwrap();
        assert_eq!(
            external_fds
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
                (
                    &net_target("net1"),
                    3,
                    vec![raw_fds[0], raw_fds[1], raw_fds[2]]
                ),
                (&net_target("net2"), 0, vec![]),
                (&net_target("net3"), 2, vec![raw_fds[3], raw_fds[4]]),
            ]
        );

        let mut external_fds = ExternalFds {
            external_fds: vec![Entry::new(Target::Iommu, Box::new([test_fd().into()]))],
        };
        let files = vec![test_fd(), test_fd()];
        assert_eq!(
            external_fds.consume_fds(files),
            Err(ScmRightsError::FdCountMismatch {
                targets: "iommu x1".to_owned(),
                count: FdCount {
                    expected: 1,
                    actual: 2,
                },
            })
        );
    }

    #[test]
    fn external_fds_import_restored_net_configs() {
        let fd: ExternalFd = test_fd().into();
        let restored_net_config1 = RestoredNetConfig {
            id: "net1".to_owned(),
            num_fds: 1,
            fds: Box::default(),
        };
        let fds2 = vec![ExternalFd::default(), fd.clone()];
        let restored_net_config2 = RestoredNetConfig {
            id: "net2".to_owned(),
            num_fds: 1,
            fds: fds2.clone().into(),
        };
        let fds3 = vec![fd, ExternalFd::default()];
        let restored_net_config3 = RestoredNetConfig {
            id: "net3".to_owned(),
            num_fds: 10,
            fds: fds3.clone().into(),
        };
        let fds4 = vec![ExternalFd::default(), test_fd().into(), test_fd().into()];
        let restored_net_config4 = RestoredNetConfig {
            id: "net4".to_owned(),
            num_fds: 3,
            fds: fds4.clone().into(),
        };
        let restored_net_config5 = RestoredNetConfig {
            id: "net5".to_owned(),
            num_fds: 3,
            fds: Box::default(),
        };
        let restored_net_config6 = RestoredNetConfig {
            id: "net6".to_owned(),
            num_fds: 0,
            fds: Box::default(),
        };
        let mut external_fds = ExternalFds::default();
        external_fds.import_restored_net_configs(&mut Some(Box::new([
            restored_net_config1,
            restored_net_config2,
            restored_net_config3,
            restored_net_config4,
            restored_net_config5,
            restored_net_config6,
        ])));
        assert_eq!(
            external_fds.entries(),
            vec![
                (&net_target("net1"), 1, &[][..]),
                (&net_target("net2"), 1, &fds2),
                (&net_target("net3"), 10, &fds3),
                (&net_target("net4"), 3, &fds4),
                (&net_target("net5"), 3, &[]),
                (&net_target("net6"), 0, &[]),
            ]
        );
    }

    #[test]
    fn external_fds_import_restored_vfio_configs() {
        let fd: ExternalFd = test_fd().into();
        let restored_vfio_config1 = RestoredVfioConfig {
            id: "vfio1".to_owned(),
            fd: ExternalFd::default(),
        };
        let restored_vfio_config2 = RestoredVfioConfig {
            id: "vfio2".to_owned(),
            fd: fd.clone(),
        };
        let mut external_fds = ExternalFds::default();
        external_fds.import_restored_vfio_configs(&mut Some(Box::new([
            restored_vfio_config1,
            restored_vfio_config2,
        ])));
        assert_eq!(
            external_fds.entries(),
            vec![
                (&vfio_target("vfio1"), 1, &[ExternalFd::default()][..]),
                (&vfio_target("vfio2"), 1, &[fd]),
            ]
        );
    }

    #[test]
    fn external_fds_import_restored_iommufd_fd() {
        let mut external_fds = ExternalFds::default();
        external_fds.import_restored_iommufd_fd(&mut ExternalFd::default(), false);
        assert!(external_fds.is_empty());
        external_fds.import_restored_iommufd_fd(&mut ExternalFd::default(), true);
        assert_eq!(
            external_fds.entries(),
            vec![(&Target::Iommu, 1, &[ExternalFd::default()][..])]
        );

        let fd: ExternalFd = test_fd().into();
        let mut imported_fd = fd.clone();
        let mut external_fds = ExternalFds::default();
        external_fds.import_restored_iommufd_fd(&mut imported_fd, false);
        assert!(imported_fd.is_none());
        assert_eq!(external_fds.entries(), vec![(&Target::Iommu, 1, &[fd][..])]);
    }

    #[test]
    fn scm_rights_net_config() {
        let net_config = NetConfig {
            pci_common: Default::default(),
            tap: None,
            ip: None,
            mask: None,
            mac: None,
            host_mac: None,
            mtu: None,
            num_queues: 0,
            queue_size: 0,
            vhost_user: false,
            vhost_socket: None,
            vhost_mode: Default::default(),
            fds: Box::new([]),
            rate_limiter_config: None,
            offload_tso: false,
            offload_ufo: false,
            offload_csum: false,
        };
        {
            let mut net_config = net_config.clone();
            let files = vec![test_fd(), test_fd(), test_fd()];
            let raw_fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();
            net_config.consume_fds(files).unwrap();
            assert_eq!(
                net_config
                    .fds
                    .iter()
                    .map(|fd| fd.as_ref().unwrap().as_raw_fd())
                    .collect::<Vec<_>>(),
                raw_fds
            );
        }
        {
            let mut net_config = net_config.clone();
            net_config.consume_fds(vec![]).unwrap();
            assert!(net_config.fds.is_empty());
        }
    }

    #[test]
    fn scm_rights_device_config() {
        let device_config = DeviceConfig {
            pci_common: Default::default(),
            path: None,
            fd: ExternalFd::default(),
            x_nv_gpudirect_clique: None,
            x_exclude_mmap_bars: Box::new([]),
            iommufd_dev_id: None,
        };

        {
            let mut device_config = device_config.clone();
            let files = vec![test_fd()];
            let raw_fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();
            device_config.consume_fds(files).unwrap();
            assert_eq!(device_config.fd.as_ref().unwrap().as_raw_fd(), raw_fds[0]);
        }
        {
            let mut device_config = device_config.clone();
            let files = vec![test_fd(), test_fd(), test_fd()];
            assert_eq!(
                device_config.consume_fds(files),
                Err(ScmRightsError::FdCountMismatch {
                    targets: "VFIO device x1".to_owned(),
                    count: FdCount {
                        expected: 1,
                        actual: 3,
                    },
                })
            );
        }
        {
            let mut device_config = device_config.clone();
            device_config.consume_fds(vec![]).unwrap();
            assert!(device_config.fd.is_none());
        }
    }

    #[test]
    fn mixed_fd_formats_cli() {
        for legacy_field in ["net_fds", "vfio_fds", "iommufd_fd"] {
            for restore in [true, false] {
                if !restore && legacy_field == "net_fds" {
                    continue;
                }
                let legacy_fd = test_fd().into_raw_fd();
                let new_fd = test_fd().into_raw_fd();
                let legacy = match legacy_field {
                    "net_fds" => format!("net_fds=[net0@[{legacy_fd}]]"),
                    "vfio_fds" => format!("vfio_fds=[vfio0@{legacy_fd}]"),
                    _ => format!("iommufd_fd={legacy_fd}"),
                };
                let fields = format!("{legacy},external_fds=[iommu@[{new_fd}]]");
                if restore {
                    // SAFETY: Each descriptor is exclusively transferred to the parser.
                    let result = unsafe {
                        RestoreConfig::parse(&format!("source_url=file:///tmp/snapshot,{fields}"))
                    };
                    assert_matches!(result, Err(ConfigError::MixedFdFormats));
                } else {
                    // SAFETY: Each descriptor is exclusively transferred to the parser.
                    let result = unsafe {
                        VmReceiveMigrationData::parse(&format!(
                            "receiver_url=unix:/tmp/migration,{fields}"
                        ))
                    };
                    assert_matches!(result, Err(VmReceiveMigrationConfigError::MixedFdFormats));
                }
            }
        }
    }

    #[test]
    fn mixed_fd_formats_json() {
        for legacy in [
            r#""net_fds":[{"id":"net0","num_fds":1}]"#,
            r#""vfio_fds":[{"id":"vfio0"}]"#,
        ] {
            let fields =
                format!(r#"{legacy},"external_fds":[{{"target":"Iommu","expected_fds":1}}]"#);
            let mut restore: RestoreConfig = serde_json::from_str(&format!(
                r#"{{"source_url":"file:///tmp/snapshot",{fields}}}"#
            ))
            .unwrap();
            assert_eq!(
                restore.consume_fds(vec![test_fd(), test_fd()]),
                Err(ScmRightsError::MixedFdFormats)
            );
        }
        let mut receive: VmReceiveMigrationData = serde_json::from_str(
            r#"{"receiver_url":"unix:/tmp/migration","vfio_fds":[{"id":"vfio0"}],"external_fds":[{"target":"Iommu","expected_fds":1}]}"#,
        )
        .unwrap();
        assert_eq!(
            receive.consume_fds(vec![test_fd(), test_fd()]),
            Err(ScmRightsError::MixedFdFormats)
        );

        // Legacy IOMMU numbers are discarded by deserialization; the extra
        // descriptor is rejected by the existing descriptor count check.
        let fields = r#""iommufd_fd":42,"external_fds":[{"target":{"Vfio":{"id":"vfio0"}},"expected_fds":1}]"#;
        let mut restore: RestoreConfig = serde_json::from_str(&format!(
            r#"{{"source_url":"file:///tmp/snapshot",{fields}}}"#
        ))
        .unwrap();
        let mut receive: VmReceiveMigrationData = serde_json::from_str(&format!(
            r#"{{"receiver_url":"unix:/tmp/migration",{fields}}}"#
        ))
        .unwrap();
        for config in [&mut restore as &mut dyn ScmRights, &mut receive] {
            assert_eq!(
                config.consume_fds(vec![test_fd(), test_fd()]),
                Err(ScmRightsError::FdCountMismatch {
                    targets: "vfio(vfio0) x1".to_owned(),
                    count: FdCount {
                        expected: 1,
                        actual: 2,
                    },
                })
            );
        }
    }

    #[test]
    fn scm_rights_legacy_vfio_json() {
        for iommufd_fd in [None, Some(8)] {
            let mut body = serde_json::json!({
                "source_url": "/tmp/snapshot",
                "receiver_url": "tcp:127.0.0.1:1234",
                "vfio_fds": [{"id": "vfio0", "fd": 7}],
            });
            if let Some(fd) = iommufd_fd {
                body["iommufd_fd"] = fd.into();
            }

            let mut restore: RestoreConfig = serde_json::from_value(body.clone()).unwrap();
            let mut receive: VmReceiveMigrationData = serde_json::from_value(body).unwrap();
            for config in [&mut restore as &mut dyn ScmRights, &mut receive] {
                let files = vec![test_fd(), test_fd()];
                let expected: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();
                config.consume_fds(files).unwrap();
                let actual: Vec<_> = config
                    .take_fds()
                    .iter()
                    .map(|fd| fd.as_ref().unwrap().as_raw_fd())
                    .collect();
                assert_eq!(actual, expected);
            }
            assert_eq!(restore.external_fds.entries()[0].0, &vfio_target("vfio0"));
            assert_eq!(restore.external_fds.entries()[1].0, &Target::Iommu);
            assert_eq!(receive.external_fds.entries()[0].0, &vfio_target("vfio0"));
            assert_eq!(receive.external_fds.entries()[1].0, &Target::Iommu);
        }
    }

    #[test]
    fn scm_rights_vm_receive_migration_data() {
        {
            let mut vm_receive_migration_data = VmReceiveMigrationData::default();
            let files = vec![test_fd()];
            assert_eq!(
                vm_receive_migration_data.consume_fds(files),
                Err(ScmRightsError::FdCountMismatch {
                    targets: "no targets".to_owned(),
                    count: FdCount {
                        expected: 0,
                        actual: 1,
                    },
                })
            );
        }

        let vm_receive_migration_data = VmReceiveMigrationData {
            vfio_fds: Some(Box::new([
                RestoredVfioConfig {
                    id: "vfio1".to_owned(),
                    fd: test_fd().into(),
                },
                RestoredVfioConfig {
                    id: "vfio2".to_owned(),
                    fd: test_fd().into(),
                },
            ])),
            iommufd_fd: test_fd().into(),
            ..Default::default()
        };

        {
            let mut vm_receive_migration_data = vm_receive_migration_data.clone();
            let files = vec![test_fd()];
            assert_eq!(
                vm_receive_migration_data.consume_fds(files),
                Err(ScmRightsError::FdCountMismatch {
                    targets: RECEIVE_TARGETS.to_owned(),
                    count: FdCount {
                        expected: 3,
                        actual: 1,
                    },
                })
            );
        }

        {
            let mut vm_receive_migration_data = vm_receive_migration_data.clone();
            let files = vec![test_fd(), test_fd(), test_fd()];
            let raw_fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();

            vm_receive_migration_data.consume_fds(files).unwrap();
            assert_eq!(
                vm_receive_migration_data
                    .external_fds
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
                    (&vfio_target("vfio1"), 1, vec![raw_fds[0]]),
                    (&vfio_target("vfio2"), 1, vec![raw_fds[1]]),
                    (&Target::Iommu, 1, vec![raw_fds[2]]),
                ],
            );
        }

        {
            let mut vm_receive_migration_data = vm_receive_migration_data.clone();
            let files = vec![
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
            ];
            assert_eq!(
                vm_receive_migration_data.consume_fds(files),
                Err(ScmRightsError::FdCountMismatch {
                    targets: RECEIVE_TARGETS.to_owned(),
                    count: FdCount {
                        expected: 3,
                        actual: 7,
                    },
                })
            );
        }
    }

    #[test]
    fn scm_rights_restore_config() {
        {
            let mut restore_config = RestoreConfig::default();
            let files = vec![test_fd()];
            assert_eq!(
                restore_config.consume_fds(files),
                Err(ScmRightsError::FdCountMismatch {
                    targets: "no targets".to_owned(),
                    count: FdCount {
                        expected: 0,
                        actual: 1,
                    },
                })
            );
        }

        let restore_config = RestoreConfig {
            net_fds: Some(Box::new([
                RestoredNetConfig {
                    id: "net1".to_string(),
                    num_fds: 1,
                    fds: Box::new([ExternalFd::default()]),
                },
                RestoredNetConfig {
                    id: "net2".to_string(),
                    num_fds: 5,
                    fds: Box::new([test_fd().into()]),
                },
            ])),
            vfio_fds: Some(Box::new([
                RestoredVfioConfig {
                    id: "vfio1".to_owned(),
                    fd: test_fd().into(),
                },
                RestoredVfioConfig {
                    id: "vfio2".to_owned(),
                    fd: test_fd().into(),
                },
            ])),
            iommufd_fd: test_fd().into(),
            ..Default::default()
        };

        {
            let mut restore_config = restore_config.clone();
            let files = vec![test_fd()];
            assert_eq!(
                restore_config.consume_fds(files),
                Err(ScmRightsError::FdCountMismatch {
                    targets: RESTORE_TARGETS.to_owned(),
                    count: FdCount {
                        expected: 9,
                        actual: 1,
                    },
                })
            );
        }

        {
            let mut restore_config = restore_config.clone();
            let files = vec![
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
            ];
            let raw_fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();

            restore_config.consume_fds(files).unwrap();
            assert_eq!(
                restore_config
                    .external_fds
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
                    (&net_target("net1"), 1, vec![raw_fds[0]]),
                    (
                        &net_target("net2"),
                        5,
                        vec![raw_fds[1], raw_fds[2], raw_fds[3], raw_fds[4], raw_fds[5]]
                    ),
                    (&vfio_target("vfio1"), 1, vec![raw_fds[6]]),
                    (&vfio_target("vfio2"), 1, vec![raw_fds[7]]),
                    (&Target::Iommu, 1, vec![raw_fds[8]]),
                ],
            );
        }

        {
            let mut restore_config = restore_config.clone();
            let files = vec![
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
                test_fd(),
            ];
            assert_eq!(
                restore_config.consume_fds(files),
                Err(ScmRightsError::FdCountMismatch {
                    targets: RESTORE_TARGETS.to_owned(),
                    count: FdCount {
                        expected: 9,
                        actual: 15,
                    },
                })
            );
        }
    }

    #[test]
    fn update_fds_vm_config() {
        let fd1: ExternalFd = test_fd().into();
        {
            let mut vm_config = create_dummy_vm_config();
            let external_fds = ExternalFds::default();
            vm_config.update_fds(external_fds).unwrap();
            assert_eq!(vm_config, create_dummy_vm_config());
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.net = vec![NetConfig {
                pci_common: PciDeviceCommonConfig {
                    id: Some("net1".to_owned()),
                    ..Default::default()
                },
                fds: Box::new([ExternalFd::default()]),
                ..net_fixture()
            }];

            let external_fds = vec![(net_target("net1"), vec![fd1.clone()])].into();
            vm_config.update_fds(external_fds).unwrap();
            assert_eq!(
                &*vm_config.net.first().as_ref().unwrap().fds,
                slice::from_ref(&fd1)
            );
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.net = vec![NetConfig {
                pci_common: PciDeviceCommonConfig {
                    id: Some("net1".to_owned()),
                    ..Default::default()
                },
                fds: Box::new([ExternalFd::default()]),
                ..net_fixture()
            }];

            let external_fds = vec![
                (net_target("net1"), vec![fd1.clone()]),
                (net_target("net1"), vec![fd1.clone()]),
            ]
            .into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::DuplicatedTargetEntry(net_target("net1")))
            );
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.net = vec![NetConfig {
                pci_common: PciDeviceCommonConfig {
                    id: None,
                    ..Default::default()
                },
                fds: Box::new([ExternalFd::default()]),
                ..net_fixture()
            }];

            let external_fds = vec![(net_target("net1"), vec![fd1.clone()])].into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::MissingId)
            );
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.net = vec![NetConfig {
                pci_common: PciDeviceCommonConfig {
                    id: Some("net1".to_owned()),
                    ..Default::default()
                },
                fds: Box::new([]),
                ..net_fixture()
            }];

            let external_fds = vec![(net_target("net1"), vec![fd1.clone()])].into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::UnexpectedFds(net_target("net1")))
            );
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.net = vec![NetConfig {
                pci_common: PciDeviceCommonConfig {
                    id: Some("net1".to_owned()),
                    ..Default::default()
                },
                fds: Box::new([]),
                ..net_fixture()
            }];

            let external_fds = ExternalFds::default();
            let vm_config_expected = vm_config.clone();

            vm_config.update_fds(external_fds).unwrap();

            assert_eq!(vm_config, vm_config_expected);
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.net = vec![NetConfig {
                pci_common: PciDeviceCommonConfig {
                    id: Some("net1".to_owned()),
                    ..Default::default()
                },
                fds: Box::new([ExternalFd::default(), ExternalFd::default()]),
                ..net_fixture()
            }];
            let vm_config_expected = vm_config.clone();

            assert_eq!(
                vm_config.update_fds(ExternalFds::default()),
                Err(UpdateFdsError::MissingFds(net_target("net1")))
            );
            assert_eq!(vm_config, vm_config_expected);

            let external_fds = vec![(net_target("net1"), vec![fd1.clone()])].into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::FdAmountMismatch {
                    target: net_target("net1"),
                    expected: 2,
                    actual: 1,
                })
            );
            assert_eq!(vm_config, vm_config_expected);
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.net = vec![NetConfig {
                pci_common: PciDeviceCommonConfig {
                    id: None,
                    ..Default::default()
                },
                fds: Box::new([ExternalFd::default()]),
                ..net_fixture()
            }];
            let vm_config_expected = vm_config.clone();

            assert_eq!(
                vm_config.update_fds(ExternalFds::default()),
                Err(UpdateFdsError::MissingId)
            );

            assert_eq!(vm_config, vm_config_expected);
        }

        {
            let mut vm_config = create_dummy_vm_config();
            let external_fds = vec![(net_target("net1"), vec![fd1.clone()])].into();

            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::SuperfluousFds(vec![net_target("net1")]))
            );
        }
    }

    #[test]
    fn update_fds_vm_config_cgroup() {
        let fd: ExternalFd = test_fd().into();

        let mut vm_config = create_dummy_vm_config();
        let external_fds = vec![(Target::CpusCgroup, vec![fd.clone()])].into();
        vm_config.update_fds(external_fds).unwrap();
        assert_eq!(vm_config.cpus.cgroup_fd, fd);

        let mut vm_config = create_dummy_vm_config();
        vm_config.cpus.cgroup = Some("/sys/fs/cgroup/vm/vcpus".into());
        let vm_config_expected = vm_config.clone();
        let external_fds = vec![(Target::CpusCgroup, vec![fd.clone()])].into();
        assert_eq!(
            vm_config.update_fds(external_fds),
            Err(UpdateFdsError::CgroupFdWithPath)
        );
        assert_eq!(vm_config, vm_config_expected);

        let mut vm_config = create_dummy_vm_config();
        let external_fds = vec![(Target::CpusCgroup, vec![fd.clone(), fd.clone()])].into();
        assert_eq!(
            vm_config.update_fds(external_fds),
            Err(UpdateFdsError::FdAmountMismatch {
                target: Target::CpusCgroup,
                expected: 1,
                actual: 2,
            })
        );

        let raw_fd = test_fd().into_raw_fd();
        // SAFETY: into_raw_fd transferred exclusive ownership of the descriptor.
        let mut restore = unsafe {
            RestoreConfig::parse(&format!(
                "source_url=file:///tmp/snapshot,external_fds=[cpus_cgroup@[{raw_fd}]]"
            ))
        }
        .unwrap();
        let mut snapshot = create_dummy_vm_config();
        snapshot.cpus.cgroup_fd = fd.clone();
        let mut vm_config: VmConfig =
            serde_json::from_value(serde_json::to_value(snapshot).unwrap()).unwrap();
        vm_config
            .update_fds(mem::take(&mut restore.external_fds))
            .unwrap();
        assert_eq!(
            vm_config.cpus.cgroup_fd.as_ref().unwrap().as_raw_fd(),
            raw_fd
        );

        let raw_fd = test_fd().into_raw_fd();
        // SAFETY: into_raw_fd transferred exclusive ownership of the descriptor.
        let mut receive = unsafe {
            VmReceiveMigrationData::parse(&format!(
                "receiver_url=unix:/tmp/migration,external_fds=[cpus_cgroup@[{raw_fd}]]"
            ))
        }
        .unwrap();
        let mut vm_config = create_dummy_vm_config();
        vm_config
            .update_fds(mem::take(&mut receive.external_fds))
            .unwrap();
        assert_eq!(
            vm_config.cpus.cgroup_fd.as_ref().unwrap().as_raw_fd(),
            raw_fd
        );

        let serialized =
            serde_json::to_string(&ExternalFds::from(vec![(Target::CpusCgroup, vec![fd])]))
                .unwrap();
        assert_eq!(
            serialized,
            r#"{"external_fds":[{"target":"CpusCgroup","expected_fds":1}]}"#
        );
    }

    #[test]
    fn update_fds_iommufd_without_external_fd() {
        for with_device in [false, true] {
            let mut vm_config = vfio_vm_config(ExternalFd::default(), true);
            if !with_device {
                vm_config.devices = vec![];
            }
            // Exercise the deserialization and update used by HTTP VM creation
            // and snapshots with an internally opened IOMMU FD.
            let mut vm_config: VmConfig =
                serde_json::from_value(serde_json::to_value(vm_config).unwrap()).unwrap();
            let expected = vm_config.clone();
            vm_config.update_fds(ExternalFds::default()).unwrap();
            assert_eq!(vm_config, expected);
        }
    }

    #[test]
    fn update_fds_vm_config_vfio_and_iommu() {
        let fd1: ExternalFd = test_fd().into();
        let fd2: ExternalFd = test_fd().into();
        let fd3: ExternalFd = test_fd().into();
        {
            // A pathless device requires an external FD with or without a saved FD.
            for saved_fd in [ExternalFd::default(), test_fd().into()] {
                let mut vm_config = vfio_vm_config(saved_fd, true);
                vm_config.devices[0].path = None;
                let external_fds = vec![
                    (vfio_target("vfio1"), vec![fd1.clone()]),
                    (Target::Iommu, vec![fd2.clone()]),
                ]
                .into();

                vm_config.update_fds(external_fds).unwrap();
                let device_config = &vm_config.devices[0];
                assert_eq!(device_config.fd, fd1);
                assert_eq!(device_config.path, None);
                assert_eq!(vm_config.platform.as_ref().unwrap().iommufd_fd, fd2);
            }
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), true);
            vm_config.devices.insert(
                0,
                DeviceConfig {
                    pci_common: PciDeviceCommonConfig {
                        id: Some("vfio0".to_owned()),
                        ..Default::default()
                    },
                    path: Some("/dev/vfio/0".into()),
                    fd: ExternalFd::default(),
                    x_nv_gpudirect_clique: None,
                    x_exclude_mmap_bars: Box::new([]),
                    iommufd_dev_id: None,
                },
            );
            let external_fds = vec![
                (vfio_target("vfio1"), vec![fd1.clone()]),
                (Target::Iommu, vec![fd2.clone()]),
            ]
            .into();

            vm_config.update_fds(external_fds).unwrap();
            let devices = &vm_config.devices;
            assert_eq!(devices[0].path, Some("/dev/vfio/0".into()));
            assert!(devices[0].fd.is_none());
            assert_eq!(devices[1].path, None);
            assert_eq!(devices[1].fd, fd1);
            assert_eq!(vm_config.platform.as_ref().unwrap().iommufd_fd, fd2);
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), true);
            vm_config.devices[0].pci_common.id = None;
            assert_eq!(
                vm_config.update_fds(ExternalFds::default()),
                Err(UpdateFdsError::MissingId)
            );
        }

        {
            let mut vm_config = vfio_vm_config(ExternalFd::default(), true);
            vm_config.devices[0].pci_common.id = None;
            vm_config.devices[0].path = None;
            let vm_config_expected = vm_config.clone();

            assert_eq!(
                vm_config.update_fds(ExternalFds::default()),
                Err(UpdateFdsError::MissingId)
            );

            assert_eq!(vm_config, vm_config_expected);
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), true);
            let external_fds = vec![
                (vfio_target("vfio1"), vec![fd1.clone(), fd2.clone()]),
                (Target::Iommu, vec![fd3.clone()]),
            ]
            .into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::FdAmountMismatch {
                    target: vfio_target("vfio1"),
                    expected: 1,
                    actual: 2,
                })
            );
        }

        {
            let mut vm_config = vfio_vm_config(ExternalFd::default(), true);
            let external_fds = vec![
                (vfio_target("vfio1"), vec![fd1.clone()]),
                (Target::Iommu, vec![fd2.clone()]),
            ]
            .into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::SuperfluousFds(vec![vfio_target("vfio1")]))
            );
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), true);
            assert_eq!(
                vm_config.update_fds(ExternalFds::default()),
                Err(UpdateFdsError::MissingFds(vfio_target("vfio1")))
            );
        }

        {
            let mut vm_config = vfio_vm_config(ExternalFd::default(), false);
            let vm_config_expected = vm_config.clone();

            vm_config.update_fds(ExternalFds::default()).unwrap();

            assert_eq!(vm_config, vm_config_expected);
        }

        {
            let mut vm_config = vfio_vm_config(ExternalFd::default(), true);
            // Restore and migration remove source paths before FD validation.
            vm_config.devices[0].path = None;
            let vm_config_expected = vm_config.clone();

            assert_eq!(
                vm_config.update_fds(ExternalFds::default()),
                Err(UpdateFdsError::MissingFds(vfio_target("vfio1")))
            );

            assert_eq!(vm_config, vm_config_expected);
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), true);
            let external_fds = vec![(Target::Iommu, vec![fd2.clone()])].into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::MissingFds(vfio_target("vfio1")))
            );
        }

        {
            let mut vm_config = create_dummy_vm_config();
            vm_config.platform = Some(PlatformConfig {
                iommufd: true,
                ..platform_fixture()
            });
            let external_fds = vec![(Target::Iommu, vec![fd1.clone()])].into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::IommuFdWithoutVfioFds)
            );
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), true);
            let external_fds = vec![(vfio_target("vfio1"), vec![fd1.clone()])].into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::VfioFdsWithoutIommuFd)
            );
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), false);
            let external_fds = vec![
                (vfio_target("vfio1"), vec![fd1.clone()]),
                (Target::Iommu, vec![fd2.clone()]),
            ]
            .into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::IommufdFdRequiresIommufdBackend)
            );
        }

        {
            let mut vm_config = vfio_vm_config(test_fd().into(), true);
            let external_fds = vec![
                (vfio_target("vfio1"), vec![fd1.clone()]),
                (Target::Iommu, vec![]),
            ]
            .into();
            assert_eq!(
                vm_config.update_fds(external_fds),
                Err(UpdateFdsError::FdAmountMismatch {
                    target: Target::Iommu,
                    expected: 1,
                    actual: 0,
                })
            );
        }
    }
}
