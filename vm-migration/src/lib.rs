// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//

use std::any::type_name;
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::{io, result};

pub use context::{
    CompletedMigrationContext, DowntimeContext, MemoryMigrationContext, MigrationContextError,
    OngoingMigrationContext,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::protocol::MemoryRangeTable;

mod bitpos_iterator;
mod context;
pub mod protocol;
pub mod tls;

#[derive(Error, Debug)]
pub enum UffdError {
    #[error("Snapshot ranges are not page-aligned")]
    UnalignedRanges,

    #[error("Failed to create userfaultfd")]
    Create(#[source] io::Error),

    #[error("Cannot translate GPA {gpa:#x} to host address")]
    GpaTranslation {
        gpa: u64,
        #[source]
        source: vm_memory::GuestMemoryError,
    },

    #[error("Failed to register region at {addr:#x}+{len:#x}")]
    Register {
        addr: u64,
        len: u64,
        #[source]
        source: io::Error,
    },

    #[error("Region at {addr:#x}+{len:#x} missing COPY/WAKE support")]
    MissingIoctlSupport { addr: u64, len: u64 },

    #[error("Failed to configure socket")]
    SetSocket(#[source] io::Error),

    #[error("Failed to spawn handler thread")]
    SpawnThread(#[source] io::Error),

    #[error("Handler {index} terminated before startup completed")]
    HandlerStartup { index: usize },

    #[error("Handler failed after startup")]
    HandlerFailed(#[source] io::Error),
}

#[derive(Error, Debug)]
enum SnapshotDataError {
    #[error("Error deserialising the {type_name} state")]
    Deserialize {
        /// See [`std::any::type_name()`].
        type_name: &'static str,
        #[source]
        source: serde_json::Error,
    },

    #[error("Error serialising")]
    Serialize(#[source] serde_json::Error),

    #[error("Missing snapshot data for the {type_name} state")]
    Missing {
        /// See [`std::any::type_name()`].
        type_name: &'static str,
    },
}

#[derive(Error, Debug)]
pub enum MigratableError {
    #[error("Failed to pause migratable component")]
    Pause(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to resume migratable component")]
    Resume(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to snapshot migratable component")]
    Snapshot(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to restore migratable component")]
    Restore(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to send migratable component snapshot")]
    MigrateSend(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to receive migratable component snapshot")]
    MigrateReceive(#[source] Box<dyn StdError + Send + Sync>),

    #[error("On-demand restore failed")]
    OnDemandRestore(#[source] UffdError),

    #[error("Socket error")]
    MigrateSocket(#[source] io::Error),

    #[error("Failed to start dirty logging for migratable component")]
    StartDirtyLog(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to stop dirty logging for migratable component")]
    StopDirtyLog(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to retrieve dirty ranges for migratable component")]
    DirtyLog(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to start migration for migratable component")]
    StartMigration(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to abort migration for migratable component")]
    AbortMigration(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Failed to complete migration for migratable component")]
    CompleteMigration(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Migration was cancelled")]
    Cancelled,

    #[error("Failed to release a disk lock")]
    UnlockError(#[source] Box<dyn StdError + Send + Sync>),

    #[error("Lifecycle operation skipped for disconnected component {0}")]
    DeviceDisconnected(String),

    #[error("Failed to pause migratable component {id:?}")]
    PauseComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to resume migratable component {id:?}")]
    ResumeComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to snapshot migratable component {id:?}")]
    SnapshotComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to start dirty logging for migratable component {id:?}")]
    StartDirtyLogComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to stop dirty logging for migratable component {id:?}")]
    StopDirtyLogComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to retrieve dirty ranges for migratable component {id:?}")]
    DirtyLogComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to start migration for migratable component {id:?}")]
    StartMigrationComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to abort migration for migratable component {id:?}")]
    AbortMigrationComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Failed to complete migration for migratable component {id:?}")]
    CompleteMigrationComponent {
        id: String,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },

    #[error("Error setting up a TLS-encrypted connection")]
    Tls(#[source] tls::TlsError),

    #[error("The request conflicts with current state")]
    Conflict(#[source] Box<dyn StdError + Send + Sync>),
}

/// A Pausable component can be paused and resumed.
pub trait Pausable {
    /// Pause the component.
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }

    /// Resume the component.
    fn resume(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }
}

/// A Snapshottable component snapshot section.
///
/// Migratable component can split their migration snapshot into
/// separate sections.
/// Splitting a component migration data into different sections
/// allows for easier and forward compatible extensions.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct SnapshotData {
    state: String,
}

impl SnapshotData {
    /// Generate the state data from the snapshot data
    pub fn to_state<'a, T>(&'a self) -> Result<T, MigratableError>
    where
        T: Deserialize<'a>,
    {
        serde_json::from_str(&self.state)
            .map_err(|source| SnapshotDataError::Deserialize {
                type_name: type_name::<T>(),
                source,
            })
            .map_err(|e| MigratableError::Restore(e.into()))
    }

    /// Create from state that can be serialized
    pub fn new_from_state<T>(state: &T) -> Result<Self, MigratableError>
    where
        T: Serialize,
    {
        let state = serde_json::to_string(state)
            .map_err(SnapshotDataError::Serialize)
            .map_err(|e| MigratableError::Snapshot(e.into()))?;

        Ok(SnapshotData { state })
    }
}

/// Data structure to describe snapshot data
///
/// A Snapshottable component's snapshot is a tree of snapshots, where leaves
/// contain the snapshot data. Nodes of this tree track all their children
/// through the snapshots field, which is basically their sub-components.
/// Leaves will typically have an empty snapshots map, while nodes usually
/// carry an empty snapshot_data.
///
/// For example, a device manager snapshot is the composition of all its
/// devices snapshots. The device manager Snapshot would have no snapshot_data
/// but one Snapshot child per tracked device. Then each device's Snapshot
/// would carry an empty snapshots map but a map of SnapshotData, i.e.
/// the actual device snapshot data.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Snapshot {
    /// The Snapshottable component snapshots.
    pub snapshots: BTreeMap<String, Snapshot>,

    /// The Snapshottable component's snapshot data.
    /// A map of snapshot sections, indexed by the section ids.
    pub snapshot_data: Option<SnapshotData>,
}

impl Snapshot {
    pub fn from_data(data: SnapshotData) -> Self {
        Snapshot {
            snapshot_data: Some(data),
            ..Default::default()
        }
    }

    /// Create from state that can be serialized
    pub fn new_from_state<T>(state: &T) -> Result<Self, MigratableError>
    where
        T: Serialize,
    {
        Ok(Snapshot::from_data(SnapshotData::new_from_state(state)?))
    }

    /// Add a sub-component's Snapshot to the Snapshot.
    pub fn add_snapshot(&mut self, id: String, snapshot: Snapshot) {
        self.snapshots.insert(id, snapshot);
    }

    /// Generate the state data from the snapshot
    pub fn to_state<'a, T>(&'a self) -> Result<T, MigratableError>
    where
        T: Deserialize<'a>,
    {
        self.snapshot_data
            .as_ref()
            .ok_or_else(|| SnapshotDataError::Missing {
                type_name: type_name::<T>(),
            })
            .map_err(|e| MigratableError::Restore(e.into()))?
            .to_state()
    }
}

pub fn snapshot_from_id<'a>(snapshot: Option<&'a Snapshot>, id: &str) -> Option<&'a Snapshot> {
    snapshot.and_then(|s| s.snapshots.get(id))
}

pub fn state_from_id<'a, T>(s: Option<&'a Snapshot>, id: &str) -> Result<Option<T>, MigratableError>
where
    T: Deserialize<'a>,
{
    if let Some(s) = s.as_ref() {
        s.snapshots.get(id).map(|s| s.to_state()).transpose()
    } else {
        Ok(None)
    }
}

/// A snapshottable component can be snapshotted.
pub trait Snapshottable: Pausable {
    /// The snapshottable component id.
    fn id(&self) -> String {
        String::new()
    }

    /// Take a component snapshot.
    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Ok(Snapshot::default())
    }
}

/// A transportable component can be sent or receive to a specific URL.
///
/// This trait is meant to be used for component that have custom
/// transport handlers.
pub trait Transportable: Pausable + Snapshottable {
    /// Send a component snapshot.
    ///
    /// # Arguments
    ///
    /// * `snapshot` - The migratable component snapshot to send.
    /// * `destination_url` - The destination URL to send the snapshot to. This
    ///   could be an HTTP endpoint, a TCP address or a local file.
    fn send(
        &self,
        _snapshot: &Snapshot,
        _destination_url: &str,
    ) -> result::Result<(), MigratableError> {
        Ok(())
    }

    /// Receive a component snapshot.
    ///
    /// # Arguments
    ///
    /// * `source_url` - The source URL to fetch the snapshot from. This could be an HTTP
    ///   endpoint, a TCP address or a local file.
    fn recv(&self, _source_url: &str) -> result::Result<Snapshot, MigratableError> {
        Ok(Snapshot::default())
    }
}

/// Trait to define shared behaviors of components that can be migrated
///
/// Examples are device, CPU, RAM, etc.
/// All migratable components are paused before being snapshotted, and then
/// eventually resumed. Thus any Migratable component must be both Pausable
/// and Snapshottable.
/// Moreover a migratable component can be transported to a remote or local
/// destination and thus must be Transportable.
pub trait Migratable: Send + Pausable + Snapshottable + Transportable {
    fn start_dirty_log(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }

    fn stop_dirty_log(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }

    fn dirty_log(&mut self) -> result::Result<MemoryRangeTable, MigratableError> {
        Ok(MemoryRangeTable::default())
    }

    fn notify_started_migration(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }

    fn notify_failed_migration(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }

    fn notify_completed_migration(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }
}
