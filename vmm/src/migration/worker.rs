// Copyright © 2026 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

//! Asynchronous migration worker.
//!
//! The migration worker owns the [`Vm`] while migration is in progress, so the
//! VMM cannot run VM lifecycle operations concurrently. To keep the VM
//! recoverable when thread creation fails, [`MigrationWorker::spawn`] creates
//! the thread before transferring the VM through a zero-capacity
//! (rendezvous-channel). If spawning fails, the VM is returned to the caller in
//! [`MigrationWorkerSpawnError`].

use std::fmt::Debug;
use std::fmt::Formatter;
use std::fmt::{self};
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::{self};
use std::thread;
use std::thread::JoinHandle;

use event_monitor::event;
use log::warn;
use seccompiler::BpfProgram;
use seccompiler::apply_filter;
use vmm_sys_util::eventfd::EventFd;

use crate::Vmm;
use crate::api::VmSendMigrationData;
use crate::migration::MigrationError;
use crate::migration::error::MigrationSendError;
use crate::vm::Vm;
use crate::vm::VmState;

#[derive(thiserror::Error)]
#[error("Migration worker could not be spawned: {spawn_error}")]
pub(crate) struct MigrationWorkerSpawnError {
    pub spawn_error: io::Error,
    pub vm: Vm,
}

impl Debug for MigrationWorkerSpawnError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrationWorkerSpawnError")
            .field("spawn_error", &self.spawn_error)
            .field("vm", &"<VM>")
            .finish()
    }
}

pub(crate) struct MigrationWorkerHandle {
    handle: Option<JoinHandle<MigrationWorkerResult>>,
    cancel_migration: Arc<AtomicBool>,
}

impl MigrationWorkerHandle {
    pub(crate) fn join(mut self) -> MigrationWorkerResult {
        self.handle
            .take()
            .expect("should have thread")
            .join()
            .expect("should join migration worker gracefully")
    }

    pub(crate) fn try_cancel_migration(&self) {
        self.cancel_migration.store(true, Ordering::Release);
    }
}

impl Drop for MigrationWorkerHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            warn!("Migration worker wasn't cleaned up explicitly via join()");
            handle.join().expect("should not be joined already");
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MigrationSeccompFilters {
    pub worker: BpfProgram,
    pub tcp_worker: BpfProgram,
    pub postcopy_server: BpfProgram,
}

pub(crate) struct MigrationWorker {
    // Keep the VM out of the thread closure until spawning succeeds.
    vm_receiver: Receiver<Vm>,
    check_migration_evt: EventFd,
    config: VmSendMigrationData,
    initial_vm_state: VmState,
    seccomp_filters: MigrationSeccompFilters,
    vm_moved_to_destination: bool,
    cancel_migration: Arc<AtomicBool>,
}

impl MigrationWorker {
    /// Drives the migration from its start to its end (success, cancellation,
    /// failure)
    fn run(mut self) -> MigrationWorkerResult {
        let seccomp_res = if self.seccomp_filters.worker.is_empty() {
            Ok(())
        } else {
            apply_filter(&self.seccomp_filters.worker)
                .map_err(MigrationSendError::ApplyWorkerSeccompFilter)
                .map_err(MigrationError::Send)
        };

        let mut vm = self.vm_receiver.recv().expect("VMM should send VM");

        // We can't propagate errors early because of the complex return type,
        // therefore we chain the results together.
        let migration_result = seccomp_res
            .and_then(|()| {
                event!("vm", "migration-starting");
                Vmm::send_migration(
                    &mut vm,
                    &self.config,
                    self.initial_vm_state,
                    &self.seccomp_filters,
                    &mut self.vm_moved_to_destination,
                    &self.cancel_migration,
                )
            })
            .inspect(|_| {
                event!("vm", "migration-finished");
            })
            .inspect_err(|e| match e {
                MigrationError::Cancelled => {
                    event!("vm", "migration-cancelled");
                }
                _ => {
                    event!("vm", "migration-failed");
                }
            });

        // Notify VMM thread to check migration result.
        self.check_migration_evt.write(1).unwrap();

        MigrationWorkerResult {
            vm,
            migration_result,
            initial_vm_state: self.initial_vm_state,
            config: self.config,
            vm_moved_to_destination: self.vm_moved_to_destination,
        }
    }

    /// Spawns a worker to coordinate the migration.
    // All code paths need special care to prevent any panic and thus losing the
    // VM in case of failure.
    #[expect(clippy::result_large_err)]
    pub(crate) fn spawn(
        vm: Vm,
        check_migration_evt: EventFd,
        config: VmSendMigrationData,
        initial_vm_state: VmState,
        seccomp_filters: MigrationSeccompFilters,
    ) -> Result<MigrationWorkerHandle, MigrationWorkerSpawnError> {
        let cancel_migration = Arc::new(AtomicBool::new(false));

        let (vm_sender, vm_receiver) = mpsc::sync_channel(0);
        let worker = MigrationWorker {
            vm_receiver,
            check_migration_evt,
            config,
            initial_vm_state,
            seccomp_filters,
            vm_moved_to_destination: false,
            cancel_migration: Arc::clone(&cancel_migration),
        };

        let inner_handle = match thread::Builder::new()
            .name("migration-worker".into())
            .spawn(move || worker.run())
        {
            Ok(inner_handle) => {
                // The zero-capacity (rendezvous-channel) confirms the worker
                // has taken VM ownership.
                vm_sender
                    .send(vm)
                    .expect("thread should be waiting to receive VM");
                inner_handle
            }
            Err(e) => {
                return Err(MigrationWorkerSpawnError { spawn_error: e, vm });
            }
        };

        Ok(MigrationWorkerHandle {
            handle: Some(inner_handle),
            cancel_migration,
        })
    }
}

/// Return value of [`MigrationWorker`].
pub(crate) struct MigrationWorkerResult {
    /// The VM that was migrated.
    ///
    /// If `migration_result` is `Ok`, the VM is paused and can be deleted
    /// unless `preserve_source` is true, which means the VM is given back
    /// to the VMM in a paused state.
    /// If `Err`, the VM can be resumed and given back to the VMM.
    pub vm: Vm,
    /// The result of [`Vmm::send_migration`].
    pub migration_result: Result<(), MigrationError>,
    pub initial_vm_state: VmState,
    pub config: VmSendMigrationData,
    pub vm_moved_to_destination: bool,
}
