// Copyright © 2022 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::BTreeMap;
use std::io;
use std::process;
use std::result;
use std::sync::Arc;
use std::sync::Mutex;

use event_monitor::event;
use log::debug;
use log::error;
use log::info;
use log::warn;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use util::flatten_error_chain_to_string;
use vhost::VhostBackend;
use vhost::VringConfigData;
use vhost::vdpa::VhostVdpa;
use vhost::vdpa::VhostVdpaIovaRange;
use vhost::vhost_kern::VhostKernFeatures;
use vhost::vhost_kern::vdpa::VhostKernVdpa;
use vhost::vhost_kern::vhost_binding::VHOST;
use vhost::vhost_kern::vhost_binding::VHOST_BACKEND_F_SUSPEND;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use virtio_queue::desc::RawDescriptor;
use vm_allocator::GuestMemoryNotification;
use vm_allocator::GuestRegion;
use vm_device::dma_mapping::DmaMappingPermissions;
use vm_device::dma_mapping::ExternalDmaMapping;
use vm_device::dma_mapping::ExternalDmaMappingError;
use vm_memory::Address;
use vm_memory::GuestAddress;
use vm_memory::GuestAddressSpace;
use vm_memory::GuestMemoryBackend;
use vm_memory::GuestMemoryRegion;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_virtio::AccessPlatform;
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::ioctl::ioctl;
use vmm_sys_util::ioctl_io_nr;

use crate::ActivateError;
use crate::ActivateResult;
use crate::DEVICE_ACKNOWLEDGE;
use crate::DEVICE_DRIVER;
use crate::DEVICE_DRIVER_OK;
use crate::DEVICE_FEATURES_OK;
use crate::FeatureResult;
use crate::GuestMemory;
use crate::VIRTIO_F_ACCESS_PLATFORM;
use crate::VirtioCommon;
use crate::VirtioDevice;
use crate::VirtioInterrupt;
use crate::VirtioInterruptType;
use crate::device::ActivationContext;
use crate::get_host_address_range;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Failed to get interrupt notifier")]
    GetInterruptNotifier(#[source] io::Error),
    #[error("Failed to create EventFd")]
    CreateEventFd(#[source] io::Error),
    #[error("Failed to open vDPA device {path:?}")]
    CreateVhostVdpa {
        path: String,
        #[source]
        source: vhost::Error,
    },
    #[error("Failed to map DMA range")]
    DmaMap(#[source] vhost::Error),
    #[error("Failed to unmap DMA range")]
    DmaUnmap(#[source] vhost::Error),
    #[error("Get virtio configuration size")]
    GetConfigSize(#[source] vhost::Error),
    #[error("Get virtio device identifier")]
    GetDeviceId(#[source] vhost::Error),
    #[error("Failed to get backend specific features")]
    GetBackendFeatures(#[source] vhost::Error),
    #[error("Failed to get virtio features")]
    GetFeatures(#[source] vhost::Error),
    #[error("Failed to get the IOVA range")]
    GetIovaRange(#[source] vhost::Error),
    #[error("Failed to get queue size")]
    GetVringNum(#[source] vhost::Error),
    #[error("Invalid IOVA range: {0}-{1}")]
    InvalidIovaRange(u64, u64),
    #[error("Missing VIRTIO_F_ACCESS_PLATFORM feature")]
    MissingAccessPlatformVirtioFeature,
    #[error("Missing vDPA device")]
    MissingDevice,
    #[error("Failed to set backend specific features")]
    SetBackendFeatures(#[source] vhost::Error),
    #[error("Failed to set backend configuration")]
    SetConfig(#[source] vhost::Error),
    #[error("Failed to set eventfd notifying about a configuration change")]
    SetConfigCall(#[source] vhost::Error),
    #[error("Failed to set virtio features")]
    SetFeatures(#[source] vhost::Error),
    #[error("Failed to set owner")]
    SetOwner(#[source] vhost::Error),
    #[error("Failed to set virtio status")]
    SetStatus(#[source] vhost::Error),
    #[error("Failed to set vring address")]
    SetVringAddr(#[source] vhost::Error),
    #[error("Failed to set vring base")]
    SetVringBase(#[source] vhost::Error),
    #[error("Failed to set vring eventfd when buffer are used")]
    SetVringCall(#[source] vhost::Error),
    #[error("Failed to enable/disable vring")]
    SetVringEnable(#[source] vhost::Error),
    #[error("Failed to set vring eventfd when new descriptors are available")]
    SetVringKick(#[source] vhost::Error),
    #[error("Failed to set vring size")]
    SetVringNum(#[source] vhost::Error),
    #[error("Failed to translate address")]
    TranslateAddress(#[source] io::Error),
    #[error("Can't pause a vDPA device outside live migration")]
    PauseOutsideMigration,
    #[error("Can't resume a vDPA device outside live migration")]
    ResumeOutsideMigration,
    #[error("Can't snapshot a vDPA device outside live migration")]
    SnapshotOutsideMigration,
    #[error("Error suspending vDPA device")]
    Suspend(#[source] vhost::Error),
    #[error("vDPA device can't be suspended")]
    SuspendNotSupported,
    #[error("Error resuming vDPA device")]
    Resume(#[source] io::Error),
}

pub type Result<T> = result::Result<T, Error>;

// Linux vhost UAPI definitions not yet exposed by the vhost crate.
const VHOST_BACKEND_F_RESUME: u64 = 0x5;
ioctl_io_nr!(VHOST_VDPA_RESUME, VHOST, 0x7e);

#[derive(Serialize, Deserialize)]
pub struct VdpaState {
    pub avail_features: u64,
    pub acked_features: u64,
    pub device_type: u32,
    pub iova_range_first: u64,
    pub iova_range_last: u64,
    pub config: Vec<u8>,
    pub queue_sizes: Vec<u16>,
    pub backend_features: u64,
}

pub struct Vdpa {
    common: VirtioCommon,
    id: String,
    vhost: Option<VhostKernVdpa<GuestMemory>>,
    iova_range: VhostVdpaIovaRange,
    enabled_queues: BTreeMap<u16, bool>,
    backend_features: u64,
    migrating: bool,
}

impl Vdpa {
    pub fn new(
        id: String,
        device_path: &str,
        mem: GuestMemory,
        num_queues: u16,
        state: Option<VdpaState>,
    ) -> Result<Self> {
        let mut vhost = VhostKernVdpa::new(device_path, mem).map_err(|e| {
            Error::CreateVhostVdpa {
                path: device_path.to_owned(),
                source: e,
            }
        })?;
        vhost.set_owner().map_err(Error::SetOwner)?;

        let (
            device_type,
            avail_features,
            acked_features,
            queue_sizes,
            iova_range,
            backend_features,
            paused,
        ) = if let Some(state) = state {
            info!("Restoring vDPA {id}");

            vhost.set_backend_features_acked(state.backend_features);
            vhost
                .set_config(0, state.config.as_slice())
                .map_err(Error::SetConfig)?;

            (
                state.device_type,
                state.avail_features,
                state.acked_features,
                state.queue_sizes,
                VhostVdpaIovaRange {
                    first: state.iova_range_first,
                    last: state.iova_range_last,
                },
                state.backend_features,
                false,
            )
        } else {
            let device_type =
                vhost.get_device_id().map_err(Error::GetDeviceId)?;
            let queue_size =
                vhost.get_vring_num().map_err(Error::GetVringNum)?;
            let avail_features =
                vhost.get_features().map_err(Error::GetFeatures)?;
            let backend_features = vhost
                .get_backend_features()
                .map_err(Error::GetBackendFeatures)?;
            vhost.set_backend_features_acked(backend_features);

            let iova_range =
                vhost.get_iova_range().map_err(Error::GetIovaRange)?;

            if avail_features & (1u64 << VIRTIO_F_ACCESS_PLATFORM) == 0 {
                return Err(Error::MissingAccessPlatformVirtioFeature);
            }

            (
                device_type,
                avail_features,
                0,
                vec![queue_size; num_queues as usize],
                iova_range,
                backend_features,
                false,
            )
        };

        Ok(Vdpa {
            common: VirtioCommon {
                device_type,
                queue_sizes,
                avail_features,
                acked_features,
                min_queues: num_queues,
                ..VirtioCommon::new(paused).map_err(Error::CreateEventFd)?
            },
            id,
            vhost: Some(vhost),
            iova_range,
            enabled_queues: BTreeMap::new(),
            backend_features,
            migrating: false,
        })
    }

    fn enable_vrings(&mut self, enable: bool) -> Result<()> {
        let vhost = self.vhost.as_ref().ok_or(Error::MissingDevice)?;

        for (queue_index, enabled) in self.enabled_queues.iter_mut() {
            if *enabled != enable {
                vhost
                    .set_vring_enable(*queue_index as usize, enable)
                    .map_err(Error::SetVringEnable)?;
                *enabled = enable;
            }
        }

        Ok(())
    }

    fn activate_vdpa(
        &mut self,
        virtio_interrupt: &dyn VirtioInterrupt,
        queues: &[(u16, Queue, EventFd)],
    ) -> Result<()> {
        self.vhost
            .as_ref()
            .ok_or(Error::MissingDevice)?
            .set_features(self.common.acked_features)
            .map_err(Error::SetFeatures)?;
        self.vhost
            .as_mut()
            .ok_or(Error::MissingDevice)?
            .set_backend_features(self.backend_features)
            .map_err(Error::SetBackendFeatures)?;

        let access_platform = self.common.access_platform();
        let translate_gpa = |address, size| match access_platform.as_deref() {
            Some(access_platform) => access_platform
                .translate_gpa(address, size)
                .map_err(Error::TranslateAddress),
            None => Ok(address),
        };

        for (queue_index, queue, queue_evt) in queues.iter() {
            let queue_max_size = queue.max_size();
            let queue_size = queue.size();
            self.vhost
                .as_ref()
                .ok_or(Error::MissingDevice)?
                .set_vring_num(*queue_index as usize, queue_size)
                .map_err(Error::SetVringNum)?;

            let config_data = VringConfigData {
                queue_max_size,
                queue_size,
                flags: 0u32,
                desc_table_addr: translate_gpa(
                    queue.desc_table(),
                    u64::from(queue_size) * size_of::<RawDescriptor>() as u64,
                )?,
                used_ring_addr: translate_gpa(
                    queue.used_ring(),
                    4 + u64::from(queue_size) * 8,
                )?,
                avail_ring_addr: translate_gpa(
                    queue.avail_ring(),
                    4 + u64::from(queue_size) * 2,
                )?,
                log_addr: None,
            };

            self.vhost
                .as_ref()
                .ok_or(Error::MissingDevice)?
                .set_vring_addr(*queue_index as usize, &config_data)
                .map_err(Error::SetVringAddr)?;
            self.vhost
                .as_ref()
                .ok_or(Error::MissingDevice)?
                .set_vring_base(*queue_index as usize, 0)
                .map_err(Error::SetVringBase)?;

            if let Some(eventfd) = virtio_interrupt
                .notifier(VirtioInterruptType::Queue(*queue_index))
                .map_err(Error::GetInterruptNotifier)?
            {
                self.vhost
                    .as_ref()
                    .ok_or(Error::MissingDevice)?
                    .set_vring_call(*queue_index as usize, &eventfd)
                    .map_err(Error::SetVringCall)?;
            }

            self.vhost
                .as_ref()
                .ok_or(Error::MissingDevice)?
                .set_vring_kick(*queue_index as usize, queue_evt)
                .map_err(Error::SetVringKick)?;

            self.enabled_queues.insert(*queue_index, false);
        }

        // Setup the config eventfd if there is one
        if let Some(eventfd) = virtio_interrupt
            .notifier(VirtioInterruptType::Config)
            .map_err(Error::GetInterruptNotifier)?
        {
            self.vhost
                .as_ref()
                .ok_or(Error::MissingDevice)?
                .set_config_call(&eventfd)
                .map_err(Error::SetConfigCall)?;
        }

        self.enable_vrings(true)?;

        self.vhost
            .as_ref()
            .ok_or(Error::MissingDevice)?
            .set_status(
                (DEVICE_ACKNOWLEDGE
                    | DEVICE_DRIVER
                    | DEVICE_DRIVER_OK
                    | DEVICE_FEATURES_OK) as u8,
            )
            .map_err(Error::SetStatus)
    }

    fn reset_vdpa(&mut self) -> Result<()> {
        self.enable_vrings(false)?;

        self.vhost
            .as_ref()
            .ok_or(Error::MissingDevice)?
            .set_status(0)
            .map_err(Error::SetStatus)
    }

    /// # SAFETY
    ///
    /// `host_vaddr` must point to `size` bytes of valid memory.
    unsafe fn dma_map(
        &mut self,
        iova: u64,
        size: u64,
        host_vaddr: *const u8,
        readonly: bool,
    ) -> Result<()> {
        let Some(iova_last) = iova.checked_add(size) else {
            return Err(Error::InvalidIovaRange(iova, u64::MAX));
        };
        let Some(iova_last) = iova_last.checked_sub(1) else {
            return Err(Error::InvalidIovaRange(0, 0));
        };
        if iova < self.iova_range.first || iova_last > self.iova_range.last {
            return Err(Error::InvalidIovaRange(iova, iova_last));
        }
        if isize::try_from(size).is_err() {
            return Err(Error::InvalidIovaRange(iova, iova_last));
        }

        self.vhost
            .as_ref()
            .ok_or(Error::MissingDevice)?
            .dma_map(iova, size, host_vaddr, readonly)
            .map_err(Error::DmaMap)
    }

    fn dma_unmap(&self, iova: u64, size: u64) -> Result<()> {
        let Some(iova_last) = iova.checked_add(size) else {
            return Err(Error::InvalidIovaRange(iova, u64::MAX));
        };
        let Some(iova_last) = iova_last.checked_sub(1) else {
            return Err(Error::InvalidIovaRange(0, 0));
        };
        if iova < self.iova_range.first || iova_last > self.iova_range.last {
            return Err(Error::InvalidIovaRange(iova, iova_last));
        }

        self.vhost
            .as_ref()
            .ok_or(Error::MissingDevice)?
            .dma_unmap(iova, size)
            .map_err(Error::DmaUnmap)
    }

    fn state(&self) -> Result<VdpaState> {
        let config_size = self
            .vhost
            .as_ref()
            .ok_or(Error::MissingDevice)?
            .get_config_size()
            .map_err(Error::GetConfigSize)?;
        let mut config = vec![0; config_size as usize];
        self.read_config(0, config.as_mut_slice());

        Ok(VdpaState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
            device_type: self.common.device_type,
            queue_sizes: self.common.queue_sizes.clone(),
            iova_range_first: self.iova_range.first,
            iova_range_last: self.iova_range.last,
            config,
            backend_features: self.backend_features,
        })
    }
}

impl VirtioDevice for Vdpa {
    fn device_type(&self) -> u32 {
        self.common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }

    fn features(&self) -> u64 {
        self.common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }

    fn check_features(&self) -> FeatureResult {
        self.common.check_features()
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let Some(vhost) = &self.vhost else {
            error!("Failed reading virtio config: {}", Error::MissingDevice);
            return;
        };
        if let Err(e) = vhost.get_config(offset as u32, data) {
            error!("Failed reading virtio config: {e}");
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        let Some(vhost) = &self.vhost else {
            error!("Failed writing virtio config: {}", Error::MissingDevice);
            return;
        };
        if let Err(e) = vhost.set_config(offset as u32, data) {
            error!("Failed writing virtio config: {e}");
        }
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            interrupt_cb: virtio_interrupt,
            queues,
            ..
        } = context;
        self.common.check_access_platform()?;
        self.activate_vdpa(virtio_interrupt.as_ref(), &queues)
            .map_err(ActivateError::ActivateVdpa)?;

        self.common.interrupt_cb = Some(virtio_interrupt);

        event!("vdpa", "activated", "id", &self.id);
        Ok(())
    }

    fn reset(&mut self) {
        // Backend reset failures are logged but don't skip local cleanup:
        // reset must converge to fresh state regardless of backend state.
        if let Err(e) = self.reset_vdpa() {
            error!("Failed to reset vhost-vdpa: {e}");
        }

        event!("vdpa", "reset", "id", &self.id);

        // Drop the interrupt callback clone
        self.common.interrupt_cb = None;
    }

    fn set_access_platform(
        &mut self,
        access_platform: Arc<dyn AccessPlatform>,
    ) {
        self.common.set_access_platform(access_platform);
    }

    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }

    fn is_removable(&self) -> bool {
        true
    }
}

impl Pausable for Vdpa {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        if self.migrating {
            Ok(())
        } else {
            Err(ComponentError::Pause(Error::PauseOutsideMigration.into()))
        }
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        if !self.common.pause_common.pause_requested() {
            return Ok(());
        }

        if self.migrating {
            Ok(())
        } else {
            Err(ComponentError::Resume(Error::ResumeOutsideMigration.into()))
        }
    }
}

impl Snapshottable for Vdpa {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        if !self.migrating {
            return Err(ComponentError::Snapshot(
                Error::SnapshotOutsideMigration.into(),
            ));
        }

        let state = self
            .state()
            .map_err(|e| ComponentError::Snapshot(e.into()))?;
        let snapshot = Snapshot::new_from_state(&state)?;

        // Force the vhost handler to be dropped in order to close the vDPA
        // file. This will ensure the device can be accessed if the VM is
        // migrated on the same host machine.
        self.vhost.take();

        Ok(snapshot)
    }
}

impl Migratable for Vdpa {
    fn notify_started_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        if self.backend_features & (1 << VHOST_BACKEND_F_RESUME) == 0 {
            warn!(
                "vDPA device {} isn't capable of being resumed after a failed migration",
                self.id
            );
        }

        // Given there's no way to track dirty pages, we must suspend the
        // device as soon as the migration process starts.
        if self.backend_features & (1 << VHOST_BACKEND_F_SUSPEND) != 0 {
            let vhost = self.vhost.as_ref().ok_or_else(|| {
                ComponentError::StartMigration(Error::MissingDevice.into())
            })?;
            vhost
                .suspend()
                .map_err(Error::Suspend)
                .map_err(|e| ComponentError::StartMigration(e.into()))?;
            self.migrating = true;
            Ok(())
        } else {
            Err(ComponentError::StartMigration(
                Error::SuspendNotSupported.into(),
            ))
        }
    }

    fn notify_failed_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        if !self.migrating {
            return Ok(());
        }

        // Snapshot might have taken the device already.
        let vhost = self.vhost.as_ref().ok_or_else(|| {
            ComponentError::AbortMigration(Error::MissingDevice.into())
        })?;
        // SAFETY: vhost owns a valid vDPA fd and this ioctl takes no arguments.
        if unsafe { ioctl(vhost, VHOST_VDPA_RESUME()) } < 0 {
            return Err(ComponentError::AbortMigration(
                Error::Resume(io::Error::last_os_error()).into(),
            ));
        }
        self.migrating = false;
        Ok(())
    }

    fn notify_completed_migration(
        &mut self,
    ) -> result::Result<(), ComponentError> {
        self.migrating = false;
        Ok(())
    }
}

pub struct VdpaDmaMapping<M: GuestAddressSpace> {
    device: Arc<Mutex<Vdpa>>,
    memory: Arc<M>,
}

impl<M: GuestAddressSpace> VdpaDmaMapping<M> {
    pub fn new(device: Arc<Mutex<Vdpa>>, memory: Arc<M>) -> Self {
        Self { device, memory }
    }
}

impl<M: GuestAddressSpace + Sync + Send> ExternalDmaMapping
    for VdpaDmaMapping<M>
where
    M::M: GuestMemoryBackend,
{
    fn map(
        &self,
        iova: u64,
        gpa: u64,
        size: u64,
        permissions: DmaMappingPermissions,
    ) -> result::Result<(), ExternalDmaMappingError> {
        if permissions == DmaMappingPermissions::None {
            return Ok(());
        }

        let mem = self.memory.memory();
        let guest_addr = GuestAddress(gpa);
        let user_addr =
            get_host_address_range(&*mem, guest_addr, size as usize).map_err(
                |e| ExternalDmaMappingError::Map {
                    iova,
                    gpa,
                    size,
                    source: e.into(),
                },
            )?;

        debug!(
            "DMA map iova 0x{:x}, gpa 0x{:x}, size 0x{:x}, host_addr 0x{:x}",
            iova, gpa, size, user_addr as u64
        );
        // SAFETY: get_host_address_range() guarantees that
        // user_addr points to `size` bytes of memory.
        unsafe {
            self.device
                .lock()
                .unwrap()
                .dma_map(iova, size, user_addr, false)
                .map_err(|e| ExternalDmaMappingError::Map {
                    iova,
                    gpa,
                    size,
                    source: e.into(),
                })
        }
    }

    fn unmap(
        &self,
        iova: u64,
        size: u64,
    ) -> result::Result<(), ExternalDmaMappingError> {
        debug!("DMA unmap iova 0x{iova:x} size 0x{size:x}");
        self.device
            .lock()
            .unwrap()
            .dma_unmap(iova, size)
            .map_err(|e| ExternalDmaMappingError::Unmap {
                iova,
                size,
                source: e.into(),
            })
    }
}

impl<M: GuestAddressSpace + Send + Sync> GuestMemoryNotification
    for VdpaDmaMapping<M>
where
    M::M: GuestMemoryBackend,
{
    fn region_added(&self, region: &GuestRegion) {
        let gpa = region.start_addr().raw_value();
        if let Err(e) =
            self.map(gpa, gpa, region.len(), DmaMappingPermissions::ReadWrite)
        {
            error!("FATAL: vDPA: {}", flatten_error_chain_to_string(&e));
            process::exit(1);
        }
    }

    fn region_removed(&self, region: &GuestRegion) {
        if let Err(e) =
            self.unmap(region.start_addr().raw_value(), region.len())
        {
            error!("FATAL: vDPA: {}", flatten_error_chain_to_string(&e));
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::atomic::AtomicU8;

    use vm_memory::GuestAddress;

    use super::*;
    use crate::GuestMemory;
    use crate::VirtioInterruptType;

    struct NoopInterrupt;

    impl VirtioInterrupt for NoopInterrupt {
        fn trigger(&self, _: VirtioInterruptType) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn activate_requires_access_platform_acknowledgment_before_backend_use() {
        let mut vdpa = Vdpa {
            common: VirtioCommon {
                avail_features: 1u64 << VIRTIO_F_ACCESS_PLATFORM,
                ..VirtioCommon::new(false).unwrap()
            },
            id: "test".to_string(),
            vhost: None,
            iova_range: VhostVdpaIovaRange { first: 0, last: 0 },
            enabled_queues: BTreeMap::new(),
            backend_features: 0,
            migrating: false,
        };
        let context = ActivationContext {
            mem: GuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)])
                .unwrap(),
            interrupt_cb: Arc::new(NoopInterrupt),
            queues: vec![],
            device_status: Arc::new(AtomicU8::new(0)),
            restoring: false,
        };

        assert_matches!(
            vdpa.activate(context),
            Err(ActivateError::AccessPlatformNotAcknowledged)
        );
    }

    // A migration snapshot releases the vDPA device. If the migration fails
    // afterwards, the source VM resumes and the guest can still access it.
    #[test]
    fn guest_access_after_released_device_does_not_panic() {
        let mut vdpa = Vdpa {
            common: VirtioCommon {
                avail_features: 1u64 << VIRTIO_F_ACCESS_PLATFORM,
                acked_features: 1u64 << VIRTIO_F_ACCESS_PLATFORM,
                ..VirtioCommon::new(false).unwrap()
            },
            id: "test".to_string(),
            vhost: None,
            iova_range: VhostVdpaIovaRange { first: 0, last: 0 },
            enabled_queues: BTreeMap::new(),
            backend_features: 0,
            migrating: false,
        };
        let context = ActivationContext {
            mem: GuestMemory::from_ranges(&[(GuestAddress(0), 0x10000)])
                .unwrap(),
            interrupt_cb: Arc::new(NoopInterrupt),
            queues: vec![],
            device_status: Arc::new(AtomicU8::new(0)),
            restoring: false,
        };

        let mut config = [0u8; 4];
        vdpa.read_config(0, &mut config);
        vdpa.write_config(0, &config);
        vdpa.reset();
        assert_matches!(
            vdpa.activate(context),
            Err(ActivateError::ActivateVdpa(Error::MissingDevice))
        );
    }
}
