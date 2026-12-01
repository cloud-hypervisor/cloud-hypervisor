// Portions Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 - 2021 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//

use std::array;
use std::ops::{Range, RangeInclusive};
use std::sync::{Arc, Mutex};

use acpi_tables::{Aml, aml};
use arch::layout;
use log::info;
use pci::{DeviceRelocation, PciBdf, PciBus, PciConfigMmio, PciRoot};
#[cfg(target_arch = "x86_64")]
use pci::{PCI_CONFIG_IO_PORT, PCI_CONFIG_IO_PORT_SIZE, PciConfigIo, PciConfigIoState};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vm_allocator::AddressAllocator;
use vm_device::BusDeviceSync;

use crate::device_manager::{
    AddressManager, DeviceManagerError, DeviceManagerResult, PciBarManager,
};

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct PciSegmentState {
    pci_devices_up: u32,
    pci_devices_down: u32,
}

pub(crate) struct PciSegment {
    pub(crate) id: u16,
    pub(crate) pci_bus: Arc<Mutex<PciBus>>,
    pub(crate) pci_config_mmio: Arc<Mutex<PciConfigMmio>>,
    pub(crate) mmio_config_address: u64,
    pub(crate) proximity_domain: u32,

    #[cfg(target_arch = "x86_64")]
    pub(crate) pci_config_io: Option<Arc<Mutex<PciConfigIo>>>,

    // Bitmap of PCI devices to hotplug.
    pub(crate) pci_devices_up: u32,
    // Bitmap of PCI devices to hotunplug.
    pub(crate) pci_devices_down: u32,
    pub(crate) slots: [PciDevSlot; 32],
    // List of allocated IRQs for each PCI slot.
    pub(crate) pci_irq_slots: [u8; 32],

    // Device memory covered by this segment
    pub(crate) start_of_mem32_area: u64,
    pub(crate) end_of_mem32_area: u64,

    pub(crate) start_of_mem64_area: u64,
    pub(crate) end_of_mem64_area: u64,
    reserved_ranges: Vec<Range<u64>>,

    pub(crate) mem32_allocator: Arc<Mutex<AddressAllocator>>,
    pub(crate) mem64_allocator: Arc<Mutex<AddressAllocator>>,
}

/// Return the ranges of the inclusive `range` available around the
/// reserved ranges, which are sorted by start.
fn available_ranges(
    range: RangeInclusive<u64>,
    reserved: &[Range<u64>],
) -> Vec<RangeInclusive<u64>> {
    let (mut start, end) = range.into_inner();
    let mut ranges = Vec::new();
    for reserved_range in reserved {
        if reserved_range.end <= start || reserved_range.start > end {
            continue;
        }
        if reserved_range.start > start {
            ranges.push(start..=reserved_range.start - 1);
        }
        if reserved_range.end > end {
            return ranges;
        }
        start = reserved_range.end;
    }
    ranges.push(start..=end);
    ranges
}

impl PciSegment {
    pub(crate) fn state(&self) -> PciSegmentState {
        PciSegmentState {
            pci_devices_up: self.pci_devices_up,
            pci_devices_down: self.pci_devices_down,
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: u16,
        numa_node: u32,
        address_manager: &Arc<AddressManager>,
        pci_bar_manager: &Arc<PciBarManager>,
        mem32_allocator: Arc<Mutex<AddressAllocator>>,
        mem64_allocator: Arc<Mutex<AddressAllocator>>,
        reserved_ranges: &[Range<u64>],
        pci_irq_slots: &[u8; 32],
        state: Option<PciSegmentState>,
    ) -> DeviceManagerResult<PciSegment> {
        let state = state.unwrap_or_default();
        let pci_root = (id == 0).then(|| PciRoot::new(None));
        let pci_bus = Arc::new(Mutex::new(PciBus::new(
            pci_root,
            Arc::clone(pci_bar_manager) as Arc<dyn DeviceRelocation>,
        )));

        let pci_config_mmio = Arc::new(Mutex::new(PciConfigMmio::new(Arc::clone(&pci_bus))));
        let mmio_config_address =
            layout::PCI_MMCONFIG_START.0 + layout::PCI_MMIO_CONFIG_SIZE_PER_SEGMENT * id as u64;

        address_manager
            .mmio_bus
            .insert(
                Arc::clone(&pci_config_mmio) as Arc<dyn BusDeviceSync>,
                mmio_config_address,
                layout::PCI_MMIO_CONFIG_SIZE_PER_SEGMENT,
            )
            .map_err(DeviceManagerError::BusError)?;

        let (start_of_mem32_area, end_of_mem32_area) = {
            let allocator = mem32_allocator.lock().unwrap();
            (allocator.base().0, allocator.end().0)
        };

        let (start_of_mem64_area, end_of_mem64_area) = {
            let allocator = mem64_allocator.lock().unwrap();
            (allocator.base().0, allocator.end().0)
        };
        if available_ranges(start_of_mem64_area..=end_of_mem64_area, reserved_ranges).is_empty() {
            return Err(DeviceManagerError::PciSegmentMmioAperture(id));
        }

        let segment = PciSegment {
            id,
            pci_bus,
            pci_config_mmio,
            mmio_config_address,
            proximity_domain: numa_node,
            pci_devices_up: state.pci_devices_up,
            pci_devices_down: state.pci_devices_down,
            #[cfg(target_arch = "x86_64")]
            pci_config_io: None,
            mem32_allocator,
            mem64_allocator,
            start_of_mem32_area,
            end_of_mem32_area,
            start_of_mem64_area,
            end_of_mem64_area,
            reserved_ranges: reserved_ranges.to_vec(),
            slots: array::from_fn(|device_id| PciDevSlot {
                device_id: device_id as u8,
                ejectable: true,
            }),
            pci_irq_slots: *pci_irq_slots,
        };

        info!(
            "Adding PCI segment: id={}, PCI MMIO config address: 0x{:x}, mem32 area [0x{:x}-0x{:x}], mem64 area [0x{:x}-0x{:x}]",
            segment.id,
            segment.mmio_config_address,
            segment.start_of_mem32_area,
            segment.end_of_mem32_area,
            segment.start_of_mem64_area,
            segment.end_of_mem64_area
        );
        Ok(segment)
    }

    #[cfg(target_arch = "x86_64")]
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new_default_segment(
        address_manager: &Arc<AddressManager>,
        pci_bar_manager: &Arc<PciBarManager>,
        mem32_allocator: Arc<Mutex<AddressAllocator>>,
        mem64_allocator: Arc<Mutex<AddressAllocator>>,
        reserved_ranges: &[Range<u64>],
        pci_irq_slots: &[u8; 32],
        pci_config_io_state: Option<PciConfigIoState>,
        state: Option<PciSegmentState>,
    ) -> DeviceManagerResult<PciSegment> {
        let mut segment = Self::new(
            0,
            0,
            address_manager,
            pci_bar_manager,
            mem32_allocator,
            mem64_allocator,
            reserved_ranges,
            pci_irq_slots,
            state,
        )?;
        let pci_config_io = Arc::new(Mutex::new(PciConfigIo::new(
            Arc::clone(&segment.pci_bus),
            pci_config_io_state,
        )));

        address_manager
            .io_bus
            .insert(
                Arc::clone(&pci_config_io) as Arc<dyn BusDeviceSync>,
                PCI_CONFIG_IO_PORT,
                PCI_CONFIG_IO_PORT_SIZE,
            )
            .map_err(DeviceManagerError::BusError)?;

        segment.pci_config_io = Some(pci_config_io);

        Ok(segment)
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    pub(crate) fn new_default_segment(
        address_manager: &Arc<AddressManager>,
        pci_bar_manager: &Arc<PciBarManager>,
        mem32_allocator: Arc<Mutex<AddressAllocator>>,
        mem64_allocator: Arc<Mutex<AddressAllocator>>,
        reserved_ranges: &[Range<u64>],
        pci_irq_slots: &[u8; 32],
        state: Option<PciSegmentState>,
    ) -> DeviceManagerResult<PciSegment> {
        Self::new(
            0,
            0,
            address_manager,
            pci_bar_manager,
            mem32_allocator,
            mem64_allocator,
            reserved_ranges,
            pci_irq_slots,
            state,
        )
    }

    /// Reserves a device ID on this PCI segment, marking it as in-use
    /// so that automatic allocation will not use it.
    pub(crate) fn reserve_device_id(&self, device_id: u8) -> DeviceManagerResult<()> {
        self.pci_bus
            .lock()
            .unwrap()
            .reserve_device_id(device_id)
            .map_err(DeviceManagerError::ReservePciDeviceId)?;
        Ok(())
    }

    /// Allocates a device's ID on this PCI segment.
    ///
    /// - `device_id`: Device ID to request for allocation
    ///
    /// ## Errors
    /// * [`DeviceManagerError::AllocatePciDeviceId`] if device ID
    ///   allocation on the bus fails.
    pub(crate) fn allocate_device_id(&self, device_id: Option<u8>) -> DeviceManagerResult<PciBdf> {
        Ok(PciBdf::new(
            self.id,
            0,
            self.pci_bus
                .lock()
                .unwrap()
                .allocate_device_id(device_id)
                .map_err(DeviceManagerError::AllocatePciDeviceId)?,
            0,
        ))
    }

    pub(crate) fn reserve_legacy_interrupts_for_pci_devices(
        address_manager: &Arc<AddressManager>,
        pci_irq_slots: &mut [u8; 32],
    ) -> DeviceManagerResult<()> {
        // Reserve 8 IRQs which will be shared across all PCI devices.
        let num_irqs = 8;
        let mut irqs: Vec<u8> = Vec::new();
        for _ in 0..num_irqs {
            irqs.push(
                address_manager
                    .allocator
                    .lock()
                    .unwrap()
                    .allocate_irq()
                    .map_err(DeviceManagerError::AllocateIrq)? as u8,
            );
        }

        // There are 32 devices on the PCI bus, let's assign them an IRQ.
        for i in 0..32 {
            pci_irq_slots[i] = irqs[i % num_irqs];
        }

        Ok(())
    }

    #[cfg(test)]
    /// Creates a PciSegment without the need for an [`AddressManager`]
    /// or a [`PciBarManager`] for testing purpose.
    ///
    /// A [`PciBarManager`] would otherwise be required to create
    /// [`PciBus`] instances. Instead, we use any struct that implements
    /// [`DeviceRelocation`] to instantiate a [`PciBus`].
    fn new_without_address_manager(
        id: u16,
        numa_node: u32,
        mem32_allocator: Arc<Mutex<AddressAllocator>>,
        mem64_allocator: Arc<Mutex<AddressAllocator>>,
        reserved_ranges: &[Range<u64>],
        pci_irq_slots: &[u8; 32],
        device_reloc: &Arc<dyn DeviceRelocation>,
    ) -> DeviceManagerResult<Self> {
        let pci_root = (id == 0).then(|| PciRoot::new(None));
        let pci_bus = Arc::new(Mutex::new(PciBus::new(pci_root, Arc::clone(device_reloc))));

        let pci_config_mmio = Arc::new(Mutex::new(PciConfigMmio::new(Arc::clone(&pci_bus))));
        let mmio_config_address =
            layout::PCI_MMCONFIG_START.0 + layout::PCI_MMIO_CONFIG_SIZE_PER_SEGMENT * id as u64;

        let (start_of_mem32_area, end_of_mem32_area) = {
            let allocator = mem32_allocator.lock().unwrap();
            (allocator.base().0, allocator.end().0)
        };

        let (start_of_mem64_area, end_of_mem64_area) = {
            let allocator = mem64_allocator.lock().unwrap();
            (allocator.base().0, allocator.end().0)
        };
        if available_ranges(start_of_mem64_area..=end_of_mem64_area, reserved_ranges).is_empty() {
            return Err(DeviceManagerError::PciSegmentMmioAperture(id));
        }

        let segment = PciSegment {
            id,
            pci_bus,
            pci_config_mmio,
            mmio_config_address,
            proximity_domain: numa_node,
            pci_devices_up: 0,
            pci_devices_down: 0,
            #[cfg(target_arch = "x86_64")]
            pci_config_io: None,
            mem32_allocator,
            mem64_allocator,
            start_of_mem32_area,
            end_of_mem32_area,
            start_of_mem64_area,
            end_of_mem64_area,
            reserved_ranges: reserved_ranges.to_vec(),
            slots: array::from_fn(|device_id| PciDevSlot {
                device_id: device_id as u8,
                ejectable: true,
            }),
            pci_irq_slots: *pci_irq_slots,
        };

        info!(
            "Adding PCI segment: id={}, PCI MMIO config address: 0x{:x}, mem32 area [0x{:x}-0x{:x}], mem64 area [0x{:x}-0x{:x}]",
            segment.id,
            segment.mmio_config_address,
            segment.start_of_mem32_area,
            segment.end_of_mem32_area,
            segment.start_of_mem64_area,
            segment.end_of_mem64_area
        );
        Ok(segment)
    }
}

pub(crate) struct PciDevSlot {
    pub(crate) device_id: u8,
    pub(crate) ejectable: bool,
}

impl Aml for PciDevSlot {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        let sun = self.device_id;
        let adr: u32 = (self.device_id as u32) << 16;
        if self.ejectable {
            aml::Device::new(
                format!("S{:03}", self.device_id).as_str().into(),
                vec![
                    &aml::Name::new("_SUN".into(), &sun),
                    &aml::Name::new("_ADR".into(), &adr),
                    &aml::Method::new(
                        "_EJ0".into(),
                        1,
                        true,
                        vec![&aml::MethodCall::new(
                            "\\_SB_.PHPR.PCEJ".into(),
                            vec![&aml::Path::new("_SUN"), &aml::Path::new("_SEG")],
                        )],
                    ),
                ],
            )
            .to_aml_bytes(sink);
        } else {
            aml::Device::new(
                format!("S{:03}", self.device_id).as_str().into(),
                vec![
                    &aml::Name::new("_SUN".into(), &sun),
                    &aml::Name::new("_ADR".into(), &adr),
                ],
            )
            .to_aml_bytes(sink);
        }
    }
}

struct PciDevSlotNotify {
    device_id: u8,
}

impl Aml for PciDevSlotNotify {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        let device_id_mask: u32 = 1 << self.device_id;
        let object = aml::Path::new(&format!("S{:03}", self.device_id));
        aml::And::new(&aml::Local(0), &aml::Arg(0), &device_id_mask).to_aml_bytes(sink);
        aml::If::new(
            &aml::Equal::new(&aml::Local(0), &device_id_mask),
            vec![&aml::Notify::new(&object, &aml::Arg(1))],
        )
        .to_aml_bytes(sink);
    }
}

struct PciDevSlotMethods {}

impl Aml for PciDevSlotMethods {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        let mut device_notifies = Vec::new();
        for device_id in 0..32 {
            device_notifies.push(PciDevSlotNotify { device_id });
        }

        let mut device_notifies_refs: Vec<&dyn Aml> = Vec::new();
        for device_notify in device_notifies.iter() {
            device_notifies_refs.push(device_notify);
        }

        aml::Method::new("DVNT".into(), 2, true, device_notifies_refs).to_aml_bytes(sink);
        aml::Method::new(
            "PCNT".into(),
            0,
            true,
            vec![
                &aml::Acquire::new("\\_SB_.PHPR.BLCK".into(), 0xffff),
                &aml::Store::new(&aml::Path::new("\\_SB_.PHPR.PSEG"), &aml::Path::new("_SEG")),
                &aml::MethodCall::new(
                    "DVNT".into(),
                    vec![&aml::Path::new("\\_SB_.PHPR.PCIU"), &aml::ONE],
                ),
                &aml::MethodCall::new(
                    "DVNT".into(),
                    vec![&aml::Path::new("\\_SB_.PHPR.PCID"), &3usize],
                ),
                &aml::Release::new("\\_SB_.PHPR.BLCK".into()),
            ],
        )
        .to_aml_bytes(sink);
    }
}

struct PciDsmMethod {}

impl Aml for PciDsmMethod {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        // Refer to ACPI spec v6.3 Ch 9.1.1 and PCI Firmware spec v3.3 Ch 4.6.1
        // _DSM (Device Specific Method), the following is the implementation in ASL.
        /*
        Method (_DSM, 4, NotSerialized)  // _DSM: Device-Specific Method
        {
              If ((Arg0 == ToUUID ("e5c937d0-3553-4d7a-9117-ea4d19c3434d") /* Device Labeling Interface */))
              {
                  If ((Arg2 == Zero))
                  {
                      Return (Buffer (One) { 0x21 })
                  }
                  If ((Arg2 == 0x05))
                  {
                      Return (Zero)
                  }
              }

              Return (Buffer (One) { 0x00 })
        }
         */
        /*
         * As per ACPI v6.3 Ch 19.6.142, the UUID is required to be in mixed endian:
         * Among the fields of a UUID:
         *   {d1 (8 digits)} - {d2 (4 digits)} - {d3 (4 digits)} - {d4 (16 digits)}
         * d1 ~ d3 need to be little endian, d4 be big endian.
         * See https://en.wikipedia.org/wiki/Universally_unique_identifier#Encoding .
         */
        let uuid = Uuid::parse_str("E5C937D0-3553-4D7A-9117-EA4D19C3434D").unwrap();
        let (uuid_d1, uuid_d2, uuid_d3, uuid_d4) = uuid.as_fields();
        let mut uuid_buf = vec![];
        uuid_buf.extend(uuid_d1.to_le_bytes());
        uuid_buf.extend(uuid_d2.to_le_bytes());
        uuid_buf.extend(uuid_d3.to_le_bytes());
        uuid_buf.extend(uuid_d4);
        aml::Method::new(
            "_DSM".into(),
            4,
            false,
            vec![
                &aml::If::new(
                    &aml::Equal::new(&aml::Arg(0), &aml::BufferData::new(uuid_buf)),
                    vec![
                        &aml::If::new(
                            &aml::Equal::new(&aml::Arg(2), &aml::ZERO),
                            vec![&aml::Return::new(&aml::BufferData::new(vec![0x21]))],
                        ),
                        &aml::If::new(
                            &aml::Equal::new(&aml::Arg(2), &0x05u8),
                            vec![&aml::Return::new(&aml::ZERO)],
                        ),
                    ],
                ),
                &aml::Return::new(&aml::BufferData::new(vec![0])),
            ],
        )
        .to_aml_bytes(sink);
    }
}

impl Aml for PciSegment {
    fn to_aml_bytes(&self, sink: &mut dyn acpi_tables::AmlSink) {
        let mut pci_dsdt_inner_data: Vec<&dyn Aml> = Vec::new();
        let hid = aml::Name::new("_HID".into(), &aml::EISAName::new("PNP0A08"));
        pci_dsdt_inner_data.push(&hid);
        let cid = aml::Name::new("_CID".into(), &aml::EISAName::new("PNP0A03"));
        pci_dsdt_inner_data.push(&cid);
        let adr = aml::Name::new("_ADR".into(), &aml::ZERO);
        pci_dsdt_inner_data.push(&adr);
        let seg = aml::Name::new("_SEG".into(), &self.id);
        pci_dsdt_inner_data.push(&seg);
        let uid = aml::Name::new("_UID".into(), &self.id);
        pci_dsdt_inner_data.push(&uid);
        let cca = aml::Name::new("_CCA".into(), &aml::ONE);
        pci_dsdt_inner_data.push(&cca);
        let supp = aml::Name::new("SUPP".into(), &aml::ZERO);
        pci_dsdt_inner_data.push(&supp);

        let proximity_domain = self.proximity_domain;
        let pxm_return = aml::Return::new(&proximity_domain);
        let pxm = aml::Method::new("_PXM".into(), 0, false, vec![&pxm_return]);
        pci_dsdt_inner_data.push(&pxm);

        let pci_dsm = PciDsmMethod {};
        pci_dsdt_inner_data.push(&pci_dsm);

        let bus_numbers = aml::AddressSpace::new_bus_number(0x0u16, 0x0u16);
        #[cfg(target_arch = "x86_64")]
        let pci_config_io = aml::IO::new(0xcf8, 0xcf8, 1, 0x8);
        let mmio_config = aml::Memory32Fixed::new(
            true,
            self.mmio_config_address as u32,
            layout::PCI_MMIO_CONFIG_SIZE_PER_SEGMENT as u32,
        );
        let mem32 = aml::AddressSpace::new_memory(
            aml::AddressSpaceCacheable::NotCacheable,
            true,
            self.start_of_mem32_area,
            self.end_of_mem32_area,
            None,
        );
        let mem64: Vec<_> = available_ranges(
            self.start_of_mem64_area..=self.end_of_mem64_area,
            &self.reserved_ranges,
        )
        .into_iter()
        .map(|range| {
            aml::AddressSpace::new_memory(
                aml::AddressSpaceCacheable::NotCacheable,
                true,
                *range.start(),
                *range.end(),
                None,
            )
        })
        .collect();
        #[cfg(target_arch = "x86_64")]
        let io_range = aml::AddressSpace::new_io(
            *layout::PCI_IO_RANGE.start(),
            *layout::PCI_IO_RANGE.end(),
            None,
        );

        let mut resources: Vec<&dyn Aml> = vec![&bus_numbers];
        #[cfg(target_arch = "x86_64")]
        if self.id == 0 {
            resources.push(&pci_config_io);
        }
        resources.push(&mmio_config);
        resources.push(&mem32);
        resources.extend(mem64.iter().map(|range| range as &dyn Aml));
        #[cfg(target_arch = "x86_64")]
        if self.id == 0 {
            resources.push(&io_range);
        }
        let crs = aml::Name::new("_CRS".into(), &aml::ResourceTemplate::new(resources));
        pci_dsdt_inner_data.push(&crs);

        for slot in &self.slots {
            pci_dsdt_inner_data.push(slot);
        }

        let pci_device_methods = PciDevSlotMethods {};
        pci_dsdt_inner_data.push(&pci_device_methods);

        // Build PCI routing table, listing IRQs assigned to PCI devices.
        let prt_package_list: Vec<(u32, u32)> = self
            .pci_irq_slots
            .iter()
            .enumerate()
            .map(|(i, irq)| (((((i as u32) & 0x1fu32) << 16) | 0xffffu32), *irq as u32))
            .collect();
        let prt_package_list: Vec<aml::Package> = prt_package_list
            .iter()
            .map(|(bdf, irq)| aml::Package::new(vec![bdf, &0u8, &0u8, irq]))
            .collect();
        let prt_package_list: Vec<&dyn Aml> = prt_package_list
            .iter()
            .map(|item| item as &dyn Aml)
            .collect();
        let prt = aml::Name::new("_PRT".into(), &aml::Package::new(prt_package_list));
        pci_dsdt_inner_data.push(&prt);

        aml::Device::new(
            format!("_SB_.PC{:02X}", self.id).as_str().into(),
            pci_dsdt_inner_data,
        )
        .to_aml_bytes(sink);
    }
}

#[cfg(test)]
mod tests {
    use std::result::Result;
    use std::{assert_matches, io};

    use vm_memory::GuestAddress;

    use super::*;

    #[derive(Debug)]
    struct MockDeviceRelocation;
    impl DeviceRelocation for MockDeviceRelocation {
        fn move_bar(
            &self,
            _bar_idx: usize,
            _old_base: u64,
            _new_base: u64,
            _len: u64,
            _pci_dev: &mut dyn pci::PciDevice,
            _region_type: pci::PciBarRegionType,
        ) -> Result<(), io::Error> {
            Ok(())
        }
    }

    fn setup() -> PciSegment {
        setup_segment(0)
    }

    #[test]
    fn pci_slot_eject_method() {
        for ejectable in [false, true] {
            let slot = PciDevSlot {
                device_id: 3,
                ejectable,
            };
            let mut bytes = Vec::new();
            slot.to_aml_bytes(&mut bytes);

            assert!(bytes.array_windows().any(|w| w == b"S003"));
            assert!(bytes.array_windows().any(|w| w == b"_SUN"));
            assert!(bytes.array_windows().any(|w| w == b"_ADR"));
            assert_eq!(bytes.array_windows().any(|w| w == b"_EJ0"), ejectable);
            assert_eq!(bytes.array_windows().any(|w| w == b"PCEJ"), ejectable);
        }
    }

    fn setup_segment(id: u16) -> PciSegment {
        let guest_addr = 0_u64;
        let guest_size = 0x1000_usize;
        let allocator_1 = Arc::new(Mutex::new(
            AddressAllocator::new(GuestAddress(guest_addr), guest_size as u64).unwrap(),
        ));
        let allocator_2 = Arc::new(Mutex::new(
            AddressAllocator::new(GuestAddress(guest_addr), guest_size as u64).unwrap(),
        ));
        let mock_device_reloc: Arc<dyn DeviceRelocation> = Arc::new(MockDeviceRelocation {});
        let arr = [0_u8; 32];

        PciSegment::new_without_address_manager(
            id,
            0,
            allocator_1,
            allocator_2,
            &[],
            &arr,
            &mock_device_reloc,
        )
        .unwrap()
    }

    #[test]
    // Test the default device ID for a segment with an empty bus (except for the root device).
    fn allocate_device_id_default() {
        // The first address is occupied by the root
        let segment = setup();
        let bdf = segment.allocate_device_id(None).unwrap();
        assert_eq!(bdf.segment(), segment.id);
        assert_eq!(bdf.bus(), 0);
        assert_eq!(bdf.device(), 1);
        assert_eq!(bdf.function(), 0);
    }

    #[test]
    fn allocate_device_id_default_secondary_segment() {
        let segment = setup_segment(1);
        let bdf = segment.allocate_device_id(None).unwrap();
        assert_eq!(bdf.segment(), segment.id);
        assert_eq!(bdf.bus(), 0);
        assert_eq!(bdf.device(), 0);
        assert_eq!(bdf.function(), 0);
    }

    #[test]
    // Test to acquire a specific device ID
    fn allocate_device_id_fixed_device_id() {
        // The first address is occupied by the root
        let expect_device_id = 0x10_u8;
        let segment = setup();
        let bdf = segment.allocate_device_id(Some(expect_device_id)).unwrap();
        assert_eq!(bdf.segment(), segment.id);
        assert_eq!(bdf.bus(), 0);
        assert_eq!(bdf.device(), expect_device_id);
        assert_eq!(bdf.function(), 0);
    }

    #[test]
    // Test that reserving an already taken device ID fails and that
    // allocating an out-of-range device ID fails.
    fn allocate_device_id_invalid_device_id() {
        // The first address is occupied by the root
        let already_taken_device_id = 0x0_u8;
        let overflow_device_id = 0xff_u8;
        let segment = setup();
        let bdf_res = segment.reserve_device_id(already_taken_device_id);
        assert_matches!(
            bdf_res,
            Err(DeviceManagerError::ReservePciDeviceId(e)) if matches!(
                e,
                pci::PciRootError::AlreadyInUsePciDeviceSlot(0x0)
            )
        );
        let bdf_res = segment.allocate_device_id(Some(overflow_device_id));
        assert_matches!(
            bdf_res,
            Err(DeviceManagerError::AllocatePciDeviceId(e)) if matches!(
                e,
                pci::PciRootError::InvalidPciDeviceSlot(0xff)
            )
        );
    }

    #[test]
    fn test_available_ranges() {
        const GIB: u64 = 1 << 30;
        let hole = 1012 * GIB..1024 * GIB;
        let reserved = [hole.clone()];

        // Inside the range, which is split around it.
        assert_eq!(
            available_ranges(4 * GIB..=2048 * GIB - 1, &reserved),
            [4 * GIB..=1012 * GIB - 1, 1024 * GIB..=2048 * GIB - 1]
        );
        // Straddling either end of the range.
        assert_eq!(
            available_ranges(4 * GIB..=1016 * GIB - 1, &reserved),
            vec![4 * GIB..=1012 * GIB - 1]
        );
        assert_eq!(
            available_ranges(1016 * GIB..=2048 * GIB - 1, &reserved),
            vec![1024 * GIB..=2048 * GIB - 1]
        );
        // Clear of the range, or covering it entirely.
        assert_eq!(
            available_ranges(4 * GIB..=8 * GIB - 1, &reserved),
            vec![4 * GIB..=8 * GIB - 1]
        );
        assert!(available_ranges(1013 * GIB..=1014 * GIB - 1, &reserved).is_empty());
        // Several reserved ranges, including one below the range.
        assert_eq!(
            available_ranges(4 * GIB..=2048 * GIB - 1, &[3 * GIB..5 * GIB, hole]),
            [5 * GIB..=1012 * GIB - 1, 1024 * GIB..=2048 * GIB - 1]
        );
    }
}
