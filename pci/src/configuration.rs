// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::sync::{Arc, Mutex};
use std::{mem, result};

use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vm_device::PciBarType;
use vm_migration::{MigratableError, Pausable, Snapshot, Snapshottable};

use crate::MsixConfig;
use crate::device::{BarReprogrammingParams, UNASSIGNED_BAR_ADDRESS};

// The number of 32bit registers in the config space, 4096 bytes.
const NUM_CONFIGURATION_REGISTERS: usize = 1024;

pub(crate) const COMMAND_REG: usize = 1;
pub(crate) const COMMAND_REG_IO_SPACE_MASK: u32 = 0x0000_0001;
pub(crate) const COMMAND_REG_MEMORY_SPACE_MASK: u32 = 0x0000_0002;
const STATUS_REG: usize = 1;
const STATUS_REG_CAPABILITIES_USED_MASK: u32 = 0x0010_0000;
const BAR0_REG: usize = 4;
const ROM_BAR_REG: usize = 12;
const ROM_BAR_IDX: usize = 6;
const BAR_SIZE_PROBE_ALL_ONES: u32 = 0xffff_ffff;
const BAR_IO_ADDR_MASK: u32 = 0xffff_fffc;
const BAR_MEM_ADDR_MASK: u32 = 0xffff_fff0;
const ROM_BAR_ADDR_MASK: u32 = 0xffff_f800;
const MSI_CAPABILITY_REGISTER_MASK: u32 = 0x0071_0000;
const MSIX_CAPABILITY_REGISTER_MASK: u32 = 0xc000_0000;
const NUM_BAR_REGS: usize = 6;
const CAPABILITY_LIST_HEAD_OFFSET: usize = 0x34;
const FIRST_CAPABILITY_OFFSET: usize = 0x40;
const CAPABILITY_MAX_OFFSET: usize = 192;
const PCI_EXT_CAP_HEADER_SIZE: u32 = 4;
pub(crate) const PCIE_CONFIG_SPACE_SIZE: u32 = 0x1000;
pub(crate) const PCI_EXT_CAP_ALIGN: u32 = 4;
pub(crate) const PCI_EXT_CAP_NEXT_SHIFT: u32 = 20;
pub(crate) const PCI_EXT_CAP_NEXT_MASK: u32 = 0xfff0_0000;
pub(crate) const PCI_EXP_FLAGS_TYPE_MASK: u32 = 0x00f0_0000;
pub(crate) const PCI_EXP_TYPE_RC_END: u32 = 0x0090_0000;
pub(crate) const PCI_EXP_FLAGS_VERS_MASK: u32 = 0x000f_0000;
pub(crate) const PCI_EXP_FLAGS_VERS_SHIFT: u32 = 16;
pub(crate) const PCI_EXP_LNKCTL: u32 = 16;
pub(crate) const PCI_EXP_LNKCTL2: u32 = 48;

const PASID_CAP_VERSION: u32 = 1;
const PASID_CAP_CONTROL_WRITE_MASK: u32 = 0x0007_0000;
const PASID_CAP_EXEC_PERM: u32 = 0x0000_0002;
const PASID_CAP_PRIV_MODE: u32 = 0x0000_0004;
const PASID_CAP_MAX_WIDTH_SHIFT: u32 = 8;
const PASID_CAP_MAX_WIDTH_MASK: u32 = 0x0000_1f00;
const PASID_CAP_MAX_WIDTH: u8 = 20;

pub const PCI_CONFIGURATION_ID: &str = "pci_configuration";

/// Represents the types of PCI headers allowed in the configuration registers.
#[derive(Copy, Clone)]
pub enum PciHeaderType {
    Device,
    Bridge,
}

/// Classes of PCI nodes.
#[derive(Copy, Clone)]
pub enum PciClassCode {
    TooOld,
    MassStorage,
    NetworkController,
    DisplayController,
    MultimediaController,
    MemoryController,
    BridgeDevice,
    SimpleCommunicationController,
    BaseSystemPeripheral,
    InputDevice,
    DockingStation,
    Processor,
    SerialBusController,
    WirelessController,
    IntelligentIoController,
    EncryptionController,
    DataAcquisitionSignalProcessing,
    Other = 0xff,
}

impl PciClassCode {
    pub fn get_register_value(self) -> u8 {
        self as u8
    }
}

/// A PCI subclass. Each class in `PciClassCode` can specify a unique set of subclasses. This trait
/// is implemented by each subclass. It allows use of a trait object to generate configurations.
pub trait PciSubclass {
    /// Convert this subclass to the value used in the PCI specification.
    fn get_register_value(&self) -> u8;
}

/// Subclasses of the MultimediaController class.
#[expect(dead_code)]
#[derive(Copy, Clone)]
enum PciMultimediaSubclass {
    VideoController = 0x00,
    AudioController = 0x01,
    TelephonyDevice = 0x02,
    AudioDevice = 0x03,
    Other = 0x80,
}

impl PciSubclass for PciMultimediaSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// Subclasses of the BridgeDevice
#[expect(dead_code)]
#[derive(Copy, Clone)]
pub(crate) enum PciBridgeSubclass {
    HostBridge = 0x00,
    IsaBridge = 0x01,
    EisaBridge = 0x02,
    McaBridge = 0x03,
    PciToPciBridge = 0x04,
    PcmciaBridge = 0x05,
    NuBusBridge = 0x06,
    CardBusBridge = 0x07,
    RacEwayBridge = 0x08,
    PciToPciSemiTransparentBridge = 0x09,
    InfiniBrandToPciHostBridge = 0x0a,
    OtherBridgeDevice = 0x80,
}

impl PciSubclass for PciBridgeSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// Subclass of the SerialBus
#[derive(Copy, Clone)]
pub enum PciSerialBusSubClass {
    Firewire = 0x00,
    Accessbus = 0x01,
    Ssa = 0x02,
    Usb = 0x03,
}

impl PciSubclass for PciSerialBusSubClass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// Mass Storage Sub Classes
#[derive(Copy, Clone)]
pub enum PciMassStorageSubclass {
    ScsiStorage = 0x00,
    IdeInterface = 0x01,
    FloppyController = 0x02,
    IpiController = 0x03,
    RaidController = 0x04,
    AtaController = 0x05,
    SataController = 0x06,
    SerialScsiController = 0x07,
    NvmController = 0x08,
    MassStorage = 0x80,
}

impl PciSubclass for PciMassStorageSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// Network Controller Sub Classes
#[derive(Copy, Clone)]
pub enum PciNetworkControllerSubclass {
    EthernetController = 0x00,
    TokenRingController = 0x01,
    FddiController = 0x02,
    AtmController = 0x03,
    IsdnController = 0x04,
    WorldFipController = 0x05,
    PicmgController = 0x06,
    InfinibandController = 0x07,
    FabricController = 0x08,
    NetworkController = 0x80,
}

impl PciSubclass for PciNetworkControllerSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// Trait to define a PCI class programming interface
///
/// Each combination of `PciClassCode` and `PciSubclass` can specify a
/// set of register-level programming interfaces.
/// This trait is implemented by each programming interface.
/// It allows use of a trait object to generate configurations.
pub trait PciProgrammingInterface {
    /// Convert this programming interface to the value used in the PCI specification.
    fn get_register_value(&self) -> u8;
}

/// Types of PCI capabilities.
#[derive(PartialEq, Eq, Copy, Clone)]
#[repr(u8)]
pub enum PciCapabilityId {
    ListId = 0,
    PowerManagement = 0x01,
    AcceleratedGraphicsPort = 0x02,
    VitalProductData = 0x03,
    SlotIdentification = 0x04,
    MessageSignalledInterrupts = 0x05,
    CompactPciHotSwap = 0x06,
    PciX = 0x07,
    HyperTransport = 0x08,
    VendorSpecific = 0x09,
    Debugport = 0x0A,
    CompactPciCentralResourceControl = 0x0B,
    PciStandardHotPlugController = 0x0C,
    BridgeSubsystemVendorDeviceId = 0x0D,
    AgpTargetPciPcibridge = 0x0E,
    SecureDevice = 0x0F,
    PciExpress = 0x10,
    MsiX = 0x11,
    SataDataIndexConf = 0x12,
    PciAdvancedFeatures = 0x13,
    PciEnhancedAllocation = 0x14,
}

impl From<u8> for PciCapabilityId {
    fn from(c: u8) -> Self {
        match c {
            0 => PciCapabilityId::ListId,
            0x01 => PciCapabilityId::PowerManagement,
            0x02 => PciCapabilityId::AcceleratedGraphicsPort,
            0x03 => PciCapabilityId::VitalProductData,
            0x04 => PciCapabilityId::SlotIdentification,
            0x05 => PciCapabilityId::MessageSignalledInterrupts,
            0x06 => PciCapabilityId::CompactPciHotSwap,
            0x07 => PciCapabilityId::PciX,
            0x08 => PciCapabilityId::HyperTransport,
            0x09 => PciCapabilityId::VendorSpecific,
            0x0A => PciCapabilityId::Debugport,
            0x0B => PciCapabilityId::CompactPciCentralResourceControl,
            0x0C => PciCapabilityId::PciStandardHotPlugController,
            0x0D => PciCapabilityId::BridgeSubsystemVendorDeviceId,
            0x0E => PciCapabilityId::AgpTargetPciPcibridge,
            0x0F => PciCapabilityId::SecureDevice,
            0x10 => PciCapabilityId::PciExpress,
            0x11 => PciCapabilityId::MsiX,
            0x12 => PciCapabilityId::SataDataIndexConf,
            0x13 => PciCapabilityId::PciAdvancedFeatures,
            0x14 => PciCapabilityId::PciEnhancedAllocation,
            _ => PciCapabilityId::ListId,
        }
    }
}

/// Types of PCI Express capabilities.
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
#[repr(u16)]
pub enum PciExpressCapabilityId {
    NullCapability = 0x0000,
    AdvancedErrorReporting = 0x0001,
    VirtualChannelMultiFunctionVirtualChannelNotPresent = 0x0002,
    DeviceSerialNumber = 0x0003,
    PowerBudgeting = 0x0004,
    RootComplexLinkDeclaration = 0x0005,
    RootComplexInternalLinkControl = 0x0006,
    RootComplexEventCollectorEndpointAssociation = 0x0007,
    MultiFunctionVirtualChannel = 0x0008,
    VirtualChannelMultiFunctionVirtualChannelPresent = 0x0009,
    RootComplexRegisterBlock = 0x000a,
    VendorSpecificExtendedCapability = 0x000b,
    ConfigurationAccessCorrelation = 0x000c,
    AccessControlServices = 0x000d,
    AlternativeRoutingIdentificationInterpretation = 0x000e,
    AddressTranslationServices = 0x000f,
    SingleRootIoVirtualization = 0x0010,
    DeprecatedMultiRootIoVirtualization = 0x0011,
    Multicast = 0x0012,
    PageRequestInterface = 0x0013,
    ReservedForAmd = 0x0014,
    ResizeableBar = 0x0015,
    DynamicPowerAllocation = 0x0016,
    ThpRequester = 0x0017,
    LatencyToleranceReporting = 0x0018,
    SecondaryPciExpress = 0x0019,
    ProtocolMultiplexing = 0x001a,
    ProcessAddressSpaceId = 0x001b,
    LnRequester = 0x001c,
    DownstreamPortContainment = 0x001d,
    L1PmSubstates = 0x001e,
    PrecisionTimeMeasurement = 0x001f,
    PciExpressOverMphy = 0x0020,
    FRSQueueing = 0x0021,
    ReadinessTimeReporting = 0x0022,
    DesignatedVendorSpecificExtendedCapability = 0x0023,
    VfResizeableBar = 0x0024,
    DataLinkFeature = 0x0025,
    PhysicalLayerSixteenGts = 0x0026,
    LaneMarginingAtTheReceiver = 0x0027,
    HierarchyId = 0x0028,
    NativePcieEnclosureManagement = 0x0029,
    PhysicalLayerThirtyTwoGts = 0x002a,
    AlternateProtocol = 0x002b,
    SystemFirmwareIntermediary = 0x002c,
    ShadowFunctions = 0x002d,
    DataObjectExchange = 0x002e,
    Reserved = 0x002f,
    ExtendedCapabilitiesAbsence = 0xffff,
}

impl From<u16> for PciExpressCapabilityId {
    fn from(c: u16) -> Self {
        match c {
            0x0000 => PciExpressCapabilityId::NullCapability,
            0x0001 => PciExpressCapabilityId::AdvancedErrorReporting,
            0x0002 => PciExpressCapabilityId::VirtualChannelMultiFunctionVirtualChannelNotPresent,
            0x0003 => PciExpressCapabilityId::DeviceSerialNumber,
            0x0004 => PciExpressCapabilityId::PowerBudgeting,
            0x0005 => PciExpressCapabilityId::RootComplexLinkDeclaration,
            0x0006 => PciExpressCapabilityId::RootComplexInternalLinkControl,
            0x0007 => PciExpressCapabilityId::RootComplexEventCollectorEndpointAssociation,
            0x0008 => PciExpressCapabilityId::MultiFunctionVirtualChannel,
            0x0009 => PciExpressCapabilityId::VirtualChannelMultiFunctionVirtualChannelPresent,
            0x000a => PciExpressCapabilityId::RootComplexRegisterBlock,
            0x000b => PciExpressCapabilityId::VendorSpecificExtendedCapability,
            0x000c => PciExpressCapabilityId::ConfigurationAccessCorrelation,
            0x000d => PciExpressCapabilityId::AccessControlServices,
            0x000e => PciExpressCapabilityId::AlternativeRoutingIdentificationInterpretation,
            0x000f => PciExpressCapabilityId::AddressTranslationServices,
            0x0010 => PciExpressCapabilityId::SingleRootIoVirtualization,
            0x0011 => PciExpressCapabilityId::DeprecatedMultiRootIoVirtualization,
            0x0012 => PciExpressCapabilityId::Multicast,
            0x0013 => PciExpressCapabilityId::PageRequestInterface,
            0x0014 => PciExpressCapabilityId::ReservedForAmd,
            0x0015 => PciExpressCapabilityId::ResizeableBar,
            0x0016 => PciExpressCapabilityId::DynamicPowerAllocation,
            0x0017 => PciExpressCapabilityId::ThpRequester,
            0x0018 => PciExpressCapabilityId::LatencyToleranceReporting,
            0x0019 => PciExpressCapabilityId::SecondaryPciExpress,
            0x001a => PciExpressCapabilityId::ProtocolMultiplexing,
            0x001b => PciExpressCapabilityId::ProcessAddressSpaceId,
            0x001c => PciExpressCapabilityId::LnRequester,
            0x001d => PciExpressCapabilityId::DownstreamPortContainment,
            0x001e => PciExpressCapabilityId::L1PmSubstates,
            0x001f => PciExpressCapabilityId::PrecisionTimeMeasurement,
            0x0020 => PciExpressCapabilityId::PciExpressOverMphy,
            0x0021 => PciExpressCapabilityId::FRSQueueing,
            0x0022 => PciExpressCapabilityId::ReadinessTimeReporting,
            0x0023 => PciExpressCapabilityId::DesignatedVendorSpecificExtendedCapability,
            0x0024 => PciExpressCapabilityId::VfResizeableBar,
            0x0025 => PciExpressCapabilityId::DataLinkFeature,
            0x0026 => PciExpressCapabilityId::PhysicalLayerSixteenGts,
            0x0027 => PciExpressCapabilityId::LaneMarginingAtTheReceiver,
            0x0028 => PciExpressCapabilityId::HierarchyId,
            0x0029 => PciExpressCapabilityId::NativePcieEnclosureManagement,
            0x002a => PciExpressCapabilityId::PhysicalLayerThirtyTwoGts,
            0x002b => PciExpressCapabilityId::AlternateProtocol,
            0x002c => PciExpressCapabilityId::SystemFirmwareIntermediary,
            0x002d => PciExpressCapabilityId::ShadowFunctions,
            0x002e => PciExpressCapabilityId::DataObjectExchange,
            0xffff => PciExpressCapabilityId::ExtendedCapabilitiesAbsence,
            _ => PciExpressCapabilityId::Reserved,
        }
    }
}

/// A PCI Express extended capability
pub trait PciExpressCapability {
    fn id(&self) -> PciExpressCapabilityId;
    fn version(&self) -> u32;
    fn dwords(&self) -> &[u32];
    fn write_masks(&self) -> &[u32];
    fn size(&self) -> u32 {
        PCI_EXT_CAP_HEADER_SIZE + 4 * self.dwords().len() as u32
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PasidCap {
    dwords: [u32; 1],
}

impl PasidCap {
    pub fn new(max_width: u8, exec_perm: bool, priv_mode: bool) -> Self {
        if max_width > PASID_CAP_MAX_WIDTH {
            warn!("PASID width {max_width} exceeds {PASID_CAP_MAX_WIDTH}, capping");
        }

        let max_width = max_width.min(PASID_CAP_MAX_WIDTH);
        let mut value =
            (u32::from(max_width) << PASID_CAP_MAX_WIDTH_SHIFT) & PASID_CAP_MAX_WIDTH_MASK;

        if exec_perm {
            value |= PASID_CAP_EXEC_PERM;
        }
        if priv_mode {
            value |= PASID_CAP_PRIV_MODE;
        }

        PasidCap { dwords: [value] }
    }
}

impl PciExpressCapability for PasidCap {
    fn id(&self) -> PciExpressCapabilityId {
        PciExpressCapabilityId::ProcessAddressSpaceId
    }

    fn version(&self) -> u32 {
        PASID_CAP_VERSION
    }

    fn dwords(&self) -> &[u32] {
        &self.dwords
    }

    fn write_masks(&self) -> &[u32] {
        &[PASID_CAP_CONTROL_WRITE_MASK]
    }
}

/// A PCI capability list. Devices can optionally specify capabilities in their configuration space.
pub trait PciCapability {
    fn bytes(&self) -> &[u8];
    fn id(&self) -> PciCapabilityId;
}

fn encode_32_bits_bar_size(bar_size: u32) -> Option<u32> {
    if bar_size > 0 {
        return Some(!(bar_size - 1));
    }
    None
}

fn decode_32_bits_bar_size(bar_size: u32) -> Option<u32> {
    if bar_size > 0 {
        let size = !bar_size + 1;
        // PCI specification requires BAR sizes to be non-zero powers of two.
        if size.is_power_of_two() {
            return Some(size);
        }
    }
    None
}

fn encode_64_bits_bar_size(bar_size: u64) -> Option<(u32, u32)> {
    if bar_size > 0 {
        let result = !(bar_size - 1);
        let result_hi = (result >> 32) as u32;
        let result_lo = (result & 0xffff_ffff) as u32;
        return Some((result_hi, result_lo));
    }
    None
}

fn decode_64_bits_bar_size(bar_size_hi: u32, bar_size_lo: u32) -> Option<u64> {
    let bar_size: u64 = ((bar_size_hi as u64) << 32) | (bar_size_lo as u64);
    if bar_size > 0 {
        let size = !bar_size + 1;
        // PCI specification requires BAR sizes to be non-zero powers of two.
        if size.is_power_of_two() {
            return Some(size);
        }
    }
    None
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
struct PciBar {
    addr: u32,
    size: u32,
    used: bool,
    r#type: Option<PciBarRegionType>,
}

/// A register map of a PCI configuration space omitting zeroed registers
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PciConfigurationRegisterState(Vec<(u16 /* idx */, u32 /* value */)>);

impl From<&[u32; NUM_CONFIGURATION_REGISTERS]> for PciConfigurationRegisterState {
    fn from(registers: &[u32; NUM_CONFIGURATION_REGISTERS]) -> Self {
        let state = registers
            .iter()
            .enumerate()
            .filter(|(_, value)| **value != 0)
            .map(|(index, value)| {
                (
                    u16::try_from(index).expect("a PCI register index should fit into u16"),
                    *value,
                )
            })
            .collect();
        Self(state)
    }
}

impl From<PciConfigurationRegisterState> for Vec<u32> {
    fn from(state: PciConfigurationRegisterState) -> Self {
        let mut vec = vec![0; NUM_CONFIGURATION_REGISTERS];
        for (idx, val) in state.0 {
            let idx = usize::from(idx);
            assert!(idx < NUM_CONFIGURATION_REGISTERS);
            vec[idx] = val;
        }
        vec
    }
}

#[derive(Serialize, Deserialize)]
pub struct PciConfigurationState {
    registers: PciConfigurationRegisterState,
    writable_bits: PciConfigurationRegisterState,
    bars: Vec<PciBar>,
    rom_bar_addr: u32,
    rom_bar_size: u32,
    rom_bar_used: bool,
    last_capability: Option<(usize, usize)>,
    msix_cap_reg_idx: Option<usize>,
    // Preserve deferred BAR moves across snapshot and restore.
    #[serde(default)]
    pending_bar_reprogram: Vec<BarReprogrammingParams>,
}

/// Contains the configuration space of a PCI node.
///
/// See the [specification](https://en.wikipedia.org/wiki/PCI_configuration_space).
/// The configuration space is accessed with DWORD reads and writes from the guest.
pub struct PciConfiguration {
    registers: [u32; NUM_CONFIGURATION_REGISTERS],
    writable_bits: [u32; NUM_CONFIGURATION_REGISTERS], // writable bits for each register.
    bars: [PciBar; NUM_BAR_REGS],
    rom_bar_addr: u32,
    rom_bar_size: u32,
    rom_bar_used: bool,
    // Contains the byte offset and size of the last capability.
    last_capability: Option<(usize, usize)>,
    msix_cap_reg_idx: Option<usize>,
    msix_config: Option<Arc<Mutex<MsixConfig>>>,
    pending_bar_reprogram: Vec<BarReprogrammingParams>,
}

/// See pci_regs.h in kernel
#[derive(Copy, Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub enum PciBarRegionType {
    Memory32BitRegion = 0,
    IoRegion = 0x01,
    Memory64BitRegion = 0x04,
}

impl PciBarRegionType {
    fn command_decode_mask(self) -> u32 {
        match self {
            PciBarRegionType::IoRegion => COMMAND_REG_IO_SPACE_MASK,
            PciBarRegionType::Memory32BitRegion | PciBarRegionType::Memory64BitRegion => {
                COMMAND_REG_MEMORY_SPACE_MASK
            }
        }
    }
}

impl From<PciBarType> for PciBarRegionType {
    fn from(type_: PciBarType) -> Self {
        match type_ {
            PciBarType::Io => PciBarRegionType::IoRegion,
            PciBarType::Mmio32 => PciBarRegionType::Memory32BitRegion,
            PciBarType::Mmio64 => PciBarRegionType::Memory64BitRegion,
        }
    }
}

impl From<PciBarRegionType> for PciBarType {
    fn from(val: PciBarRegionType) -> Self {
        match val {
            PciBarRegionType::IoRegion => PciBarType::Io,
            PciBarRegionType::Memory32BitRegion => PciBarType::Mmio32,
            PciBarRegionType::Memory64BitRegion => PciBarType::Mmio64,
        }
    }
}

#[derive(Copy, Clone)]
pub enum PciBarPrefetchable {
    NotPrefetchable = 0,
    Prefetchable = 0x08,
}

impl From<PciBarPrefetchable> for bool {
    fn from(val: PciBarPrefetchable) -> Self {
        match val {
            PciBarPrefetchable::NotPrefetchable => false,
            PciBarPrefetchable::Prefetchable => true,
        }
    }
}

#[derive(Copy, Clone)]
pub struct PciBarConfiguration {
    addr: u64,
    size: u64,
    idx: usize,
    region_type: PciBarRegionType,
    prefetchable: PciBarPrefetchable,
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("BAR {bar} at {addr:#x} with size {size:#x} exceeds the address space")]
    BarAddressInvalid { bar: usize, addr: u64, size: u64 },
    #[error("BAR {0} already used")]
    BarInUse(usize),
    #[error("64-bit BAR {0} already used (requires two regs)")]
    BarInUse64(usize),
    #[error("BAR {0} invalid, max {max}", max = NUM_BAR_REGS - 1)]
    BarInvalid(usize),
    #[error("64-bit BAR {0} invalid, requires two regs, max {max}", max = NUM_BAR_REGS - 1)]
    BarInvalid64(usize),
    #[error("BAR {bar} size {size:#x} is not a power of two")]
    BarSizeInvalid { bar: usize, size: u64 },
    #[error("Empty capabilities are invalid")]
    CapabilityEmpty,
    #[error("Capability of size {0} doesn't fit")]
    CapabilitySpaceFull(usize),
    #[error("Failed to encode 32-bit BAR size")]
    Encode32BarSize,
    #[error("Failed to encode 64-bit BAR size")]
    Encode64BarSize,
    #[error("ROM BAR at {addr:#x} with size {size:#x} exceeds the 32-bit address space")]
    RomBarAddressInvalid { addr: u64, size: u64 },
    #[error("ROM BAR {0} already used")]
    RomBarInUse(usize),
    #[error("ROM BAR {0} invalid, max {max}", max = NUM_BAR_REGS - 1)]
    RomBarInvalid(usize),
    #[error("ROM BAR size {0:#x} is not a power of two")]
    RomBarSizeInvalid(u64),
}
pub(crate) type Result<T> = result::Result<T, Error>;

impl PciConfiguration {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        vendor_id: u16,
        device_id: u16,
        revision_id: u8,
        class_code: PciClassCode,
        subclass: &dyn PciSubclass,
        programming_interface: Option<&dyn PciProgrammingInterface>,
        header_type: PciHeaderType,
        subsystem_vendor_id: u16,
        subsystem_id: u16,
        msix_config: Option<Arc<Mutex<MsixConfig>>>,
        state: Option<PciConfigurationState>,
    ) -> Self {
        let (
            registers,
            writable_bits,
            bars,
            rom_bar_addr,
            rom_bar_size,
            rom_bar_used,
            last_capability,
            msix_cap_reg_idx,
            pending_bar_reprogram,
        ) = if let Some(state) = state {
            let registers: Vec<u32> = state.registers.into();
            let writable_bits: Vec<u32> = state.writable_bits.into();
            (
                registers.try_into().unwrap(),
                writable_bits.try_into().unwrap(),
                state.bars.try_into().unwrap(),
                state.rom_bar_addr,
                state.rom_bar_size,
                state.rom_bar_used,
                state.last_capability,
                state.msix_cap_reg_idx,
                state.pending_bar_reprogram,
            )
        } else {
            let mut registers = [0u32; NUM_CONFIGURATION_REGISTERS];
            let mut writable_bits = [0u32; NUM_CONFIGURATION_REGISTERS];
            registers[0] = (u32::from(device_id) << 16) | u32::from(vendor_id);
            // TODO(dverkamp): Status should be write-1-to-clear
            writable_bits[1] = 0x0000_ffff; // Status (r/o), command (r/w)
            let pi = if let Some(pi) = programming_interface {
                pi.get_register_value()
            } else {
                0
            };
            registers[2] = (u32::from(class_code.get_register_value()) << 24)
                | (u32::from(subclass.get_register_value()) << 16)
                | (u32::from(pi) << 8)
                | u32::from(revision_id);
            writable_bits[3] = 0x0000_00ff; // Cacheline size (r/w)
            match header_type {
                PciHeaderType::Device => {
                    registers[3] = 0x0000_0000; // Header type 0 (device)
                    writable_bits[15] = 0x0000_00ff; // Interrupt line (r/w)
                }
                PciHeaderType::Bridge => {
                    registers[3] = 0x0001_0000; // Header type 1 (bridge)
                    writable_bits[9] = 0xfff0_fff0; // Memory base and limit
                    writable_bits[15] = 0xffff_00ff; // Bridge control (r/w), interrupt line (r/w)
                }
            }
            registers[11] = (u32::from(subsystem_id) << 16) | u32::from(subsystem_vendor_id);

            (
                registers,
                writable_bits,
                [PciBar::default(); NUM_BAR_REGS],
                0,
                0,
                false,
                None,
                None,
                Vec::new(),
            )
        };

        let config = PciConfiguration {
            registers,
            writable_bits,
            bars,
            rom_bar_addr,
            rom_bar_size,
            rom_bar_used,
            last_capability,
            msix_cap_reg_idx,
            msix_config,
            pending_bar_reprogram,
        };
        config.fixup_pending_bar_reprogram()
    }

    fn fixup_pending_bar_reprogram(mut self) -> Self {
        for i in (0..self.pending_bar_reprogram.len()).rev() {
            if self.pending_bar_reprogram[i].bar_idx.is_some() {
                continue;
            }

            let p = self.pending_bar_reprogram[i];
            self.pending_bar_reprogram[i].bar_idx = self.pending_bar_reprogram[i + 1..]
                .iter()
                .find(|q| {
                    q.old_base == p.new_base && q.len == p.len && q.region_type == p.region_type
                })
                .and_then(|q| q.bar_idx)
                .or_else(|| self.find_bar_idx_by_addr(p.new_base, p.region_type));
        }

        // If the corresponding bar_idx isn't found, there is inconsistency.
        // Give up with warning.
        self.pending_bar_reprogram.retain(|p| {
            if p.bar_idx.is_none() {
                warn!("Dropping pending BAR move {p:x?}");
            }
            p.bar_idx.is_some()
        });

        for param in mem::take(&mut self.pending_bar_reprogram) {
            self.enqueue_bar_reprogramming(param);
        }

        self
    }

    fn enqueue_bar_reprogramming(&mut self, param: BarReprogrammingParams) {
        if let Some(idx) = self
            .pending_bar_reprogram
            .iter()
            .position(|pending| pending.bar_idx == param.bar_idx)
        {
            // The mapping is still at the first old_base while decoding is
            // disabled. Only the most recent destination needs to be applied.
            self.pending_bar_reprogram[idx].new_base = param.new_base;
            if self.pending_bar_reprogram[idx].old_base == param.new_base {
                self.pending_bar_reprogram.remove(idx);
            }
        } else if param.old_base != param.new_base {
            self.pending_bar_reprogram.push(param);
        }
    }

    fn find_bar_idx_by_addr(&self, base_addr: u64, region_type: PciBarRegionType) -> Option<usize> {
        (0..NUM_BAR_REGS).chain([ROM_BAR_IDX]).find(|&idx| {
            self.bar_region(idx)
                .is_some_and(|(addr, _, ty)| addr == base_addr && ty == region_type)
        })
    }

    fn state(&self) -> PciConfigurationState {
        PciConfigurationState {
            registers: (&self.registers).into(),
            writable_bits: (&self.writable_bits).into(),
            bars: self.bars.to_vec(),
            rom_bar_addr: self.rom_bar_addr,
            rom_bar_size: self.rom_bar_size,
            rom_bar_used: self.rom_bar_used,
            last_capability: self.last_capability,
            msix_cap_reg_idx: self.msix_cap_reg_idx,
            pending_bar_reprogram: self.pending_bar_reprogram.clone(),
        }
    }

    /// Reads a 32bit register from `reg_idx` in the register map.
    pub fn read_reg(&self, reg_idx: usize) -> u32 {
        *(self.registers.get(reg_idx).unwrap_or(&0xffff_ffff))
    }

    /// Writes a 32bit register to `reg_idx` in the register map.
    pub fn write_reg(&mut self, reg_idx: usize, value: u32) {
        let mut mask = self.writable_bits[reg_idx];

        // Handle the case where all BAR address bits are set to retrieve
        // the BAR size during the next BAR read.
        if self.is_bar_size_probe(reg_idx, value) {
            mask &= self.bars[reg_idx - BAR0_REG].size;
        } else if reg_idx == ROM_BAR_REG {
            // Handle very specific case where the BAR is being written with
            // all 1's on bits 31-11 to retrieve the BAR size during next BAR
            // reading.
            if value & ROM_BAR_ADDR_MASK == ROM_BAR_ADDR_MASK {
                mask &= self.rom_bar_size;
            }
        }

        if let Some(r) = self.registers.get_mut(reg_idx) {
            *r = (*r & !self.writable_bits[reg_idx]) | (value & mask);
        } else {
            debug!("bad PCI register write {reg_idx}");
        }
    }

    /// Writes a 16bit word to `offset`. `offset` must be 16bit aligned.
    pub fn write_word(&mut self, offset: usize, value: u16) {
        let shift = match offset % 4 {
            0 => 0,
            2 => 16,
            _ => {
                debug!("bad PCI config write offset {offset}");
                return;
            }
        };
        let reg_idx = offset / 4;

        if let Some(r) = self.registers.get_mut(reg_idx) {
            let writable_mask = self.writable_bits[reg_idx];
            let mask = (0xffffu32 << shift) & writable_mask;
            let shifted_value = (u32::from(value) << shift) & writable_mask;
            *r = *r & !mask | shifted_value;
        } else {
            debug!("bad PCI config write offset {offset}");
        }
    }

    /// Writes a byte to `offset`.
    pub fn write_byte(&mut self, offset: usize, value: u8) {
        self.write_byte_internal(offset, value, true);
    }

    /// Writes a byte to `offset`, optionally enforcing read-only bits.
    fn write_byte_internal(&mut self, offset: usize, value: u8, apply_writable_mask: bool) {
        let shift = (offset % 4) * 8;
        let reg_idx = offset / 4;

        if let Some(r) = self.registers.get_mut(reg_idx) {
            let writable_mask = if apply_writable_mask {
                self.writable_bits[reg_idx]
            } else {
                0xffff_ffff
            };
            let mask = (0xffu32 << shift) & writable_mask;
            let shifted_value = (u32::from(value) << shift) & writable_mask;
            *r = *r & !mask | shifted_value;
        } else {
            debug!("bad PCI config write offset {offset}");
        }
    }

    /// Adds a region specified by `config`.  Configures the specified BAR(s) to
    /// report this region and size to the guest kernel.  Enforces a few constraints
    /// (i.e, region size must be power of two, register not already used).
    pub fn add_pci_bar(&mut self, config: &PciBarConfiguration) -> Result<()> {
        let bar_idx = config.idx;
        let reg_idx = BAR0_REG + bar_idx;

        if bar_idx >= NUM_BAR_REGS {
            return Err(Error::BarInvalid(bar_idx));
        }

        if self.bars[bar_idx].used {
            return Err(Error::BarInUse(bar_idx));
        }

        if !config.size.is_power_of_two() {
            return Err(Error::BarSizeInvalid {
                bar: bar_idx,
                size: config.size,
            });
        }

        let end_addr =
            config
                .addr
                .checked_add(config.size - 1)
                .ok_or(Error::BarAddressInvalid {
                    bar: bar_idx,
                    addr: config.addr,
                    size: config.size,
                })?;
        match config.region_type {
            PciBarRegionType::Memory32BitRegion | PciBarRegionType::IoRegion => {
                if end_addr > u64::from(u32::MAX) {
                    return Err(Error::BarAddressInvalid {
                        bar: bar_idx,
                        addr: config.addr,
                        size: config.size,
                    });
                }

                // Encode the BAR size as expected by the software running in
                // the guest.
                self.bars[bar_idx].size =
                    encode_32_bits_bar_size(config.size as u32).ok_or(Error::Encode32BarSize)?;
            }
            PciBarRegionType::Memory64BitRegion => {
                if bar_idx + 1 >= NUM_BAR_REGS {
                    return Err(Error::BarInvalid64(bar_idx));
                }

                if self.bars[bar_idx + 1].used {
                    return Err(Error::BarInUse64(bar_idx));
                }

                // Encode the BAR size as expected by the software running in
                // the guest.
                let (bar_size_hi, bar_size_lo) =
                    encode_64_bits_bar_size(config.size).ok_or(Error::Encode64BarSize)?;

                self.registers[reg_idx + 1] = (config.addr >> 32) as u32;
                self.writable_bits[reg_idx + 1] = !((config.size - 1) >> 32) as u32;
                self.bars[bar_idx + 1].addr = self.registers[reg_idx + 1];
                self.bars[bar_idx].size = bar_size_lo;
                self.bars[bar_idx + 1].size = bar_size_hi;
                self.bars[bar_idx + 1].used = true;
            }
        }

        let (mask, lower_bits) = match config.region_type {
            PciBarRegionType::Memory32BitRegion | PciBarRegionType::Memory64BitRegion => (
                BAR_MEM_ADDR_MASK,
                config.prefetchable as u32 | config.region_type as u32,
            ),
            PciBarRegionType::IoRegion => (BAR_IO_ADDR_MASK, config.region_type as u32),
        };
        let mask = mask & !(config.size - 1) as u32;

        self.registers[reg_idx] = ((config.addr as u32) & mask) | lower_bits;
        self.writable_bits[reg_idx] = mask;
        self.bars[bar_idx].addr = self.registers[reg_idx];
        self.bars[bar_idx].used = true;
        self.bars[bar_idx].r#type = Some(config.region_type);

        Ok(())
    }

    /// Adds rom expansion BAR.
    pub fn add_pci_rom_bar(&mut self, config: &PciBarConfiguration, active: u32) -> Result<()> {
        let bar_idx = config.idx;
        let reg_idx = ROM_BAR_REG;

        if self.rom_bar_used {
            return Err(Error::RomBarInUse(bar_idx));
        }

        if !config.size.is_power_of_two() {
            return Err(Error::RomBarSizeInvalid(config.size));
        }

        if bar_idx != ROM_BAR_IDX {
            return Err(Error::RomBarInvalid(bar_idx));
        }

        let end_addr =
            config
                .addr
                .checked_add(config.size - 1)
                .ok_or(Error::RomBarAddressInvalid {
                    addr: config.addr,
                    size: config.size,
                })?;

        if end_addr > u64::from(u32::MAX) {
            return Err(Error::RomBarAddressInvalid {
                addr: config.addr,
                size: config.size,
            });
        }

        self.registers[reg_idx] = (config.addr as u32) | active;
        self.writable_bits[reg_idx] = ROM_BAR_ADDR_MASK & !(config.size - 1) as u32;
        self.rom_bar_addr = self.registers[reg_idx];
        self.rom_bar_size =
            encode_32_bits_bar_size(config.size as u32).ok_or(Error::Encode32BarSize)?;
        self.rom_bar_used = true;

        Ok(())
    }

    /// Returns the decoded guest base address for `bar_idx`, or
    /// [`UNASSIGNED_BAR_ADDRESS`] when its address space decoding is disabled
    /// in the command register. Returns `None` for unused slots and the upper
    /// half of a 64-bit BAR.
    pub fn bar_address(&self, bar_idx: usize) -> Option<u64> {
        let command = self.read_reg(COMMAND_REG);
        if bar_idx == ROM_BAR_IDX {
            if !self.rom_bar_used {
                return None;
            }
            if command & COMMAND_REG_MEMORY_SPACE_MASK == 0 {
                return Some(UNASSIGNED_BAR_ADDRESS);
            }
            return Some(u64::from(
                self.rom_bar_addr & self.writable_bits[ROM_BAR_REG],
            ));
        }

        let region_type = self.bars.get(bar_idx)?.r#type?;
        if command & region_type.command_decode_mask() == 0 {
            return Some(UNASSIGNED_BAR_ADDRESS);
        }

        let reg_idx = BAR0_REG + bar_idx;
        let mut address = u64::from(self.bars[bar_idx].addr & self.writable_bits[reg_idx]);
        if region_type == PciBarRegionType::Memory64BitRegion {
            address |=
                u64::from(self.bars[bar_idx + 1].addr & self.writable_bits[reg_idx + 1]) << 32;
        }
        Some(address)
    }

    /// Returns the address of the given BAR region.
    pub fn get_bar_addr(&self, bar_num: usize) -> u64 {
        let bar_idx = BAR0_REG + bar_num;

        let mut addr = u64::from(self.bars[bar_num].addr & self.writable_bits[bar_idx]);

        if let Some(bar_type) = self.bars[bar_num].r#type
            && bar_type == PciBarRegionType::Memory64BitRegion
        {
            addr |= u64::from(self.bars[bar_num + 1].addr & self.writable_bits[bar_idx + 1]) << 32;
        }

        addr
    }

    /// Return `(addr, len, region_type)` for an active regular or ROM BAR.
    fn bar_region(&self, bar_idx: usize) -> Option<(u64, u64, PciBarRegionType)> {
        if bar_idx == ROM_BAR_IDX {
            if !self.rom_bar_used {
                return None;
            }
            let addr = u64::from(self.rom_bar_addr & self.writable_bits[ROM_BAR_REG]);
            let len = decode_32_bits_bar_size(self.rom_bar_size).map(u64::from)?;
            return Some((addr, len, PciBarRegionType::Memory32BitRegion));
        }

        let region_type = self.bars.get(bar_idx)?.r#type?;
        let len = if region_type == PciBarRegionType::Memory64BitRegion {
            decode_64_bits_bar_size(self.bars.get(bar_idx + 1)?.size, self.bars[bar_idx].size)
        } else {
            decode_32_bits_bar_size(self.bars[bar_idx].size).map(u64::from)
        }?;
        Some((self.get_bar_addr(bar_idx), len, region_type))
    }

    /// Adds the capability `cap_data` to the list of capabilities.
    /// `cap_data` should include the two-byte PCI capability header (type, next),
    /// but not populate it. Correct values will be generated automatically based
    /// on `cap_data.id()`.
    pub fn add_capability(&mut self, cap_data: &dyn PciCapability) -> Result<usize> {
        let total_len = cap_data.bytes().len();
        // Check that the length is valid.
        if cap_data.bytes().is_empty() {
            return Err(Error::CapabilityEmpty);
        }
        let (cap_offset, tail_offset) = match self.last_capability {
            Some((offset, len)) => (Self::next_dword(offset, len), offset + 1),
            None => (FIRST_CAPABILITY_OFFSET, CAPABILITY_LIST_HEAD_OFFSET),
        };
        let end_offset = cap_offset
            .checked_add(total_len)
            .ok_or(Error::CapabilitySpaceFull(total_len))?;
        if end_offset > CAPABILITY_MAX_OFFSET {
            return Err(Error::CapabilitySpaceFull(total_len));
        }
        self.registers[STATUS_REG] |= STATUS_REG_CAPABILITIES_USED_MASK;
        self.write_byte_internal(tail_offset, cap_offset as u8, false);
        self.write_byte_internal(cap_offset, cap_data.id() as u8, false);
        self.write_byte_internal(cap_offset + 1, 0, false); // Next pointer.
        for (i, byte) in cap_data.bytes().iter().enumerate() {
            self.write_byte_internal(cap_offset + i + 2, *byte, false);
        }
        self.last_capability = Some((cap_offset, total_len));

        match cap_data.id() {
            PciCapabilityId::MessageSignalledInterrupts => {
                self.writable_bits[cap_offset / 4] = MSI_CAPABILITY_REGISTER_MASK;
            }
            PciCapabilityId::MsiX => {
                self.msix_cap_reg_idx = Some(cap_offset / 4);
                self.writable_bits[self.msix_cap_reg_idx.unwrap()] = MSIX_CAPABILITY_REGISTER_MASK;
            }
            _ => {}
        }

        Ok(cap_offset)
    }

    // Find the next aligned offset after the one given.
    fn next_dword(offset: usize, len: usize) -> usize {
        let next = offset + len;
        (next + 3) & !3
    }

    pub fn write_config_register(
        &mut self,
        reg_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> Vec<BarReprogrammingParams> {
        if offset as usize + data.len() > 4 {
            return Vec::new();
        }

        // Handle potential write to MSI-X message control register
        if let Some(msix_cap_reg_idx) = self.msix_cap_reg_idx
            && let Some(msix_config) = &self.msix_config
        {
            if msix_cap_reg_idx == reg_idx
                && offset == 2
                && let Some(&data) = data.as_array::<2>()
            {
                msix_config
                    .lock()
                    .unwrap()
                    .set_msg_ctl(u16::from_le_bytes(data));
            } else if msix_cap_reg_idx == reg_idx
                && offset == 0
                && let Some(&data) = data.as_array::<4>()
            {
                msix_config
                    .lock()
                    .unwrap()
                    .set_msg_ctl((u32::from_le_bytes(data) >> 16) as u16);
            } else if msix_cap_reg_idx == reg_idx && offset == 3 && data.len() == 1 {
                msix_config
                    .lock()
                    .unwrap()
                    .set_msg_ctl(u16::from(data[0]) << 8);
            }
        }

        let old_command = (reg_idx == COMMAND_REG).then(|| self.read_reg(COMMAND_REG));

        match data.len() {
            1 => self.write_byte(reg_idx * 4 + offset as usize, data[0]),
            2 => self.write_word(
                reg_idx * 4 + offset as usize,
                u16::from(data[0]) | (u16::from(data[1]) << 8),
            ),
            4 => self.write_reg(
                reg_idx,
                u32::from_le_bytes(*data.as_array().expect("data should be 4 bytes")),
            ),
            _ => (),
        }

        if let Some(param) = self.detect_bar_reprogramming(reg_idx, data) {
            self.enqueue_bar_reprogramming(param);
        }

        let mut reprogram = if let Some(old_command) = old_command {
            let new_command = self.read_reg(COMMAND_REG);
            self.unmap_disabled_bars(old_command, new_command)
        } else {
            Vec::new()
        };
        reprogram.extend(self.drain_pending_bar_reprogram());
        reprogram
    }

    /// Unmap BARs whose address space decoding transitioned from enabled to
    /// disabled, queuing a remap for when decoding is re-enabled.
    pub(crate) fn unmap_disabled_bars(
        &mut self,
        old_command: u32,
        new_command: u32,
    ) -> Vec<BarReprogrammingParams> {
        let disabled = old_command
            & !new_command
            & (COMMAND_REG_MEMORY_SPACE_MASK | COMMAND_REG_IO_SPACE_MASK);
        if disabled == 0 {
            return Vec::new();
        }

        let mut bars = Vec::new();
        for bar_idx in (0..NUM_BAR_REGS).chain([ROM_BAR_IDX]) {
            let Some((addr, len, region_type)) = self.bar_region(bar_idx) else {
                continue;
            };
            if disabled & region_type.command_decode_mask() == 0 {
                continue;
            }

            let pending_idx = self
                .pending_bar_reprogram
                .iter()
                .position(|p| p.bar_idx == Some(bar_idx));
            let mapped_base =
                pending_idx.map_or(addr, |idx| self.pending_bar_reprogram[idx].old_base);
            if mapped_base == UNASSIGNED_BAR_ADDRESS {
                continue;
            }

            if let Some(idx) = pending_idx {
                self.pending_bar_reprogram[idx].old_base = UNASSIGNED_BAR_ADDRESS;
                if self.pending_bar_reprogram[idx].new_base == UNASSIGNED_BAR_ADDRESS {
                    self.pending_bar_reprogram.remove(idx);
                }
            } else {
                self.pending_bar_reprogram.push(BarReprogrammingParams {
                    bar_idx: Some(bar_idx),
                    old_base: UNASSIGNED_BAR_ADDRESS,
                    new_base: addr,
                    len,
                    region_type,
                });
            }

            bars.push(BarReprogrammingParams {
                bar_idx: Some(bar_idx),
                old_base: mapped_base,
                new_base: UNASSIGNED_BAR_ADDRESS,
                len,
                region_type,
            });
        }

        bars
    }

    pub(crate) fn has_pending_bar_reprogram(&self, bar_idx: usize) -> bool {
        self.pending_bar_reprogram
            .iter()
            .any(|param| param.bar_idx == Some(bar_idx))
    }

    // Return the pending BAR moves whose address space decoding is enabled
    pub(crate) fn drain_pending_bar_reprogram(&mut self) -> Vec<BarReprogrammingParams> {
        if self.pending_bar_reprogram.is_empty() {
            return Vec::new();
        }

        let command = self.read_config_register(COMMAND_REG);
        let (ready, pending): (Vec<_>, Vec<_>) = mem::take(&mut self.pending_bar_reprogram)
            .into_iter()
            .partition(|param| command & param.region_type.command_decode_mask() != 0);
        self.pending_bar_reprogram = pending;

        if !ready.is_empty() {
            info!("BAR reprogramming parameter is returned: {ready:x?}");
        }
        if !self.pending_bar_reprogram.is_empty() {
            info!(
                "Decoding is disabled. No BAR reprogramming parameter is returned: {:x?}",
                self.pending_bar_reprogram
            );
        }

        ready
    }

    pub fn read_config_register(&self, reg_idx: usize) -> u32 {
        self.read_reg(reg_idx)
    }

    fn detect_bar_reprogramming(
        &mut self,
        reg_idx: usize,
        data: &[u8],
    ) -> Option<BarReprogrammingParams> {
        let data = *data.as_array::<4>()?;

        let value = u32::from_le_bytes(data);

        // Ignore the case where the BAR size is being asked for.
        if self.is_bar_size_probe(reg_idx, value) {
            return None;
        }

        let mask = self.writable_bits[reg_idx];
        if (BAR0_REG..BAR0_REG + NUM_BAR_REGS).contains(&reg_idx) {
            let bar_idx = reg_idx - BAR0_REG;
            // Handle special case where the address being written is
            // different from the address initially provided. This is a
            // BAR reprogramming case which needs to be properly caught.
            if let Some(bar_type) = self.bars[bar_idx].r#type {
                // In case of 64 bits memory BAR, we don't do anything until
                // the upper BAR is modified, otherwise we would be moving the
                // BAR to a wrong location in memory.
                if bar_type == PciBarRegionType::Memory64BitRegion {
                    return None;
                }

                // Ignore the case where the value is unchanged.
                if (value & mask) == (self.bars[bar_idx].addr & mask) {
                    return None;
                }

                info!(
                    "Detected BAR reprogramming: (BAR {}) 0x{:x}->0x{:x}",
                    bar_idx, self.bars[bar_idx].addr, value
                );
                let old_base = u64::from(self.bars[bar_idx].addr & mask);
                let new_base = u64::from(value & mask);
                let decoded_len = decode_32_bits_bar_size(self.bars[bar_idx].size)?;
                let len = u64::from(decoded_len);
                let region_type = bar_type;

                self.bars[bar_idx].addr = value;

                return Some(BarReprogrammingParams {
                    bar_idx: Some(bar_idx),
                    old_base,
                    new_base,
                    len,
                    region_type,
                });
            } else if (bar_idx > 0)
                && self.bars[bar_idx].used
                && self.bars[bar_idx - 1].r#type == Some(PciBarRegionType::Memory64BitRegion)
                && ((self.registers[reg_idx - 1] & self.writable_bits[reg_idx - 1])
                    != (self.bars[bar_idx - 1].addr & self.writable_bits[reg_idx - 1])
                    || (value & mask) != (self.bars[bar_idx].addr & mask))
            {
                info!(
                    "Detected BAR reprogramming: (BAR {}) 0x{:x}->0x{:x}",
                    bar_idx, self.bars[bar_idx].addr, value
                );
                let old_base = (u64::from(self.bars[bar_idx].addr & mask) << 32)
                    | u64::from(self.bars[bar_idx - 1].addr & self.writable_bits[reg_idx - 1]);
                let new_base = (u64::from(value & mask) << 32)
                    | u64::from(self.registers[reg_idx - 1] & self.writable_bits[reg_idx - 1]);
                let len =
                    decode_64_bits_bar_size(self.bars[bar_idx].size, self.bars[bar_idx - 1].size)?;
                let region_type = PciBarRegionType::Memory64BitRegion;

                self.bars[bar_idx].addr = value;
                self.bars[bar_idx - 1].addr = self.registers[reg_idx - 1];

                return Some(BarReprogrammingParams {
                    // 64-bit BAR is tracked by the lower slot.
                    bar_idx: Some(bar_idx - 1),
                    old_base,
                    new_base,
                    len,
                    region_type,
                });
            }
        } else if reg_idx == ROM_BAR_REG && (value & mask) != (self.rom_bar_addr & mask) {
            // Ignore the case where the BAR size is being asked for.
            if value & ROM_BAR_ADDR_MASK == ROM_BAR_ADDR_MASK {
                return None;
            }

            info!(
                "Detected ROM BAR reprogramming: (Expansion ROM BAR) 0x{:x}->0x{:x}",
                self.rom_bar_addr, value
            );
            let old_base = u64::from(self.rom_bar_addr & mask);
            let new_base = u64::from(value & mask);
            let decoded_len = decode_32_bits_bar_size(self.rom_bar_size)?;
            let len = u64::from(decoded_len);
            let region_type = PciBarRegionType::Memory32BitRegion;

            self.rom_bar_addr = value;

            return Some(BarReprogrammingParams {
                bar_idx: Some(ROM_BAR_IDX),
                old_base,
                new_base,
                len,
                region_type,
            });
        }

        None
    }

    /// Guests determine a BAR's size by disabling address decoding, writing
    /// ones to its address bits, and reading back the device's size mask.
    /// Matching only the address portion recognizes probes that preserve the
    /// BAR type bits, such as OpenBSD's `0xffff_fff0`, and keeps them out of
    /// the BAR reprogramming path. A 64-bit BAR's upper half and an unused BAR
    /// have no type bits and therefore use the literal all-ones pattern.
    fn is_bar_size_probe(&self, reg_idx: usize, value: u32) -> bool {
        if !(BAR0_REG..BAR0_REG + NUM_BAR_REGS).contains(&reg_idx) {
            return false;
        }

        let bar_idx = reg_idx - BAR0_REG;
        match self.bars[bar_idx].r#type {
            Some(PciBarRegionType::IoRegion) => value & BAR_IO_ADDR_MASK == BAR_IO_ADDR_MASK,
            Some(PciBarRegionType::Memory32BitRegion | PciBarRegionType::Memory64BitRegion) => {
                value & BAR_MEM_ADDR_MASK == BAR_MEM_ADDR_MASK
            }
            None => value == BAR_SIZE_PROBE_ALL_ONES,
        }
    }
}

impl Pausable for PciConfiguration {}

impl Snapshottable for PciConfiguration {
    fn id(&self) -> String {
        String::from(PCI_CONFIGURATION_ID)
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&self.state())
    }
}

impl Default for PciBarConfiguration {
    fn default() -> Self {
        PciBarConfiguration {
            idx: 0,
            addr: 0,
            size: 0,
            region_type: PciBarRegionType::Memory64BitRegion,
            prefetchable: PciBarPrefetchable::NotPrefetchable,
        }
    }
}

impl PciBarConfiguration {
    pub fn new(
        idx: usize,
        size: u64,
        region_type: PciBarRegionType,
        prefetchable: PciBarPrefetchable,
    ) -> Self {
        PciBarConfiguration {
            idx,
            addr: 0,
            size,
            region_type,
            prefetchable,
        }
    }

    #[must_use]
    pub fn set_index(mut self, idx: usize) -> Self {
        self.idx = idx;
        self
    }

    #[must_use]
    pub fn set_address(mut self, addr: u64) -> Self {
        self.addr = addr;
        self
    }

    #[must_use]
    pub fn set_size(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    #[must_use]
    pub fn set_region_type(mut self, region_type: PciBarRegionType) -> Self {
        self.region_type = region_type;
        self
    }

    #[must_use]
    pub fn set_prefetchable(mut self, prefetchable: PciBarPrefetchable) -> Self {
        self.prefetchable = prefetchable;
        self
    }

    pub fn idx(&self) -> usize {
        self.idx
    }

    pub fn addr(&self) -> u64 {
        self.addr
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn region_type(&self) -> PciBarRegionType {
        self.region_type
    }

    pub fn prefetchable(&self) -> PciBarPrefetchable {
        self.prefetchable
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use zerocopy::{FromBytes, Immutable, IntoBytes};

    use super::*;

    #[test]
    fn test_register_map_keeps_only_what_is_set() {
        let mut registers = [0u32; NUM_CONFIGURATION_REGISTERS];
        registers[0] = 0x1234_5678;
        registers[15] = 0xff;

        let state = PciConfigurationRegisterState::from(&registers);
        assert_eq!(state.0.as_slice(), &[(0, 0x1234_5678), (15, 0xff)]);
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes)]
    struct TestCap {
        len: u8,
        foo: u8,
    }

    impl PciCapability for TestCap {
        fn bytes(&self) -> &[u8] {
            self.as_bytes()
        }

        fn id(&self) -> PciCapabilityId {
            PciCapabilityId::VendorSpecific
        }
    }

    #[test]
    fn add_capability() {
        let mut cfg = PciConfiguration::new(
            0x1234,
            0x5678,
            0x1,
            PciClassCode::MultimediaController,
            &PciMultimediaSubclass::AudioController,
            None,
            PciHeaderType::Device,
            0xABCD,
            0x2468,
            None,
            None,
        );

        // Add two capabilities with different contents.
        let cap1 = TestCap { len: 4, foo: 0xAA };
        let cap1_offset = cfg.add_capability(&cap1).unwrap();
        assert_eq!(cap1_offset % 4, 0);

        let cap2 = TestCap {
            len: 0x04,
            foo: 0x55,
        };
        let cap2_offset = cfg.add_capability(&cap2).unwrap();
        assert_eq!(cap2_offset % 4, 0);

        // The capability list head should be pointing to cap1.
        let cap_ptr = cfg.read_reg(CAPABILITY_LIST_HEAD_OFFSET / 4) & 0xFF;
        assert_eq!(cap1_offset, cap_ptr as usize);

        // Verify the contents of the capabilities.
        let cap1_data = cfg.read_reg(cap1_offset / 4);
        assert_eq!(cap1_data & 0xFF, 0x09); // capability ID
        assert_eq!((cap1_data >> 8) & 0xFF, cap2_offset as u32); // next capability pointer
        assert_eq!((cap1_data >> 16) & 0xFF, 0x04); // cap1.len
        assert_eq!((cap1_data >> 24) & 0xFF, 0xAA); // cap1.foo

        let cap2_data = cfg.read_reg(cap2_offset / 4);
        assert_eq!(cap2_data & 0xFF, 0x09); // capability ID
        assert_eq!((cap2_data >> 8) & 0xFF, 0x00); // next capability pointer
        assert_eq!((cap2_data >> 16) & 0xFF, 0x04); // cap2.len
        assert_eq!((cap2_data >> 24) & 0xFF, 0x55); // cap2.foo
    }

    #[derive(Copy, Clone)]
    enum TestPi {
        Test = 0x5a,
    }

    impl PciProgrammingInterface for TestPi {
        fn get_register_value(&self) -> u8 {
            *self as u8
        }
    }

    #[test]
    fn class_code() {
        let cfg = PciConfiguration::new(
            0x1234,
            0x5678,
            0x1,
            PciClassCode::MultimediaController,
            &PciMultimediaSubclass::AudioController,
            Some(&TestPi::Test),
            PciHeaderType::Device,
            0xABCD,
            0x2468,
            None,
            None,
        );

        let class_reg = cfg.read_reg(2);
        let class_code = (class_reg >> 24) & 0xFF;
        let subclass = (class_reg >> 16) & 0xFF;
        let prog_if = (class_reg >> 8) & 0xFF;
        assert_eq!(class_code, 0x04);
        assert_eq!(subclass, 0x01);
        assert_eq!(prog_if, 0x5a);
    }

    #[test]
    fn mem_bar_size_probe_ignores_all_address_bits_set() {
        let mut cfg = PciConfiguration::new(
            0x1234,
            0x5678,
            0x1,
            PciClassCode::MultimediaController,
            &PciMultimediaSubclass::AudioController,
            None,
            PciHeaderType::Device,
            0xABCD,
            0x2468,
            None,
            None,
        );
        let bar_addr = 0xc000_0000;
        let bar = PciBarConfiguration::new(
            0,
            0x80000,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(bar_addr);

        cfg.add_pci_bar(&bar).unwrap();
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);

        let reprogram = cfg.write_config_register(BAR0_REG, 0, &0xffff_fff0u32.to_le_bytes());

        assert!(reprogram.is_empty());
        assert_eq!(cfg.read_reg(BAR0_REG), 0xfff8_0000);
        assert_eq!(cfg.get_bar_addr(0), bar_addr);
    }

    #[test]
    fn bar_address_bits_below_the_size_are_read_only() {
        let mut cfg = reloc_config(None);
        let bar = PciBarConfiguration::new(
            0,
            0x10_0000,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xc000_0000);
        cfg.add_pci_bar(&bar).unwrap();
        let bar = PciBarConfiguration::new(
            2,
            0x2_0000_0000,
            PciBarRegionType::Memory64BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0x8_0000_0000);
        cfg.add_pci_bar(&bar).unwrap();
        let rom = PciBarConfiguration::new(
            ROM_BAR_IDX,
            0x1_0000,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xf000_0000);
        cfg.add_pci_rom_bar(&rom, 1).unwrap();
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);

        // Low address bits are dropped, so the BAR stays where it is.
        let reprogram = cfg.write_config_register(BAR0_REG, 0, &0xc008_0000u32.to_le_bytes());
        assert!(reprogram.is_empty());
        assert_eq!(cfg.read_reg(BAR0_REG), 0xc000_0000);

        // A move lands on the aligned address.
        let reprogram = cfg.write_config_register(BAR0_REG, 0, &0xd008_0000u32.to_le_bytes());
        assert_eq!(reprogram.len(), 1);
        assert_eq!(reprogram[0].new_base, 0xd000_0000);
        assert_eq!(cfg.read_reg(BAR0_REG), 0xd000_0000);

        // An 8 GiB BAR has no writable address bit in its low half and
        // none below bit 33 in its high half.
        let reprogram = cfg.write_config_register(BAR0_REG + 2, 0, &0x1000_0000u32.to_le_bytes());
        assert!(reprogram.is_empty());
        let reprogram = cfg.write_config_register(BAR0_REG + 3, 0, &0x9u32.to_le_bytes());
        assert!(reprogram.is_empty());
        assert_eq!(cfg.get_bar_addr(2), 0x8_0000_0000);
        let reprogram = cfg.write_config_register(BAR0_REG + 3, 0, &0xbu32.to_le_bytes());
        assert_eq!(reprogram.len(), 1);
        assert_eq!(reprogram[0].new_base, 0xa_0000_0000);
        assert_eq!(cfg.read_reg(BAR0_REG + 3), 0xa);
        assert_eq!(cfg.get_bar_addr(2), 0xa_0000_0000);

        let reprogram = cfg.write_config_register(ROM_BAR_REG, 0, &0xf000_8001u32.to_le_bytes());
        assert!(reprogram.is_empty());
        assert_eq!(cfg.read_reg(ROM_BAR_REG), 0xf000_0001);
    }

    #[test]
    fn restored_bar_keeps_its_saved_writable_bits() {
        let mut cfg = reloc_config(None);
        let bar = PciBarConfiguration::new(
            0,
            0x10_0000,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xc000_0000);
        cfg.add_pci_bar(&bar).unwrap();
        // The mask an older version saved, with the bits below the size writable.
        cfg.writable_bits[BAR0_REG] = BAR_MEM_ADDR_MASK;

        let mut cfg = reloc_config(Some(cfg.state()));
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);

        assert_eq!(cfg.writable_bits[BAR0_REG], BAR_MEM_ADDR_MASK);
        let reprogram = cfg.write_config_register(BAR0_REG, 0, &0xc000_0000u32.to_le_bytes());
        assert!(reprogram.is_empty());
        assert_eq!(cfg.read_reg(BAR0_REG), 0xc000_0000);

        // The bits below the size stay writable, as in the older version.
        let reprogram = cfg.write_config_register(BAR0_REG, 0, &0xc008_0000u32.to_le_bytes());
        assert_eq!(reprogram.len(), 1);
        assert_eq!(reprogram[0].new_base, 0xc008_0000);
        assert_eq!(cfg.read_reg(BAR0_REG), 0xc008_0000);
    }

    #[test]
    fn unused_bar_size_probe_does_not_reprogram_previous_bar() {
        let mut cfg = PciConfiguration::new(
            0x1234,
            0x5678,
            0x1,
            PciClassCode::MultimediaController,
            &PciMultimediaSubclass::AudioController,
            None,
            PciHeaderType::Device,
            0xABCD,
            0x2468,
            None,
            None,
        );
        let bar_addr = 0xc000_0000;
        let bar = PciBarConfiguration::new(
            0,
            0x80000,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(bar_addr);

        cfg.add_pci_bar(&bar).unwrap();

        cfg.write_config_register(BAR0_REG, 0, &BAR_SIZE_PROBE_ALL_ONES.to_le_bytes());
        cfg.write_config_register(BAR0_REG + 1, 0, &BAR_SIZE_PROBE_ALL_ONES.to_le_bytes());
        cfg.write_config_register(BAR0_REG, 0, &(bar_addr as u32).to_le_bytes());
        let reprogram =
            cfg.write_config_register(COMMAND_REG, 0, &COMMAND_REG_MEMORY_SPACE_MASK.to_le_bytes());

        assert!(reprogram.is_empty());
        assert_eq!(cfg.get_bar_addr(0), bar_addr);
    }

    const RELOC_BAR_SIZE: u64 = 0x8_0000;

    fn reloc_config(state: Option<PciConfigurationState>) -> PciConfiguration {
        PciConfiguration::new(
            0x1234,
            0x5678,
            0x1,
            PciClassCode::MultimediaController,
            &PciMultimediaSubclass::AudioController,
            None,
            PciHeaderType::Device,
            0xABCD,
            0x2468,
            None,
            state,
        )
    }

    fn add_reloc_bar(cfg: &mut PciConfiguration, idx: usize, addr: u64) {
        let bar = PciBarConfiguration::new(
            idx,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(addr);
        cfg.add_pci_bar(&bar).unwrap();
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);
    }

    #[test]
    fn add_pci_bar_rejects_out_of_range_index() {
        let mut cfg = reloc_config(None);
        let bar = PciBarConfiguration::new(
            NUM_BAR_REGS,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        );
        assert_matches!(cfg.add_pci_bar(&bar), Err(Error::BarInvalid(NUM_BAR_REGS)));
    }

    #[test]
    fn bar_reprogramming_reports_the_moved_bar_index() {
        let mut cfg = reloc_config(None);
        add_reloc_bar(&mut cfg, 0, 0xc000_0000);
        add_reloc_bar(&mut cfg, 1, 0xd000_0000);

        let reprogram = cfg.write_config_register(BAR0_REG + 1, 0, &0xe000_0000u32.to_le_bytes());

        assert_eq!(reprogram.len(), 1);
        assert_eq!(reprogram[0].bar_idx, Some(1));
        assert_eq!(reprogram[0].old_base, 0xd000_0000);
        assert_eq!(reprogram[0].new_base, 0xe000_0000);
        assert_eq!(reprogram[0].len, RELOC_BAR_SIZE);
    }

    #[test]
    fn bar_reprogramming_distinguishes_bars_sharing_a_base() {
        let mut cfg = reloc_config(None);
        add_reloc_bar(&mut cfg, 0, 0xc000_0000);
        add_reloc_bar(&mut cfg, 1, 0xd000_0000);

        let aliased = cfg.write_config_register(BAR0_REG, 0, &0xd000_0000u32.to_le_bytes());
        assert_eq!(aliased.len(), 1);
        assert_eq!(aliased[0].bar_idx, Some(0));
        assert_eq!(cfg.get_bar_addr(0), cfg.get_bar_addr(1));

        let reprogram = cfg.write_config_register(BAR0_REG + 1, 0, &0xe000_0000u32.to_le_bytes());

        assert_eq!(reprogram.len(), 1);
        assert_eq!(reprogram[0].bar_idx, Some(1));
        assert_eq!(reprogram[0].old_base, 0xd000_0000);
        assert_eq!(reprogram[0].new_base, 0xe000_0000);
        assert_eq!(cfg.get_bar_addr(0), 0xd000_0000);
    }

    #[test]
    fn bar_reprogramming_of_64bit_bar_reports_the_low_slot() {
        let mut cfg = reloc_config(None);
        let bar = PciBarConfiguration::new(
            0,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory64BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0x4_0000_0000);
        cfg.add_pci_bar(&bar).unwrap();
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);

        // The low bar address doesn't trigger 64-bit bar move yet.
        assert!(
            cfg.write_config_register(BAR0_REG, 0, &0u32.to_le_bytes())
                .is_empty()
        );

        // The high bar address triggers 64-bit bar move.
        let reprogram = cfg.write_config_register(BAR0_REG + 1, 0, &8u32.to_le_bytes());

        assert_eq!(reprogram.len(), 1);
        assert_eq!(reprogram[0].bar_idx, Some(0));
        assert_eq!(reprogram[0].old_base, 0x4_0000_0000);
        assert_eq!(reprogram[0].new_base, 0x8_0000_0000);
    }

    #[test]
    fn rom_bar_reprogramming_reports_the_rom_slot() {
        let mut cfg = reloc_config(None);
        let bar = PciBarConfiguration::new(
            ROM_BAR_IDX,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xf000_0000);
        cfg.add_pci_rom_bar(&bar, 1).unwrap();
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);

        let reprogram = cfg.write_config_register(ROM_BAR_REG, 0, &0xf100_0000u32.to_le_bytes());

        assert_eq!(reprogram.len(), 1);
        assert_eq!(reprogram[0].bar_idx, Some(ROM_BAR_IDX));
        assert_eq!(reprogram[0].old_base, 0xf000_0000);
        assert_eq!(reprogram[0].new_base, 0xf100_0000);
    }

    fn restore_legacy(cfg: &PciConfiguration) -> Vec<BarReprogrammingParams> {
        let mut state = cfg.state();
        for p in state.pending_bar_reprogram.iter_mut() {
            p.bar_idx = None;
        }
        reloc_config(Some(state)).pending_bar_reprogram
    }

    fn legacy_pending_move(
        idx: usize,
        region_type: PciBarRegionType,
        prefetchable: PciBarPrefetchable,
        old: u64,
        new: u64,
    ) -> Vec<BarReprogrammingParams> {
        let mut cfg = reloc_config(None);
        let size = if region_type == PciBarRegionType::IoRegion {
            0x100
        } else {
            RELOC_BAR_SIZE
        };
        let bar = PciBarConfiguration::new(idx, size, region_type, prefetchable).set_address(old);
        if idx == ROM_BAR_IDX {
            cfg.add_pci_rom_bar(&bar, 0).unwrap();
            cfg.write_config_register(ROM_BAR_REG, 0, &(new as u32).to_le_bytes());
        } else {
            cfg.add_pci_bar(&bar).unwrap();
            let low = cfg.read_reg(BAR0_REG + idx) & !cfg.writable_bits[BAR0_REG + idx];
            cfg.write_config_register(BAR0_REG + idx, 0, &(new as u32 | low).to_le_bytes());
            if region_type == PciBarRegionType::Memory64BitRegion {
                let high = (new >> 32) as u32;
                cfg.write_config_register(BAR0_REG + idx + 1, 0, &high.to_le_bytes());
            }
        }
        assert_eq!(cfg.pending_bar_reprogram.len(), 1);
        restore_legacy(&cfg)
    }

    #[test]
    fn legacy_pending_move_recovers_the_bar_index() {
        use PciBarPrefetchable::{NotPrefetchable, Prefetchable};
        use PciBarRegionType::{IoRegion, Memory32BitRegion, Memory64BitRegion};

        let cases = [
            (
                1,
                Memory32BitRegion,
                NotPrefetchable,
                0xd000_0000,
                0xe000_0000,
            ),
            (1, Memory32BitRegion, Prefetchable, 0xd000_0000, 0xe000_0000),
            (1, IoRegion, NotPrefetchable, 0xc000, 0xd000),
            (
                0,
                Memory64BitRegion,
                Prefetchable,
                0x4_0000_0000,
                0x8_0000_0000,
            ),
            (
                1,
                Memory64BitRegion,
                NotPrefetchable,
                0x4_0000_0000,
                0x8_0000_0000,
            ),
            (
                ROM_BAR_IDX,
                Memory32BitRegion,
                NotPrefetchable,
                0xf000_0000,
                0xf100_0000,
            ),
        ];
        for (idx, region_type, prefetchable, old, new) in cases {
            let pending = legacy_pending_move(idx, region_type, prefetchable, old, new);
            assert_eq!(pending.len(), 1, "BAR {idx} {region_type:?}");
            assert_eq!(pending[0].bar_idx, Some(idx), "BAR {idx} {region_type:?}");
            assert_eq!(pending[0].old_base, old);
            assert_eq!(pending[0].new_base, new);
        }
    }

    #[test]
    fn legacy_chained_moves_resolve_to_the_same_bar() {
        let mut cfg = reloc_config(None);
        add_reloc_bar(&mut cfg, 0, 0xc000_0000);
        add_reloc_bar(&mut cfg, 1, 0xd000_0000);
        cfg.write_reg(COMMAND_REG, 0);

        cfg.write_config_register(BAR0_REG + 1, 0, &0xf000_0000u32.to_le_bytes());
        let mut state = cfg.state();
        let mut first = state.pending_bar_reprogram[0];
        first.bar_idx = None;
        first.new_base = 0xe000_0000;
        let mut second = first;
        second.old_base = first.new_base;
        second.new_base = 0xf000_0000;
        state.pending_bar_reprogram = vec![first, second];

        let pending = reloc_config(Some(state)).pending_bar_reprogram;

        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].bar_idx, Some(1));
        assert_eq!(pending[0].old_base, 0xd000_0000);
        assert_eq!(pending[0].new_base, 0xf000_0000);
    }

    #[test]
    fn deferred_bar_moves_preserve_the_mapped_address() {
        let mut cfg = reloc_config(None);
        add_reloc_bar(&mut cfg, 0, 0xc000_0000);
        add_reloc_bar(&mut cfg, 1, 0xd000_0000);
        cfg.write_reg(COMMAND_REG, 0);

        for i in 1..=128u32 {
            for idx in 0..2 {
                let address = 0xe000_0000 + (idx as u32 * 0x100 + i) * RELOC_BAR_SIZE as u32;
                assert!(
                    cfg.write_config_register(BAR0_REG + idx, 0, &address.to_le_bytes())
                        .is_empty()
                );
            }
            assert_eq!(cfg.pending_bar_reprogram.len(), 2);
        }
        let pending =
            cfg.write_config_register(COMMAND_REG, 0, &COMMAND_REG_MEMORY_SPACE_MASK.to_le_bytes());
        assert_eq!(pending.len(), 2);
        for (idx, param) in pending.iter().enumerate() {
            assert_eq!(param.bar_idx, Some(idx));
            assert_eq!(param.old_base, 0xc000_0000 + idx as u64 * 0x1000_0000);
            assert_eq!(param.new_base, cfg.get_bar_addr(idx));
        }
    }

    #[test]
    fn deferred_bar_move_back_to_mapped_address_is_a_noop() {
        let mut cfg = reloc_config(None);
        add_reloc_bar(&mut cfg, 0, 0xc000_0000);
        cfg.write_reg(COMMAND_REG, 0);
        cfg.write_config_register(BAR0_REG, 0, &0xd000_0000u32.to_le_bytes());
        cfg.write_config_register(BAR0_REG, 0, &0xc000_0000u32.to_le_bytes());
        assert!(cfg.pending_bar_reprogram.is_empty());
        assert!(cfg.write_config_register(
            COMMAND_REG, 0, &COMMAND_REG_MEMORY_SPACE_MASK.to_le_bytes(),
        ).is_empty());
    }

    #[test]
    fn pending_bar_moves_wait_for_their_decoding() {
        let mut cfg = reloc_config(None);
        let io_bar = PciBarConfiguration::new(
            0,
            0x100,
            PciBarRegionType::IoRegion,
            PciBarPrefetchable::NotPrefetchable,
        );
        cfg.add_pci_bar(&io_bar).unwrap();
        let mem_bar = PciBarConfiguration::new(
            1,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        );
        cfg.add_pci_bar(&mem_bar).unwrap();

        // The guest assigns both unassigned BARs with decoding disabled.
        assert!(
            cfg.write_config_register(BAR0_REG, 0, &0xc001u32.to_le_bytes())
                .is_empty()
        );
        assert!(
            cfg.write_config_register(BAR0_REG + 1, 0, &0xd000_0000u32.to_le_bytes())
                .is_empty()
        );

        let mem =
            cfg.write_config_register(COMMAND_REG, 0, &COMMAND_REG_MEMORY_SPACE_MASK.to_le_bytes());
        assert_eq!(mem.len(), 1);
        assert_eq!(mem[0].bar_idx, Some(1));
        assert_eq!(mem[0].old_base, 0);
        assert_eq!(mem[0].new_base, 0xd000_0000);

        let command = COMMAND_REG_MEMORY_SPACE_MASK | COMMAND_REG_IO_SPACE_MASK;
        let io = cfg.write_config_register(COMMAND_REG, 0, &command.to_le_bytes());
        assert_eq!(io.len(), 1);
        assert_eq!(io[0].bar_idx, Some(0));
        assert_eq!(io[0].old_base, 0);
        assert_eq!(io[0].new_base, 0xc000);
    }

    #[test]
    fn legacy_pending_move_without_a_match_is_dropped() {
        let mut cfg = reloc_config(None);
        add_reloc_bar(&mut cfg, 0, 0xc000_0000);
        let mut state = cfg.state();
        state.pending_bar_reprogram.push(BarReprogrammingParams {
            bar_idx: None,
            old_base: 0xa000_0000,
            new_base: 0xb000_0000,
            len: RELOC_BAR_SIZE,
            region_type: PciBarRegionType::Memory32BitRegion,
        });

        assert!(reloc_config(Some(state)).pending_bar_reprogram.is_empty());
    }

    #[test]
    fn decode_bar_size_requires_power_of_two() {
        assert_eq!(decode_32_bits_bar_size(0xfff8_0000), Some(0x80000));
        assert_eq!(decode_32_bits_bar_size(0xffff_fffa), None);
        assert_eq!(
            decode_64_bits_bar_size(0xffff_ffff, 0xfff8_0000),
            Some(0x80000)
        );
        assert_eq!(decode_64_bits_bar_size(0xffff_ffff, 0xffff_fffa), None);
    }

    #[test]
    fn unused_bar_write_does_not_fabricate_64bit_bar_reprogram() {
        let mut cfg = PciConfiguration::new(
            0x1234,
            0x5678,
            0x1,
            PciClassCode::MultimediaController,
            &PciMultimediaSubclass::AudioController,
            None,
            PciHeaderType::Device,
            0xABCD,
            0x2468,
            None,
            None,
        );
        let bar_addr = 0xc000_0000;
        let bar = PciBarConfiguration::new(
            0,
            0x80000,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(bar_addr);

        cfg.add_pci_bar(&bar).unwrap();
        // Enable memory space decoding.
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);

        // Step 1: Probe 32-bit BAR 0 size by writing all ones.
        cfg.write_config_register(BAR0_REG, 0, &0xffff_ffffu32.to_le_bytes());

        // Step 2: Write 0 to unused BAR 1.
        let reprogram = cfg.write_config_register(BAR0_REG + 1, 0, &0u32.to_le_bytes());

        // Must not fabricate 64-bit BAR reprogramming on an unused slot.
        assert!(
            reprogram.is_empty(),
            "Must not fabricate phantom 64-bit BAR reprogramming!"
        );
        assert_eq!(cfg.get_bar_addr(0), bar_addr);
    }

    #[test]
    fn disabling_decoding_unmaps_bars_and_queues_remap() {
        let mut cfg = reloc_config(None);
        let io_bar = PciBarConfiguration::new(
            0,
            0x100,
            PciBarRegionType::IoRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xc000);
        cfg.add_pci_bar(&io_bar).unwrap();
        let mem32_bar = PciBarConfiguration::new(
            1,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xd000_0000);
        cfg.add_pci_bar(&mem32_bar).unwrap();
        let mem64_bar = PciBarConfiguration::new(
            2,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory64BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0x4_e000_0000);
        cfg.add_pci_bar(&mem64_bar).unwrap();
        let rom_bar = PciBarConfiguration::new(
            ROM_BAR_IDX,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xf000_0000);
        cfg.add_pci_rom_bar(&rom_bar, 1).unwrap();

        let both = COMMAND_REG_IO_SPACE_MASK | COMMAND_REG_MEMORY_SPACE_MASK;
        cfg.write_reg(COMMAND_REG, both);

        // Clearing memory decoding unmaps only memory BARs and queues their remaps.
        let unmaps = cfg.write_config_register(
            COMMAND_REG,
            0,
            &(COMMAND_REG_IO_SPACE_MASK as u16).to_le_bytes(),
        );
        assert_eq!(unmaps.len(), 3);
        assert_eq!(unmaps[0].bar_idx, Some(1));
        assert_eq!(unmaps[0].old_base, 0xd000_0000);
        assert_eq!(unmaps[0].new_base, UNASSIGNED_BAR_ADDRESS);
        assert_eq!(unmaps[1].bar_idx, Some(2));
        assert_eq!(unmaps[1].old_base, 0x4_e000_0000);
        assert_eq!(unmaps[1].new_base, UNASSIGNED_BAR_ADDRESS);
        assert_eq!(unmaps[2].bar_idx, Some(ROM_BAR_IDX));
        assert_eq!(unmaps[2].old_base, 0xf000_0000);
        assert_eq!(unmaps[2].new_base, UNASSIGNED_BAR_ADDRESS);
        assert_eq!(cfg.pending_bar_reprogram.len(), 3);

        // Reprogramming BAR 1 while disabled updates its pending destination.
        assert!(
            cfg.write_config_register(BAR0_REG + 1, 0, &0xd100_0000u32.to_le_bytes())
                .is_empty()
        );

        // Clearing I/O decoding unmaps only the I/O BAR.
        let io_unmaps = cfg.write_config_register(COMMAND_REG, 0, &0u16.to_le_bytes());
        assert_eq!(io_unmaps.len(), 1);
        assert_eq!(io_unmaps[0].bar_idx, Some(0));
        assert_eq!(io_unmaps[0].old_base, 0xc000);
        assert_eq!(io_unmaps[0].new_base, UNASSIGNED_BAR_ADDRESS);

        // Re-enabling memory decoding maps BAR 1 at its new address and BAR 2/ROM at theirs.
        let remaps = cfg.write_config_register(
            COMMAND_REG,
            0,
            &(COMMAND_REG_MEMORY_SPACE_MASK as u16).to_le_bytes(),
        );
        assert_eq!(remaps.len(), 3);
        assert_eq!(remaps[0].bar_idx, Some(1));
        assert_eq!(remaps[0].old_base, UNASSIGNED_BAR_ADDRESS);
        assert_eq!(remaps[0].new_base, 0xd100_0000);
        assert_eq!(remaps[1].bar_idx, Some(2));
        assert_eq!(remaps[1].old_base, UNASSIGNED_BAR_ADDRESS);
        assert_eq!(remaps[1].new_base, 0x4_e000_0000);
        assert_eq!(remaps[2].bar_idx, Some(ROM_BAR_IDX));
        assert_eq!(remaps[2].old_base, UNASSIGNED_BAR_ADDRESS);
        assert_eq!(remaps[2].new_base, 0xf000_0000);

        // Re-enabling I/O decoding maps the I/O BAR back.
        let io_remaps = cfg.write_config_register(COMMAND_REG, 0, &(both as u16).to_le_bytes());
        assert_eq!(io_remaps.len(), 1);
        assert_eq!(io_remaps[0].bar_idx, Some(0));
        assert_eq!(io_remaps[0].old_base, UNASSIGNED_BAR_ADDRESS);
        assert_eq!(io_remaps[0].new_base, 0xc000);
    }

    #[test]
    fn bar_address_waits_for_upper_half_of_64bit_bar() {
        let mut cfg = reloc_config(None);
        let bar = PciBarConfiguration::new(
            0,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory64BitRegion,
            PciBarPrefetchable::Prefetchable,
        )
        .set_address(0x4_0000_0000);
        cfg.add_pci_bar(&bar).unwrap();
        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);

        // The low bar write does not change bar_address() until the upper half is written.
        cfg.write_config_register(BAR0_REG, 0, &0x1000_0000u32.to_le_bytes());
        assert_eq!(cfg.bar_address(0), Some(0x4_0000_0000));
        assert_eq!(cfg.bar_address(1), None);

        cfg.write_config_register(BAR0_REG + 1, 0, &8u32.to_le_bytes());
        assert_eq!(cfg.bar_address(0), Some(0x8_1000_0000));
    }

    #[test]
    fn bar_address_tracks_rom_bar() {
        let mut cfg = reloc_config(None);
        assert_eq!(cfg.bar_address(ROM_BAR_IDX), None);

        let bar = PciBarConfiguration::new(
            ROM_BAR_IDX,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xf000_0000);
        cfg.add_pci_rom_bar(&bar, 1).unwrap();
        assert_eq!(cfg.bar_address(ROM_BAR_IDX), Some(UNASSIGNED_BAR_ADDRESS));

        cfg.write_reg(COMMAND_REG, COMMAND_REG_MEMORY_SPACE_MASK);
        assert_eq!(cfg.bar_address(ROM_BAR_IDX), Some(0xf000_0000));

        cfg.write_config_register(ROM_BAR_REG, 0, &0xf100_0000u32.to_le_bytes());
        assert_eq!(cfg.bar_address(ROM_BAR_IDX), Some(0xf100_0000));
    }

    #[test]
    fn bar_address_respects_command_register_decoding() {
        let mut cfg = reloc_config(None);
        let io_bar = PciBarConfiguration::new(
            0,
            0x100,
            PciBarRegionType::IoRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xc000);
        cfg.add_pci_bar(&io_bar).unwrap();
        let mem32_bar = PciBarConfiguration::new(
            1,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xd000_0000);
        cfg.add_pci_bar(&mem32_bar).unwrap();
        let mem64_bar = PciBarConfiguration::new(
            2,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory64BitRegion,
            PciBarPrefetchable::Prefetchable,
        )
        .set_address(0x4_e000_0000);
        cfg.add_pci_bar(&mem64_bar).unwrap();
        let rom_bar = PciBarConfiguration::new(
            ROM_BAR_IDX,
            RELOC_BAR_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(0xf000_0000);
        cfg.add_pci_rom_bar(&rom_bar, 1).unwrap();

        let both = COMMAND_REG_IO_SPACE_MASK | COMMAND_REG_MEMORY_SPACE_MASK;
        cfg.write_reg(COMMAND_REG, both);
        assert_eq!(cfg.bar_address(0), Some(0xc000));
        assert_eq!(cfg.bar_address(1), Some(0xd000_0000));
        assert_eq!(cfg.bar_address(2), Some(0x4_e000_0000));
        assert_eq!(cfg.bar_address(3), None);
        assert_eq!(cfg.bar_address(ROM_BAR_IDX), Some(0xf000_0000));

        // Clearing memory decoding reports UNASSIGNED for memory and ROM BARs only.
        cfg.write_config_register(
            COMMAND_REG,
            0,
            &(COMMAND_REG_IO_SPACE_MASK as u16).to_le_bytes(),
        );
        assert_eq!(cfg.bar_address(0), Some(0xc000));
        assert_eq!(cfg.bar_address(1), Some(UNASSIGNED_BAR_ADDRESS));
        assert_eq!(cfg.bar_address(2), Some(UNASSIGNED_BAR_ADDRESS));
        assert_eq!(cfg.bar_address(ROM_BAR_IDX), Some(UNASSIGNED_BAR_ADDRESS));

        // Updating BAR 1 while disabled keeps bar_address() unassigned until re-enabled.
        cfg.write_config_register(BAR0_REG + 1, 0, &0xd100_0000u32.to_le_bytes());
        assert_eq!(cfg.bar_address(1), Some(UNASSIGNED_BAR_ADDRESS));

        // Clearing I/O decoding reports UNASSIGNED for the I/O BAR too.
        cfg.write_config_register(COMMAND_REG, 0, &0u16.to_le_bytes());
        assert_eq!(cfg.bar_address(0), Some(UNASSIGNED_BAR_ADDRESS));

        // Re-enabling memory decoding exposes BAR 1's updated address and BAR 2/ROM.
        cfg.write_config_register(
            COMMAND_REG,
            0,
            &(COMMAND_REG_MEMORY_SPACE_MASK as u16).to_le_bytes(),
        );
        assert_eq!(cfg.bar_address(0), Some(UNASSIGNED_BAR_ADDRESS));
        assert_eq!(cfg.bar_address(1), Some(0xd100_0000));
        assert_eq!(cfg.bar_address(2), Some(0x4_e000_0000));
        assert_eq!(cfg.bar_address(ROM_BAR_IDX), Some(0xf000_0000));

        // Re-enabling I/O decoding restores the I/O BAR.
        cfg.write_config_register(COMMAND_REG, 0, &(both as u16).to_le_bytes());
        assert_eq!(cfg.bar_address(0), Some(0xc000));
    }
}
