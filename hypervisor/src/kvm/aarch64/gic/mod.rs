// Copyright 2022 Arm Limited (or its affiliates). All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

mod dist_regs;
mod icc_regs;
mod redist_regs;

use dist_regs::{disable_vpe, get_dist_regs, read_ctlr, set_dist_regs, write_ctlr};
use icc_regs::{get_icc_regs, set_icc_regs};
use kvm_ioctls::DeviceFd;
use redist_regs::{get_gicr_typers, get_redist_regs, set_redist_regs};
use serde::{Deserialize, Serialize};

use crate::Vm;
use crate::arch::aarch64::gic::{Error, GicState, Result, Vgic, VgicConfig};
use crate::arch::aarch64::regs::AARCH64_GIC_MAINT_PPI_INDEX;
use crate::device::HypervisorDeviceError;
use crate::kvm::KvmVm;

const GITS_CTLR: u32 = 0x0000;
const GITS_IIDR: u32 = 0x0004;
const GITS_CBASER: u32 = 0x0080;
const GITS_CWRITER: u32 = 0x0088;
const GITS_CREADR: u32 = 0x0090;
const GITS_BASER: u32 = 0x0100;

fn gicv3_its_attr_set(its_device: &DeviceFd, group: u32, attr: u32, val: u64) -> Result<()> {
    let gicv3_its_attr = kvm_bindings::kvm_device_attr {
        group,
        attr: attr as u64,
        addr: &raw const val as u64,
        flags: 0,
    };

    its_device.set_device_attr(&gicv3_its_attr).map_err(|e| {
        Error::SetDeviceAttribute(HypervisorDeviceError::SetDeviceAttribute {
            group: gicv3_its_attr.group,
            attr: gicv3_its_attr.attr,
            source: e.into(),
        })
    })
}

fn gicv3_its_attr_get(its_device: &DeviceFd, group: u32, attr: u32) -> Result<u64> {
    let mut val = 0;

    let mut gicv3_its_attr = kvm_bindings::kvm_device_attr {
        group,
        attr: attr as u64,
        addr: &raw mut val as u64,
        flags: 0,
    };

    // SAFETY: gicv3_its_attr.addr is safe to write to.
    unsafe { its_device.get_device_attr(&mut gicv3_its_attr) }.map_err(|e| {
        Error::GetDeviceAttribute(HypervisorDeviceError::GetDeviceAttribute {
            group: gicv3_its_attr.group,
            attr: gicv3_its_attr.attr,
            source: e.into(),
        })
    })?;

    Ok(val)
}

/// Function that saves/restores ITS tables into guest RAM.
///
/// The tables get flushed to guest RAM whenever the VM gets stopped.
pub fn gicv3_its_tables_access(its_device: &DeviceFd, save: bool) -> Result<()> {
    let attr = if save {
        u64::from(kvm_bindings::KVM_DEV_ARM_ITS_SAVE_TABLES)
    } else {
        u64::from(kvm_bindings::KVM_DEV_ARM_ITS_RESTORE_TABLES)
    };

    let init_gic_attr = kvm_bindings::kvm_device_attr {
        group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_CTRL,
        attr,
        addr: 0,
        flags: 0,
    };
    its_device.set_device_attr(&init_gic_attr).map_err(|e| {
        Error::SetDeviceAttribute(HypervisorDeviceError::SetDeviceAttribute {
            group: init_gic_attr.group,
            attr: init_gic_attr.attr,
            source: e.into(),
        })
    })
}

pub struct KvmGicV3Its {
    /// The KVM device for the GicV3
    device: DeviceFd,

    /// The KVM device for the Its device
    its_device: Option<DeviceFd>,

    /// GIC distributor address
    dist_addr: u64,

    /// GIC distributor size
    dist_size: u64,

    /// GIC distributors address
    redists_addr: u64,

    /// GIC distributors size
    redists_size: u64,

    /// GIC MSI address
    msi_addr: u64,

    /// GIC MSI size
    msi_size: u64,

    /// Number of CPUs handled by the device
    vcpu_count: u64,

    /// Whether GICv4.1 vPE allocation (for direct vSGI and vLPI injection) is enabled
    vpe: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Gicv3ItsState {
    dist: Vec<u32>,
    rdist: Vec<u32>,
    icc: Vec<u64>,
    // special register that enables interrupts and affinity routing
    gicd_ctlr: u32,
    its_ctlr: u64,
    its_iidr: u64,
    its_cbaser: u64,
    its_cwriter: u64,
    its_creadr: u64,
    its_baser: [u64; 8],
    #[serde(default)]
    dist_addr: Option<u64>,
}

impl Gicv3ItsState {
    pub fn dist_addr(&self) -> Option<u64> {
        self.dist_addr
    }
}

impl From<GicState> for Gicv3ItsState {
    fn from(state: GicState) -> Self {
        match state {
            GicState::Kvm(state) => state,
            /* Needed in case other hypervisors are enabled */
            #[allow(unreachable_patterns)]
            #[expect(clippy::panic, reason = "mixed hypervisor backends")]
            _ => panic!("GicState is not valid"),
        }
    }
}

impl From<Gicv3ItsState> for GicState {
    fn from(state: Gicv3ItsState) -> Self {
        GicState::Kvm(state)
    }
}

impl KvmGicV3Its {
    /// Returns the GIC version of the device
    fn version() -> u32 {
        kvm_bindings::kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3
    }

    /// Setup the device-specific attributes
    fn init_device_attributes(
        &mut self,
        vm: &KvmVm,
        nr_irqs: u32,
        maintenance_irq: Option<u32>,
    ) -> Result<()> {
        // GicV3 part attributes
        /* Setting up the distributor attribute. */
        Self::set_device_attribute(
            &self.device,
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ADDR,
            u64::from(kvm_bindings::KVM_VGIC_V3_ADDR_TYPE_DIST),
            &raw const self.dist_addr as u64,
            0,
        )?;

        /* Setting up the redistributors' attribute. */
        Self::set_device_attribute(
            &self.device,
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ADDR,
            u64::from(kvm_bindings::KVM_VGIC_V3_ADDR_TYPE_REDIST),
            &raw const self.redists_addr as u64,
            0,
        )?;

        // ITS part attributes
        let mut its_device = kvm_bindings::kvm_create_device {
            type_: kvm_bindings::kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_ITS,
            fd: 0,
            flags: 0,
        };

        let its_fd = vm
            .create_device(&mut its_device)
            .map_err(Error::CreateGic)?;

        // We know vm is KvmVm
        let its_fd = its_fd.to_kvm().unwrap();

        Self::set_device_attribute(
            &its_fd,
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ADDR,
            u64::from(kvm_bindings::KVM_VGIC_ITS_ADDR_TYPE),
            &raw const self.msi_addr as u64,
            0,
        )?;

        Self::set_device_attribute(
            &its_fd,
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_CTRL,
            u64::from(kvm_bindings::KVM_DEV_ARM_VGIC_CTRL_INIT),
            0,
            0,
        )?;

        self.its_device = Some(its_fd);

        /* We need to tell the kernel how many irqs to support with this vgic.
         * See the `layout` module for details.
         */
        let nr_irqs_ptr = &raw const nr_irqs;
        Self::set_device_attribute(
            &self.device,
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            0,
            nr_irqs_ptr as u64,
            0,
        )?;

        if let Some(maintenance_irq) = maintenance_irq {
            let maintenance_irq_ptr = &raw const maintenance_irq;
            Self::set_device_attribute(
                &self.device,
                kvm_bindings::KVM_DEV_ARM_VGIC_GRP_MAINT_IRQ,
                0,
                maintenance_irq_ptr as u64,
                0,
            )?;
        }

        // Disabling vPEs must happen before GIC initialization
        if !self.vpe {
            disable_vpe(&self.device)?;
        }

        // Finalize the GIC.
        Self::set_device_attribute(
            &self.device,
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_CTRL,
            u64::from(kvm_bindings::KVM_DEV_ARM_VGIC_CTRL_INIT),
            0,
            0,
        )
    }

    /// Create a KVM Vgic device
    fn create_device(vm: &KvmVm) -> Result<DeviceFd> {
        let mut gic_device = kvm_bindings::kvm_create_device {
            type_: Self::version(),
            fd: 0,
            flags: 0,
        };

        let device_fd = vm
            .create_device(&mut gic_device)
            .map_err(Error::CreateGic)?;

        // We know for sure this is a KVM fd
        Ok(device_fd.to_kvm().unwrap())
    }

    /// Set a GIC device attribute
    fn set_device_attribute(
        device: &DeviceFd,
        group: u32,
        attr: u64,
        addr: u64,
        flags: u32,
    ) -> Result<()> {
        let attr = kvm_bindings::kvm_device_attr {
            flags,
            group,
            attr,
            addr,
        };
        device.set_device_attr(&attr).map_err(|e| {
            Error::SetDeviceAttribute(HypervisorDeviceError::SetDeviceAttribute {
                group: attr.group,
                attr: attr.attr,
                source: e.into(),
            })
        })
    }

    /// Method to initialize the GIC device
    pub fn new(vm: &dyn Vm, config: &VgicConfig) -> Result<KvmGicV3Its> {
        // This is inside KVM module
        let vm = vm.as_any().downcast_ref::<KvmVm>().expect("Wrong VM type?");

        let vgic = Self::create_device(vm)?;

        let mut gic_device = KvmGicV3Its {
            device: vgic,
            its_device: None,
            dist_addr: config.dist_addr,
            dist_size: config.dist_size,
            redists_addr: config.redists_addr,
            redists_size: config.redists_size,
            msi_addr: config.msi_addr,
            msi_size: config.msi_size,
            vcpu_count: config.vcpu_count,
            vpe: config.vpe,
        };

        gic_device.init_device_attributes(vm, config.nr_irqs, config.maintenance_irq)?;

        Ok(gic_device)
    }
}

impl Vgic for KvmGicV3Its {
    fn fdt_compatibility(&self) -> &str {
        "arm,gic-v3"
    }

    fn msi_compatible(&self) -> bool {
        true
    }

    fn msi_compatibility(&self) -> &str {
        "arm,gic-v3-its"
    }

    fn fdt_maint_irq(&self) -> u32 {
        AARCH64_GIC_MAINT_PPI_INDEX
    }

    fn vcpu_count(&self) -> u64 {
        self.vcpu_count
    }

    fn device_properties(&self) -> [u64; 4] {
        [
            self.dist_addr,
            self.dist_size,
            self.redists_addr,
            self.redists_size,
        ]
    }

    fn msi_properties(&self) -> [u64; 2] {
        [self.msi_addr, self.msi_size]
    }

    fn config(&self) -> VgicConfig {
        VgicConfig {
            vcpu_count: self.vcpu_count,
            dist_addr: self.dist_addr,
            dist_size: self.dist_size,
            redists_addr: self.redists_addr,
            redists_size: self.redists_size,
            msi_addr: self.msi_addr,
            msi_size: self.msi_size,
            nr_irqs: 0,
            maintenance_irq: None,
            vpe: self.vpe,
        }
    }

    /// Save the state of GICv3ITS.
    fn state(&self) -> Result<GicState> {
        let gicr_typers = get_gicr_typers(self.vcpu_count);

        let gicd_ctlr = read_ctlr(&self.device)?;

        let dist_state = get_dist_regs(&self.device)?;

        let rdist_state = get_redist_regs(&self.device, &gicr_typers)?;

        let icc_state = get_icc_regs(&self.device, &gicr_typers)?;

        let mut its_baser_state: [u64; 8] = [0; 8];
        for i in 0..8 {
            its_baser_state[i as usize] = gicv3_its_attr_get(
                self.its_device.as_ref().unwrap(),
                kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
                GITS_BASER + i * 8,
            )?;
        }

        let its_ctlr_state = gicv3_its_attr_get(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CTLR,
        )?;

        let its_cbaser_state = gicv3_its_attr_get(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CBASER,
        )?;

        let its_creadr_state = gicv3_its_attr_get(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CREADR,
        )?;

        let its_cwriter_state = gicv3_its_attr_get(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CWRITER,
        )?;

        let its_iidr_state = gicv3_its_attr_get(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_IIDR,
        )?;

        let gic_state: GicState = Gicv3ItsState {
            dist: dist_state,
            rdist: rdist_state,
            icc: icc_state,
            gicd_ctlr,
            its_ctlr: its_ctlr_state,
            its_iidr: its_iidr_state,
            its_cbaser: its_cbaser_state,
            its_cwriter: its_cwriter_state,
            its_creadr: its_creadr_state,
            its_baser: its_baser_state,
            dist_addr: Some(self.dist_addr),
        }
        .into();

        Ok(gic_state)
    }

    /// Restore the state of GICv3ITS.
    fn set_state(&mut self, state: &GicState) -> Result<()> {
        let kvm_state: Gicv3ItsState = state.clone().into();

        let gicr_typers = get_gicr_typers(self.vcpu_count);

        write_ctlr(&self.device, kvm_state.gicd_ctlr)?;

        set_dist_regs(&self.device, &kvm_state.dist)?;

        set_redist_regs(&self.device, &gicr_typers, &kvm_state.rdist)?;

        set_icc_regs(&self.device, &gicr_typers, &kvm_state.icc)?;

        //Restore GICv3ITS registers
        gicv3_its_attr_set(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_IIDR,
            kvm_state.its_iidr,
        )?;

        gicv3_its_attr_set(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CBASER,
            kvm_state.its_cbaser,
        )?;

        gicv3_its_attr_set(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CREADR,
            kvm_state.its_creadr,
        )?;

        gicv3_its_attr_set(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CWRITER,
            kvm_state.its_cwriter,
        )?;

        for i in 0..8 {
            gicv3_its_attr_set(
                self.its_device.as_ref().unwrap(),
                kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
                GITS_BASER + i * 8,
                kvm_state.its_baser[i as usize],
            )?;
        }

        // Restore ITS tables
        gicv3_its_tables_access(self.its_device.as_ref().unwrap(), false)?;

        gicv3_its_attr_set(
            self.its_device.as_ref().unwrap(),
            kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
            GITS_CTLR,
            kvm_state.its_ctlr,
        )
    }

    /// Saves GIC internal data tables into RAM, including:
    /// - RDIST pending tables
    /// - ITS tables into guest RAM.
    fn save_data_tables(&self) -> Result<()> {
        // Flash RDIST pending tables
        let init_gic_attr = kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: u64::from(kvm_bindings::KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES),
            addr: 0,
            flags: 0,
        };
        self.device.set_device_attr(&init_gic_attr).map_err(|e| {
            Error::SetDeviceAttribute(HypervisorDeviceError::SetDeviceAttribute {
                group: init_gic_attr.group,
                attr: init_gic_attr.attr,
                source: e.into(),
            })
        })?;
        // Flush ITS tables to guest RAM.
        gicv3_its_tables_access(self.its_device.as_ref().unwrap(), true)
    }
}

#[cfg(test)]
mod tests {
    use std::result;

    use kvm_ioctls::DeviceFd;

    use crate::HypervisorVmConfig;
    use crate::aarch64::gic::dist_regs::{GICD_TYPER2, GICD_TYPER2_NASSGICAP};
    use crate::aarch64::gic::{
        get_dist_regs, get_gicr_typers, get_icc_regs, get_redist_regs, set_dist_regs, set_icc_regs,
        set_redist_regs,
    };
    use crate::arch::aarch64::gic::{Error, Vgic, VgicConfig};
    use crate::kvm::kvm_bindings::{KVM_DEV_ARM_VGIC_GRP_DIST_REGS, kvm_device_attr};
    use crate::kvm::{KvmGicV3Its, KvmVm};

    fn read_typer2(gic: &DeviceFd) -> result::Result<u32, kvm_ioctls::Error> {
        let mut val = 0;
        let mut attr = kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
            attr: u64::from(GICD_TYPER2),
            addr: &raw mut val as u64,
            flags: 0,
        };
        // SAFETY: `attr.addr` points to a valid mutable u32 for the ioctl duration.
        unsafe { gic.get_device_attr(&mut attr) }?;
        Ok(val)
    }

    fn create_test_vgic_config() -> VgicConfig {
        VgicConfig {
            vcpu_count: 1,
            dist_addr: 0x0900_0000 - 0x01_0000,
            dist_size: 0x01_0000,
            // dist_addr - redists_size
            redists_addr: 0x0900_0000 - 0x01_0000 - 0x02_0000,
            redists_size: 0x02_0000,
            // redists_addr - msi_size
            msi_addr: 0x0900_0000 - 0x01_0000 - 0x02_0000 - 0x02_0000,
            msi_size: 0x02_0000,
            nr_irqs: 256,
            maintenance_irq: None,
            vpe: true,
        }
    }

    #[test]
    fn test_create_gic() {
        let hv = crate::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let _ = vm.create_vcpu(0, None).unwrap();

        KvmGicV3Its::new(&*vm, &create_test_vgic_config()).unwrap();
    }

    #[test]
    fn test_get_set_dist_regs() {
        let hv = crate::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let _ = vm.create_vcpu(0, None).unwrap();
        let gic = KvmGicV3Its::new(&*vm, &create_test_vgic_config()).expect("Cannot create gic");

        let state = get_dist_regs(&gic.device).unwrap();
        assert_eq!(state.len(), 568);

        set_dist_regs(&gic.device, &state).unwrap();
    }

    #[test]
    fn test_get_set_redist_regs() {
        let hv = crate::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let _ = vm.create_vcpu(0, None).unwrap();
        let gic = KvmGicV3Its::new(&*vm, &create_test_vgic_config()).expect("Cannot create gic");

        let gicr_typer = vec![123];
        let state = get_redist_regs(&gic.device, &gicr_typer).unwrap();
        println!("{}", state.len());
        assert!(state.len() == 24);

        set_redist_regs(&gic.device, &gicr_typer, &state).unwrap();
    }

    #[test]
    fn test_get_set_icc_regs() {
        let hv = crate::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let _ = vm.create_vcpu(0, None).unwrap();
        let gic = KvmGicV3Its::new(&*vm, &create_test_vgic_config()).expect("Cannot create gic");

        let gicr_typer = vec![123];
        let state = get_icc_regs(&gic.device, &gicr_typer).unwrap();
        println!("{}", state.len());
        assert!(state.len() == 9);

        set_icc_regs(&gic.device, &gicr_typer, &state).unwrap();
    }

    #[test]
    fn test_save_data_tables() {
        let hv = crate::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let _ = vm.create_vcpu(0, None).unwrap();
        let vgic_config = create_test_vgic_config();
        let gic = vm.create_vgic(&vgic_config).expect("Cannot create gic");

        gic.lock().unwrap().save_data_tables().unwrap();
    }

    fn create_test_multi_vcpu_vgic_config() -> VgicConfig {
        // Two redistributors (2 * GIC_V3_REDIST_SIZE = 2 * 0x02_0000).
        VgicConfig {
            vcpu_count: 2,
            dist_addr: 0x0900_0000 - 0x01_0000,
            dist_size: 0x01_0000,
            redists_addr: 0x0900_0000 - 0x01_0000 - 0x04_0000,
            redists_size: 0x04_0000,
            msi_addr: 0x0900_0000 - 0x01_0000 - 0x04_0000 - 0x02_0000,
            msi_size: 0x02_0000,
            nr_irqs: 256,
            maintenance_irq: None,
            vpe: true,
        }
    }

    #[test]
    fn test_gic_state_save_restore_roundtrip() {
        let hv = crate::new().unwrap();
        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let vcpu0 = vm.create_vcpu(0, None).unwrap();
        let vcpu1 = vm.create_vcpu(1, None).unwrap();

        // Initialise vCPUs
        let mut kvi = vcpu0.create_vcpu_init();
        vm.get_preferred_target(&mut kvi).unwrap();
        vcpu0.vcpu_init(&kvi).unwrap();
        let mut kvi = vcpu1.create_vcpu_init();
        vm.get_preferred_target(&mut kvi).unwrap();
        vcpu1.vcpu_init(&kvi).unwrap();

        let gicr_typers = get_gicr_typers(2);
        assert_eq!(gicr_typers.len(), 2);
        let typer0 = vec![gicr_typers[0]];
        let typer1 = vec![gicr_typers[1]];

        let mut gic = KvmGicV3Its::new(&*vm, &create_test_multi_vcpu_vgic_config())
            .expect("Cannot create gic");

        // Give vCPU0 redistributor state that differs from vCPU1's.
        let mut regs0 = get_redist_regs(&gic.device, &typer0).unwrap();
        let last = regs0.len() - 1;
        regs0[last] ^= 0xffff_ffff;
        set_redist_regs(&gic.device, &typer0, &regs0).unwrap();

        let expected0 = get_redist_regs(&gic.device, &typer0).unwrap();
        let expected1 = get_redist_regs(&gic.device, &typer1).unwrap();
        assert_ne!(expected0, expected1);

        let snapshot = gic.state().unwrap();

        // Swap the states to intentionally clobber the redist states
        // Restore should set these back to values before the snapshot.
        set_redist_regs(&gic.device, &typer0, &expected1).unwrap();
        set_redist_regs(&gic.device, &typer1, &expected0).unwrap();

        gic.set_state(&snapshot).unwrap();

        assert_eq!(get_redist_regs(&gic.device, &typer0).unwrap(), expected0);
        assert_eq!(get_redist_regs(&gic.device, &typer1).unwrap(), expected1);
    }

    #[test]
    fn test_create_gic_vpe_off() {
        let hv = crate::new().unwrap();
        let pre_init_supported = {
            let probe_vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
            let _ = probe_vm.create_vcpu(0, None).unwrap();
            let dev =
                KvmGicV3Its::create_device(probe_vm.as_any().downcast_ref::<KvmVm>().unwrap())
                    .unwrap();
            read_typer2(&dev).is_ok()
        };

        let vm = hv.create_vm(HypervisorVmConfig::default()).unwrap();
        let vcpu = vm.create_vcpu(0, None).unwrap();
        let mut kvi = vcpu.create_vcpu_init();
        vm.get_preferred_target(&mut kvi).unwrap();
        vcpu.vcpu_init(&kvi).unwrap();

        let mut config = create_test_vgic_config();
        config.vpe = false;
        if !pre_init_supported {
            assert!(matches!(
                KvmGicV3Its::new(&*vm, &config),
                Err(Error::DisableGicVpe(_))
            ));
            return;
        }

        let mut gic = KvmGicV3Its::new(&*vm, &config).expect("Cannot create gic");
        assert!(!gic.config().vpe);
        assert_eq!(read_typer2(&gic.device).unwrap() & GICD_TYPER2_NASSGICAP, 0);

        let snapshot = gic.state().unwrap();
        gic.set_state(&snapshot).unwrap();
        assert_eq!(read_typer2(&gic.device).unwrap() & GICD_TYPER2_NASSGICAP, 0);
    }
}
