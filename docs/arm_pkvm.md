# Arm pKVM support

Cloud Hypervisor has experimental support for Arm Protected KVM (pKVM)
confidential VMs on `aarch64` KVM hosts. See Linux
`Documentation/virt/kvm/arm/pkvm.rst` for current host isolation
guarantees.

## Requirements

### Host

- `aarch64` Linux `>= v7.1` kernel with pKVM (`KVM_VM_TYPE_ARM_PROTECTED`)
  and GICv3
- Host kernel command line: `kvm-arm.mode=protected` (add
  `arm64_sw.hvhe=0 id_aa64mmfr1.vh=0` to force protected nVHE on VHE
  hardware)
- For hosts before `v7.4` (fixed in `v7.4-rc5`) running guests with
  `CONFIG_ARM64_PTR_AUTH=y`, upstream commit `50e9e6b6eb3d`
- Sufficient `RLIMIT_MEMLOCK` (or `CAP_IPC_LOCK`) for guest RAM donated
  to pKVM

### Guest

- Linux `>= v7.3` kernel built with `CONFIG_ARM_PKVM_GUEST=y`
- Guest page size greater than or equal to the host page size
- Direct kernel boot (`--kernel`; firmware boot is not supported)
- For guests with `< 4 GiB` RAM: `CONFIG_SWIOTLB_DYNAMIC=y` or
  `swiotlb=32768` (64 MiB) on `--cmdline`

## Building

pKVM support is behind the opt-in `pkvm` Cargo feature, which requires
`target_arch = "aarch64"` and `kvm`:

```bash
cargo build --release --features pkvm
```

## Booting a protected VM

Pass `--platform vm_type=pkvm` with direct kernel boot:

```bash
./target/release/cloud-hypervisor \
    --cpus boot=2 \
    --memory size=1G \
    --kernel /path/to/Image \
    --cmdline "console=ttyAMA0 root=/dev/vda1 rw swiotlb=32768" \
    --disk path=/path/to/rootfs.img,image_type=raw \
    --serial tty \
    --console off \
    --platform vm_type=pkvm
```

Cloud Hypervisor forces `VIRTIO_F_ACCESS_PLATFORM` on virtio devices so
DMA uses shared bounce buffers, skips injecting an explicit PL011
`earlycon=` argument, and caps `max_phys_bits` at 40 to match upstream
pKVM's guest-visible `ID_AA64MMFR0_EL1.PARange` limit.

## Unsupported features

Protected VMs pin their memory slots after launch and cannot be
inspected or reclaimed by the host. The following are rejected when
`vm_type=pkvm` is selected:

- Firmware boot (`--firmware`)
- CPU hotplug (`max_vcpus > boot_vcpus`)
- Memory hotplug, huge pages, KSM (`mergeable=on`), and shared
  file-backed memory zones (anonymous shared memory remains allowed)
- Ballooning (`--balloon`), `pvmemcontrol`, and generic vhost-user
  balloon, `virtio-mem`, or `virtio-pmem` devices
- VFIO passthrough, `vfio-user`, `ivshmem`, `vdpa`, `--pmem`, and
  virtual IOMMU (`iommu=virtio`)
- GDB guest debugging (`--gdb`), pause, snapshot, restore, and live
  migration

## Running integration tests

On a host and guest kernel meeting the requirements above:

```bash
CH_CUSTOM_KERNEL=/path/to/Image ./scripts/dev_cli.sh tests --integration-cvm
```

`scripts/run_integration_tests_cvm.sh` checks `/dev/kvm` and
`/proc/cmdline` for `kvm-arm.mode=protected` before launching the
`common_cvm` suite.
