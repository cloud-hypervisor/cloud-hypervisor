// Copyright © 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//
#![cfg(any(devcli_testenv, clippy))]
#![expect(clippy::undocumented_unsafe_blocks)]
#![expect(clippy::panic, reason = "test code")]
// When enabling the `mshv` feature, we skip quite some tests and
// hence have known dead-code. This annotation silences dead-code
// related warnings for our quality workflow to pass.
#![allow(dead_code)]
use std::fs::{File, OpenOptions, copy};
use std::io::{BufRead, BufReader, Read, Seek, Write};
use std::net::TcpListener;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::string::String;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, panic, thread};

use block::ImageType;
use hypervisor::SnapshotClockMode;
use test_infra::*;
use vmm::memory_manager::SNAPSHOT_FILENAME;
use vmm_sys_util::tempdir::TempDir;
use vmm_sys_util::tempfile::TempFile;
use wait_timeout::ChildExt;

pub mod common {
    include!("common/mod.rs");
    pub(crate) mod tests_wrappers;
    pub(crate) mod utils;
}
use common::QemuImgCommand;
use common::tests_wrappers::*;
use common::utils::*;

macro_rules! basic_regular_guest {
    ($image_name:expr) => {{
        let disk_config = UbuntuDiskConfig::new($image_name.to_string());
        GuestFactory::new_regular_guest_factory().create_guest(Box::new(disk_config))
    }};
}

mod common_parallel {
    use std::cell::Cell;
    use std::fs::remove_dir_all;
    use std::io::{self, SeekFrom};
    use std::net::{IpAddr, Ipv4Addr, TcpStream};
    use std::num::NonZeroU32;
    use std::os::unix::net::UnixStream;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use test_infra::GuestFactory;
    use vmm::api::{BalloonStatsResponse, TimeoutStrategy};

    use crate::*;

    #[test]
    #[cfg(target_arch = "x86_64")]
    #[ignore = "rust-hypervisor-firmware does not assign PCI BARs"]
    fn test_jammy_hypervisor_fw() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME)
            .with_kernel(fw_path(FwType::RustHypervisorFirmware));
        _test_simple_launch(&guest, false);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_jammy_ovmf() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_simple_launch(&guest, true);
    }

    #[test]
    fn test_multi_cpu() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_multi_cpu(&guest);
    }

    #[test]
    #[cfg(not(target_arch = "x86_64"))]
    fn test_cpu_topology_421() {
        test_cpu_topology(4, 2, 1, false);
    }

    #[test]
    fn test_cpu_topology_142() {
        test_cpu_topology(1, 4, 2, false);
    }

    #[test]
    fn test_cpu_topology_262() {
        test_cpu_topology(2, 6, 2, false);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn test_cpu_topology_1_11_2() {
        test_cpu_topology(1, 11, 2, false);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    #[cfg(not(feature = "mshv"))]
    fn test_cpu_physical_bits() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let max_phys_bits: u8 = 36;
        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", &format!("max_phys_bits={max_phys_bits}")])
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(
                    guest
                        .ssh_command("lscpu | grep \"Address sizes:\" | cut -f 2 -d \":\" | sed \"s# *##\" | cut -f 1 -d \" \"")
                        .unwrap()
                        .trim()
                        .parse::<u8>()
                        .unwrap_or(max_phys_bits + 1) <= max_phys_bits,
                );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    fn _test_nested_virtualization(nested: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config)).with_nested(nested);
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let expected = if nested { "yes" } else { "no" };
            assert_eq!(
                guest
                    .ssh_command("test -c /dev/kvm && echo yes || echo no")
                    .unwrap()
                    .trim(),
                expected
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(feature = "mshv"))
    ))]
    fn test_nested_virtualization_on() {
        #[cfg(target_arch = "aarch64")]
        if fs::read_to_string("/proc/cmdline")
            .expect("Failed to read /proc/cmdline")
            .split_ascii_whitespace()
            .rev()
            .find_map(|arg| arg.strip_prefix("kvm-arm.mode="))
            != Some("nested")
        {
            eprintln!("SKIPPED: host kernel was not booted with kvm-arm.mode=nested");
            return;
        }
        _test_nested_virtualization(true);
    }

    #[test]
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn test_nested_virtualization_off() {
        _test_nested_virtualization(false);
    }

    #[test]
    fn test_cpu_affinity() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        _test_cpu_affinity(&guest);
    }

    #[test]
    fn test_virtio_queue_affinity() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(4);
        _test_virtio_queue_affinity(&guest);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_large_vm() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut cmd = GuestCommand::new(&guest);
        cmd.args(["--cpus", "boot=48"])
            .args(["--memory", "size=5120M"])
            .default_kernel_cmdline()
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .capture_output()
            .default_disks()
            .default_net();

        let mut child = cmd.spawn().unwrap();

        guest.wait_vm_boot().unwrap();

        let r = panic::catch_unwind(|| {
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 48);
            assert_eq!(
                guest
                    .ssh_command("lscpu | grep \"On-line\" | cut -f 2 -d \":\" | sed \"s# *##\"")
                    .unwrap()
                    .trim(),
                "0-47"
            );

            assert!(guest.get_total_memory().unwrap_or_default() > 5_000_000);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_huge_memory() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut cmd = GuestCommand::new(&guest);
        cmd.default_cpus()
            .args(["--memory", "size=128G"])
            .default_kernel_cmdline()
            .capture_output()
            .default_disks()
            .default_net();

        let mut child = cmd.spawn().unwrap();

        guest.wait_vm_boot().unwrap();

        let r = panic::catch_unwind(|| {
            assert!(guest.get_total_memory().unwrap_or_default() > 128_000_000);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_power_button() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_power_button(&guest, false);
    }

    fn test_reboot(reboot_method: Option<&str>) {
        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        if let Some(method) = reboot_method {
            guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} reboot={method}"));
        }
        let event_path = temp_event_monitor_path(&guest.tmp_dir);
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--event-monitor", &format!("path={event_path}")])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            guest.reboot_linux(0);
            guest.reboot_linux(1);

            // Count VMM boots too: an extra reset before userspace starts
            // might not appear in the guest's boot history.
            let boot_events = parse_event_file(&event_path)
                .iter()
                .filter(|event| {
                    event["source"] == "vm"
                        && matches!(event["event"].as_str(), Some("booted" | "rebooted"))
                })
                .count();
            assert_eq!(boot_events, 3);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_reboot_default() {
        test_reboot(None);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_reboot_acpi() {
        test_reboot(Some("acpi"));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_reboot_keyboard() {
        test_reboot(Some("kbd"));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_reboot_bios() {
        test_reboot(Some("bios"));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_reboot_triple_fault() {
        test_reboot(Some("triple"));
    }

    fn test_guest_lifecycle_action(
        guest_command: &str,
        guest_reset_action: Option<&str>,
        guest_shutdown_action: Option<&str>,
        exit_vmm: bool,
    ) {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        let api_socket = temp_api_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);
        let mut command = GuestCommand::new(&guest);
        command
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket])
            .args(["--event-monitor", &format!("path={event_path}")]);
        if let Some(action) = guest_reset_action {
            command.args(["--guest-reset-action", action]);
        }
        if let Some(action) = guest_shutdown_action {
            command.args(["--guest-shutdown-action", action]);
        }
        let mut child = command.capture_output().spawn().unwrap();

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();
            guest.ssh_command(guest_command).unwrap();

            if exit_vmm {
                let status = child
                    .wait_timeout(Duration::from_secs(20))
                    .unwrap()
                    .expect("VMM did not exit after the guest lifecycle request");
                assert!(status.success());
                let events = parse_event_file(&event_path);
                let shutdown_sources = events
                    .iter()
                    .filter(|event| event["event"] == "shutdown")
                    .map(|event| event["source"].as_str().unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(shutdown_sources, ["vm", "vmm"]);
            } else {
                assert!(wait_for_latest_events_exact_str(
                    Duration::from_secs(20),
                    &["shutdown"],
                    &event_path,
                ));
                assert!(child.try_wait().unwrap().is_none());
                // Shutdown drops the VM instance but retains its configuration.
                assert_eq!(vm_state(&api_socket), "Created");

                assert!(remote_command(&api_socket, "boot", None));
                guest.wait_vm_boot().unwrap();
                assert_eq!(vm_state(&api_socket), "Running");
                guest.validate_cpu_count(None);
                guest.validate_memory(None);
            }
        }));

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_guest_reset_action_exit_vmm() {
        test_guest_lifecycle_action("sudo reboot", Some("exit-vmm"), Some("shutdown-vm"), true);
    }

    #[test]
    fn test_guest_reset_action_shutdown_vm() {
        test_guest_lifecycle_action("sudo reboot", Some("shutdown-vm"), Some("exit-vmm"), false);
    }

    #[test]
    fn test_guest_shutdown_action_default() {
        test_guest_lifecycle_action("sudo poweroff", None, None, true);
    }

    #[test]
    fn test_guest_shutdown_action_exit_vmm() {
        test_guest_lifecycle_action("sudo poweroff", Some("shutdown-vm"), Some("exit-vmm"), true);
    }

    #[test]
    fn test_guest_shutdown_action_shutdown_vm() {
        test_guest_lifecycle_action(
            "sudo poweroff",
            Some("exit-vmm"),
            Some("shutdown-vm"),
            false,
        );
    }

    #[test]
    fn test_user_defined_memory_regions() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .args(["--memory", "size=0,hotplug_method=virtio-mem"])
            .args([
                "--memory-zone",
                "id=mem0,size=1G,hotplug_size=2G",
                "id=mem1,size=1G,shared=on",
                "id=mem2,size=1G,host_numa_node=0,hotplug_size=2G",
            ])
            .default_kernel_cmdline()
            .args(["--api-socket", &api_socket])
            .capture_output()
            .default_disks()
            .default_net()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(guest.get_total_memory().unwrap_or_default() > 2_880_000);

            guest.enable_memory_hotplug();

            resize_zone_command(&api_socket, "mem0", "3G");
            assert!(wait_until(Duration::from_secs(5), || guest
                .get_total_memory()
                .unwrap_or_default()
                > 4_800_000));
            resize_zone_command(&api_socket, "mem2", "3G");
            assert!(wait_until(Duration::from_secs(5), || guest
                .get_total_memory()
                .unwrap_or_default()
                > 6_720_000));
            resize_zone_command(&api_socket, "mem0", "2G");
            assert!(wait_until(Duration::from_secs(5), || guest
                .get_total_memory()
                .unwrap_or_default()
                > 5_760_000));
            resize_zone_command(&api_socket, "mem2", "2G");
            assert!(wait_until(Duration::from_secs(5), || guest
                .get_total_memory()
                .unwrap_or_default()
                > 4_800_000));

            guest.reboot_linux(0);

            // Check the amount of RAM after reboot
            assert!(guest.get_total_memory().unwrap_or_default() > 4_800_000);
            assert!(guest.get_total_memory().unwrap_or_default() < 5_760_000);

            // Check if we can still resize down to the initial 'boot'size
            resize_zone_command(&api_socket, "mem0", "1G");
            assert!(wait_until(Duration::from_secs(5), || guest
                .get_total_memory()
                .unwrap_or_default()
                < 4_800_000));
            resize_zone_command(&api_socket, "mem2", "1G");
            assert!(wait_until(Duration::from_secs(5), || guest
                .get_total_memory()
                .unwrap_or_default()
                < 3_840_000));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_guest_numa_nodes() {
        _test_guest_numa_nodes(false);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_iommu_segments() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        // Prepare another disk file for the virtio-disk device
        let test_disk_path = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("test-disk.raw")
                .to_str()
                .unwrap(),
        );
        assert!(
            exec_host_command_status(format!("truncate {test_disk_path} -s 4M").as_str()).success()
        );
        assert!(exec_host_command_status(format!("mkfs.ext4 {test_disk_path}").as_str()).success());

        let api_socket = temp_api_path(&guest.tmp_dir);
        let mut cmd = GuestCommand::new(&guest);

        cmd.default_cpus()
            .args(["--api-socket", &api_socket])
            .default_memory()
            .default_kernel_cmdline()
            .args([
                "--platform",
                &format!("num_pci_segments={MAX_NUM_PCI_SEGMENTS},iommu_segments=[1]"),
            ])
            .default_disks()
            .capture_output()
            .default_net();

        let mut child = cmd.spawn().unwrap();

        guest.wait_vm_boot().unwrap();

        let r = panic::catch_unwind(|| {
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some(
                    format!(
                        "path={},id=test0,pci_segment=1,iommu=on,image_type=raw",
                        test_disk_path.as_str()
                    )
                    .as_str(),
                ),
            );
            assert!(cmd_success);
            assert!(
                String::from_utf8_lossy(&cmd_output)
                    .contains("{\"id\":\"test0\",\"bdf\":\"0001:00:00.0\"}")
            );

            // Check IOMMU setup
            assert!(
                guest
                    .does_device_vendor_pair_match("0x1057", "0x1af4")
                    .unwrap_or_default()
            );
            assert!(
                guest
                    .ssh_command("ls /sys/kernel/iommu_groups/*/devices")
                    .unwrap()
                    .contains("0001:00:00.0")
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_pci_msi() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_pci_msi(&guest);
    }

    #[test]
    fn test_virtio_net_ctrl_queue() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_net_ctrl_queue(&guest);
    }

    #[test]
    fn test_pci_multiple_segments() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_pci_multiple_segments(&guest, MAX_NUM_PCI_SEGMENTS, 15u16);
    }

    #[test]
    fn test_pci_multiple_segments_numa_node() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        // Prepare another disk file for the virtio-disk device
        let test_disk_path = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("test-disk.raw")
                .to_str()
                .unwrap(),
        );
        assert!(
            exec_host_command_status(format!("truncate {test_disk_path} -s 4M").as_str()).success()
        );
        assert!(exec_host_command_status(format!("mkfs.ext4 {test_disk_path}").as_str()).success());
        const TEST_DISK_NODE: u16 = 1;

        let mut cmd = GuestCommand::new(&guest);
        cmd.args(["--platform", "num_pci_segments=2"])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=0"])
            .args(["--memory-zone", "id=mem0,size=256M", "id=mem1,size=256M"])
            .args([
                "--numa",
                "guest_numa_id=0,cpus=[0],distances=[1@20],memory_zones=mem0,pci_segments=[0]",
                "guest_numa_id=1,cpus=[1],distances=[0@20],memory_zones=mem1,pci_segments=[1]",
            ]);
        #[cfg(target_arch = "x86_64")]
        cmd.default_kernel_cmdline();
        #[cfg(target_arch = "aarch64")]
        cmd.args(["--firmware", edk2_path().to_str().unwrap()]);

        let mut child = cmd
            .args(["--api-socket", &api_socket])
            .capture_output()
            .default_disks()
            .args([
                "--disk",
                format!("path={test_disk_path},pci_segment={TEST_DISK_NODE},image_type=raw")
                    .as_str(),
            ])
            .default_net()
            .spawn()
            .unwrap();

        let cmd = "cat /sys/block/vdc/device/../numa_node";

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command(cmd)
                    .unwrap()
                    .trim()
                    .parse::<u16>()
                    .unwrap_or_default(),
                TEST_DISK_NODE
            );

            // Each PNP0A08 host bridge in the DSDT must expose a unique
            // _UID matching its PCI segment id. Linux surfaces the
            // evaluated _UID via /sys/bus/acpi/devices/PNP0A08:*/uid.
            // This test uses firmware boot on aarch64, so ACPI is
            // available on both supported architectures.
            let mut uids: Vec<u16> = guest
                .ssh_command("cat /sys/bus/acpi/devices/PNP0A08:*/uid")
                .unwrap()
                .lines()
                .filter_map(|l| l.trim().parse::<u16>().ok())
                .collect();
            uids.sort();
            assert_eq!(uids, vec![0u16, 1u16]);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_direct_kernel_boot() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_direct_kernel_boot(&guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_direct_kernel_boot_bzimage() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let mut kernel_path = direct_kernel_boot_path();
        // Replace the default kernel with the bzImage.
        kernel_path.pop();
        kernel_path.push("bzImage-x86_64");

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args(["--cmdline", DIRECT_KERNEL_BOOT_CMDLINE])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 1);
            assert!(guest.get_total_memory().unwrap_or_default() > 480_000);

            let grep_cmd = "grep -c PCI-MSI /proc/interrupts";
            assert_eq!(
                guest
                    .ssh_command(grep_cmd)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                12
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_block_io_uring() {
        let guest =
            make_virtio_block_guest(&GuestFactory::new_regular_guest_factory(), JAMMY_IMAGE_NAME);
        _test_virtio_block(&guest, false, true, false, false, ImageType::Raw);
    }

    #[test]
    fn test_virtio_block_aio() {
        let guest =
            make_virtio_block_guest(&GuestFactory::new_regular_guest_factory(), JAMMY_IMAGE_NAME)
                .with_cpu(4);
        _test_virtio_block(&guest, true, false, false, false, ImageType::Raw);
    }

    #[test]
    fn test_virtio_block_sync() {
        let guest =
            make_virtio_block_guest(&GuestFactory::new_regular_guest_factory(), JAMMY_IMAGE_NAME)
                .with_cpu(4);
        _test_virtio_block(&guest, true, true, false, false, ImageType::Raw);
    }

    // RAII wrapper around a `losetup`'d loop device. The backing file lives
    // in the guest's tmp_dir so it is cleaned up automatically when the
    // guest is dropped.
    struct LoopDev {
        path: String,
    }

    impl LoopDev {
        fn new(tmp: &Path, size_mb: u64) -> Self {
            let backing = tmp.join("blkdev.img");
            let backing_str = backing.to_str().unwrap();
            assert!(
                exec_host_command_status(&format!("truncate -s {size_mb}M {backing_str}"))
                    .success(),
                "truncate failed"
            );
            let out = exec_host_command_output(&format!("losetup -f --show -- {backing_str}"));
            assert!(out.status.success(), "losetup failed: {out:?}");
            let path = String::from_utf8(out.stdout).unwrap().trim().to_string();
            Self { path }
        }
    }

    impl Drop for LoopDev {
        fn drop(&mut self) {
            let _ = exec_host_command_status(&format!("losetup -d {}", self.path));
        }
    }

    // Exercise the new BLKDISCARD / BLKZEROOUT ioctl paths in `block/` by
    // attaching a real block device (a loop device) as a writable virtio-blk
    // disk and issuing `blkdiscard` / `fstrim` from inside the guest.
    //
    // `is_block_device()` returns true for `/dev/loopN`, so cloud-hypervisor now
    // routes punch_hole / write_zeroes through the BLK* ioctls regardless of
    // whether `fallocate()` would have worked. This test therefore covers:
    //   - is_block_device() detection at backend construction,
    //   - blkdiscard() / blkzeroout() helpers in block::sparse,
    //   - the io_uring `submit_nop()` completion plumbing (io_uring case),
    //   - the BLKDISCARD / BLKZEROOUT additions to the VirtioBlock seccomp
    //     whitelist (any of these would otherwise SIGSYS the device thread).
    fn _test_virtio_block_blkdev(disable_io_uring: bool, disable_aio: bool) {
        let focal = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(focal));
        let loopdev = LoopDev::new(guest.tmp_dir.as_path(), 64);
        let mut cloud_child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=512M"])
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!(
                    "path={},image_type=raw,num_queues=2,\
                     _disable_io_uring={},_disable_aio={}",
                    loopdev.path, disable_io_uring, disable_aio,
                )
                .as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // The loop device shows up as vdc.
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // 1) BLKDISCARD path: fill the first 16 MiB with random data,
            //    then discard the first 8 MiB. We only assert that the
            //    ioctl path succeeds end-to-end; whether the discarded
            //    range reads back as zeros is not guaranteed by the
            //    BLKDISCARD contract (see BLKZEROOUT below for the
            //    read-as-zero assertion).
            guest
                .ssh_command("sudo dd if=/dev/urandom of=/dev/vdc bs=1M count=16 conv=fsync")
                .expect("initial write failed");
            guest
                .ssh_command("sudo blkdiscard -o 0 -l 8388608 /dev/vdc")
                .expect("blkdiscard (BLKDISCARD ioctl path) failed");

            // 2) BLKZEROOUT path: same idea, but via `blkdiscard -z` which
            //    issues BLKZEROOUT instead of BLKDISCARD.
            guest
                .ssh_command("sudo dd if=/dev/urandom of=/dev/vdc bs=1M count=16 conv=fsync")
                .expect("second write failed");
            guest
                .ssh_command("sudo blkdiscard -z -o 0 -l 8388608 /dev/vdc")
                .expect("blkdiscard -z (BLKZEROOUT ioctl path) failed");
            let nonzero = guest
                .ssh_command(
                    "sudo dd if=/dev/vdc bs=1M count=8 status=none | \
                     tr -d '\\000' | wc -c",
                )
                .unwrap();
            assert_eq!(
                nonzero.trim(),
                "0",
                "BLKZEROOUT did not zero the requested range"
            );

            // 3) End-to-end fstrim through a real filesystem on the block
            //    device. This is the closest CI-friendly approximation of
            //    the original ZFS-zvol scenario in #8127.
            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("mkfs.ext4 failed");
            guest
                .ssh_command(
                    "sudo mkdir -p /mnt/blkdev && \
                     sudo mount -o discard /dev/vdc /mnt/blkdev",
                )
                .expect("mount -o discard failed");
            guest
                .ssh_command(
                    "sudo dd if=/dev/urandom of=/mnt/blkdev/f bs=1M count=16 \
                     conv=fsync && sudo rm /mnt/blkdev/f && sync",
                )
                .expect("populate-then-delete failed");
            // `fstrim -v` prints e.g. "/mnt/blkdev: 12 MiB (12582912 bytes)
            // trimmed on /dev/vdc". Extract the byte count and assert that
            // it is non-zero: `fstrim` exits 0 even when nothing is trimmed
            // (e.g. if virtio-blk DISCARD was not negotiated), which would
            // silently mask exactly the regression this test exists to
            // catch.
            let fstrim_out = guest
                .ssh_command("sudo fstrim -v /mnt/blkdev")
                .expect("fstrim invocation failed");
            let trimmed_bytes: u64 = fstrim_out
                .split_once('(')
                .and_then(|(_, rest)| rest.split_once(" bytes"))
                .and_then(|(n, _)| n.trim().parse().ok())
                .unwrap_or_else(|| panic!("could not parse fstrim output: {fstrim_out:?}"));
            assert!(
                trimmed_bytes > 0,
                "fstrim trimmed 0 bytes -- virtio-blk DISCARD likely \
                 not advertised or BLK* path not wired up: {fstrim_out:?}"
            );
            guest
                .ssh_command("sudo umount /mnt/blkdev")
                .expect("umount failed");
        });

        let _ = cloud_child.kill();
        let output = cloud_child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_block_blkdev_io_uring() {
        _test_virtio_block_blkdev(false, false);
    }

    #[test]
    fn test_virtio_block_blkdev_aio() {
        _test_virtio_block_blkdev(true, false);
    }

    #[test]
    fn test_virtio_block_blkdev_sync() {
        _test_virtio_block_blkdev(true, true);
    }

    #[test]
    fn test_compute_file_checksum_empty() {
        let mut reader = io::Cursor::new(vec![]);
        let checksum = compute_file_checksum(&mut reader, 0);
        assert_eq!(checksum, 5381);
    }

    #[test]
    fn test_compute_file_checksum_small() {
        let data = b"hello world";
        let mut reader = io::Cursor::new(data);
        let checksum = compute_file_checksum(&mut reader, data.len() as u64);
        assert_eq!(checksum, 894552257);
    }

    #[test]
    fn test_compute_file_checksum_same_data() {
        let data = b"test data 123";
        let mut reader1 = io::Cursor::new(data);
        let mut reader2 = io::Cursor::new(data);
        let checksum1 = compute_file_checksum(&mut reader1, data.len() as u64);
        let checksum2 = compute_file_checksum(&mut reader2, data.len() as u64);
        assert_eq!(checksum1, checksum2);
    }

    #[test]
    fn test_compute_file_checksum_different_data() {
        let data1 = b"data1";
        let data2 = b"data2";
        let mut reader1 = io::Cursor::new(data1);
        let mut reader2 = io::Cursor::new(data2);
        let checksum1 = compute_file_checksum(&mut reader1, data1.len() as u64);
        let checksum2 = compute_file_checksum(&mut reader2, data2.len() as u64);
        assert_ne!(checksum1, checksum2);
    }

    #[test]
    fn test_compute_file_checksum_large_data() {
        let size = 20 * 1024 * 1024;
        let data = vec![0xABu8; size];
        let mut reader = io::Cursor::new(data);
        let checksum = compute_file_checksum(&mut reader, size as u64);
        // Should only read first 16MB
        assert!(checksum != 5381);

        // Verify only 16MB was read
        let position = reader.position();
        assert_eq!(position, 16 * 1024 * 1024);
    }

    #[test]
    fn test_virtio_block_qcow2() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME_QCOW2.to_string());
        let guest = GuestFactory::new_regular_guest_factory()
            .create_guest(Box::new(disk_config))
            .with_cpu(4);
        _test_virtio_block(&guest, false, false, true, false, ImageType::Qcow2);
    }

    /// Configuration for QCOW2 multiqueue test image setup
    enum QcowTestImageConfig {
        /// Simple QCOW2 image with given size (e.g., "256M")
        Simple(&'static str),
        /// QCOW2 overlay with backing file
        WithBacking,
    }

    /// Helper to run QCOW2 multiqueue stress tests with shared setup/teardown.
    ///
    /// Creates a VM with multiple virtio queues on the test disk, then runs the
    /// provided test closure. Handles VM lifecycle and consistency checks.
    fn run_multiqueue_qcow2_test<F>(image_config: &QcowTestImageConfig, test_fn: F)
    where
        F: FnOnce(&Guest) + panic::UnwindSafe,
    {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME_QCOW2.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_image_path = guest.tmp_dir.as_path().join("test.qcow2");

        // Create test image based on configuration and capture backing checksum if applicable
        let initial_backing_checksum = match *image_config {
            QcowTestImageConfig::Simple(size) => {
                QemuImgCommand::new()
                    .create("qcow2", "")
                    .args(&[test_image_path.to_str().unwrap(), size])
                    .run("Failed to create QCOW2 test image");
                None
            }
            QcowTestImageConfig::WithBacking => {
                let backing_path = guest.tmp_dir.as_path().join("backing.qcow2");
                QemuImgCommand::new()
                    .create("qcow2", "")
                    .args(&[backing_path.to_str().unwrap(), "256M"])
                    .run("Failed to create backing QCOW2");

                QemuImgCommand::new()
                    .create("qcow2", "")
                    .args(&[
                        "-b",
                        backing_path.to_str().unwrap(),
                        "-F",
                        "qcow2",
                        test_image_path.to_str().unwrap(),
                    ])
                    .run("Failed to create overlay QCOW2");

                compute_backing_checksum(&test_image_path)
            }
        };

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=8"])
            .args(["--memory", "size=1024M"])
            .default_kernel_cmdline()
            .args([
                "--disk",
                &format!(
                    "path={},num_queues=8,image_type=qcow2",
                    guest.disk_config.disk(DiskType::OperatingSystem).unwrap()
                ),
            ])
            .default_cloudinit_disk()
            .args([
                "--disk",
                &format!(
                    "path={},num_queues=8,backing_files={},image_type=qcow2",
                    test_image_path.to_str().unwrap(),
                    if initial_backing_checksum.is_some() {
                        "on"
                    } else {
                        "off"
                    },
                ),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            test_fn(&guest);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);

        disk_check_consistency(
            guest.disk_config.disk(DiskType::OperatingSystem).unwrap(),
            None,
        );
        disk_check_consistency(&test_image_path, initial_backing_checksum);
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_writes() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("256M"), |guest| {
            assert_eq!(
                guest
                    .ssh_command("ls -ll /sys/block/vdc/mq | grep ^d | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                8,
                "Expected 8 queues on vdc"
            );

            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("Failed to format disk");
            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount /dev/vdc /mnt/test")
                .expect("Failed to mount disk");

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        sudo dd if=/dev/urandom of=/mnt/test/file$i bs=1M count=32 conv=fsync & \
                    done; wait",
                )
                .expect("Failed to write files in parallel");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/file* | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                8,
                "Expected 8 files to be created"
            );

            guest
                .ssh_command("sudo rm -f /mnt/test/file*")
                .expect("Failed to remove files");

            // Do another round of heavy parallel I/O
            guest
                .ssh_command(
                    "for i in $(seq 1 16); do \
                        sudo dd if=/dev/urandom of=/mnt/test/file$i bs=1M count=16 conv=fsync & \
                    done; wait",
                )
                .expect("Failed to write files in second round");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/file* | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                16,
                "Expected 16 files after second round"
            );

            guest
                .ssh_command("sudo umount /mnt/test")
                .expect("Failed to unmount");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_mixed_rw() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("512M"), |guest| {
            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("Failed to format disk");
            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount /dev/vdc /mnt/test")
                .expect("Failed to mount disk");

            guest
                .ssh_command(
                    "sudo dd if=/dev/urandom of=/mnt/test/readfile bs=1M count=64 conv=fsync",
                )
                .expect("Failed to create initial file");

            guest
                .ssh_command(
                    "for i in $(seq 1 4); do \
                        sudo dd if=/mnt/test/readfile of=/dev/null bs=64K & \
                        sudo dd if=/dev/urandom of=/mnt/test/writefile$i bs=1M count=32 conv=fsync & \
                    done; wait",
                )
                .expect("Failed mixed read/write workload");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/writefile* | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4,
                "Expected 4 write files"
            );

            guest
                .ssh_command(
                    "for i in $(seq 1 4); do \
                        sudo dd if=/mnt/test/writefile$i of=/dev/null bs=64K & \
                        sudo dd if=/dev/urandom of=/mnt/test/newfile$i bs=1M count=16 conv=fsync & \
                    done; wait",
                )
                .expect("Failed second mixed workload");

            guest
                .ssh_command("sudo umount /mnt/test")
                .expect("Failed to unmount");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_backing() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::WithBacking, |guest| {
            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("Failed to format disk");
            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount /dev/vdc /mnt/test")
                .expect("Failed to mount disk");

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        sudo dd if=/dev/urandom of=/mnt/test/file$i bs=1M count=16 conv=fsync & \
                    done; wait",
                )
                .expect("Failed to write files");

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        sudo dd if=/mnt/test/file$i of=/dev/null bs=64K & \
                        sudo dd if=/dev/urandom of=/mnt/test/new$i bs=1M count=8 conv=fsync & \
                    done; wait",
                )
                .expect("Failed mixed backing/overlay workload");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/new* | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                8,
                "Expected 8 new files"
            );

            guest
                .ssh_command("sudo umount /mnt/test")
                .expect("Failed to unmount");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_random_4k() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("256M"), |guest| {
            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        sudo dd if=/dev/urandom of=/dev/vdc bs=4K count=1000 seek=$((RANDOM % 60000)) conv=notrunc & \
                    done; wait",
                )
                .expect("Failed random 4K writes round 1");

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        sudo dd if=/dev/urandom of=/dev/vdc bs=4K count=1000 seek=$((RANDOM % 60000)) conv=notrunc & \
                    done; wait",
                )
                .expect("Failed random 4K writes round 2");

            guest
                .ssh_command(
                    "for i in $(seq 1 4); do \
                        sudo dd if=/dev/vdc of=/dev/null bs=4K count=500 skip=$((RANDOM % 60000)) & \
                        sudo dd if=/dev/urandom of=/dev/vdc bs=4K count=500 seek=$((RANDOM % 60000)) conv=notrunc & \
                    done; wait",
                )
                .expect("Failed mixed random I/O");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_fsync() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("256M"), |guest| {
            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("Failed to format disk");
            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount /dev/vdc /mnt/test")
                .expect("Failed to mount disk");

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        (for j in $(seq 1 100); do \
                            echo \"data$j\" | sudo tee /mnt/test/file${i}_$j > /dev/null && sudo sync; \
                        done) & \
                    done; wait",
                )
                .expect("Failed fsync storm round 1");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/file* | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                800,
                "Expected 800 files (8 processes x 100 files)"
            );

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        (for j in $(seq 1 50); do \
                            sudo dd if=/dev/urandom of=/mnt/test/dd${i}_$j bs=4K count=1 conv=fsync 2>/dev/null; \
                        done) & \
                    done; wait",
                )
                .expect("Failed fsync storm round 2");

            guest
                .ssh_command("sudo umount /mnt/test")
                .expect("Failed to unmount");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_metadata() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("256M"), |guest| {
            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("Failed to format disk");
            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount /dev/vdc /mnt/test")
                .expect("Failed to mount disk");

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        (for j in $(seq 1 50); do \
                            sudo mkdir -p /mnt/test/dir$i/subdir$j; \
                        done) & \
                    done; wait",
                )
                .expect("Failed parallel mkdir");

            let dir_count: u32 = guest
                .ssh_command("find /mnt/test -type d | wc -l")
                .expect("Failed to count directories")
                .trim()
                .parse()
                .unwrap_or(0);
            assert!(
                dir_count >= 400,
                "Expected at least 400 directories, got {dir_count}"
            );

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \
                        (for j in $(seq 1 100); do \
                            sudo touch /mnt/test/dir$i/file$j; \
                        done) & \
                    done; wait",
                )
                .expect("Failed parallel touch");

            let file_count: u32 = guest
                .ssh_command("find /mnt/test -type f | wc -l")
                .expect("Failed to count files")
                .trim()
                .parse()
                .unwrap_or(0);
            assert!(
                file_count >= 400,
                "Expected at least 400 files, got {file_count}"
            );

            guest
                .ssh_command(
                    "for i in $(seq 1 4); do \
                        sudo rm -rf /mnt/test/dir$i & \
                        (for j in $(seq 1 50); do \
                            sudo touch /mnt/test/newfile${i}_$j; \
                        done) & \
                    done; wait",
                )
                .expect("Failed parallel rm + touch");

            guest
                .ssh_command(
                    "for i in $(seq 5 8); do \
                        (for j in $(seq 1 25); do \
                            sudo mv /mnt/test/dir$i/file$j /mnt/test/dir$i/renamed$j 2>/dev/null || true; \
                        done) & \
                    done; wait",
                )
                .expect("Failed parallel rename");

            guest
                .ssh_command("sync && sudo umount /mnt/test")
                .expect("Failed to unmount");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_discard_mount() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("256M"), |guest| {
            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("Failed to format disk");

            // Mount with discard option to enable automatic TRIM/DISCARD
            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount -o discard /dev/vdc /mnt/test")
                .expect("Failed to mount disk with discard option");

            guest
                .ssh_command(
                    "for i in $(seq 1 4); do \n\
                        sudo dd if=/dev/urandom of=/mnt/test/file$i bs=1M count=32 conv=fsync & \n\
                    done; wait",
                )
                .expect("Failed to write files in parallel");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/file* | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4,
                "Expected 4 files to be created"
            );

            guest
                .ssh_command("sudo rm -f /mnt/test/file*")
                .expect("Failed to remove files");

            guest
                .ssh_command("sudo fstrim -v /mnt/test")
                .expect("fstrim failed - DISCARD not working");

            guest
                .ssh_command(
                    "for i in $(seq 1 8); do \n\
                        sudo dd if=/dev/urandom of=/mnt/test/file$i bs=1M count=16 conv=fsync & \n\
                    done; wait",
                )
                .expect("Failed to write files in second round");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/file* | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                8,
                "Expected 8 files after second round"
            );

            guest
                .ssh_command("sudo umount /mnt/test")
                .expect("Failed to unmount");
        });
    }
    #[test]
    fn test_virtio_block_qcow2_multiqueue_wide_writes() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("1G"), |guest| {
            // Scattered write pattern - write to widely separated offsets in parallel.
            // This should initiate many L2 table allocations simultaneously across different queues.
            guest
            .ssh_command(
                "for i in $(seq 0 7); do \n\
                    offset=$((i * 128)) \n\
                    sudo dd if=/dev/urandom of=/dev/vdc bs=1M count=16 seek=$offset conv=notrunc,fsync & \n\
                done; wait",
            )
            .expect("Failed to write sparse pattern in parallel");

            // Write known patterns to the same sparse locations
            guest
            .ssh_command(
                "for i in $(seq 0 7); do \n\
                    offset=$((i * 128)) \n\
                    sudo dd if=/dev/zero of=/dev/vdc bs=1M count=8 seek=$offset conv=notrunc,fsync & \n\
                done; wait",
            )
            .expect("Failed second sparse write pattern");

            // Even more aggressive sparse writes with smaller chunks but more of them
            guest
            .ssh_command(
                "for i in $(seq 0 15); do \n\
                    offset=$((i * 64)) \n\
                    sudo dd if=/dev/urandom of=/dev/vdc bs=1M count=2 seek=$offset conv=notrunc,fsync & \n\
                done; wait",
            )
            .expect("Failed third sparse write pattern");

            guest
                .ssh_command("sudo dd if=/dev/vdc of=/dev/null bs=1M count=64")
                .expect("Failed to read back data after sparse writes");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_multiqueue_discard_stress() {
        run_multiqueue_qcow2_test(&QcowTestImageConfig::Simple("512M"), |guest| {
            guest
                .ssh_command("sudo mkfs.ext4 -F /dev/vdc")
                .expect("Failed to format disk");
            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount -o discard /dev/vdc /mnt/test")
                .expect("Failed to mount disk with discard option");

            // Round 1: Start background writes while simultaneously doing DISCARD operations
            // This stresses refcount table locking - writes increment refs, discard decrements
            guest
                .ssh_command(
                    "for i in $(seq 1 4); do \n\
                        sudo dd if=/dev/urandom of=/mnt/test/file$i bs=1M count=32 & \n\
                    done",
                )
                .expect("Failed to start background writes");

            guest
                .ssh_command(
                    "for i in $(seq 5 8); do \n\
                        sudo dd if=/dev/urandom of=/mnt/test/temp$i bs=1M count=16 conv=fsync \n\
                        sudo rm -f /mnt/test/temp$i & \n\
                    done; \n\
                    wait; \n\
                    sudo fstrim -v /mnt/test",
                )
                .expect("Failed to do parallel write-delete-discard");

            guest
                .ssh_command("wait")
                .expect("Failed to wait for background writes");

            assert_eq!(
                guest
                    .ssh_command("ls /mnt/test/file* 2>/dev/null | wc -l")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4,
                "Expected 4 files after round 1"
            );

            // Round 2: More aggressive - 8 parallel writes with simultaneous blkdiscard on raw device
            guest
                .ssh_command("sudo umount /mnt/test")
                .expect("Failed to unmount");

            guest
                .ssh_command(
                    "for i in $(seq 0 7); do \n\
                        offset=$((i * 64)) \n\
                        sudo dd if=/dev/urandom of=/dev/vdc bs=1M count=4 seek=$offset conv=notrunc,fsync & \n\
                    done; wait",
                )
                .expect("Failed sparse writes");

            // Now discard half the regions while writing to the other half
            guest
                .ssh_command(
                    "for i in $(seq 0 3); do \n\
                        offset=$((i * 64 * 1024 * 1024)) \n\
                        sudo blkdiscard -o $offset -l $((4 * 1024 * 1024)) /dev/vdc & \n\
                    done; \n\
                    for i in $(seq 4 7); do \n\
                        offset=$((i * 64)) \n\
                        sudo dd if=/dev/zero of=/dev/vdc bs=1M count=4 seek=$offset conv=notrunc,fsync & \n\
                    done; wait",
                )
                .expect("Failed parallel discard and write stress test");

            guest
                .ssh_command("sudo dd if=/dev/vdc of=/dev/null bs=1M count=128")
                .expect("Failed to read back data after discard stress");
        });
    }

    #[test]
    fn test_virtio_block_qcow2_uefi_direct_io() {
        // Regression test for #8007.
        // Place the QCOW2 OS image on a 4096 byte sector filesystem so
        // O_DIRECT forces 4096 byte alignment on all I/O buffers.
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME_QCOW2.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let firmware_path = edk2_path();

        let mut workloads_path = dirs::home_dir().unwrap();
        workloads_path.push("workloads");
        let img_dir = TempDir::new_in(workloads_path.as_path()).unwrap();
        let fs_img_path = img_dir.as_path().join("fs_4ksec.img");

        assert!(
            exec_host_command_output(&format!("truncate -s 4G {}", fs_img_path.to_str().unwrap()))
                .status
                .success(),
            "truncate failed"
        );

        let loop_dev_path = create_loop_device(fs_img_path.to_str().unwrap(), 4096, 20);

        assert!(
            exec_host_command_output(&format!("mkfs.ext4 -q {loop_dev_path}"))
                .status
                .success(),
            "mkfs.ext4 failed"
        );

        let mnt_dir = img_dir.as_path().join("mnt");
        fs::create_dir_all(&mnt_dir).unwrap();
        assert!(
            exec_host_command_output(&format!(
                "mount {} {}",
                loop_dev_path,
                mnt_dir.to_str().unwrap()
            ))
            .status
            .success(),
            "mount failed"
        );

        let src_qcow2 = guest.disk_config.disk(DiskType::OperatingSystem).unwrap();
        let dest_qcow2 = mnt_dir.join("os.qcow2");
        assert!(
            exec_host_command_output(&format!(
                "cp {} {}",
                src_qcow2,
                dest_qcow2.to_str().unwrap()
            ))
            .status
            .success(),
            "cp failed"
        );

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--firmware", firmware_path.to_str().unwrap()])
            .args([
                "--disk",
                &format!(
                    "path={},direct=on,image_type=qcow2",
                    dest_qcow2.to_str().unwrap()
                ),
            ])
            .default_cloudinit_disk()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot_custom_timeout(180).unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        let _ = exec_host_command_output(&format!("umount {}", mnt_dir.to_str().unwrap()));
        let _ = exec_host_command_output(&format!("losetup -d {loop_dev_path}"));

        handle_child_output(r, &output);
    }

    // Direct=on data disk on a 4k sector loop FS, aligned O_DIRECT round trip.
    fn _test_virtio_block_direct_io_data_disk_4k(image_type: ImageType) {
        let (qemu_fmt, qemu_options) = match image_type {
            ImageType::Raw => ("raw", ""),
            ImageType::Qcow2 => ("qcow2", ""),
            ImageType::FixedVhd => ("vpc", "subformat=fixed"),
            ImageType::Vhdx => ("vhdx", ""),
            ImageType::FlatVmdk => ("vmdk", "subformat=monolithicFlat"),
            ImageType::Unknown => panic!("unsupported image_type {image_type}"),
        };
        let image_type_str = image_type.to_string();

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        // The loop backing file needs a real O_DIRECT capable FS, not tmpfs.
        let mut workloads_path = dirs::home_dir().unwrap();
        workloads_path.push("workloads");
        let img_dir = TempDir::new_in(workloads_path.as_path()).unwrap();
        let fs_img_path = img_dir.as_path().join("fs_4ksec.img");

        assert!(
            exec_host_command_output(&format!("truncate -s 1G {}", fs_img_path.to_str().unwrap()))
                .status
                .success(),
            "truncate failed"
        );

        let loop_dev_path = create_loop_device(fs_img_path.to_str().unwrap(), 4096, 20);

        assert!(
            exec_host_command_output(&format!("mkfs.ext4 -q {loop_dev_path}"))
                .status
                .success(),
            "mkfs.ext4 failed"
        );

        let mnt_dir = img_dir.as_path().join("mnt");
        fs::create_dir_all(&mnt_dir).unwrap();
        assert!(
            exec_host_command_output(&format!(
                "mount {} {}",
                loop_dev_path,
                mnt_dir.to_str().unwrap()
            ))
            .status
            .success(),
            "mount failed"
        );

        let test_disk = mnt_dir.join(format!("data.{image_type_str}"));
        let res = QemuImgCommand::new()
            .create(qemu_fmt, qemu_options)
            .args(&[test_disk.to_str().unwrap(), "64M"])
            .run("qemu-img create failed");
        assert!(res.status.success(), "qemu-img create failed: {res:?}");

        let vmdk_backing = if matches!(image_type, ImageType::FlatVmdk) {
            ",backing_files=on"
        } else {
            ""
        };

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=512M"])
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!(
                    "path={},direct=on,image_type={image_type_str}{vmdk_backing}",
                    test_disk.to_str().unwrap()
                )
                .as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        // qcow2 and vhdx report 512 LBS from the on disk format. Raw and
        // fixed VHD pass through the host 4096.
        let expected_log_sec: u32 = match image_type {
            ImageType::Qcow2 | ImageType::Vhdx => 512,
            _ => 4096,
        };

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let log_sec: u32 = guest
                .ssh_command("lsblk -t | grep vdc | awk '{print $6}'")
                .unwrap()
                .trim()
                .parse()
                .unwrap_or_default();
            assert_eq!(log_sec, expected_log_sec, "unexpected logical sector size");

            guest
                .ssh_command(
                    "sudo dd if=/dev/urandom of=/tmp/pattern bs=4096 count=8 && \
                     sudo dd if=/tmp/pattern of=/dev/vdc bs=4096 count=8 seek=1 \
                         oflag=direct conv=fsync && \
                     sudo dd if=/dev/vdc of=/tmp/readback bs=4096 count=8 skip=1 \
                         iflag=direct && \
                     cmp /tmp/pattern /tmp/readback",
                )
                .expect("aligned 4k direct IO round trip failed");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        let _ = exec_host_command_output(&format!("umount {}", mnt_dir.to_str().unwrap()));
        let _ = exec_host_command_output(&format!("losetup -d {loop_dev_path}"));

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_block_direct_io_data_disk_4k_raw() {
        _test_virtio_block_direct_io_data_disk_4k(ImageType::Raw);
    }

    #[test]
    fn test_virtio_block_direct_io_data_disk_4k_qcow2() {
        _test_virtio_block_direct_io_data_disk_4k(ImageType::Qcow2);
    }

    #[test]
    fn test_virtio_block_direct_io_data_disk_4k_vhd() {
        _test_virtio_block_direct_io_data_disk_4k(ImageType::FixedVhd);
    }

    #[test]
    fn test_virtio_block_direct_io_data_disk_4k_vhdx() {
        _test_virtio_block_direct_io_data_disk_4k(ImageType::Vhdx);
    }

    #[test]
    fn test_virtio_block_direct_io_data_disk_4k_vmdk() {
        _test_virtio_block_direct_io_data_disk_4k(ImageType::FlatVmdk);
    }

    fn _test_virtio_block_guest_block_size(image_type: ImageType, direct: bool) {
        let (qemu_fmt, ext): (&str, &str) = match image_type {
            ImageType::Raw => ("raw", "raw"),
            ImageType::Qcow2 => ("qcow2", "qcow2"),
            _ => panic!("unsupported image_type {image_type}"),
        };
        let image_type_str = image_type.to_string();

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        // The advertised 4096 geometry comes entirely from the override and
        // not from the backend.
        let test_disk = guest.tmp_dir.as_path().join(format!("lbs-test.{ext}"));
        let test_disk_path = test_disk.to_str().unwrap().to_owned();
        let res = QemuImgCommand::new()
            .create(qemu_fmt, "")
            .args(&[test_disk_path.as_str(), "64M"])
            .run("qemu-img create failed");
        assert!(res.status.success(), "qemu-img create failed: {res:?}");

        let direct_opt = if direct { ",direct=on" } else { "" };

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!(
                    "path={test_disk_path},image_type={image_type_str},\
                     guest_block_size=4096{direct_opt}"
                )
                .as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // LOG-SEC column
            assert_eq!(
                guest
                    .ssh_command("lsblk -t | grep vdc | awk '{print $6}'")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4096
            );

            // MIN-IO column
            assert_eq!(
                guest
                    .ssh_command("lsblk -t | grep vdc | awk '{print $3}'")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4096
            );

            // PHY-SEC column
            assert_eq!(
                guest
                    .ssh_command("lsblk -t | grep vdc | awk '{print $5}'")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4096
            );

            // Guest direct I/O aligns to the advertised block size while
            // the host side stays buffered.
            guest
                .ssh_command(
                    "sudo dd if=/dev/urandom of=/tmp/pattern bs=4096 count=8 && \
                     sudo dd if=/tmp/pattern of=/dev/vdc bs=4096 count=8 seek=1 \
                         oflag=direct conv=fsync && \
                     sudo dd if=/dev/vdc of=/tmp/readback bs=4096 count=8 skip=1 \
                         iflag=direct && \
                     cmp /tmp/pattern /tmp/readback",
                )
                .expect("4k logical block size round trip failed");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_block_guest_block_size_raw() {
        _test_virtio_block_guest_block_size(ImageType::Raw, false);
    }

    #[test]
    fn test_virtio_block_guest_block_size_qcow2() {
        _test_virtio_block_guest_block_size(ImageType::Qcow2, false);
    }

    #[test]
    fn test_virtio_block_guest_block_size_raw_direct() {
        _test_virtio_block_guest_block_size(ImageType::Raw, true);
    }

    #[test]
    fn test_virtio_block_qcow2_dirty_bit_unclean_shutdown() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME_QCOW2.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_image_path = guest.tmp_dir.as_path().join("test-dirty.qcow2");
        let original_image = guest.disk_config.disk(DiskType::OperatingSystem).unwrap();

        copy(original_image, &test_image_path).expect("Failed to copy qcow2 image");

        assert_eq!(
            check_dirty_flag(&test_image_path).expect("Failed to check dirty flag"),
            Some(false),
            "Image should start with dirty bit cleared"
        );

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .args([
                "--disk",
                &format!(
                    "path={},image_type=qcow2",
                    test_image_path.to_str().unwrap()
                ),
            ])
            .default_cloudinit_disk()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                check_dirty_flag(&test_image_path).expect("Failed to check dirty flag"),
                Some(true),
                "Dirty bit should be set while VM is running"
            );
        });

        if r.is_err() {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            handle_child_output(r, &output);
            return;
        }

        // Simulate unclean shutdown with SIGKILL
        let _ = unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
        let _ = child.wait();

        assert_eq!(
            check_dirty_flag(&test_image_path).expect("Failed to check dirty flag"),
            Some(true),
            "Dirty bit should remain set after unclean shutdown"
        );
    }

    #[test]
    fn test_virtio_block_qcow2_dirty_bit_clean_shutdown() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME_QCOW2.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_image_path = guest.tmp_dir.as_path().join("test-dirty.qcow2");
        let original_image = guest.disk_config.disk(DiskType::OperatingSystem).unwrap();

        copy(original_image, &test_image_path).expect("Failed to copy qcow2 image");

        assert_eq!(
            check_dirty_flag(&test_image_path).expect("Failed to check dirty flag"),
            Some(false),
            "Image should start with dirty bit cleared"
        );

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .args([
                "--disk",
                &format!(
                    "path={},image_type=qcow2",
                    test_image_path.to_str().unwrap()
                ),
            ])
            .default_cloudinit_disk()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                check_dirty_flag(&test_image_path).expect("Failed to check dirty flag"),
                Some(true),
                "Dirty bit should be set while VM is running"
            );
        });

        // Clean shutdown using SIGTERM
        kill_child(&mut child);

        if r.is_err() {
            let output = child.wait_with_output().unwrap();
            handle_child_output(r, &output);
            return;
        }

        let _ = child.wait();

        disk_check_consistency(&test_image_path, None);
    }

    #[test]
    fn test_virtio_block_qcow2_corrupt_bit_rejected_for_write() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME_QCOW2.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_image_path = guest.tmp_dir.as_path().join("test-corrupt.qcow2");
        let original_image = guest.disk_config.disk(DiskType::OperatingSystem).unwrap();

        copy(original_image, &test_image_path).expect("Failed to copy qcow2 image");

        assert_eq!(
            check_corrupt_flag(&test_image_path).expect("Failed to check corrupt flag"),
            Some(false),
            "Image should start with corrupt bit cleared"
        );

        set_corrupt_flag(&test_image_path, true).expect("Failed to set corrupt flag");

        assert_eq!(
            check_corrupt_flag(&test_image_path).expect("Failed to check corrupt flag"),
            Some(true),
            "Corrupt bit should be set"
        );

        let child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .args([
                "--disk",
                &format!(
                    "path={},image_type=qcow2",
                    test_image_path.to_str().unwrap()
                ),
            ])
            .default_cloudinit_disk()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let output = child.wait_with_output().unwrap();
        assert!(
            !output.status.success(),
            "VM should fail to start with corrupt disk image"
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("corrupt") || stderr.contains("Corrupt"),
            "Error message should mention corruption: {stderr}"
        );
    }

    #[test]
    fn test_virtio_block_qcow2_corrupt_bit_allowed_readonly() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME_QCOW2.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_image_path = guest.tmp_dir.as_path().join("test-corrupt-ro.qcow2");
        let original_image = guest.disk_config.disk(DiskType::OperatingSystem).unwrap();

        copy(original_image, &test_image_path).expect("Failed to copy qcow2 image");

        set_corrupt_flag(&test_image_path, true).expect("Failed to set corrupt flag");

        assert_eq!(
            check_corrupt_flag(&test_image_path).expect("Failed to check corrupt flag"),
            Some(true),
            "Corrupt bit should be set"
        );

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .args([
                "--disk",
                &format!(
                    "path={},readonly=on,image_type=qcow2",
                    test_image_path.to_str().unwrap()
                ),
            ])
            .default_cloudinit_disk()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        thread::sleep(Duration::from_secs(5));

        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                panic!(
                    "VM should not have exited when opening corrupt image as readonly. Exit status: {status}, stderr: {stderr}"
                );
            }
            Ok(None) => {
                // VM is still running as expected
            }
            Err(e) => {
                panic!("Error checking process status: {e}");
            }
        }

        let _ = unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
        let output = child.wait_with_output().unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("QCOW2 image is marked corrupt, opening read-only"),
            "Expected warning about corrupt image being opened read-only. stderr: {stderr}"
        );

        assert_eq!(
            check_corrupt_flag(&test_image_path).expect("Failed to check corrupt flag"),
            Some(true),
            "Corrupt bit should remain set for read-only access"
        );
    }

    #[test]
    fn test_virtio_block_dynamic_vhdx_expand() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_block_dynamic_vhdx_expand(&guest);
    }

    #[test]
    fn test_virtio_block_vmdk_monolithic_flat() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_block_vmdk(&guest, "monolithicFlat");
    }

    #[test]
    fn test_virtio_block_vmdk_two_gb_max_extent_flat() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_block_vmdk(&guest, "twoGbMaxExtentFlat");
    }

    #[test]
    fn test_virtio_block_vmdk_two_gb_max_extent_flat_spanning_direct() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_block_vmdk_extent_spanning(&guest, true);
    }

    #[test]
    fn test_virtio_block_direct_and_firmware() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        // The OS disk must be copied to a location that is not backed by
        // tmpfs, otherwise the syscall openat(2) with O_DIRECT simply fails
        // with EINVAL because tmpfs doesn't support this flag.
        let mut workloads_path = dirs::home_dir().unwrap();
        workloads_path.push("workloads");
        let os_dir = TempDir::new_in(workloads_path.as_path()).unwrap();
        let mut os_path = os_dir.as_path().to_path_buf();
        os_path.push("osdisk.img");
        rate_limited_copy(
            guest.disk_config.disk(DiskType::OperatingSystem).unwrap(),
            os_path.as_path(),
        )
        .expect("copying of OS disk failed");

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args([
                "--disk",
                format!(
                    "path={},direct=on,image_type=raw",
                    os_path.as_path().to_str().unwrap()
                )
                .as_str(),
            ])
            .default_cloudinit_disk()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot_custom_timeout(180).unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_vhost_user_net_default() {
        test_vhost_user_net(
            None,
            2,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            Some(OVERRIDDEN_MAC),
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_named_tap() {
        test_vhost_user_net(
            Some("mytap0"),
            2,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            Some(OVERRIDDEN_MAC),
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_existing_tap() {
        test_vhost_user_net(
            Some("vunet-tap0"),
            2,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            Some(OVERRIDDEN_MAC),
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_multiple_queues() {
        test_vhost_user_net(
            None,
            4,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            Some(OVERRIDDEN_MAC),
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_tap_multiple_queues() {
        test_vhost_user_net(
            Some("vunet-tap1"),
            4,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            Some(OVERRIDDEN_MAC),
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_host_mac() {
        test_vhost_user_net(
            None,
            2,
            &prepare_vhost_user_net_daemon,
            true,
            false,
            Some(OVERRIDDEN_MAC),
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_client_mode() {
        test_vhost_user_net(
            None,
            2,
            &prepare_vhost_user_net_daemon,
            false,
            true,
            Some(OVERRIDDEN_MAC),
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_backend_mac() {
        test_vhost_user_net(
            None,
            2,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            None,
            Some(3000),
        );
    }

    #[test]
    fn test_vhost_user_net_backend_mtu() {
        test_vhost_user_net(
            None,
            2,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            Some(OVERRIDDEN_MAC),
            None,
        );
    }

    #[test]
    fn test_vhost_user_net_backend_mac_and_mtu() {
        test_vhost_user_net(
            None,
            2,
            &prepare_vhost_user_net_daemon,
            false,
            false,
            None,
            None,
        );
    }

    #[test]
    fn test_vhost_user_blk_default() {
        test_vhost_user_blk(2, false, false, Some(&prepare_vubd));
    }

    #[test]
    fn test_vhost_user_blk_readonly() {
        test_vhost_user_blk(1, true, false, Some(&prepare_vubd));
    }

    #[test]
    fn test_vhost_user_blk_direct() {
        test_vhost_user_blk(1, false, true, Some(&prepare_vubd));
    }

    #[test]
    fn test_boot_from_vhost_user_blk_default() {
        test_boot_from_vhost_user_blk(1, false, false, Some(&prepare_vubd));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_split_irqchip() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_split_irqchip(&guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_dmi_serial_number() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);

        _test_dmi_serial_number(&guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_dmi_uuid() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_dmi_uuid(&guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_dmi_oem_strings() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_dmi_oem_strings(&guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_dmi_system_and_chassis() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_dmi_system_and_chassis(&guest);
    }

    #[test]
    fn test_virtio_fs() {
        _test_virtio_fs(&prepare_virtiofsd, false, false, None);
    }

    #[test]
    fn test_virtio_fs_hotplug() {
        _test_virtio_fs(&prepare_virtiofsd, true, false, None);
    }

    #[test]
    fn test_virtio_fs_multi_segment_hotplug() {
        _test_virtio_fs(&prepare_virtiofsd, true, false, Some(15));
    }

    #[test]
    fn test_virtio_fs_multi_segment() {
        _test_virtio_fs(&prepare_virtiofsd, false, false, Some(15));
    }

    #[test]
    fn test_generic_vhost_user() {
        _test_virtio_fs(&prepare_virtiofsd, false, true, None);
    }

    #[test]
    fn test_generic_vhost_user_hotplug() {
        _test_virtio_fs(&prepare_virtiofsd, true, true, None);
    }

    #[test]
    fn test_generic_vhost_user_multi_segment_hotplug() {
        _test_virtio_fs(&prepare_virtiofsd, true, true, Some(15));
    }

    #[test]
    fn test_generic_vhost_user_multi_segment() {
        _test_virtio_fs(&prepare_virtiofsd, false, true, Some(15));
    }

    #[test]
    fn test_virtio_rtc() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        // virtio-rtc is disabled by default and needs to be explicitly enabled.
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .args(["--rtc"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Fail fast if the virtio-rtc driver is not loaded.
            assert_eq!(
                guest
                    .ssh_command(
                        "test -d /sys/bus/virtio/drivers/virtio_rtc && echo ok || echo missing"
                    )
                    .unwrap()
                    .trim(),
                "ok"
            );

            // Find the PTP device backed by virtio-rtc (clock_name starts with
            // "Virtio PTP"), which may coexist with KVM's "KVM virtual PTP".
            let ptp_dev = guest
                .ssh_command(
                    "for d in /sys/class/ptp/ptp*; do \
                   if grep -q '^Virtio PTP' \"$d/clock_name\" 2>/dev/null; then \
                     basename \"$d\"; break; \
                   fi; \
                 done",
                )
                .unwrap();
            let ptp_dev = ptp_dev.trim();
            assert!(ptp_dev.starts_with("ptp"), "No virtio-rtc PTP device found");

            // Verify the device node exists
            assert_eq!(
                guest
                    .ssh_command(&format!("ls /dev/{ptp_dev} 2>/dev/null || echo missing"))
                    .unwrap()
                    .trim(),
                format!("/dev/{ptp_dev}")
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_pmem_discard_writes() {
        test_virtio_pmem(true, false);
    }

    #[test]
    fn test_virtio_pmem_with_size() {
        test_virtio_pmem(true, true);
    }

    #[cfg(all(target_arch = "aarch64", not(feature = "mshv")))]
    fn guest_kernel_page_size(kernel_path: &Path) -> u32 {
        // See the header layout at linux/Documentation/arch/arm64/booting.rst.
        let mut header = [0; 64];
        File::open(kernel_path)
            .and_then(|mut file| file.read_exact(&mut header))
            .unwrap_or_else(|err| {
                panic!(
                    "Failed to read arm64 Image header from {}: {err}",
                    kernel_path.display()
                )
            });
        // linux/Documentation/arch/arm64/booting.rst puts the flags at offset 0x18.
        // Kernel page size is in bits 1 and 2.
        match (header[0x18] >> 1) & 0b11 {
            1 => 4096,
            2 => 16384,
            3 => 65536,
            _ => panic!(
                "Arm64 Image {} does not specify a page size",
                kernel_path.display()
            ),
        }
    }

    #[test]
    // Linux MSHV requires writable host VMAs even for read only regions.
    #[cfg(not(feature = "mshv"))]
    fn test_virtio_pmem_readonly() {
        use std::os::unix::fs::PermissionsExt;

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        // Ext4 DAX requires the filesystem block size to match the guest page size.
        #[cfg(target_arch = "aarch64")]
        let block_size = guest_kernel_page_size(Path::new(
            guest.kernel_path.as_deref().expect("Missing guest kernel"),
        ));
        #[cfg(not(target_arch = "aarch64"))]
        let block_size = 4096;

        let pmem_temp_file = pmem_backing_file(128 << 20);
        const MARKER: &str = "READONLY-PMEM";
        let fs_dir = guest.tmp_dir.as_path().join("pmem_fs");
        fs::create_dir(&fs_dir).unwrap();
        fs::write(fs_dir.join("marker"), MARKER).unwrap();

        let output = Command::new("mkfs.ext4")
            .args(["-F", "-b", &block_size.to_string(), "-d"])
            .arg(&fs_dir)
            .arg(pmem_temp_file.as_path())
            .output()
            .expect("Expect creating disk image to succeed");
        assert!(
            output.status.success(),
            "mkfs.ext4 failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::set_permissions(pmem_temp_file.as_path(), fs::Permissions::from_mode(0o444)).unwrap();

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args([
                "--pmem",
                format!(
                    "file={},readonly=on",
                    pmem_temp_file.as_path().to_str().unwrap()
                )
                .as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest.ssh_command("ls /dev/pmem0").unwrap().trim(),
                "/dev/pmem0"
            );
            assert_eq!(
                guest
                    .ssh_command("sudo mount -o ro,dax /dev/pmem0 /mnt")
                    .unwrap(),
                ""
            );
            assert_eq!(guest.ssh_command("sudo cat /mnt/marker").unwrap(), MARKER);
            assert_eq!(guest.ssh_command("sudo umount /mnt").unwrap(), "");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_boot_from_virtio_pmem() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let kernel_path = direct_kernel_boot_path();
        let os_disk = guest.disk_config.disk(DiskType::OperatingSystem).unwrap();
        let size = fs::metadata(&os_disk).unwrap().len();
        let pmem_file = pmem_backing_file(size);
        fs::copy(&os_disk, pmem_file.as_path()).unwrap();

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .default_cloudinit_disk()
            .default_net()
            .args([
                "--pmem",
                format!("file={},size={size}", pmem_file.as_path().to_str().unwrap()).as_str(),
            ])
            .args([
                "--cmdline",
                DIRECT_KERNEL_BOOT_CMDLINE
                    .replace("vda1", "pmem0p1")
                    .as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Simple checks to validate the VM booted properly
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 1);
            assert!(guest.get_total_memory().unwrap_or_default() > 480_000);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_multiple_network_interfaces() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_multiple_network_interfaces(&guest);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn test_pmu_on() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Test that PMU exists.
            assert_eq!(
                guest
                    .ssh_command(GREP_PMU_IRQ_CMD)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_serial_off() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_serial_off(&guest);
    }

    #[test]
    fn test_serial_null() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut cmd = GuestCommand::new(&guest);
        #[cfg(target_arch = "x86_64")]
        let console_str: &str = "console=ttyS0";
        #[cfg(target_arch = "aarch64")]
        let console_str: &str = "console=ttyAMA0";

        cmd.default_cpus()
            .default_memory()
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args([
                "--cmdline",
                DIRECT_KERNEL_BOOT_CMDLINE
                    .replace("console=hvc0", console_str)
                    .as_str(),
            ])
            .default_disks()
            .default_net()
            .args(["--serial", "null"])
            .args(["--console", "off"])
            .capture_output();

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Test that there is a ttyS0
            assert_eq!(
                guest
                    .ssh_command(GREP_SERIAL_IRQ_CMD)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(CONSOLE_TEST_STRING));
        });

        handle_child_output(r, &output);
    }

    #[test]
    fn test_serial_tty() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let kernel_path = direct_kernel_boot_path();

        #[cfg(target_arch = "x86_64")]
        let console_str: &str = "console=ttyS0";
        #[cfg(target_arch = "aarch64")]
        let console_str: &str = "console=ttyAMA0";

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args([
                "--cmdline",
                DIRECT_KERNEL_BOOT_CMDLINE
                    .replace("console=hvc0", console_str)
                    .as_str(),
            ])
            .default_disks()
            .default_net()
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Test that there is a ttyS0
            assert_eq!(
                guest
                    .ssh_command(GREP_SERIAL_IRQ_CMD)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );
        });

        // This sleep is needed to wait for the login prompt
        thread::sleep(Duration::new(2, 0));

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stdout).contains(CONSOLE_TEST_STRING));
        });

        handle_child_output(r, &output);
    }

    #[test]
    fn test_serial_file() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let serial_path = guest.tmp_dir.as_path().join("serial-output");
        #[cfg(target_arch = "x86_64")]
        let console_str: &str = "console=ttyS0";
        #[cfg(target_arch = "aarch64")]
        let console_str: &str = "console=ttyAMA0";

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args([
                "--cmdline",
                DIRECT_KERNEL_BOOT_CMDLINE
                    .replace("console=hvc0", console_str)
                    .as_str(),
            ])
            .default_disks()
            .default_net()
            .args([
                "--serial",
                format!("file={}", serial_path.to_str().unwrap()).as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Test that there is a ttyS0
            assert_eq!(
                guest
                    .ssh_command(GREP_SERIAL_IRQ_CMD)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            guest.ssh_command("sudo shutdown -h now").unwrap();
        });

        let _ = child.wait_timeout(Duration::from_secs(20));
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            // Check that the cloud-hypervisor binary actually terminated
            assert!(output.status.success());

            // Do this check after shutdown of the VM as an easy way to ensure
            // all writes are flushed to disk
            let mut f = fs::File::open(serial_path).unwrap();
            let mut buf = String::new();
            f.read_to_string(&mut buf).unwrap();
            assert!(buf.contains(CONSOLE_TEST_STRING));
        });

        handle_child_output(r, &output);
    }

    #[test]
    fn test_pty_interaction() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let serial_option = if cfg!(target_arch = "x86_64") {
            " console=ttyS0"
        } else {
            " console=ttyAMA0"
        };
        let cmdline = DIRECT_KERNEL_BOOT_CMDLINE.to_owned() + serial_option;

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args(["--cmdline", &cmdline])
            .default_disks()
            .default_net()
            .args(["--serial", "null"])
            .args(["--console", "pty"])
            .args(["--api-socket", &api_socket])
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            // Get pty fd for console
            let console_path = get_pty_path(&api_socket, "console");
            _test_pty_interaction(console_path);

            guest.ssh_command("sudo shutdown -h now").unwrap();
        });

        let _ = child.wait_timeout(Duration::from_secs(20));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            // Check that the cloud-hypervisor binary actually terminated
            assert!(output.status.success());
        });
        handle_child_output(r, &output);
    }

    #[derive(Clone, Copy)]
    enum ConsoleKind {
        Serial,
        Console,
    }

    fn _test_socket_interaction(kind: ConsoleKind, tee: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let socket = guest.tmp_dir.as_path().join("socket");
        let socket_pty = guest.tmp_dir.as_path().join("socket.pty");
        let tee_file = guest.tmp_dir.as_path().join("tee.log");

        let mut cmdline = DIRECT_KERNEL_BOOT_CMDLINE.to_owned();
        if let ConsoleKind::Serial = kind {
            cmdline += if cfg!(target_arch = "x86_64") {
                " console=ttyS0"
            } else {
                " console=ttyAMA0"
            };
        }

        let output_arg = if tee {
            format!(
                "tee=[socket={},file={}]",
                socket.display(),
                tee_file.display()
            )
        } else {
            format!("socket={}", socket.display())
        };
        let (serial, console) = match kind {
            ConsoleKind::Serial => (output_arg.as_str(), "null"),
            ConsoleKind::Console => ("null", output_arg.as_str()),
        };

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args(["--cmdline", &cmdline])
            .default_disks()
            .default_net()
            .args(["--serial", serial])
            .args(["--console", console])
            .spawn()
            .unwrap();

        let boot = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            if tee {
                // Output must reach the tee file before any client connects to the primary socket.
                assert!(
                    wait_until(Duration::from_secs(30), || {
                        fs::read(&tee_file).is_ok_and(|data| {
                            String::from_utf8_lossy(&data).contains(CONSOLE_TEST_STRING)
                        })
                    }),
                    "{} should contain boot output before client connect",
                    tee_file.display()
                );
            }
        });

        let mut socat_command = Command::new("socat");
        let socat_args = [
            &format!("pty,link={},raw,echo=0", socket_pty.display()),
            &format!("UNIX-CONNECT:{}", socket.display()),
        ];
        socat_command.args(socat_args);

        let mut socat_child = socat_command.spawn().unwrap();
        thread::sleep(Duration::new(1, 0));

        let interaction = panic::catch_unwind(|| {
            _test_pty_interaction(socket_pty);
        });

        let _ = socat_child.kill();
        let _ = socat_child.wait();

        let shutdown = panic::catch_unwind(|| {
            guest.ssh_command("sudo shutdown -h now").unwrap();
        });

        let _ = child.wait_timeout(Duration::from_secs(20));
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(boot.and(interaction).and(shutdown), &output);

        let r = panic::catch_unwind(|| {
            // Check that the cloud-hypervisor binary actually terminated
            if !output.status.success() {
                panic!(
                    "Cloud Hypervisor process failed to terminate gracefully: {:?}",
                    output.status
                );
            }
            if tee {
                let data = fs::read(&tee_file).unwrap();
                let text = String::from_utf8_lossy(&data);
                assert!(text.contains(CONSOLE_TEST_STRING));
                assert!(text.contains("test_pty_console"));
            }
        });
        handle_child_output(r, &output);
    }

    #[test]
    fn test_serial_socket_interaction() {
        _test_socket_interaction(ConsoleKind::Serial, false);
    }

    #[test]
    fn test_console_socket_interaction() {
        _test_socket_interaction(ConsoleKind::Console, false);
    }

    #[test]
    fn test_serial_tee_interaction() {
        _test_socket_interaction(ConsoleKind::Serial, true);
    }

    #[test]
    fn test_console_tee_interaction() {
        _test_socket_interaction(ConsoleKind::Console, true);
    }

    // Bridge TCP to a pty for the shared interaction check.
    fn _test_tcp_interaction(kind: ConsoleKind) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let tcp_pty = guest.tmp_dir.as_path().join("tcp.pty");

        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let mut cmdline = DIRECT_KERNEL_BOOT_CMDLINE.to_owned();
        if let ConsoleKind::Serial = kind {
            cmdline += if cfg!(target_arch = "x86_64") {
                " console=ttyS0"
            } else {
                " console=ttyAMA0"
            };
        }

        let tcp_arg = format!("tcp=127.0.0.1:{port},server=on");
        let (serial, console) = match kind {
            ConsoleKind::Serial => (tcp_arg.as_str(), "null"),
            ConsoleKind::Console => ("null", tcp_arg.as_str()),
        };

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args(["--cmdline", &cmdline])
            .default_disks()
            .default_net()
            .args(["--serial", serial])
            .args(["--console", console])
            .spawn()
            .unwrap();

        let boot = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
        });

        let mut socat_command = Command::new("socat");
        let socat_args = [
            &format!("pty,link={},raw,echo=0", tcp_pty.display()),
            &format!("TCP-CONNECT:127.0.0.1:{port}"),
        ];
        socat_command.args(socat_args);

        let mut socat_child = socat_command.spawn().unwrap();
        thread::sleep(Duration::new(1, 0));

        let interaction = panic::catch_unwind(|| {
            _test_pty_interaction(tcp_pty);
        });

        let _ = socat_child.kill();
        let _ = socat_child.wait();

        let shutdown = panic::catch_unwind(|| {
            guest.ssh_command("sudo shutdown -h now").unwrap();
        });

        let _ = child.wait_timeout(Duration::from_secs(20));
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(boot.and(interaction).and(shutdown), &output);

        let r = panic::catch_unwind(|| {
            if !output.status.success() {
                panic!(
                    "Cloud Hypervisor process failed to terminate gracefully: {:?}",
                    output.status
                );
            }
        });
        handle_child_output(r, &output);
    }

    #[test]
    fn test_serial_tcp_interaction() {
        _test_tcp_interaction(ConsoleKind::Serial);
    }

    #[test]
    fn test_console_tcp_interaction() {
        _test_tcp_interaction(ConsoleKind::Console);
    }

    fn _test_serial_socket_stale_cleanup(reboot: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let serial_socket = guest.tmp_dir.as_path().join("serial.socket");
        let serial_option = if cfg!(target_arch = "x86_64") {
            " console=ttyS0"
        } else {
            " console=ttyAMA0"
        };
        let cmdline = DIRECT_KERNEL_BOOT_CMDLINE.to_owned() + serial_option;

        // Leave a socket behind on the path, as a crashed instance would:
        // binding and dropping a UnixListener closes the fd but keeps the file.
        {
            let _stale = UnixListener::bind(&serial_socket).unwrap();
        }
        assert!(serial_socket.exists());

        // The VM must remove the stale socket under the lock and bind anew;
        // without the cleanup this would fail with EADDRINUSE.
        let mut cmd = GuestCommand::new(&guest);
        cmd.default_cpus()
            .default_memory()
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args(["--cmdline", &cmdline])
            .default_disks()
            .default_net();
        // The arm64 runner does not support the required Landlock ABI V3 yet.
        #[cfg(not(target_arch = "aarch64"))]
        cmd.args(["--landlock"]);
        let mut child = cmd
            .args(["--console", "null"])
            .args([
                "--serial",
                format!("socket={}", serial_socket.to_str().unwrap()).as_str(),
            ])
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            if reboot {
                guest.reboot_linux(0);
            }
            guest.ssh_command("sudo shutdown -h now").unwrap();
        });

        let _ = child.wait_timeout(Duration::from_secs(20));
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            // Check that the cloud-hypervisor binary actually terminated
            if !output.status.success() {
                panic!(
                    "Cloud Hypervisor process failed to terminate gracefully: {:?}",
                    output.status
                );
            }
        });
        handle_child_output(r, &output);
    }

    #[test]
    fn test_serial_socket_stale_cleanup() {
        _test_serial_socket_stale_cleanup(false);
    }

    #[test]
    fn test_serial_socket_landlock_reboot() {
        _test_serial_socket_stale_cleanup(true);
    }

    #[test]
    fn test_virtio_console() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_console(&guest);
    }

    #[test]
    fn test_console_file() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_console_file(&guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    #[cfg(not(feature = "mshv"))]
    // The VFIO integration test starts cloud-hypervisor guest with 3 TAP
    // backed networking interfaces, bound through a simple bridge on the host.
    // So if the nested cloud-hypervisor succeeds in getting a directly
    // assigned interface from its cloud-hypervisor host, we should be able to
    // ssh into it, and verify that it's running with the right kernel command
    // line (We tag the command line from cloud-hypervisor for that purpose).
    // The third device is added to validate that hotplug works correctly since
    // it is being added to the L2 VM through hotplugging mechanism.
    // Also, we pass-through a virtio-blk device to the L2 VM to test the 32-bit
    // vfio device support
    fn test_vfio() {
        setup_vfio_network_interfaces();

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new_from_ip_range(Box::new(disk_config), "172.18", 0);

        let mut workload_path = dirs::home_dir().unwrap();
        workload_path.push("workloads");

        let kernel_path = direct_kernel_boot_path();

        let mut vfio_path = workload_path.clone();
        vfio_path.push("vfio");

        let mut cloud_init_vfio_base_path = vfio_path.clone();
        cloud_init_vfio_base_path.push("cloudinit.img");

        // Prepare a separate cloud-init for the L2 guest with its own
        // boot notification port.
        let (_l2_ci_dir, l2_ci_path) = guest.prepare_l2_cloudinit();
        rate_limited_copy(l2_ci_path, &cloud_init_vfio_base_path)
            .expect("copying of L2 cloud-init disk failed");

        let mut vfio_disk_path = workload_path.clone();
        vfio_disk_path.push("vfio.img");

        // Create the vfio disk image
        let output = Command::new("mkfs.ext4")
            .arg("-d")
            .arg(vfio_path.to_str().unwrap())
            .arg(vfio_disk_path.to_str().unwrap())
            .arg("4g")
            .output()
            .unwrap();
        if !output.status.success() {
            eprintln!("{}", String::from_utf8_lossy(&output.stderr));
            panic!("mkfs.ext4 command generated an error");
        }

        let mut blk_file_path = workload_path;
        blk_file_path.push("blk.img");

        let vfio_tap0 = "vfio-tap0";
        let vfio_tap1 = "vfio-tap1";
        let vfio_tap2 = "vfio-tap2";
        let vfio_tap3 = "vfio-tap3";

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4,nested=on"])
            .args(["--memory", "size=2G,hugepages=on,shared=on"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .default_disks()
            .args([
                "--disk",
                format!("path={},image_type=raw", vfio_disk_path.to_str().unwrap()).as_str(),
                format!(
                    "path={},iommu=on,readonly=true,image_type=raw",
                    blk_file_path.to_str().unwrap()
                )
                .as_str(),
            ])
            .args([
                "--cmdline",
                format!(
                    "{DIRECT_KERNEL_BOOT_CMDLINE} kvm-intel.nested=1 iommufd.allow_unsafe_interrupts=1"
                )
                .as_str(),
            ])
            .args([
                "--net",
                format!("tap={},mac={}", vfio_tap0, guest.network.guest_mac0).as_str(),
                format!(
                    "tap={},mac={},iommu=on",
                    vfio_tap1, guest.network.l2_guest_mac1
                )
                .as_str(),
                format!(
                    "tap={},mac={},iommu=on",
                    vfio_tap2, guest.network.l2_guest_mac2
                )
                .as_str(),
                format!(
                    "tap={},mac={},iommu=on",
                    vfio_tap3, guest.network.l2_guest_mac3
                )
                .as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        guest.wait_for_ssh(Duration::from_secs(30)).unwrap();

        let r = panic::catch_unwind(|| {
            guest.ssh_command_l1("sudo systemctl start vfio").unwrap();
            // The interfaces present at boot share a subnet, so tolerate a
            // notification from any configured L2 address.
            GuestNetworkConfig::wait_vm_boot_from(
                guest.network.l2_tcp_listener_port,
                &[
                    &guest.network.l2_guest_ip1,
                    &guest.network.l2_guest_ip2,
                    &guest.network.l2_guest_ip3,
                ],
                // Nested L2 guests can exceed the default 120s timeout on loaded
                // hosts. The listener still returns immediately once the guest
                // reports in.
                300,
            )
            .unwrap();

            let auth = PasswordAuth {
                username: String::from("cloud"),
                password: String::from("cloud123"),
            };

            // We booted our cloud hypervisor L2 guest with a "VFIOTAG" tag
            // added to its kernel command line.
            // Let's ssh into it and verify that it's there. If it is it means
            // we're in the right guest (The L2 one) because the QEMU L1 guest
            // does not have this command line tag.
            assert!(check_matched_lines_count(
                guest.ssh_command_l2_1("cat /proc/cmdline").unwrap().trim(),
                &["VFIOTAG"],
                1
            ));

            // Let's also verify from the second virtio-net device passed to
            // the L2 VM.
            assert!(check_matched_lines_count(
                guest.ssh_command_l2_2("cat /proc/cmdline").unwrap().trim(),
                &["VFIOTAG"],
                1
            ));

            // Check the amount of PCI devices appearing in L2 VM.
            assert!(check_lines_count(
                guest
                    .ssh_command_l2_1("ls /sys/bus/pci/devices")
                    .unwrap()
                    .trim(),
                8
            ));

            // Check both if /dev/vdc exists and if the block size is 16M in L2 VM
            assert!(check_matched_lines_count(
                guest.ssh_command_l2_1("lsblk").unwrap().trim(),
                &["vdc", "16M"],
                1
            ));

            // Hotplug an extra virtio-net device through L2 VM.
            guest
                .ssh_command_l1(
                    "echo 0000:00:09.0 | sudo tee /sys/bus/pci/devices/0000:00:09.0/driver/unbind",
                )
                .unwrap();
            guest
                .ssh_command_l1("echo 0000:00:09.0 | sudo tee /sys/bus/pci/drivers/vfio-pci/bind")
                .unwrap();
            let vfio_hotplug_output = guest
                .ssh_command_l1(
                    "sudo /mnt/ch-remote \
                 --api-socket=/tmp/ch_api.sock \
                 add-device path=/sys/bus/pci/devices/0000:00:09.0,id=vfio123",
                )
                .unwrap();
            assert!(check_matched_lines_count(
                vfio_hotplug_output.trim(),
                &["{\"id\":\"vfio123\",\"bdf\":\"0000:00:08.0\"}"],
                1
            ));

            // The L2 guest can be slow to bring up the hotplugged device on
            // a loaded host.
            wait_for_ssh(
                "true",
                &auth,
                &guest.network.l2_guest_ip3,
                Duration::from_secs(60),
            )
            .unwrap();
            assert!(wait_until(Duration::from_secs(30), || {
                guest
                    .ssh_command_l2_1("ls /sys/bus/pci/devices")
                    .is_ok_and(|output| check_lines_count(output.trim(), 9))
            }));

            // Let's also verify from the third virtio-net device passed to
            // the L2 VM. This third device has been hotplugged through the L2
            // VM, so this is our way to validate hotplug works for VFIO PCI.
            assert!(check_matched_lines_count(
                guest.ssh_command_l2_3("cat /proc/cmdline").unwrap().trim(),
                &["VFIOTAG"],
                1
            ));

            // Check the amount of PCI devices appearing in L2 VM.
            // There should be one more device than before, raising the count
            // up to 9 PCI devices.
            assert!(check_lines_count(
                guest
                    .ssh_command_l2_1("ls /sys/bus/pci/devices")
                    .unwrap()
                    .trim(),
                9
            ));

            // Let's now verify that we can correctly remove the virtio-net
            // device through the "remove-device" command responsible for
            // unplugging VFIO devices.
            guest
                .ssh_command_l1(
                    "sudo /mnt/ch-remote \
                 --api-socket=/tmp/ch_api.sock \
                 remove-device vfio123",
                )
                .unwrap();
            assert!(wait_until(Duration::from_secs(10), || {
                guest
                    .ssh_command_l2_1("ls /sys/bus/pci/devices")
                    .is_ok_and(|output| check_lines_count(output.trim(), 8))
            }));

            // Check the amount of PCI devices appearing in L2 VM is back down
            // to 8 devices.
            assert!(check_lines_count(
                guest
                    .ssh_command_l2_1("ls /sys/bus/pci/devices")
                    .unwrap()
                    .trim(),
                8
            ));

            // Perform memory hotplug in L2 and validate the memory is showing
            // up as expected. In order to check, we will use the virtio-net
            // device already passed through L2 as a VFIO device, this will
            // verify that VFIO devices are functional with memory hotplug.
            assert!(guest.get_total_memory_l2().unwrap_or_default() > 480_000);
            guest
                .ssh_command_l2_1(
                    "sudo bash -c 'echo online > /sys/devices/system/memory/auto_online_blocks'",
                )
                .unwrap();
            guest
                .ssh_command_l1(
                    "sudo /mnt/ch-remote \
                 --api-socket=/tmp/ch_api.sock \
                 resize --memory=1073741824",
                )
                .unwrap();
            assert!(guest.get_total_memory_l2().unwrap_or_default() > 960_000);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        cleanup_vfio_network_interfaces();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_direct_kernel_boot_noacpi() {
        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=off"));
        _test_direct_kernel_boot_noacpi(&guest);
    }

    #[test]
    fn test_virtio_vsock() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_vsock(&guest, false);
    }

    #[test]
    fn test_virtio_vsock_seqpacket() {
        use vmm::vm_config::SocketType;
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_vsock_with_type(&guest, false, SocketType::SeqPacket);
    }

    #[test]
    fn test_virtio_vsock_hotplug() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_vsock(&guest, true);
    }

    #[test]
    fn test_api_http_shutdown() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(4);

        let target_api = TargetApi::new_http_api(&guest.tmp_dir);
        _test_api_shutdown(&target_api, &guest);
    }

    #[test]
    fn test_api_http_delete() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(4);

        let target_api = TargetApi::new_http_api(&guest.tmp_dir);
        _test_api_delete(&target_api, &guest);
    }

    #[test]
    fn test_api_http_pause_resume() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(4);

        let target_api = TargetApi::new_http_api(&guest.tmp_dir);
        _test_api_pause_resume(&target_api, &guest);
    }

    #[test]
    fn test_api_http_create_boot() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(4);

        let target_api = TargetApi::new_http_api(&guest.tmp_dir);
        _test_api_create_boot(&target_api, &guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    // Start the VMM with only --api-socket and --landlock, create and boot
    // a VM with Landlock enabled through the API, and check that a disk
    // outside the Landlock rules is refused.
    fn test_api_create_boot_landlock() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .args(["--landlock"])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            assert!(wait_until(Duration::from_secs(5), || remote_command(
                &api_socket,
                "ping",
                None
            )));

            let mut body: serde_json::Value =
                serde_json::from_str(&guest.api_create_body()).unwrap();
            body["landlock_enable"] = serde_json::Value::Bool(true);
            let config_path = guest.tmp_dir.as_path().join("config");
            fs::write(&config_path, body.to_string()).unwrap();

            assert!(remote_command(
                &api_socket,
                "create",
                Some(config_path.to_str().unwrap())
            ));
            assert!(remote_command(&api_socket, "boot", None));
            guest.wait_vm_boot().unwrap();

            let mut blk_file_path = dirs::home_dir().unwrap();
            blk_file_path.push("workloads");
            blk_file_path.push("blk.img");
            assert!(!remote_command(
                &api_socket,
                "add-disk",
                Some(
                    format!(
                        "path={},id=test0,readonly=true,image_type=raw",
                        blk_file_path.to_str().unwrap()
                    )
                    .as_str()
                ),
            ));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_iommu() {
        _test_virtio_iommu(false);
    }

    #[test]
    // We cannot force the software running in the guest to reprogram the BAR
    // with some different addresses, but we have a reliable way of testing it
    // with a standard Linux kernel.
    // By removing a device from the PCI tree, and then rescanning the tree,
    // Linux consistently chooses to reorganize the PCI device BARs to other
    // locations in the guest address space.
    // This test creates a dedicated PCI network device to be checked as being
    // properly probed first, then removing it, and adding it again by doing a
    // rescan.
    fn test_pci_bar_reprogramming() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_pci_bar_reprogramming(&guest);
    }

    #[test]
    fn test_memory_mergeable_off() {
        test_memory_mergeable(false);
    }

    #[test]
    #[cfg(not(feature = "mshv"))] // See issue #7435
    #[cfg(target_arch = "x86_64")]
    fn test_cpu_hotplug() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let console_str = "console=ttyS0";

        let kernel_path = direct_kernel_boot_path();

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2,max=4"])
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args([
                "--cmdline",
                DIRECT_KERNEL_BOOT_CMDLINE
                    .replace("console=hvc0", console_str)
                    .as_str(),
            ])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);
            // Ensure the CPUs to be hotplugged are not already present but offline.
            assert_eq!(
                guest
                    .ssh_command("cat /sys/devices/system/cpu/present")
                    .unwrap()
                    .trim(),
                "0-1"
            );

            // Resize the VM
            let desired_vcpus = 4;
            resize_command(&api_socket, Some(desired_vcpus), None, None, None);

            guest
                .ssh_command("echo 1 | sudo tee /sys/bus/cpu/devices/cpu2/online")
                .unwrap();
            guest
                .ssh_command("echo 1 | sudo tee /sys/bus/cpu/devices/cpu3/online")
                .unwrap();
            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_cpu_count().unwrap_or_default() == u32::from(desired_vcpus)
            }));

            guest.reboot_linux(0);

            assert_eq!(
                guest.get_cpu_count().unwrap_or_default(),
                u32::from(desired_vcpus)
            );

            // Resize the VM
            let desired_vcpus = 2;
            resize_command(&api_socket, Some(desired_vcpus), None, None, None);

            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_cpu_count().unwrap_or_default() == u32::from(desired_vcpus)
            }));
            // Offlined CPUs remain present if their vCPU threads were not ejected.
            assert!(
                wait_until(Duration::from_secs(10), || {
                    guest
                        .ssh_command("cat /sys/devices/system/cpu/present")
                        .is_ok_and(|present| present.trim() == "0-1")
                }),
                "Hot-unplugged CPUs are still present in the guest"
            );

            // Resize the VM back up to 4
            let desired_vcpus = 4;
            resize_command(&api_socket, Some(desired_vcpus), None, None, None);

            guest
                .ssh_command("echo 1 | sudo tee /sys/bus/cpu/devices/cpu2/online")
                .unwrap();
            guest
                .ssh_command("echo 1 | sudo tee /sys/bus/cpu/devices/cpu3/online")
                .unwrap();
            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_cpu_count().unwrap_or_default() == u32::from(desired_vcpus)
            }));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_snapshot_restore_offload() {
        snapshot_restore_common::_test_snapshot_restore_offload(false, false, None);
    }

    #[test]
    fn test_snapshot_restore_offload_virtio_mem() {
        snapshot_restore_common::_test_snapshot_restore_offload(true, false, None);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_offload_ondemand() {
        snapshot_restore_common::_test_snapshot_restore_offload(false, true, None);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_offload_ondemand_two_connections() {
        snapshot_restore_common::_test_snapshot_restore_offload(
            false,
            true,
            Some(NonZeroU32::new(2).unwrap()),
        );
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_offload_preserve_source() {
        snapshot_restore_common::_test_snapshot_restore_offload_preserve_source();
    }

    #[test]
    #[cfg(not(feature = "mshv"))] // See issue #7435
    #[cfg(target_arch = "x86_64")]
    fn test_snapshot_restore_cpu_pause_resume() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4,max=4"])
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket_source])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert_eq!(guest.get_cpu_count().unwrap(), 4);

            // Pause before requesting removal so the guest cannot acknowledge
            // it until after restore. All four vCPU threads must be restored
            // even though the configured CPU count is now two.
            assert!(remote_command(&api_socket_source, "pause", None));
            assert!(resize_command(
                &api_socket_source,
                Some(2),
                None,
                None,
                None,
            ));
            assert!(remote_command(
                &api_socket_source,
                "snapshot",
                Some(&format!("file://{snapshot_dir}")),
            ));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = temp_event_monitor_path(&guest.tmp_dir);
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args(["--event-monitor", &format!("path={event_path_restored}")])
            .args(["--restore", &format!("source_url=file://{snapshot_dir}")])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["restored"],
                &event_path_restored,
            ));
            assert_eq!(
                fs::read_dir(format!("/proc/{}/task", child.id()))
                    .unwrap()
                    .filter_map(|task| fs::read_to_string(task.unwrap().path().join("comm")).ok())
                    .filter(|name| name.starts_with("vcpu"))
                    .count(),
                4,
                "Restore must start CPUs still awaiting guest ejection",
            );
            assert!(remote_command(&api_socket_restored, "resume", None));

            // Checking present CPUs also requires Linux to finish ejection,
            // rather than merely taking the CPUs offline.
            assert!(
                wait_until(Duration::from_secs(20), || {
                    guest
                        .ssh_command("cat /sys/devices/system/cpu/present")
                        .is_ok_and(|present| present.trim() == "0-1")
                }),
                "Pending CPU removal did not complete after restore: {:?}",
                guest.ssh_command("cat /sys/devices/system/cpu/present"),
            );
            assert_eq!(guest.get_cpu_count().unwrap(), 2);

            let mut vcpu_threads = fs::read_dir(format!("/proc/{}/task", child.id()))
                .unwrap()
                .filter_map(|task| fs::read_to_string(task.unwrap().path().join("comm")).ok())
                .filter(|name| name.starts_with("vcpu"))
                .map(|name| name.trim().to_string())
                .collect::<Vec<_>>();
            vcpu_threads.sort();
            assert_eq!(vcpu_threads, ["vcpu0", "vcpu1"]);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_snapshot_restore_pending_disk_hotplug() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);
        let disk_path = dirs::home_dir().unwrap().join("workloads/blk.img");

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket_source])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            guest.ssh_command("test ! -b /dev/vdc").unwrap();

            // Pause before adding the disk so the guest cannot consume the
            // PCI insertion flag until after restore.
            assert!(remote_command(&api_socket_source, "pause", None));
            assert!(remote_command(
                &api_socket_source,
                "add-disk",
                Some(&format!(
                    "path={},id=hotplug-disk,readonly=true,image_type=raw",
                    disk_path.display(),
                )),
            ));
            assert!(remote_command(
                &api_socket_source,
                "snapshot",
                Some(&format!("file://{snapshot_dir}")),
            ));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = temp_event_monitor_path(&guest.tmp_dir);
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args(["--event-monitor", &format!("path={event_path_restored}")])
            .args(["--restore", &format!("source_url=file://{snapshot_dir}")])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["restored"],
                &event_path_restored,
            ));
            assert!(remote_command(&api_socket_restored, "resume", None));
            assert!(
                wait_until(Duration::from_secs(20), || {
                    guest
                        .ssh_command("cat /sys/class/block/vdc/size 2>/dev/null || true")
                        .is_ok_and(|size| size.trim() == "32768")
                }),
                "Pending disk insertion did not complete after restore",
            );
            guest
                .ssh_command("sudo dd if=/dev/vdc of=/dev/null bs=1M iflag=direct count=16")
                .unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    fn test_memory_hotplug() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        #[cfg_attr(not(target_arch = "aarch64"), expect(unused_mut))]
        let mut guest = Guest::new(Box::new(disk_config));
        #[cfg(target_arch = "aarch64")]
        {
            guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=on"));
        }
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut cmd = GuestCommand::new(&guest);
        cmd.args(["--cpus", "boot=2,max=4"])
            .args([
                "--memory",
                "size=512M,hotplug_method=acpi,hotplug_size=8192M",
            ])
            .default_kernel_cmdline();

        let mut child = cmd
            .default_disks()
            .default_net()
            .args(["--balloon", "size=0"])
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(guest.get_total_memory().unwrap_or_default() > 480_000);

            guest.enable_memory_hotplug();

            // Add RAM to the VM
            let desired_ram = 1024 << 20;
            resize_command(&api_socket, None, Some(desired_ram), None, None);

            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_total_memory().unwrap_or_default() > 960_000
            }));

            // Use balloon to remove RAM from the VM
            let desired_balloon = 512 << 20;
            resize_command(&api_socket, None, None, Some(desired_balloon), None);

            assert!(wait_until(Duration::from_secs(10), || {
                let total_memory = guest.get_total_memory().unwrap_or_default();
                total_memory > 480_000 && total_memory < 960_000
            }));

            guest.reboot_linux(0);

            assert!(guest.get_total_memory().unwrap_or_default() < 960_000);

            // Use balloon add RAM to the VM
            let desired_balloon = 0;
            resize_command(&api_socket, None, None, Some(desired_balloon), None);

            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_total_memory().unwrap_or_default() > 960_000
            }));

            guest.enable_memory_hotplug();

            // Add RAM to the VM
            let desired_ram = 2048 << 20;
            resize_command(&api_socket, None, Some(desired_ram), None, None);

            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_total_memory().unwrap_or_default() > 1_920_000
            }));

            // Remove RAM to the VM (only applies after reboot)
            let desired_ram = 1024 << 20;
            resize_command(&api_socket, None, Some(desired_ram), None, None);

            guest.reboot_linux(1);

            assert!(guest.get_total_memory().unwrap_or_default() > 960_000);
            assert!(guest.get_total_memory().unwrap_or_default() < 1_920_000);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_mem() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2,max=4"])
            .args(["--memory", "size=512M,hotplug_size=8192M"])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(guest.get_total_memory().unwrap_or_default() > 480_000);

            guest.enable_memory_hotplug();

            // Add RAM to the VM
            let desired_ram = 1024 << 20;
            resize_command(&api_socket, None, Some(desired_ram), None, None);

            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_total_memory().unwrap_or_default() > 960_000
            }));

            // Add RAM to the VM
            let desired_ram = 2048 << 20;
            resize_command(&api_socket, None, Some(desired_ram), None, None);

            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_total_memory().unwrap_or_default() > 1_920_000
            }));

            // Remove RAM from the VM
            let desired_ram = 1024 << 20;
            resize_command(&api_socket, None, Some(desired_ram), None, None);

            assert!(wait_until(Duration::from_secs(10), || {
                let total_memory = guest.get_total_memory().unwrap_or_default();
                total_memory > 960_000 && total_memory < 1_920_000
            }));

            guest.reboot_linux(0);

            // Check the amount of memory after reboot is 1GiB
            assert!(guest.get_total_memory().unwrap_or_default() > 960_000);
            assert!(guest.get_total_memory().unwrap_or_default() < 1_920_000);

            // Check we can still resize to 512MiB
            let desired_ram = 512 << 20;
            resize_command(&api_socket, None, Some(desired_ram), None, None);
            assert!(wait_until(Duration::from_secs(10), || {
                let total_memory = guest.get_total_memory().unwrap_or_default();
                total_memory > 480_000 && total_memory < 960_000
            }));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", not(feature = "mshv")))]
    fn test_virtio_mem_large_guest() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let api_socket = temp_api_path(&guest.tmp_dir);

        // The PCI hole puts the end of 65 GiB of RAM at 66 GiB, so Linux
        // chooses 2 GiB memory blocks.
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .args([
                "--memory",
                "size=65G,hotplug_method=virtio-mem,hotplug_size=2G",
            ])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            guest.enable_memory_hotplug();

            let boot_memory = guest.get_total_memory().unwrap();
            assert!(resize_command(
                &api_socket,
                None,
                Some(67 << 30),
                None,
                None
            ));
            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_total_memory().unwrap_or_default() > boot_memory + (1536 << 10)
            }));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    // Test both vCPU and memory resizing together
    fn test_resize() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2,max=4"])
            .args(["--memory", "size=512M,hotplug_size=8192M"])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);
            assert!(guest.get_total_memory().unwrap_or_default() > 480_000);

            guest.enable_memory_hotplug();

            // Resize the VM
            let desired_vcpus = 4;
            let desired_ram = 1024 << 20;
            resize_command(
                &api_socket,
                Some(desired_vcpus),
                Some(desired_ram),
                None,
                None,
            );

            guest
                .ssh_command("echo 1 | sudo tee /sys/bus/cpu/devices/cpu2/online")
                .unwrap();
            guest
                .ssh_command("echo 1 | sudo tee /sys/bus/cpu/devices/cpu3/online")
                .unwrap();
            assert!(wait_until(Duration::from_secs(10), || {
                guest.get_cpu_count().unwrap_or_default() == u32::from(desired_vcpus)
            }));

            assert!(guest.get_total_memory().unwrap_or_default() > 960_000);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_memory_overhead() {
        let guest_memory_size_kb: u32 = 512 * 1024;
        let guest =
            basic_regular_guest!(JAMMY_IMAGE_NAME).with_memory(&format!("{guest_memory_size_kb}K"));
        _test_memory_overhead(&guest, guest_memory_size_kb);
    }

    #[test]
    fn test_memory_prefault() {
        let guest_memory_region_size_kb = 256 * 1024;
        let guest_memory_size_kb = 2 * guest_memory_region_size_kb;
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .args(["--memory", "size=0"])
            .args([
                "--memory-zone",
                "id=mem0,size=256M,prefault=on,host_numa_node=0",
                "id=mem1,size=256M,prefault=on",
            ])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let smaps = File::open(format!("/proc/{}/smaps", child.id())).unwrap();
            let reader = BufReader::new(smaps);
            let mut remaining_guest_memory_size_kb = guest_memory_size_kb;
            let mut guest_memory_mapping = None;
            let mut rss = 0;

            for line in reader.lines() {
                let line = line.unwrap();
                if line.starts_with("Size:") {
                    let size: u32 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
                    // MADV_HUGEPAGE can merge the two adjacent memory zones
                    // into a single VMA before they are prefaulted.
                    guest_memory_mapping = (size == guest_memory_region_size_kb
                        || size == guest_memory_size_kb)
                        .then_some(size);
                } else if let Some(size) = guest_memory_mapping
                    && line.starts_with("Rss:")
                    && size <= remaining_guest_memory_size_kb
                {
                    rss += line
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .parse::<u32>()
                        .unwrap();
                    remaining_guest_memory_size_kb -= size;
                    guest_memory_mapping = None;
                }
            }

            assert!(
                remaining_guest_memory_size_kb == 0,
                "Could not find guest memory mappings totaling {guest_memory_size_kb} KiB"
            );
            assert_eq!(
                rss, guest_memory_size_kb,
                "Guest memory was not fully populated"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    // This test runs a guest with Landlock enabled and hotplugs a new disk. As
    // the path for the hotplug disk is not pre-added to Landlock rules, this
    // the test will result in a failure.
    fn test_landlock() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_landlock(&guest);
    }

    #[test]
    fn test_disk_hotplug() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_disk_hotplug(&guest, false, cfg!(target_arch = "aarch64"));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_disk_hotplug_with_landlock() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_disk_hotplug(&guest, true, false);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    // Landlock must grant a readonly=on disk read access only. Re-adding the
    // image with readonly=off must fail with EACCES, and re-adding it
    // read-only must work. The read-only disk is unplugged first, so its
    // shared lock cannot refuse the write lock instead of Landlock.
    fn test_landlock_readonly_disk() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let api_socket = temp_api_path(&guest.tmp_dir);
        let ro_disk = guest.tmp_dir.as_path().join("ro.img");
        let ro_disk = ro_disk.to_str().unwrap();
        assert!(exec_host_command_status(&format!("truncate -s 16M {ro_disk}")).success());

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .args(["--landlock"])
            .default_disks()
            .args([
                "--disk",
                format!("path={ro_disk},id=ro_disk,readonly=on,image_type=raw").as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // The read-only disk is vdc, and the VMM can read it.
            guest
                .ssh_command("sudo dd if=/dev/vdc of=/dev/null bs=1M iflag=direct count=16")
                .unwrap();

            assert!(remote_command(
                &api_socket,
                "remove-device",
                Some("ro_disk")
            ));
            assert!(wait_until(Duration::from_secs(10), || guest
                .ssh_command("lsblk | grep -c vdc || true")
                .is_ok_and(|s| s.trim().parse::<u32>().unwrap_or(1) == 0)));
            // The guest drops vdc before the VMM closes the image on eject.
            thread::sleep(Duration::new(5, 0));

            let (cmd_success, _, cmd_stderr) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some(format!("path={ro_disk},id=rw_disk,image_type=raw").as_str()),
            );
            let cmd_stderr = String::from_utf8_lossy(&cmd_stderr);
            assert!(!cmd_success, "readonly=off re-add succeeded");
            assert!(cmd_stderr.contains("Permission denied"), "{cmd_stderr}");

            let (cmd_success, _, cmd_stderr) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some(format!("path={ro_disk},id=ro_disk2,readonly=on,image_type=raw").as_str()),
            );
            assert!(cmd_success, "{}", String::from_utf8_lossy(&cmd_stderr));
            assert!(wait_until(Duration::from_secs(10), || {
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 16M")
                    .is_ok_and(|s| s.trim().parse::<u32>().unwrap_or_default() == 1)
            }));
            guest
                .ssh_command("sudo dd if=/dev/vdc of=/dev/null bs=1M iflag=direct count=16")
                .unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    // Linux MSHV requires writable host VMAs even for read only regions.
    #[cfg(not(feature = "mshv"))]
    // Landlock must grant a readonly=on pmem device read access only. Re-adding
    // the file without readonly=on must fail with EACCES, and re-adding it with
    // readonly=on must succeed.
    fn test_landlock_readonly_pmem() {
        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        // Device hotplug needs ACPI on aarch64.
        if cfg!(target_arch = "aarch64") {
            guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=on"));
        }
        let api_socket = temp_api_path(&guest.tmp_dir);
        let ro_pmem = pmem_backing_file(128 << 20);
        let ro_pmem_path = ro_pmem.as_path().to_str().unwrap();

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .args(["--landlock"])
            .default_disks()
            .args([
                "--pmem",
                format!("file={ro_pmem_path},id=ro_pmem,readonly=on").as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            guest
                .ssh_command("sudo dd if=/dev/pmem0 of=/dev/null bs=1M iflag=direct count=1")
                .unwrap();

            assert!(remote_command(
                &api_socket,
                "remove-device",
                Some("ro_pmem")
            ));
            assert!(wait_until(Duration::from_secs(10), || {
                guest
                    .ssh_command("lsblk | grep -c pmem0 || true")
                    .is_ok_and(|s| s.trim().parse::<u32>().unwrap_or(1) == 0)
            }));

            let (cmd_success, _, cmd_stderr) = remote_command_w_output(
                &api_socket,
                "add-pmem",
                Some(format!("file={ro_pmem_path},id=rw_pmem").as_str()),
            );
            let cmd_stderr = String::from_utf8_lossy(&cmd_stderr);
            assert!(!cmd_success, "readonly=off re-add succeeded");
            assert!(cmd_stderr.contains("Permission denied"), "{cmd_stderr}");

            let (cmd_success, _, cmd_stderr) = remote_command_w_output(
                &api_socket,
                "add-pmem",
                Some(format!("file={ro_pmem_path},id=ro_pmem2,readonly=on").as_str()),
            );
            assert!(cmd_success, "{}", String::from_utf8_lossy(&cmd_stderr));
            assert!(wait_until(Duration::from_secs(10), || {
                guest
                    .ssh_command("lsblk | grep pmem0 | grep -c 128M")
                    .is_ok_and(|s| s.trim().parse::<u32>().unwrap_or_default() == 1)
            }));
            guest
                .ssh_command("sudo dd if=/dev/pmem0 of=/dev/null bs=1M iflag=direct count=1")
                .unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_disk_resize() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let api_socket = temp_api_path(&guest.tmp_dir);

        // Create a disk image that we can write to
        assert!(
            exec_host_command_output("sudo dd if=/dev/zero of=/tmp/resize.img bs=1M count=16")
                .status
                .success()
        );

        let mut cmd = GuestCommand::new(&guest);

        cmd.args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory();
        #[cfg(target_arch = "x86_64")]
        cmd.default_kernel_cmdline();
        #[cfg(target_arch = "aarch64")]
        cmd.args(["--firmware", edk2_path().to_str().unwrap()]);
        cmd.default_disks().default_net().capture_output();

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Add the disk to the VM
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some("path=/tmp/resize.img,id=test0,image_type=raw"),
            );

            assert!(cmd_success);
            assert!(
                String::from_utf8_lossy(&cmd_output)
                    .contains("{\"id\":\"test0\",\"bdf\":\"0000:00:06.0\"}")
            );

            // Check that /dev/vdc exists and the block size is 16M.
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 16M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );
            // And check the block device can be written to.
            guest
                .ssh_command("sudo dd if=/dev/zero of=/dev/vdc bs=1M count=16")
                .unwrap();

            // Resize disk to 32M
            let resize_up_success =
                resize_disk_command(&api_socket, "test0", "33554432" /* 32M */);
            assert!(resize_up_success);

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 32M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // And check all blocks can be written to
            guest
                .ssh_command("sudo dd if=/dev/zero of=/dev/vdc bs=1M count=32")
                .unwrap();

            // Resize down to original size
            let resize_down_success =
                resize_disk_command(&api_socket, "test0", "16777216" /* 16M */);
            assert!(resize_down_success);

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 16M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // And check all blocks can be written to, again
            guest
                .ssh_command("sudo dd if=/dev/zero of=/dev/vdc bs=1M count=16")
                .unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_disk_resize_qcow2() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let api_socket = temp_api_path(&guest.tmp_dir);

        let test_disk_path = guest.tmp_dir.as_path().join("resize-test.qcow2");

        // Create a 16MB QCOW2 disk image
        QemuImgCommand::new()
            .create("qcow2", "")
            .args(&[test_disk_path.to_str().unwrap(), "16M"])
            .run("Failed to create QCOW2 resize test image");

        let mut cmd = GuestCommand::new(&guest);

        cmd.args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory();
        #[cfg(target_arch = "x86_64")]
        cmd.default_kernel_cmdline();
        #[cfg(target_arch = "aarch64")]
        cmd.args(["--firmware", edk2_path().to_str().unwrap()]);
        cmd.default_disks().default_net().capture_output();

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Add the QCOW2 disk to the VM
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some(&format!(
                    "path={},id=test0,image_type=qcow2",
                    test_disk_path.to_str().unwrap()
                )),
            );

            assert!(cmd_success);
            assert!(String::from_utf8_lossy(&cmd_output).contains("\"id\":\"test0\""));

            // Check that /dev/vdc exists and the block size is 16M
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 16M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // Write some data to verify it persists after resize
            guest
                .ssh_command("sudo dd if=/dev/urandom of=/dev/vdc bs=1M count=8")
                .unwrap();

            // Resize disk up to 32M
            let resize_up_success =
                resize_disk_command(&api_socket, "test0", "33554432" /* 32M */);
            assert!(resize_up_success);

            // Check new size is visible
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 32M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // Write to the expanded area to verify it works
            guest
                .ssh_command("sudo dd if=/dev/zero of=/dev/vdc bs=1M count=32")
                .unwrap();

            // Resize to 64M to exercise L1 table growth
            let resize_up_again_success =
                resize_disk_command(&api_socket, "test0", "67108864" /* 64M */);
            assert!(resize_up_again_success);

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 64M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // Write to the full disk
            guest
                .ssh_command("sudo dd if=/dev/zero of=/dev/vdc bs=1M count=64")
                .unwrap();

            // QCOW2 does not support shrinking, no resize down test here.
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        disk_check_consistency(&test_disk_path, None);

        handle_child_output(r, &output);
    }

    fn create_loop_device(backing_file_path: &str, block_size: u32, num_retries: usize) -> String {
        const LOOP_CONFIGURE: u64 = 0x4c0a;
        const LOOP_CTL_GET_FREE: u64 = 0x4c82;
        const LOOP_CTL_PATH: &str = "/dev/loop-control";
        const LOOP_DEVICE_PREFIX: &str = "/dev/loop";

        #[repr(C)]
        struct LoopInfo64 {
            lo_device: u64,
            lo_inode: u64,
            lo_rdevice: u64,
            lo_offset: u64,
            lo_sizelimit: u64,
            lo_number: u32,
            lo_encrypt_type: u32,
            lo_encrypt_key_size: u32,
            lo_flags: u32,
            lo_file_name: [u8; 64],
            lo_crypt_name: [u8; 64],
            lo_encrypt_key: [u8; 32],
            lo_init: [u64; 2],
        }

        impl Default for LoopInfo64 {
            fn default() -> Self {
                LoopInfo64 {
                    lo_device: 0,
                    lo_inode: 0,
                    lo_rdevice: 0,
                    lo_offset: 0,
                    lo_sizelimit: 0,
                    lo_number: 0,
                    lo_encrypt_type: 0,
                    lo_encrypt_key_size: 0,
                    lo_flags: 0,
                    lo_file_name: [0; 64],
                    lo_crypt_name: [0; 64],
                    lo_encrypt_key: [0; 32],
                    lo_init: [0; 2],
                }
            }
        }

        #[derive(Default)]
        #[repr(C)]
        struct LoopConfig {
            fd: u32,
            block_size: u32,
            info: LoopInfo64,
            _reserved: [u64; 8],
        }

        // Open loop-control device
        let loop_ctl_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(LOOP_CTL_PATH)
            .unwrap();

        // Open backing file
        let backing_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(backing_file_path)
            .unwrap();

        // Retry the whole get free -> open -> configure sequence so that a
        // race with another parallel test claiming the same loop device
        // is resolved by requesting a new free device on each attempt.
        let mut loop_device_path = String::new();
        for i in 0..num_retries {
            // Request a free loop device
            let loop_device_number =
                unsafe { libc::ioctl(loop_ctl_file.as_raw_fd(), LOOP_CTL_GET_FREE as _) };

            if loop_device_number < 0 {
                panic!("Couldn't find a free loop device");
            }

            loop_device_path = format!("{LOOP_DEVICE_PREFIX}{loop_device_number}");

            // Open loop device
            let loop_device_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&loop_device_path)
                .unwrap();

            let loop_config = LoopConfig {
                fd: backing_file.as_raw_fd() as u32,
                block_size,
                ..Default::default()
            };

            let ret = unsafe {
                libc::ioctl(
                    loop_device_file.as_raw_fd(),
                    LOOP_CONFIGURE as _,
                    &loop_config,
                )
            };
            if ret == 0 {
                break;
            }

            if i < num_retries - 1 {
                println!(
                    "Iteration {}: Failed to configure loop device {}: {}",
                    i,
                    loop_device_path,
                    io::Error::last_os_error()
                );
                let jitter_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .subsec_nanos()
                    % 500
                    + 100;
                thread::sleep(Duration::from_millis(jitter_ms as u64));
            } else {
                panic!(
                    "Failed {} times trying to configure the loop device {}: {}",
                    num_retries,
                    loop_device_path,
                    io::Error::last_os_error()
                );
            }
        }

        loop_device_path
    }

    #[test]
    fn test_virtio_block_topology() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let test_disk_path = guest.tmp_dir.as_path().join("test.img");

        QemuImgCommand::new()
            .create("raw", "")
            .args(&[test_disk_path.to_str().unwrap(), "16M"])
            .run("qemu-img command failed");

        let loop_dev = create_loop_device(test_disk_path.to_str().unwrap(), 4096, 20);
        _test_virtio_block_topology(&guest, &loop_dev);
        Command::new("losetup")
            .args(["-d", &loop_dev])
            .output()
            .expect("loop device not found");
    }

    #[test]
    fn test_virtio_block_direct_io_block_device_alignment_4k() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        // The backing file for the loop device must live on a filesystem that
        // supports O_DIRECT (e.g. ext4).  guest.tmp_dir is on tmpfs inside
        // Docker, and the loop driver forwards I/O to the backing file.
        let mut workloads_path = dirs::home_dir().unwrap();
        workloads_path.push("workloads");
        let img_dir = TempDir::new_in(workloads_path.as_path()).unwrap();
        let test_disk_path = img_dir.as_path().join("directio_test.img");
        // Preallocate the backing file -- a sparse file can deadlock when
        // O_DIRECT writes through a loop device trigger block allocation
        // in the backing filesystem.
        assert!(
            exec_host_command_output(&format!(
                "fallocate -l 64M {}",
                test_disk_path.to_str().unwrap()
            ))
            .status
            .success(),
            "fallocate failed"
        );

        let loop_dev = create_loop_device(test_disk_path.to_str().unwrap(), 4096, 20);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=1"])
            .args(["--memory", "size=512M"])
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!("path={loop_dev},direct=on,image_type=raw").as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk -t | grep vdc | awk '{print $6}'")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4096
            );

            guest
                .ssh_command(
                    "sudo dd if=/dev/urandom of=/tmp/pattern bs=4096 count=1 && \
                     sudo dd if=/tmp/pattern of=/dev/vdc bs=4096 count=1 seek=1 oflag=direct && \
                     sudo dd if=/dev/vdc of=/tmp/readback bs=4096 count=1 skip=1 iflag=direct && \
                     cmp /tmp/pattern /tmp/readback",
                )
                .unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);

        Command::new("losetup")
            .args(["-d", &loop_dev])
            .output()
            .expect("loop device cleanup failed");
    }

    #[test]
    fn test_virtio_block_direct_io_file_backed_alignment_4k() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut workloads_path = dirs::home_dir().unwrap();
        workloads_path.push("workloads");
        let img_dir = TempDir::new_in(workloads_path.as_path()).unwrap();
        let fs_img_path = img_dir.as_path().join("fs_4ksec.img");

        assert!(
            exec_host_command_output(&format!(
                "truncate -s 512M {}",
                fs_img_path.to_str().unwrap()
            ))
            .status
            .success(),
            "truncate failed"
        );

        let loop_dev_path = create_loop_device(fs_img_path.to_str().unwrap(), 4096, 20);

        assert!(
            exec_host_command_output(&format!("mkfs.ext4 -q {loop_dev_path}"))
                .status
                .success(),
            "mkfs.ext4 failed"
        );

        let mnt_dir = img_dir.as_path().join("mnt");
        fs::create_dir_all(&mnt_dir).unwrap();
        assert!(
            exec_host_command_output(&format!(
                "mount {} {}",
                loop_dev_path,
                mnt_dir.to_str().unwrap()
            ))
            .status
            .success(),
            "mount failed"
        );

        let test_disk_path = mnt_dir.join("dio_file_test.raw");
        assert!(
            exec_host_command_output(&format!(
                "truncate -s 64M {}",
                test_disk_path.to_str().unwrap()
            ))
            .status
            .success(),
            "truncate test disk failed"
        );

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=1"])
            .args(["--memory", "size=512M"])
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!(
                    "path={},direct=on,image_type=raw",
                    test_disk_path.to_str().unwrap()
                )
                .as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let log_sec: u32 = guest
                .ssh_command("lsblk -t | grep vdc | awk '{print $6}'")
                .unwrap()
                .trim()
                .parse()
                .unwrap_or_default();
            assert_eq!(
                log_sec, 4096,
                "expected 4096-byte logical sector for file on 4k-sector fs, got {log_sec}"
            );

            guest
                .ssh_command(
                    "sudo dd if=/dev/urandom of=/tmp/pattern bs=4096 count=8 && \
                     sudo dd if=/tmp/pattern of=/dev/vdc bs=4096 count=8 seek=1 oflag=direct && \
                     sudo dd if=/dev/vdc of=/tmp/readback bs=4096 count=8 skip=1 iflag=direct && \
                     cmp /tmp/pattern /tmp/readback",
                )
                .unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);

        let _ = exec_host_command_output(&format!("umount {}", mnt_dir.to_str().unwrap()));
        let _ = exec_host_command_output(&format!("losetup -d {loop_dev_path}"));
    }

    // Helper function to verify sparse file
    fn verify_sparse_file(test_disk_path: &str, expected_ratio: f64) {
        let res = exec_host_command_output(&format!("ls -s --block-size=1 {test_disk_path}"));
        assert!(res.status.success(), "ls -s command failed");
        let out = String::from_utf8_lossy(&res.stdout);
        let actual_bytes: u64 = out
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .expect("Failed to parse ls -s output");

        let res = exec_host_command_output(&format!("ls -l {test_disk_path}"));
        assert!(res.status.success(), "ls -l command failed");
        let out = String::from_utf8_lossy(&res.stdout);
        let apparent_size: u64 = out
            .split_whitespace()
            .nth(4)
            .and_then(|s| s.parse().ok())
            .expect("Failed to parse ls -l output");

        let threshold = (apparent_size as f64 * expected_ratio) as u64;
        assert!(
            actual_bytes < threshold,
            "Expected file to be sparse: apparent_size={apparent_size} bytes, actual_disk_usage={actual_bytes} bytes (threshold={threshold})"
        );
    }

    // Helper function to count zero flagged regions in QCOW2 image
    fn count_qcow2_zero_regions(test_disk_path: &str) -> Option<usize> {
        let res = QemuImgCommand::new()
            .map(test_disk_path)
            .run("Failed to get QCOW2 zero regions");

        let out = String::from_utf8_lossy(&res.stdout);
        let map_json = serde_json::from_str::<serde_json::Value>(&out).ok()?;
        let regions = map_json.as_array()?;

        Some(
            regions
                .iter()
                .filter(|r| {
                    let data = r["data"].as_bool().unwrap_or(true);
                    let zero = r["zero"].as_bool().unwrap_or(false);
                    // holes - data: false
                    // zero flagged regions - data: true, zero: true
                    !data || zero
                })
                .count(),
        )
    }

    // Helper function to verify file extents using FIEMAP after DISCARD
    // TODO: Make verification more format-specific:
    //   - QCOW2: Check for fragmentation patterns showing deallocated clusters
    //   - RAW: Verify actual holes (unallocated extents) exist in sparse regions
    //   - Could parse extent output to count holes vs allocated regions
    fn verify_fiemap_extents(test_disk_path: &str, format_type: &str) {
        let blocksize_output = exec_host_command_output(&format!("stat -f -c %S {test_disk_path}"));
        let blocksize = if blocksize_output.status.success() {
            String::from_utf8_lossy(&blocksize_output.stdout)
                .trim()
                .parse::<u64>()
                .unwrap_or(4096)
        } else {
            4096
        };

        let fiemap_output =
            exec_host_command_output(&format!("filefrag -b {blocksize} -v {test_disk_path}"));
        if fiemap_output.status.success() {
            let fiemap_str = String::from_utf8_lossy(&fiemap_output.stdout);

            // Verify we have extent information indicating sparse regions
            let has_extents = fiemap_str.contains("extent") || fiemap_str.contains("extents");
            let has_holes = fiemap_str.contains("hole");

            assert!(
                has_extents || has_holes,
                "FIEMAP should show extent information or holes for {format_type} file"
            );
        }
    }

    /// Helper function to verify a disk region reads as all zeros from within the guest
    fn assert_guest_disk_region_is_zero(guest: &Guest, device: &str, offset: u64, length: u64) {
        let result = guest
            .ssh_command(&format!(
                "sudo hexdump -v -s {offset} -n {length} -e '1/1 \"%02x\"' {device} | grep -qv '^00*$' && echo 'NONZERO' || echo 'ZEROS'"
            ))
            .unwrap();

        assert!(
            result.trim() == "ZEROS",
            "Expected {} region at offset {} length {} to read as zeros, but got: {}",
            device,
            offset,
            length,
            result.trim()
        );
    }

    // Common test sizes for discard/fstrim tests (all formats): 9 small (≤256KB), then one 4MB
    const BLOCK_DISCARD_TEST_SIZES_KB: &[u64] = &[64, 128, 256, 64, 128, 256, 64, 128, 256, 4096];

    fn _test_virtio_block_discard(
        format_name: &str,
        qemu_img_format: &str,
        extra_create_args: &[&str],
        expect_discard_success: bool,
        verify_disk: bool,
    ) {
        _test_virtio_block_discard_with_backend(
            format_name,
            qemu_img_format,
            extra_create_args,
            expect_discard_success,
            verify_disk,
            false,
        );
    }

    fn _test_virtio_block_discard_with_backend(
        format_name: &str,
        qemu_img_format: &str,
        extra_create_args: &[&str],
        expect_discard_success: bool,
        verify_disk: bool,
        disable_io_uring: bool,
    ) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_disk_path = guest
            .tmp_dir
            .as_path()
            .join(format!("discard_test.{}", format_name.to_lowercase()));

        QemuImgCommand::new()
            .create(qemu_img_format, "")
            .args(extra_create_args)
            .args(&[test_disk_path.to_str().unwrap(), "2G"])
            .run(&format!("Failed to create {format_name} test image"));

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!(
                    "path={},num_queues=4,image_type={}{}",
                    test_disk_path.to_str().unwrap(),
                    format_name.to_lowercase(),
                    if disable_io_uring {
                        ",_disable_io_uring=on"
                    } else {
                        ""
                    }
                )
                .as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        const CLUSTER_SIZE_BYTES: u64 = 64 * 1024; // One QCOW2 cluster
        const WRITE_SIZE_MB: u64 = 4;
        const WRITE_OFFSET_MB: u64 = 1;

        // Build discard operations within the written region
        let write_start = WRITE_OFFSET_MB * 1024 * 1024;
        let mut discard_operations: Vec<(u64, u64)> = Vec::new();
        let mut current_offset = write_start;

        for &size_kb in BLOCK_DISCARD_TEST_SIZES_KB {
            let size = size_kb * 1024;
            discard_operations.push((current_offset, size));
            current_offset += size + CLUSTER_SIZE_BYTES; // Add gap between operations
        }

        let size_after_write = Cell::new(0u64);

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // Write one 4MB block at offset 1MB
            guest
                .ssh_command(&format!(
                    "sudo dd if=/dev/zero of=/dev/vdc bs=1M count={WRITE_SIZE_MB} seek={WRITE_OFFSET_MB} oflag=direct"
                ))
                .unwrap();
            guest.ssh_command("sync").unwrap();

            // For QCOW2, measure file size after write to verify deallocation later
            let write_size = if qemu_img_format == "qcow2" {
                let res = exec_host_command_output(&format!(
                    "ls -s --block-size=1 {}",
                    test_disk_path.to_str().unwrap()
                ));
                assert!(res.status.success());
                String::from_utf8_lossy(&res.stdout)
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .expect("Failed to parse file size after write")
            } else {
                0
            };
            size_after_write.set(write_size);

            if expect_discard_success {
                for (i, (offset, length)) in discard_operations.iter().enumerate() {
                    let result = guest
                        .ssh_command(&format!(
                            "sudo blkdiscard -v -o {offset} -l {length} /dev/vdc 2>&1 || true"
                        ))
                        .unwrap();

                    assert!(
                        !result.contains("Operation not supported")
                            && !result.contains("BLKDISCARD"),
                        "blkdiscard #{i} at offset {offset} length {length} failed: {result}"
                    );
                }

                // Force sync to ensure async DISCARD operations complete
                guest.ssh_command("sync").unwrap();

                // Verify VM sees zeros in discarded regions
                for (offset, length) in discard_operations.iter() {
                    assert_guest_disk_region_is_zero(&guest, "/dev/vdc", *offset, *length);
                }

                guest.ssh_command("echo test").unwrap();
            } else {
                // For unsupported formats, blkdiscard should fail with "not supported"
                use test_infra::ssh_command_ip;
                let result = ssh_command_ip(
                    "sudo blkdiscard -o 0 -l 4096 /dev/vdc 2>&1",
                    &guest.network.guest_ip0,
                    0,
                    5,
                );
                assert!(
                    result.is_err(),
                    "blkdiscard should fail on unsupported format"
                );
                guest.ssh_command("echo test").unwrap();
            }

            if expect_discard_success {
                if qemu_img_format == "qcow2" {
                    let res = exec_host_command_output(&format!(
                        "ls -s --block-size=1 {}",
                        test_disk_path.to_str().unwrap()
                    ));
                    assert!(res.status.success());
                    let size_after_discard: u64 = String::from_utf8_lossy(&res.stdout)
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .expect("Failed to parse file size after discard");

                    assert!(
                        size_after_discard < size_after_write.get(),
                        "QCOW2 file should shrink after DISCARD with sparse=true: after_write={} bytes, after_discard={} bytes",
                        size_after_write.get(),
                        size_after_discard
                    );

                    verify_fiemap_extents(test_disk_path.to_str().unwrap(), "QCOW2");
                } else if qemu_img_format == "raw" {
                    let mut file = File::open(&test_disk_path)
                        .expect("Failed to open test disk for verification");

                    // Verify each discarded region contains all zeros
                    for (offset, length) in &discard_operations {
                        file.seek(SeekFrom::Start(*offset))
                            .expect("Failed to seek to discarded region");

                        let mut buffer = vec![0u8; *length as usize];
                        file.read_exact(&mut buffer)
                            .expect("Failed to read discarded region");

                        let all_zeros = buffer.iter().all(|&b| b == 0);
                        assert!(
                            all_zeros,
                            "Expected discarded region at offset {offset} length {length} to contain all zeros"
                        );
                    }

                    verify_sparse_file(test_disk_path.to_str().unwrap(), 1.0);

                    verify_fiemap_extents(test_disk_path.to_str().unwrap(), "RAW");
                }
            }
        }));

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        if verify_disk {
            disk_check_consistency(&test_disk_path, None);
        }
    }

    #[test]
    fn test_virtio_block_discard_qcow2() {
        _test_virtio_block_discard("qcow2", "qcow2", &[], true, true);
    }

    #[test]
    fn test_virtio_block_discard_raw() {
        _test_virtio_block_discard("raw", "raw", &[], true, false);
    }

    #[test]
    fn test_virtio_block_discard_raw_aio() {
        _test_virtio_block_discard_with_backend("raw", "raw", &[], true, false, true);
    }

    #[test]
    fn test_virtio_block_write_zeroes_unmap_raw() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let test_disk_path = guest.tmp_dir.as_path().join("write_zeroes_unmap_test.raw");

        let res = exec_host_command_output(&format!(
            "dd if=/dev/zero of={} bs=1M count=128",
            test_disk_path.to_str().unwrap()
        ));
        assert!(res.status.success(), "Failed to create raw test image");

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!("path={},image_type=raw", test_disk_path.to_str().unwrap()).as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            let wz_max = guest
                .ssh_command("cat /sys/block/vdc/queue/write_zeroes_max_bytes")
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap_or_default();
            assert!(
                wz_max > 0,
                "write_zeroes_max_bytes={wz_max}, VIRTIO_BLK_F_WRITE_ZEROES not negotiated"
            );

            guest
                .ssh_command("sudo dd if=/dev/urandom of=/dev/vdc bs=1M count=64 oflag=direct")
                .unwrap();
            guest.ssh_command("sync").unwrap();

            // fallocate --punch-hole on a block device sends
            // WRITE_ZEROES with VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP set.
            let result = guest
                .ssh_command("sudo fallocate -p -o 0 -l 67108864 /dev/vdc 2>&1 || true")
                .unwrap();
            assert!(
                !result.contains("Operation not supported") && !result.contains("not supported"),
                "fallocate --punch-hole failed: {result}"
            );
            guest.ssh_command("sync").unwrap();

            assert_guest_disk_region_is_zero(&guest, "/dev/vdc", 0, 4096 * 256);

            let test_disk_str = test_disk_path.to_str().unwrap();
            verify_sparse_file(test_disk_str, 1.0);
            verify_fiemap_extents(test_disk_str, "raw");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_block_discard_unsupported_vhd() {
        _test_virtio_block_discard("vhd", "vpc", &["-o", "subformat=fixed"], false, false);
    }

    #[test]
    fn test_virtio_block_discard_unsupported_vhdx() {
        _test_virtio_block_discard("vhdx", "vhdx", &[], false, false);
    }

    #[test]
    fn test_virtio_block_discard_loop_device() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_disk_path = guest.tmp_dir.as_path().join("loop_discard_test.raw");
        let res = QemuImgCommand::new()
            .create("raw", "")
            .args(&[test_disk_path.to_str().unwrap(), "128M"])
            .run("Failed to create raw backing image");
        assert!(
            res.status.success(),
            "Failed to create raw backing image: {}",
            String::from_utf8_lossy(&res.stderr)
        );

        let loop_dev = create_loop_device(test_disk_path.to_str().unwrap(), 4096, 20);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=1"])
            .args(["--memory", "size=512M"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--disk", format!("path={loop_dev},image_type=raw").as_str()])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            assert_eq!(
                guest
                    .ssh_command("lsblk -t | grep vdc | awk '{print $6}'")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                4096
            );

            let discard_max = guest
                .ssh_command("cat /sys/block/vdc/queue/discard_max_bytes")
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap_or_default();
            assert!(
                discard_max > 0,
                "discard_max_bytes={discard_max}, VIRTIO_BLK_F_DISCARD not negotiated"
            );

            guest
                .ssh_command("sudo dd if=/dev/urandom of=/dev/vdc bs=4096 count=1024 oflag=direct")
                .unwrap();
            guest.ssh_command("sync").unwrap();

            let result = guest
                .ssh_command("sudo blkdiscard -v -o 0 -l 4194304 /dev/vdc 2>&1 || true")
                .unwrap();
            assert!(
                !result.contains("Operation not supported")
                    && !result.contains("BLKDISCARD ioctl failed"),
                "blkdiscard failed on loop device: {result}"
            );

            guest.ssh_command("sync").unwrap();

            assert_guest_disk_region_is_zero(&guest, "/dev/vdc", 0, 4194304);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        Command::new("losetup")
            .args(["-d", &loop_dev])
            .output()
            .expect("loop device not found");
    }

    #[test]
    fn test_virtio_block_discard_dm_snapshot() {
        // Verify that the guest remains stable when BLKDISCARD fails on the
        // host backend.  DM snapshot targets do not support discard, so the
        // VMM returns VIRTIO_BLK_S_IOERR.  The guest must handle this
        // gracefully even under repeated attempts.
        //
        // DM topology follows the same pattern used by WindowsDiskConfig.
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let origin_path = guest.tmp_dir.as_path().join("dm_origin.raw");
        let cow_path = guest.tmp_dir.as_path().join("dm_cow.raw");

        let res = QemuImgCommand::new()
            .create("raw", "")
            .args(&[origin_path.to_str().unwrap(), "128M"])
            .run("Failed to create origin image");
        assert!(
            res.status.success(),
            "Failed to create origin image: {}",
            String::from_utf8_lossy(&res.stderr)
        );

        let cow_size: u64 = 128 << 20;
        let cow_sectors = cow_size / 512;
        let cow_file = File::create(&cow_path).expect("Expect creating COW image to succeed");
        cow_file
            .set_len(cow_size)
            .expect("Expect truncating COW image to succeed");

        let origin_sectors: u64 = 128 * 1024 * 1024 / 512;
        let origin_loop = create_loop_device(origin_path.to_str().unwrap(), 4096, 20);
        let cow_loop = create_loop_device(cow_path.to_str().unwrap(), 512, 20);

        let unique = format!(
            "ch-test-{}",
            guest
                .tmp_dir
                .as_path()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
        );
        let cow_dm_name = format!("{unique}-cow");
        let snap_dm_name = format!("{unique}-snap");

        let output = Command::new("dmsetup")
            .args([
                "create",
                &cow_dm_name,
                "--table",
                &format!("0 {cow_sectors} linear {cow_loop} 0"),
            ])
            .output()
            .expect("Failed to run dmsetup");
        assert!(
            output.status.success(),
            "dmsetup create (cow linear) failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        Command::new("dmsetup")
            .arg("mknodes")
            .output()
            .expect("dmsetup mknodes failed");

        // dm-snapshot: origin + COW, non-persistent, chunk size 8 sectors.
        let output = Command::new("dmsetup")
            .args([
                "create",
                &snap_dm_name,
                "--table",
                &format!("0 {origin_sectors} snapshot {origin_loop} /dev/mapper/{cow_dm_name} N 8"),
            ])
            .output()
            .expect("Failed to run dmsetup");
        assert!(
            output.status.success(),
            "dmsetup create (snapshot) failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        Command::new("dmsetup")
            .arg("mknodes")
            .output()
            .expect("dmsetup mknodes failed");

        let dm_dev = format!("/dev/mapper/{snap_dm_name}");

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=1"])
            .args(["--memory", "size=512M"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--disk", format!("path={dm_dev},image_type=raw").as_str()])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            let discard_max = guest
                .ssh_command("cat /sys/block/vdc/queue/discard_max_bytes")
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap_or_default();
            assert!(
                discard_max > 0,
                "discard_max_bytes={discard_max}, VIRTIO_BLK_F_DISCARD not negotiated"
            );

            guest
                .ssh_command("sudo dd if=/dev/urandom of=/dev/vdc bs=4096 count=1024 oflag=direct")
                .unwrap();
            guest.ssh_command("sync").unwrap();

            // Discard is expected to fail on DM snapshot because the
            // snapshot target does not support BLKDISCARD.
            for attempt in 1..=3 {
                let result = guest
                    .ssh_command("sudo blkdiscard -o 0 -l 4194304 /dev/vdc 2>&1; echo rc=$?")
                    .unwrap();
                println!("blkdiscard attempt {attempt}: {result}");

                let uptime = guest.ssh_command("uptime").unwrap();
                assert!(
                    !uptime.is_empty(),
                    "Guest unresponsive after blkdiscard attempt {attempt}"
                );
            }

            guest
                .ssh_command("sudo dd if=/dev/urandom of=/dev/vdc bs=4096 count=256 oflag=direct")
                .unwrap();
            let readback = guest
                .ssh_command("sudo dd if=/dev/vdc bs=4096 count=1 iflag=direct 2>/dev/null | od -A n -t x1 | head -1")
                .unwrap();
            assert!(
                !readback.trim().is_empty(),
                "Failed to read back from device after discard errors"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let _ = Command::new("dmsetup")
            .args(["remove", &snap_dm_name])
            .output();
        let _ = Command::new("dmsetup")
            .args(["remove", &cow_dm_name])
            .output();
        let _ = Command::new("losetup").args(["-d", &origin_loop]).output();
        let _ = Command::new("losetup").args(["-d", &cow_loop]).output();
    }

    fn _test_virtio_block_fstrim(
        format_name: &str,
        qemu_img_format: &str,
        extra_create_args: &[&str],
        expect_fstrim_success: bool,
        verify_disk: bool,
    ) {
        _test_virtio_block_fstrim_with_backend(
            format_name,
            qemu_img_format,
            extra_create_args,
            expect_fstrim_success,
            verify_disk,
            false,
        );
    }

    fn _test_virtio_block_fstrim_with_backend(
        format_name: &str,
        qemu_img_format: &str,
        extra_create_args: &[&str],
        expect_fstrim_success: bool,
        verify_disk: bool,
        disable_io_uring: bool,
    ) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_disk_path = guest
            .tmp_dir
            .as_path()
            .join(format!("fstrim_test.{}", format_name.to_lowercase()));

        QemuImgCommand::new()
            .create(qemu_img_format, "")
            .args(extra_create_args)
            .args(&[test_disk_path.to_str().unwrap(), "2G"])
            .run(&format!("Failed to create {format_name} test image"));

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!(
                    "path={},num_queues=4,image_type={}{}",
                    test_disk_path.to_str().unwrap(),
                    format_name.to_lowercase(),
                    if disable_io_uring {
                        ",_disable_io_uring=on"
                    } else {
                        ""
                    }
                )
                .as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let max_size_during_writes = Cell::new(0u64);

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            guest.ssh_command("sudo mkfs.ext4 -F /dev/vdc").unwrap();

            guest
                .ssh_command("sudo mkdir -p /mnt/test && sudo mount /dev/vdc /mnt/test")
                .unwrap();

            for (iteration, &write_size_kb) in BLOCK_DISCARD_TEST_SIZES_KB.iter().enumerate() {
                guest
                    .ssh_command(&format!(
                        "sudo dd if=/dev/zero of=/mnt/test/testfile{iteration} bs=1K count={write_size_kb}"
                    ))
                    .unwrap();

                guest.ssh_command("sync").unwrap();

                // Measure QCOW2 file size after writing
                if qemu_img_format == "qcow2" {
                    let res = exec_host_command_output(&format!(
                        "ls -s --block-size=1 {}",
                        test_disk_path.to_str().unwrap()
                    ));
                    if res.status.success()
                        && let Some(size) = String::from_utf8_lossy(&res.stdout)
                            .split_whitespace()
                            .next()
                            .and_then(|s| s.parse::<u64>().ok())
                    {
                        max_size_during_writes.set(max_size_during_writes.get().max(size));
                    }
                }

                // Make blocks available for discard
                guest
                    .ssh_command(&format!("sudo rm /mnt/test/testfile{iteration}"))
                    .unwrap();

                guest.ssh_command("sync").unwrap();

                if expect_fstrim_success {
                    let fstrim_result = guest.ssh_command("sudo fstrim -v /mnt/test 2>&1").unwrap();

                    // Would output like "/mnt/test: X bytes (Y MB) trimmed"
                    assert!(
                        fstrim_result.contains("trimmed") || fstrim_result.contains("bytes"),
                        "fstrim iteration {iteration} ({write_size_kb}KB) should report trimmed bytes: {fstrim_result}"
                    );
                } else {
                    // For unsupported formats, expect fstrim to fail
                    use test_infra::ssh_command_ip;
                    let result = ssh_command_ip(
                        "sudo fstrim -v /mnt/test 2>&1",
                        &guest.network.guest_ip0,
                        0,
                        5,
                    );
                    assert!(result.is_err(), "fstrim should fail on unsupported format");
                    guest.ssh_command("echo 'VM responsive'").unwrap();
                }
            }

            guest.ssh_command("sudo umount /mnt/test").unwrap();

            guest.ssh_command("echo test").unwrap();
        }));

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        if expect_fstrim_success {
            if qemu_img_format == "qcow2" {
                // Verify QCOW2 file shrank after fstrim (sparse=true deallocates clusters)
                let res = exec_host_command_output(&format!(
                    "ls -s --block-size=1 {}",
                    test_disk_path.to_str().unwrap()
                ));
                assert!(res.status.success());
                let size_after_fstrim: u64 = String::from_utf8_lossy(&res.stdout)
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .expect("Failed to parse file size after fstrim");

                assert!(
                    size_after_fstrim < max_size_during_writes.get(),
                    "QCOW2 file should shrink after fstrim with sparse=true: max_during_writes={} bytes, after_fstrim={} bytes",
                    max_size_during_writes.get(),
                    size_after_fstrim
                );
            } else if qemu_img_format == "raw" {
                verify_sparse_file(test_disk_path.to_str().unwrap(), 0.5);
            }
        }

        handle_child_output(r, &output);

        if verify_disk {
            disk_check_consistency(&test_disk_path, None);
        }
    }

    #[test]
    fn test_virtio_block_fstrim_qcow2() {
        _test_virtio_block_fstrim("qcow2", "qcow2", &[], true, true);
    }

    #[test]
    fn test_virtio_block_fstrim_raw() {
        _test_virtio_block_fstrim("raw", "raw", &[], true, false);
    }

    #[test]
    fn test_virtio_block_fstrim_raw_aio() {
        _test_virtio_block_fstrim_with_backend("raw", "raw", &[], true, false, true);
    }

    #[test]
    fn test_virtio_block_fstrim_unsupported_vhd() {
        _test_virtio_block_fstrim("vhd", "vpc", &["-o", "subformat=fixed"], false, false);
    }

    #[test]
    fn test_virtio_block_fstrim_unsupported_vhdx() {
        _test_virtio_block_fstrim("vhdx", "vhdx", &[], false, false);
    }

    #[test]
    fn test_virtio_block_sparse_off_raw() {
        const TEST_DISK_SIZE: &str = "2G";
        const TEST_DISK_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
        const INITIAL_ALLOCATION_THRESHOLD: u64 = 1024 * 1024;

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_disk_path = guest.tmp_dir.as_path().join("sparse_off_test.raw");
        let test_disk_path = test_disk_path.to_str().unwrap();

        let res =
            exec_host_command_output(&format!("truncate -s {TEST_DISK_SIZE} {test_disk_path}"));
        assert!(res.status.success(), "Failed to create sparse test file");

        let res = exec_host_command_output(&format!("ls -s --block-size=1 {test_disk_path}"));
        assert!(res.status.success());
        let initial_bytes: u64 = String::from_utf8_lossy(&res.stdout)
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .expect("Failed to parse initial disk usage");
        assert!(
            initial_bytes < INITIAL_ALLOCATION_THRESHOLD,
            "File should be initially sparse: {initial_bytes} bytes allocated"
        );

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!("path={test_disk_path},sparse=off,image_type=raw").as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        // After VM starts with sparse=off, verify file is fully allocated.
        // Strategy is to compare compare physical vs logical bytes
        // - physical >= logical is fully allocated, modulo block alignment
        // - physical < logical is still sparse

        let res = exec_host_command_output(&format!("ls -l {test_disk_path}"));
        assert!(res.status.success());
        let logical_size: u64 = String::from_utf8_lossy(&res.stdout)
            .split_whitespace()
            .nth(4)
            .and_then(|s| s.parse().ok())
            .expect("Failed to parse logical size");

        let res = exec_host_command_output(&format!("ls -s --block-size=1 {test_disk_path}"));
        assert!(res.status.success());
        let physical_size: u64 = String::from_utf8_lossy(&res.stdout)
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .expect("Failed to parse physical size");

        assert_eq!(
            logical_size, TEST_DISK_SIZE_BYTES,
            "Logical size should be exactly {TEST_DISK_SIZE_BYTES} bytes, got {logical_size}"
        );

        let res = exec_host_command_output(&format!("stat -c '%o' {test_disk_path}"));
        assert!(res.status.success());
        let block_size: u64 = String::from_utf8_lossy(&res.stdout)
            .trim()
            .parse()
            .expect("Failed to parse block size from stat");

        // Allow small filesystem metadata overhead (for example XFS extent
        // blocks) beyond the exact logical size.
        let expected_max = logical_size.div_ceil(block_size) * block_size + 16 * block_size;

        assert!(
            physical_size >= logical_size,
            "File should be fully allocated with sparse=off: logical={logical_size} bytes, physical={physical_size} bytes (physical < logical means still sparse)"
        );

        assert!(
            physical_size <= expected_max,
            "Physical size seems too large: logical={logical_size} bytes, physical={physical_size} bytes, expected_max={expected_max} bytes (block_size={block_size})"
        );
    }

    #[test]
    fn test_virtio_block_sparse_off_qcow2() {
        const TEST_DISK_SIZE: &str = "2G";

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let test_disk_path = guest.tmp_dir.as_path().join("sparse_off_test.qcow2");
        let test_disk_path = test_disk_path.to_str().unwrap();

        QemuImgCommand::new()
            .create("qcow2", "")
            .args(&[test_disk_path, TEST_DISK_SIZE])
            .run("Failed to create QCOW2 test image");

        let zero_regions_before = count_qcow2_zero_regions(test_disk_path)
            .expect("Failed to get initial zero regions count");

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .args([
                "--disk",
                format!("path={test_disk_path},sparse=off,num_queues=4,image_type=qcow2").as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // With sparse=off, DISCARD should NOT be advertised.
            // blkdiscard is expected to fail.
            let discard_result =
                guest.ssh_command("sudo blkdiscard -o 1048576 -l 1048576 /dev/vdc 2>&1; echo $?");
            let exit_code = discard_result
                .unwrap()
                .trim()
                .lines()
                .last()
                .unwrap_or("1")
                .parse::<u32>()
                .unwrap_or(1);
            assert_ne!(
                exit_code, 0,
                "blkdiscard should fail with sparse=off (DISCARD not advertised)"
            );

            // WRITE_ZEROES should still work via blkdiscard --zeroout
            guest
                .ssh_command(
                    "sudo dd if=/dev/urandom of=/dev/vdc bs=1K count=64 seek=1024 oflag=direct",
                )
                .unwrap();
            guest.ssh_command("sync").unwrap();
            guest
                .ssh_command("sudo blkdiscard -z -o 1048576 -l 65536 /dev/vdc")
                .unwrap();
            guest.ssh_command("sync").unwrap();

            assert_guest_disk_region_is_zero(&guest, "/dev/vdc", 1048576, 65536);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        let zero_regions_after = count_qcow2_zero_regions(test_disk_path)
            .expect("Failed to get final zero regions count");

        handle_child_output(r, &output);

        // WRITE_ZEROES should still produce zero-flagged regions
        assert!(
            zero_regions_after > zero_regions_before,
            "Expected zero-flagged regions to increase via WRITE_ZEROES: before={zero_regions_before}, after={zero_regions_after}"
        );

        disk_check_consistency(test_disk_path, None);
    }

    #[test]
    fn test_virtio_balloon_deflate_on_oom() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let api_socket = temp_api_path(&guest.tmp_dir);

        //Let's start a 4G guest with balloon occupied 2G memory
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .default_cpus()
            .args(["--memory", "size=4G"])
            .default_kernel_cmdline()
            .args(["--balloon", "size=2G,deflate_on_oom=on"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Wait for balloon memory's initialization and check its size.
            // The virtio-balloon driver might take a few seconds to report the
            // balloon effective size back to the VMM.
            assert!(wait_until(Duration::from_secs(20), || {
                balloon_size(&api_socket) == 2147483648
            }));
            let orig_balloon = balloon_size(&api_socket);
            println!("The original balloon memory size is {orig_balloon} bytes");
            assert!(orig_balloon == 2147483648);

            // Two steps to verify if the 'deflate_on_oom' parameter works.
            // 1st: run a command to trigger an OOM in the guest.
            guest
                .ssh_command("echo f | sudo tee /proc/sysrq-trigger")
                .unwrap();

            // Give some time for the OOM to happen in the guest and be reported
            // back to the host.
            assert!(wait_until(Duration::from_secs(20), || {
                balloon_size(&api_socket) < 2147483648
            }));

            // 2nd: check balloon_mem's value to verify balloon has been automatically deflated
            let deflated_balloon = balloon_size(&api_socket);
            println!("After deflating, balloon memory size is {deflated_balloon} bytes");
            // Verify the balloon size deflated
            assert!(deflated_balloon < 2147483648);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_balloon_stats() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .default_cpus()
            .default_kernel_cmdline()
            .args(["--balloon", "size=0,free_page_reporting=on"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let balloon_stats = || -> Option<BalloonStatsResponse> {
                let (success, output, _) =
                    remote_command_w_output(&api_socket, "balloon-stats", None);
                if !success {
                    return None;
                }

                serde_json::from_slice(&output).ok()
            };

            let initial_last_update = Cell::new(0);
            assert!(wait_until(Duration::from_secs(20), || {
                let Some(response) = balloon_stats() else {
                    return false;
                };
                if response.balloon_actual != 0
                    || response.last_update == 0
                    || response.stats.total_memory.unwrap_or_default() == 0
                {
                    return false;
                }

                initial_last_update.set(response.last_update);
                true
            }));

            // The API returns the cached sample and requests a refresh for the
            // next call.
            assert!(wait_until(Duration::from_secs(20), || {
                balloon_stats()
                    .is_some_and(|response| response.last_update > initial_last_update.get())
            }));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_balloon_free_page_reporting() {
        _test_virtio_balloon_free_page_reporting(&["--memory", "size=4G"]);
    }

    #[test]
    fn test_virtio_balloon_free_page_reporting_read_only_file() {
        let memory_file = TempFile::new().unwrap();
        memory_file.as_file().set_len(4 << 30).unwrap();
        let memory_zone = format!(
            "id=mem0,size=4G,file={},shared=off",
            memory_file.as_path().display()
        );

        _test_virtio_balloon_free_page_reporting(&[
            "--memory",
            "size=0",
            "--memory-zone",
            memory_zone.as_str(),
        ]);
    }

    fn _test_virtio_balloon_free_page_reporting(memory_args: &[&str]) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        // Start a guest with the requested memory configuration and free-page reporting enabled.
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .args(memory_args)
            .default_kernel_cmdline()
            .args(["--balloon", "size=0,free_page_reporting=on"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let pid = child.id();
        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Check the initial RSS is less than 1GiB
            let rss = process_rss_kib(pid);
            println!("RSS {rss} < 1048576");
            assert!(rss < 1048576);

            // Consume 1GiB of RAM inside the guest until stress is stopped
            guest
                .ssh_command("screen -dmS stress stress --vm 1 --vm-bytes 1G --vm-keep")
                .unwrap();

            // Wait for guest memory consumption to reach the expected level.
            assert!(wait_until(Duration::from_secs(60), || process_rss_kib(pid) >= 1310720));
            let rss = process_rss_kib(pid);
            println!("RSS {rss} >= 1310720");
            assert!(rss >= 1310720);

            // Drop caches and compact guest memory so the pages freed by
            // stress form blocks large enough for free page reporting (2 MiB).
            guest
                .ssh_command(
                    "pkill -x stress && while pgrep -x stress > /dev/null; do sleep 0.1; done",
                )
                .unwrap();
            guest
                .ssh_command("sync && echo 3 | sudo tee /proc/sys/vm/drop_caches > /dev/null")
                .unwrap();
            guest
                .ssh_command("echo 1 | sudo tee /proc/sys/vm/compact_memory > /dev/null")
                .unwrap();
            assert!(wait_until(Duration::from_secs(120), || process_rss_kib(
                pid
            ) < 1310720));
            let rss = process_rss_kib(pid);
            println!("RSS {rss} < 1310720");
            assert!(rss < 1310720);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_pmem_hotplug() {
        _test_pmem_hotplug(None);
    }

    #[test]
    fn test_pmem_multi_segment_hotplug() {
        _test_pmem_hotplug(Some(15));
    }

    fn _test_pmem_hotplug(pci_segment: Option<u16>) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        #[cfg_attr(not(target_arch = "aarch64"), expect(unused_mut))]
        let mut guest = Guest::new(Box::new(disk_config));
        #[cfg(target_arch = "aarch64")]
        {
            guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=on"));
        }

        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut cmd = GuestCommand::new(&guest);

        cmd.args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output();

        if pci_segment.is_some() {
            cmd.args([
                "--platform",
                &format!("num_pci_segments={MAX_NUM_PCI_SEGMENTS}"),
            ]);
        }

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Check /dev/pmem0 is not there
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c pmem0 || true")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(1),
                0
            );

            let pmem_temp_file = pmem_backing_file(128 << 20);
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-pmem",
                Some(&format!(
                    "file={},id=test0{}",
                    pmem_temp_file.as_path().to_str().unwrap(),
                    if let Some(pci_segment) = pci_segment {
                        format!(",pci_segment={pci_segment}")
                    } else {
                        String::new()
                    }
                )),
            );
            assert!(cmd_success);
            if let Some(pci_segment) = pci_segment {
                assert!(String::from_utf8_lossy(&cmd_output).contains(&format!(
                    "{{\"id\":\"test0\",\"bdf\":\"{pci_segment:04x}:00:00.0\"}}"
                )));
            } else {
                assert!(
                    String::from_utf8_lossy(&cmd_output)
                        .contains("{\"id\":\"test0\",\"bdf\":\"0000:00:06.0\"}")
                );
            }

            // Check that /dev/pmem0 exists and the block size is 128M
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep pmem0 | grep -c 128M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            guest.reboot_linux(0);

            // Check still there after reboot
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep pmem0 | grep -c 128M")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            assert!(remote_command(&api_socket, "remove-device", Some("test0")));

            // Wait for the pmem device to disappear from lsblk.
            assert!(wait_until(Duration::from_secs(20), || {
                guest
                    .ssh_command("lsblk | grep -c pmem0.*128M || true")
                    .is_ok_and(|output| output.trim().parse::<u32>().unwrap_or(1) == 0)
            }));

            guest.reboot_linux(1);

            // Check still absent after reboot
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c pmem0.*128M || true")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(1),
                0
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_net_hotplug() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);

        _test_net_hotplug(&guest, MAX_NUM_PCI_SEGMENTS, None);
    }

    #[test]
    fn test_net_multi_segment_hotplug() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_net_hotplug(&guest, MAX_NUM_PCI_SEGMENTS, Some(15));
    }

    #[test]
    fn test_initramfs() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut workload_path = dirs::home_dir().unwrap();
        workload_path.push("workloads");

        #[cfg(target_arch = "x86_64")]
        let mut kernels = vec![direct_kernel_boot_path()];
        #[cfg(target_arch = "aarch64")]
        let kernels = [direct_kernel_boot_path()];

        #[cfg(target_arch = "x86_64")]
        {
            let mut pvh_kernel_path = workload_path.clone();
            pvh_kernel_path.push("vmlinux-x86_64");
            kernels.push(pvh_kernel_path);
        }

        let mut initramfs_path = workload_path;
        initramfs_path.push("alpine_initramfs.img");

        let test_string = String::from("axz34i9rylotd8n50wbv6kcj7f2qushme1pg");
        let cmdline = format!("console=hvc0 quiet TEST_STRING={test_string}");

        kernels.iter().for_each(|k_path| {
            let mut child = GuestCommand::new(&guest)
                .args(["--kernel", k_path.to_str().unwrap()])
                .args(["--initramfs", initramfs_path.to_str().unwrap()])
                .args(["--cmdline", &cmdline])
                .capture_output()
                .spawn()
                .unwrap();

            // The initramfs prints the test string and powers the guest off.
            let _ = child.wait_timeout(Duration::from_secs(20)).unwrap();

            kill_child(&mut child);
            let output = child.wait_with_output().unwrap();

            let r = panic::catch_unwind(|| {
                let s = String::from_utf8_lossy(&output.stdout);

                assert_ne!(s.lines().position(|line| line == test_string), None);
            });

            handle_child_output(r, &output);
        });
    }

    #[test]
    fn test_counters() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_counters(&guest);
    }

    #[test]
    #[cfg(feature = "guest_debug")]
    fn test_coredump() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut cmd = GuestCommand::new(&guest);
        cmd.args(["--cpus", "boot=4"])
            .args(["--memory", "size=1G"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", guest.default_net_string().as_str()])
            .args(["--api-socket", &api_socket])
            .capture_output();

        let mut child = cmd.spawn().unwrap();
        let vmcore_file = temp_vmcore_file_path(&guest.tmp_dir);

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(remote_command(&api_socket, "pause", None));

            assert!(remote_command(
                &api_socket,
                "coredump",
                Some(format!("file://{vmcore_file}").as_str()),
            ));

            // the num of CORE notes should equals to vcpu
            let readelf_core_num_cmd =
                format!("readelf --all {vmcore_file} |grep CORE |grep -v Type |wc -l");
            let core_num_in_elf = exec_host_command_output(&readelf_core_num_cmd);
            assert_eq!(String::from_utf8_lossy(&core_num_in_elf.stdout).trim(), "4");

            // the num of QEMU notes should equals to vcpu
            let readelf_vmm_num_cmd = format!("readelf --all {vmcore_file} |grep QEMU |wc -l");
            let vmm_num_in_elf = exec_host_command_output(&readelf_vmm_num_cmd);
            assert_eq!(String::from_utf8_lossy(&vmm_num_in_elf.stdout).trim(), "4");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(feature = "guest_debug")]
    fn test_coredump_no_pause() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut cmd = GuestCommand::new(&guest);
        cmd.args(["--cpus", "boot=4"])
            .args(["--memory", "size=1G"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", guest.default_net_string().as_str()])
            .args(["--api-socket", &api_socket])
            .capture_output();

        let mut child = cmd.spawn().unwrap();
        let vmcore_file = temp_vmcore_file_path(&guest.tmp_dir);

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(remote_command(
                &api_socket,
                "coredump",
                Some(format!("file://{vmcore_file}").as_str()),
            ));

            assert_eq!(vm_state(&api_socket), "Running");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_pvpanic() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_pvpanic(&guest);
    }

    #[test]
    fn test_tap_from_fd() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        _test_tap_from_fd(&guest);
    }

    #[test]
    fn test_macvtap() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        _test_macvtap(&guest, false, "guestmacvtap0", "hostmacvtap0");
    }

    #[test]
    fn test_macvtap_hotplug() {
        #[cfg_attr(not(target_arch = "aarch64"), expect(unused_mut))]
        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        #[cfg(target_arch = "aarch64")]
        {
            guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=on"));
        }
        _test_macvtap(&guest, true, "guestmacvtap1", "hostmacvtap1");
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_ovs_dpdk() {
        let disk_config1 = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest1 = Guest::new(Box::new(disk_config1));

        let disk_config2 = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest2 = Guest::new(Box::new(disk_config2));
        let api_socket_source = format!("{}.1", temp_api_path(&guest2.tmp_dir));

        let (mut child1, mut child2) =
            setup_ovs_dpdk_guests(&guest1, &guest2, &api_socket_source, false);

        // Create the snapshot directory
        let snapshot_dir = temp_snapshot_dir_path(&guest2.tmp_dir);

        let r = panic::catch_unwind(|| {
            // Remove one of the two ports from the OVS bridge
            assert!(exec_host_command_status("ovs-vsctl del-port vhost-user1").success());

            // Spawn a new netcat listener in the first VM
            let guest_ip = guest1.network.guest_ip0.clone();
            thread::spawn(move || {
                ssh_command_ip(
                    "nc -l 12345",
                    &guest_ip,
                    DEFAULT_SSH_RETRIES,
                    DEFAULT_SSH_TIMEOUT,
                )
                .unwrap();
            });

            guest1
                .wait_for_ssh_command(
                    "ss -ltnH | awk '{print $4}' | grep -q ':12345$'",
                    Duration::from_secs(20),
                )
                .unwrap();

            // Removing the port takes effect asynchronously, so wait for the
            // first VM to become unreachable. Each check is a single attempt,
            // as SSH command retries would wait for minutes on the expected
            // failures.
            let guest2_ip = guest2.network.guest_ip0.as_str();
            let fails = |command: &str| {
                matches!(
                    ssh_command_ip(command, guest2_ip, 1, 0),
                    Err(SshCommandError::NonZeroExitStatus(_))
                )
            };
            assert!(wait_until(Duration::from_secs(30), || fails(
                "ping -c 1 -W 1 172.100.0.1"
            )));

            // Check the connection fails this time
            assert!(fails("nc -vz -w 2 172.100.0.1 12345"));

            // Add the OVS port back
            assert!(exec_host_command_status("ovs-vsctl add-port ovsbr0 vhost-user1 -- set Interface vhost-user1 type=dpdkvhostuserclient options:vhost-server-path=/tmp/dpdkvhostclient1").success());

            // And finally check the connection is functional again
            guest2
                .ssh_command("nc -vz -w 10 172.100.0.1 12345")
                .unwrap();

            // Pause the VM
            assert!(remote_command(&api_socket_source, "pause", None));

            // Take a snapshot from the VM
            assert!(remote_command(
                &api_socket_source,
                "snapshot",
                Some(format!("file://{snapshot_dir}").as_str()),
            ));

            // Wait for the source VM snapshot artifacts to be ready.
            assert!(wait_until(Duration::from_secs(10), || {
                Path::new(&snapshot_dir).exists()
            }));
        });

        // Shutdown the source VM, and on failure the first VM and the OVS
        // bridge too, so that a retry can use the same vhost-user sockets.
        kill_child(&mut child2);
        let output = child2.wait_with_output().unwrap();
        if r.is_err() {
            kill_child(&mut child1);
            cleanup_ovs_dpdk();
        }
        handle_child_output(r, &output);

        // Remove the vhost-user socket file.
        Command::new("rm")
            .arg("-f")
            .arg("/tmp/dpdkvhostclient2")
            .output()
            .unwrap();

        let api_socket_restored = format!("{}.2", temp_api_path(&guest2.tmp_dir));
        // Restore the VM from the snapshot
        let mut child2 = GuestCommand::new(&guest2)
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--restore",
                format!("source_url=file://{snapshot_dir}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Wait for the restored VM to accept SSH again after resume.

        let r = panic::catch_unwind(|| {
            // Resume the VM
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored,
                "info",
                None
            )));
            assert!(remote_command(&api_socket_restored, "resume", None));
            guest2.wait_for_ssh(Duration::from_secs(30)).unwrap();

            // Spawn a new netcat listener in the first VM
            let guest_ip = guest1.network.guest_ip0.clone();
            thread::spawn(move || {
                ssh_command_ip(
                    "nc -l 12345",
                    &guest_ip,
                    DEFAULT_SSH_RETRIES,
                    DEFAULT_SSH_TIMEOUT,
                )
                .unwrap();
            });

            guest1
                .wait_for_ssh_command(
                    "ss -ltnH | awk '{print $4}' | grep -q ':12345$'",
                    Duration::from_secs(20),
                )
                .unwrap();

            // And check the connection is still functional after restore
            guest2
                .ssh_command("nc -vz -w 10 172.100.0.1 12345")
                .unwrap();
        });

        kill_child(&mut child1);
        kill_child(&mut child2);

        let output = child1.wait_with_output().unwrap();
        let output2 = child2.wait_with_output().unwrap();

        cleanup_ovs_dpdk();

        if r.is_err() {
            eprintln!(
                "\n\n==== Start restored VM stdout ====\n\n{}\n\n==== End restored VM stdout ====",
                String::from_utf8_lossy(&output2.stdout)
            );
            eprintln!(
                "\n\n==== Start restored VM stderr ====\n\n{}\n\n==== End restored VM stderr ====",
                String::from_utf8_lossy(&output2.stderr)
            );
        }

        handle_child_output(r, &output);
    }

    fn setup_spdk_nvme(nvme_dir: &Path) -> Child {
        cleanup_spdk_nvme();

        assert!(
            exec_host_command_status(&format!(
                "mkdir -p {}",
                nvme_dir.join("nvme-vfio-user").to_str().unwrap()
            ))
            .success()
        );
        assert!(
            exec_host_command_status(&format!(
                "truncate {} -s 128M",
                nvme_dir.join("test-disk.raw").to_str().unwrap()
            ))
            .success()
        );
        assert!(
            exec_host_command_status(&format!(
                "mkfs.ext4 {}",
                nvme_dir.join("test-disk.raw").to_str().unwrap()
            ))
            .success()
        );

        // Start the SPDK nvmf_tgt daemon to present NVMe device as a VFIO user device
        let child = Command::new("/usr/local/bin/spdk-nvme/nvmf_tgt")
            .args(["-i", "0", "-m", "0x1"])
            .spawn()
            .unwrap();
        thread::sleep(Duration::new(2, 0));

        assert!(exec_host_command_with_retries(
            "/usr/local/bin/spdk-nvme/rpc.py nvmf_create_transport -t VFIOUSER",
            3,
            Duration::new(5, 0),
        ));
        assert!(
            exec_host_command_status(&format!(
                "/usr/local/bin/spdk-nvme/rpc.py bdev_aio_create {} test 512",
                nvme_dir.join("test-disk.raw").to_str().unwrap()
            ))
            .success()
        );
        assert!(exec_host_command_status(
                "/usr/local/bin/spdk-nvme/rpc.py nvmf_create_subsystem nqn.2019-07.io.spdk:cnode -a -s test"
            )
            .success());
        assert!(exec_host_command_status(
            "/usr/local/bin/spdk-nvme/rpc.py nvmf_subsystem_add_ns nqn.2019-07.io.spdk:cnode test"
        )
        .success());
        assert!(exec_host_command_status(&format!(
                "/usr/local/bin/spdk-nvme/rpc.py nvmf_subsystem_add_listener nqn.2019-07.io.spdk:cnode -t VFIOUSER -a {} -s 0",
                nvme_dir.join("nvme-vfio-user").to_str().unwrap()
            ))
            .success());

        child
    }

    fn cleanup_spdk_nvme() {
        exec_host_command_status("pkill -f nvmf_tgt");
    }

    #[test]
    fn test_vfio_user() {
        let jammy_image = JAMMY_IMAGE_NAME.to_string();
        let disk_config = UbuntuDiskConfig::new(jammy_image);
        let guest = Guest::new(Box::new(disk_config));

        let spdk_nvme_dir = guest.tmp_dir.as_path().join("test-vfio-user");
        let mut spdk_child = setup_spdk_nvme(spdk_nvme_dir.as_path());

        let api_socket = temp_api_path(&guest.tmp_dir);
        let mut cmd = GuestCommand::new(&guest);
        cmd.args(["--api-socket", &api_socket])
            .default_cpus()
            .args(["--memory", "size=1G,shared=on,hugepages=on"]);
        #[cfg(target_arch = "x86_64")]
        cmd.default_kernel_cmdline();
        #[cfg(target_arch = "aarch64")]
        cmd.args(["--firmware", edk2_path().to_str().unwrap()]);

        let mut child = cmd
            .args(["--serial", "tty", "--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Hotplug the SPDK-NVMe device to the VM
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-user-device",
                Some(&format!(
                    "socket={},id=vfio_user0",
                    spdk_nvme_dir
                        .as_path()
                        .join("nvme-vfio-user/cntrl")
                        .to_str()
                        .unwrap(),
                )),
            );
            assert!(cmd_success);
            assert!(
                String::from_utf8_lossy(&cmd_output)
                    .contains("{\"id\":\"vfio_user0\",\"bdf\":\"0000:00:05.0\"}")
            );

            // Check both if /dev/nvme exists and if the block size is 128M.
            assert!(wait_until(Duration::from_secs(10), || {
                guest
                    .ssh_command("lsblk | grep nvme0n1 | grep -c 128M")
                    .ok()
                    .and_then(|output| output.trim().parse::<u32>().ok())
                    == Some(1)
            }));

            // Check changes persist after reboot
            assert_eq!(
                guest.ssh_command("sudo mount /dev/nvme0n1 /mnt").unwrap(),
                ""
            );
            assert_eq!(guest.ssh_command("ls /mnt").unwrap(), "lost+found\n");
            guest
                .ssh_command("echo test123 | sudo tee /mnt/test")
                .unwrap();
            assert_eq!(guest.ssh_command("sudo umount /mnt").unwrap(), "");
            assert_eq!(guest.ssh_command("ls /mnt").unwrap(), "");

            guest.reboot_linux(0);
            assert_eq!(
                guest.ssh_command("sudo mount /dev/nvme0n1 /mnt").unwrap(),
                ""
            );
            assert_eq!(
                guest.ssh_command("sudo cat /mnt/test").unwrap().trim(),
                "test123"
            );
        });

        let _ = spdk_child.kill();
        let _ = spdk_child.wait();

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_vdpa_block() {
        // Before trying to run the test, verify the vdpa_sim_blk module is correctly loaded.
        assert!(exec_host_command_status("lsmod | grep vdpa_sim_blk").success());

        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} iommu.passthrough=1"));
        _test_vdpa_block(&guest);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_vdpa_net() {
        // Before trying to run the test, verify the vdpa_sim_net module is correctly loaded.
        if !exec_host_command_status("lsmod | grep vdpa_sim_net").success() {
            return;
        }

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=1G,hugepages=on"])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--vdpa", "path=/dev/vhost-vdpa-2,num_queues=3"])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Check we can find network interface related to vDPA device
            assert_eq!(
                guest
                    .ssh_command("ip -o link | grep -c ens6")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(0),
                1
            );

            guest
                .ssh_command("sudo ip link set dev ens6 address 00:e8:ca:33:ba:06")
                .unwrap();
            guest
                .ssh_command("sudo ip addr add 172.16.1.2/24 dev ens6")
                .unwrap();
            // Disable IPv6 on the interface before bringing it up to avoid
            // IPv6 link-local autoconfiguration emitting NDP/RS packets which
            // would invalidate the "zero packets" precondition checked below
            // (some guest kernels emit these before our stats query races in).
            // Use `sysctl -e` so the command is a no-op (rather than an error)
            // on kernels built without IPv6, where these keys do not exist.
            guest
                .ssh_command(
                    "sudo sysctl -e -w net.ipv6.conf.ens6.disable_ipv6=1 \
                     net.ipv6.conf.ens6.accept_ra=0 \
                     net.ipv6.conf.ens6.autoconf=0",
                )
                .unwrap();
            guest.ssh_command("sudo ip link set up dev ens6").unwrap();

            // Check there is no packet yet on both TX/RX of the network interface
            assert_eq!(
                guest
                    .ssh_command("ip -j -p -s link show ens6 | grep -c '\"packets\": 0'")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(0),
                2
            );

            // Send 6 packets with ping command
            guest.ssh_command("ping 172.16.1.10 -c 6 || true").unwrap();

            // Check we can find 6 packets on both TX/RX of the network interface
            assert_eq!(
                guest
                    .ssh_command("ip -j -p -s link show ens6 | grep -c '\"packets\": 6'")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(0),
                2
            );

            // No need to check for hotplug as we already tested it through
            // test_vdpa_block()
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_tpm() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let (mut swtpm_command, swtpm_socket_path) = prepare_swtpm_daemon(&guest.tmp_dir);

        let mut guest_cmd = GuestCommand::new(&guest);
        guest_cmd
            .default_cpus()
            .args(["--memory", "size=1G"])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--tpm", &format!("socket={swtpm_socket_path}")])
            .capture_output()
            .default_disks()
            .default_net();

        // Start swtpm daemon
        let mut swtpm_child = swtpm_command.spawn().unwrap();
        assert!(wait_until(Duration::from_secs(10), || {
            Path::new(&swtpm_socket_path).exists()
        }));
        let mut child = guest_cmd.spawn().unwrap();
        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            let exercise_tpm = || {
                assert_eq!(
                    guest.ssh_command("ls /dev/tpm0").unwrap().trim(),
                    "/dev/tpm0"
                );
                guest.ssh_command("sudo tpm2_selftest -f").unwrap();
                guest
                    .ssh_command(
                        "sudo tpm2_getrandom 32 >/tmp/tpm_random \
                         && test $(wc -c </tmp/tpm_random) -eq 32",
                    )
                    .unwrap();
                guest
                    .ssh_command("sudo tpm2_getcap properties-fixed | grep -q TPM2_PT_MANUFACTURER")
                    .unwrap();
                guest
                    .ssh_command("sudo tpm2_pcrread sha256:0,1,2,3 >/tmp/tpm_pcrread")
                    .unwrap();
                guest
                    .ssh_command("echo 'hello' > /tmp/checksum_test;  ")
                    .unwrap();
                guest.ssh_command("cmp <(sudo tpm2_pcrevent  /tmp/checksum_test | grep sha256 | awk '{print $2}') <(sha256sum /tmp/checksum_test| awk '{print $1}')").unwrap();
            };

            exercise_tpm();
            guest.reboot_linux(0);
            exercise_tpm();
        });

        let _ = swtpm_child.kill();
        let _d_out = swtpm_child.wait_with_output().unwrap();

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_double_tty() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut cmd = GuestCommand::new(&guest);
        let api_socket = temp_api_path(&guest.tmp_dir);
        let tty_str: &str = "console=hvc0 earlyprintk=ttyS0 ";
        // linux printk module enable console log.
        let con_dis_str: &str = "console [hvc0] enabled";
        // linux printk module disable console log.
        let con_enb_str: &str = "bootconsole [earlyser0] disabled";

        let kernel_path = direct_kernel_boot_path();

        cmd.default_cpus()
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args([
                "--cmdline",
                DIRECT_KERNEL_BOOT_CMDLINE
                    .replace("console=hvc0", tty_str)
                    .as_str(),
            ])
            .capture_output()
            .default_disks()
            .default_net()
            .args(["--serial", "tty"])
            .args(["--console", "tty"])
            .args(["--api-socket", &api_socket]);

        let mut child = cmd.spawn().unwrap();

        let mut r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        if r.is_ok() {
            r = panic::catch_unwind(|| {
                let s = String::from_utf8_lossy(&output.stdout);
                assert!(s.contains(tty_str));
                assert!(s.contains(con_dis_str));
                assert!(s.contains(con_enb_str));
            });
        }

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_nmi() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        let kernel_path = direct_kernel_boot_path();
        let cmd_line = format!("{} {}", DIRECT_KERNEL_BOOT_CMDLINE, "unknown_nmi_panic=1");

        let mut cmd = GuestCommand::new(&guest);
        cmd.args(["--cpus", "boot=4"])
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args(["--cmdline", cmd_line.as_str()])
            .default_disks()
            .args(["--net", guest.default_net_string().as_str()])
            .args(["--pvpanic"])
            .args(["--api-socket", &api_socket])
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .capture_output();

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(remote_command(&api_socket, "nmi", None));

            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["panic"],
                &event_path
            ));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    // Checks that explicit PCI device IDs are honored for boot-time and hotplugged devices.
    // It also verifies dynamic hotplug allocation reuses freed PCI device ID holes.
    #[test]
    fn test_pci_device_id() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let api_socket = temp_api_path(&guest.tmp_dir);

        // Boot without network
        let mut cmd = GuestCommand::new(&guest);

        cmd.args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory();
        #[cfg(target_arch = "x86_64")]
        cmd.default_kernel_cmdline();
        #[cfg(target_arch = "aarch64")]
        cmd.args(["--firmware", edk2_path().to_str().unwrap()]);
        cmd.args(["--console", "tty,pci_device_id=7"])
            .args(["--balloon", "size=0,pci_device_id=8"])
            .default_net()
            .default_disks()
            .capture_output();

        let mut child = cmd.spawn().unwrap();

        guest.wait_vm_boot().unwrap();

        // Add a network device with non-static device id request
        let r = panic::catch_unwind(|| {
            // Make sure an explicit BDF for virtio-console is set.
            assert!(wait_until(Duration::from_secs(10), || {
                ssh_command_ip_with_auth(
                    "lspci | grep \"00:07.0\" | grep Virtio | grep console",
                    &default_guest_auth(),
                    &guest.network.guest_ip0,
                    Some(Duration::from_secs(DEFAULT_SSH_TIMEOUT.into())),
                )
                .is_ok()
            }));

            // Make sure an explicit BDF for virtio-balloon is set.
            assert!(wait_until(Duration::from_secs(10), || {
                ssh_command_ip_with_auth(
                    "lspci -n | grep \"00:08.0\"",
                    &default_guest_auth(),
                    &guest.network.guest_ip0,
                    Some(Duration::from_secs(DEFAULT_SSH_TIMEOUT.into())),
                )
                .is_ok()
            }));

            let (cmd_success, cmd_stdout, _) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(
                    format!(
                        "id=test0,tap=,mac={},ip={},mask=255.255.255.128",
                        guest.network.guest_mac1, guest.network.host_ip1,
                    )
                    .as_str(),
                ),
            );
            assert!(cmd_success);
            // We now know the first free device ID on the bus
            let output = String::from_utf8(cmd_stdout).expect("should work");
            let (_, _, first_free_device_id, _) = bdf_from_hotplug_response(output.as_str());
            assert_ne!(first_free_device_id, 0);

            // Wait for the hotplugged device to appear in the guest
            assert!(wait_until(Duration::from_secs(10), || {
                ssh_command_ip_with_auth(
                    &format!("lspci -n | grep \"00:{first_free_device_id:02x}.0\""),
                    &default_guest_auth(),
                    &guest.network.guest_ip0,
                    Some(Duration::from_secs(DEFAULT_SSH_TIMEOUT.into())),
                )
                .is_ok()
            }));
            // Calculate the succeeding device ID
            let device_id_to_allocate = first_free_device_id + 1;
            // We expect the succeeding device ID to be free.
            assert!(wait_until(Duration::from_secs(10), || {
                matches!(
                    ssh_command_ip_with_auth(
                        &format!("lspci -n | grep \"00:{device_id_to_allocate:02x}.0\""),
                        &default_guest_auth(),
                        &guest.network.guest_ip0,
                        Some(Duration::from_secs(DEFAULT_SSH_TIMEOUT.into())),
                    ),
                    Err(SshCommandError::NonZeroExitStatus(1))
                )
            }));

            // Add a device to the next device slot explicitly
            let (cmd_success, cmd_stdout, _) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(
                    format!(
                        "id=test1337,tap=,mac={},ip={},mask=255.255.255.128,pci_device_id={}",
                        guest.network.guest_mac1, guest.network.host_ip1, device_id_to_allocate,
                    )
                    .as_str(),
                ),
            );
            assert!(cmd_success);
            // Retrieve what BDF we actually reserved and assert it's equal to that we wanted to reserve
            let output = String::from_utf8(cmd_stdout).expect("should work");
            let (_, _, allocated_device_id, _) = bdf_from_hotplug_response(output.as_str());
            assert_eq!(device_id_to_allocate, allocated_device_id);
            // Wait for the hotplugged device to appear in the guest
            assert!(wait_until(Duration::from_secs(10), || {
                ssh_command_ip_with_auth(
                    &format!("lspci -n | grep \"00:{allocated_device_id:02x}.0\""),
                    &default_guest_auth(),
                    &guest.network.guest_ip0,
                    Some(Duration::from_secs(DEFAULT_SSH_TIMEOUT.into())),
                )
                .is_ok()
            }));
            // Remove the first device to create a hole
            let cmd_success = remote_command(&api_socket, "remove-device", Some("test0"));
            assert!(cmd_success);
            // Wait for the device to disappear from the guest
            assert!(wait_until(Duration::from_secs(10), || {
                matches!(
                    ssh_command_ip_with_auth(
                        &format!("lspci -n | grep \"00:{first_free_device_id:02x}.0\""),
                        &default_guest_auth(),
                        &guest.network.guest_ip0,
                        Some(Duration::from_secs(DEFAULT_SSH_TIMEOUT.into())),
                    ),
                    Err(SshCommandError::NonZeroExitStatus(1))
                )
            }));
            // Reuse the device ID hole by dynamically coalescing with the first free ID
            let (cmd_success, cmd_stdout, _) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(
                    format!(
                        "id=test0,tap=,mac={},ip={},mask=255.255.255.128",
                        guest.network.guest_mac1, guest.network.host_ip1,
                    )
                    .as_str(),
                ),
            );
            assert!(cmd_success);
            // Check that CHV reports that we added the same device to the same ID
            let output = String::from_utf8(cmd_stdout).expect("should work");
            let (_, _, allocated_device_id, _) = bdf_from_hotplug_response(output.as_str());
            assert_eq!(first_free_device_id, allocated_device_id);

            // Wait for the re-added device to appear in the guest
            assert!(wait_until(Duration::from_secs(10), || {
                ssh_command_ip_with_auth(
                    &format!("lspci -n | grep \"00:{allocated_device_id:02x}.0\""),
                    &default_guest_auth(),
                    &guest.network.guest_ip0,
                    Some(Duration::from_secs(DEFAULT_SSH_TIMEOUT.into())),
                )
                .is_ok()
            }));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    // Test that adding a duplicate PCI device ID fails
    fn test_duplicate_pci_device_id() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let api_socket = temp_api_path(&guest.tmp_dir);

        // Boot without network
        let mut cmd = GuestCommand::new(&guest);

        cmd.args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory();
        #[cfg(target_arch = "x86_64")]
        cmd.default_kernel_cmdline();
        #[cfg(target_arch = "aarch64")]
        cmd.args(["--firmware", edk2_path().to_str().unwrap()]);
        cmd.default_net().default_disks().capture_output();

        let mut child = cmd.spawn().unwrap();

        guest.wait_vm_boot().unwrap();

        // Add a network device with non-static device ID request
        let r = panic::catch_unwind(|| {
            let (cmd_success, cmd_stdout, _) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(
                    format!(
                        "id=test0,tap=,mac={},ip={},mask=255.255.255.128",
                        guest.network.guest_mac1, guest.network.host_ip1,
                    )
                    .as_str(),
                ),
            );
            assert!(cmd_success);

            // We now know the first free device ID on the bus
            let output = String::from_utf8(cmd_stdout).expect("should work");
            let (_, _, first_free_device_id, _) = bdf_from_hotplug_response(output.as_str());
            assert_ne!(first_free_device_id, 0);

            let (cmd_success, _, cmd_stderr) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(
                    format!(
                        "id=test1337,tap=,mac={},ip={},mask=255.255.255.128,pci_device_id={first_free_device_id}",
                        guest.network.guest_mac1, guest.network.host_ip1,
                    )
                    .as_str(),
                ),
            );
            // Check for fail; Allocating the same device ID for two devices is disallowed
            assert!(!cmd_success);
            // Check that the error message contains the expected error
            let std_err_str = String::from_utf8(cmd_stderr).unwrap();
            assert!(
                std_err_str.contains(&format!(
                    "Valid PCI device identifier but already used: {first_free_device_id}"
                )),
                "Command return was: {std_err_str}"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    // Test that requesting an invalid device ID fails.
    fn test_invalid_pci_device_id() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let api_socket = temp_api_path(&guest.tmp_dir);

        // Boot without network
        let mut cmd = GuestCommand::new(&guest);

        cmd.args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory();
        #[cfg(target_arch = "x86_64")]
        cmd.default_kernel_cmdline();
        #[cfg(target_arch = "aarch64")]
        cmd.args(["--firmware", edk2_path().to_str().unwrap()]);
        cmd.default_net().default_disks().capture_output();

        let mut child = cmd.spawn().unwrap();

        guest.wait_vm_boot().unwrap();

        let r = panic::catch_unwind(|| {
            // Invalid API call because the PCI device ID is out of range
            let (cmd_success, _, cmd_stderr) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(
                    format!(
                        "id=test0,tap=,mac={},ip={},mask=255.255.255.128,pci_device_id=188",
                        guest.network.guest_mac1, guest.network.host_ip1,
                    )
                    .as_str(),
                ),
            );
            // Check for fail
            assert!(!cmd_success);
            // Check that the error message contains the expected error
            let std_err_str = String::from_utf8(cmd_stderr).unwrap();
            assert!(
                std_err_str
                    .contains("Given PCI device ID (188) is out of the supported range of 0..32"),
                "Command return was: {std_err_str}",
            );

            // Use the reserved device ID 0 (root device)
            let (cmd_success, _, cmd_stderr) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(
                    format!(
                        "id=test0,tap=,mac={},ip={},mask=255.255.255.128,pci_device_id=0",
                        guest.network.guest_mac1, guest.network.host_ip1,
                    )
                    .as_str(),
                ),
            );
            // Check for fail
            assert!(!cmd_success);
            // Check that the error message contains the expected error
            let std_err_str = String::from_utf8(cmd_stderr).unwrap();
            assert!(
                std_err_str.contains("Given PCI device ID (0) is reserved"),
                "Command return was: {std_err_str}"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    // This helper exercises migration between two Cloud Hypervisor VMs on the
    // same host:
    // 1. The source VM is up and functional (including various virtio-devices are working properly);
    // 2. The 'send-migration' and 'receive-migration' command finished successfully;
    // 3. The source VM terminated gracefully after live migration;
    // 4. The destination VM is functional (including various virtio-devices are working properly) after
    //    live migration;
    // Note: This test does not use vsock as we can't create two identical vsock on the same host.
    fn _test_live_migration(upgrade_test: bool, memfds: bool, paused: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );

        let memory_param: &[&str] = if memfds {
            &["--memory", "size=1500M,shared=on"]
        } else {
            &["--memory", "size=1500M"]
        };

        let boot_vcpus = 2;
        let max_vcpus = 4;

        let pmem_temp_file = pmem_backing_file(128 << 20);
        Command::new("mkfs.ext4")
            .arg(pmem_temp_file.as_path())
            .output()
            .expect("Expect creating disk image to succeed");
        let pmem_path = String::from("/dev/pmem0");

        // Start the source VM
        let src_vm_path = if upgrade_test {
            cloud_hypervisor_release_path()
        } else {
            clh_command("cloud-hypervisor")
        };
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);
        src_vm_cmd
            .args([
                "--cpus",
                format!(
                    "boot={boot_vcpus},max={max_vcpus}{}",
                    if cfg!(target_arch = "aarch64") {
                        ",nested=off"
                    } else {
                        ""
                    }
                )
                .as_str(),
            ])
            .args(memory_param)
            .default_kernel_cmdline()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args([
                "--pmem",
                format!("file={}", pmem_temp_file.as_path().to_str().unwrap(),).as_str(),
            ]);
        if upgrade_test {
            src_vm_cmd.args(["--seccomp", "false"]);
        }
        src_vm_cmd.default_disks();
        let mut src_child = src_vm_cmd.capture_output().spawn().unwrap();

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Make sure the source VM is functional
            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);

            // Check the guest RAM
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);

            // Check the guest virtio-devices, e.g. block, rng, console, and net
            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&src_api_socket);

            // Start the live-migration
            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    memfds,
                    paused,
                    upgrade_test
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration check to make sure the destination VM is functional
        let r = panic::catch_unwind(|| {
            // Perform same checks to validate VM has been properly migrated
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);

            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&dest_api_socket);
        });

        // Clean-up the destination VM and make sure it terminated correctly
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);

        // Check the destination VM has the expected 'console_text' from its output
        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&dest_output.stdout).contains(&console_text));
        });
        handle_child_output(r, &dest_output);
    }

    // This test exercises the local live-migration between two Cloud Hypervisor VMs on the
    // same host with Landlock enabled on both VMs. The test validates the following:
    // 1. The source VM is up and functional
    // 2. Ensure Landlock is enabled on source VM by hotplugging a disk. As the path for this
    //    disk is not known to the source VM this step will fail.
    // 3. The 'send-migration' and 'receive-migration' command finished successfully;
    // 4. The source VM terminated gracefully after live migration;
    // 5. The destination VM is functional after live migration;
    // 6. Ensure Landlock is enabled on destination VM by hotplugging a disk. As the path for
    //    this disk is not known to the destination VM this step will fail.
    fn _test_live_migration_with_landlock() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );

        let boot_vcpus = 2;
        let max_vcpus = 4;

        let mut blk_file_path = dirs::home_dir().unwrap();
        blk_file_path.push("workloads");
        blk_file_path.push("blk.img");

        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_child = GuestCommand::new(&guest)
            .args([
                "--cpus",
                format!("boot={boot_vcpus},max={max_vcpus}").as_str(),
            ])
            .args(["--memory", "size=1500M,shared=on"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--api-socket", &src_api_socket])
            .args(["--landlock"])
            .args(["--net", net_params.as_str()])
            .args([
                "--landlock-rules",
                format!("path={:?},access=rw", guest.tmp_dir.as_path()).as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Make sure the source VM is functaionl
            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);

            // Check the guest RAM
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);

            // Check Landlock is enabled by hot-plugging a disk.
            assert!(!remote_command(
                &src_api_socket,
                "add-disk",
                Some(
                    format!(
                        "path={},id=test0,image_type=raw",
                        blk_file_path.to_str().unwrap()
                    )
                    .as_str()
                ),
            ));

            // Start the live-migration
            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    true,
                    false,
                    false
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration check to make sure the destination VM is functioning
        let r = panic::catch_unwind(|| {
            // Perform same checks to validate VM has been properly migrated
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);
        });

        // Check Landlock is enabled on destination VM by hot-plugging a disk.
        assert!(!remote_command(
            &dest_api_socket,
            "add-disk",
            Some(
                format!(
                    "path={},id=test0,image_type=raw",
                    blk_file_path.to_str().unwrap()
                )
                .as_str()
            ),
        ));

        // Clean-up the destination VM and make sure it terminated correctly
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);
    }

    // Function to get an available port
    fn get_available_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .expect("Failed to bind to address")
            .local_addr()
            .unwrap()
            .port()
    }

    /// Development-only certificates for TLS migrations, valid for
    /// `localhost` and `127.0.0.1`.
    const TLS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../test_data/tls");

    /// Properties of `send-migration` that the TCP helpers pass on; `None`
    /// keeps the default of the VMM.
    #[derive(Default)]
    struct SendMigrationOptions {
        postcopy: bool,
        /// Use TLS for sender and receiver.
        tls: bool,
        downtime_ms: Option<u64>,
        timeout_s: Option<u64>,
        timeout_strategy: Option<TimeoutStrategy>,
        dest_console_update: Option<String>,
        /// Value of the `external_fds` option of `receive-migration`.
        dest_external_fds: Option<String>,
    }

    fn start_live_migration_tcp_with_flags(
        src_api_socket: &str,
        dest_api_socket: &str,
        dest_event_path: &str,
        connections: NonZeroU32,
        options: &SendMigrationOptions,
    ) -> bool {
        dispatch_live_migration_tcp_with_flags(
            src_api_socket,
            dest_api_socket,
            dest_event_path,
            connections,
            options,
        )
        .is_some_and(|receive_migration| {
            let receive_success =
                wait_for_migration_command(receive_migration, "receive_migration");

            if receive_success {
                assert!(wait_for_sequential_events_str(
                    Duration::from_secs(30),
                    &[
                        "migration-receive-ready",
                        "migration-receive-starting",
                        "migration-receive-started",
                        "migration-receive-finished",
                    ],
                    dest_event_path
                ));
            }

            receive_success
        })
    }

    fn dispatch_live_migration_tcp_with_flags(
        src_api_socket: &str,
        dest_api_socket: &str,
        dest_event_path: &str,
        connections: NonZeroU32,
        options: &SendMigrationOptions,
    ) -> Option<Child> {
        // Wait for CH to start and to accept API requests
        if !wait_for_sequential_events_str(
            Duration::from_secs(10),
            &["starting", "started"],
            dest_event_path,
        ) {
            return None;
        }

        // Get an available TCP port
        let migration_port = get_available_port();
        let host_ip = "127.0.0.1";

        let mut receive_arg = format!("receiver_url=tcp:0.0.0.0:{migration_port}");
        if options.tls {
            receive_arg.push_str(&format!(",tls_dir={TLS_DIR}"));
        }
        if let Some(console_update) = &options.dest_console_update {
            receive_arg.push_str(&format!(",{console_update}"));
        }
        if let Some(external_fds) = &options.dest_external_fds {
            receive_arg.push_str(&format!(",external_fds={external_fds}"));
        }

        // Start the 'receive-migration' command on the destination
        let mut receive_migration = Command::new(clh_command("ch-remote"))
            .args([
                &format!("--api-socket={dest_api_socket}"),
                "receive-migration",
                &receive_arg,
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        if !wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["migration-receive-ready"],
            dest_event_path,
        ) {
            let _ = receive_migration.kill();
            let _ = receive_migration.wait();
            return None;
        }

        // Start the 'send-migration' command on the source
        let connections = connections.get();
        let mut params =
            format!("destination_url=tcp:{host_ip}:{migration_port},connections={connections}");
        if options.postcopy {
            params.push_str(",memory_mode=postcopy");
        }
        if options.tls {
            params.push_str(&format!(",tls_dir={TLS_DIR}"));
        }
        if let Some(downtime_ms) = options.downtime_ms {
            params.push_str(&format!(",downtime_ms={downtime_ms}"));
        }
        if let Some(timeout_s) = options.timeout_s {
            params.push_str(&format!(",timeout_s={timeout_s}"));
        }
        if let Some(timeout_strategy) = options.timeout_strategy {
            params.push_str(&format!(",timeout_strategy={timeout_strategy:?}"));
        }
        let send_migration = Command::new(clh_command("ch-remote"))
            .args([
                &format!("--api-socket={src_api_socket}"),
                "send-migration",
                &params,
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        if wait_for_migration_command(send_migration, "send_migration") {
            Some(receive_migration)
        } else {
            let _ = receive_migration.kill();
            let _ = receive_migration.wait();
            None
        }
    }

    fn dispatch_live_migration_unix(
        src_api_socket: &str,
        dest_api_socket: &str,
        dest_event_path: &str,
        migration_socket: &str,
        memory_mode: &str,
    ) -> Option<Child> {
        // Wait for CH to start and to accept API requests
        if !wait_for_sequential_events_str(
            Duration::from_secs(10),
            &["starting", "started"],
            dest_event_path,
        ) {
            return None;
        }

        let mut receive_migration = Command::new(clh_command("ch-remote"))
            .args([
                &format!("--api-socket={dest_api_socket}"),
                "receive-migration",
                &format!("receiver_url=unix:{migration_socket}"),
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        if !wait_for_latest_events_exact_str(
            Duration::from_secs(3),
            &["migration-receive-ready"],
            dest_event_path,
        ) {
            let _ = receive_migration.kill();
            let _ = receive_migration.wait();
            return None;
        }

        let send_migration = Command::new(clh_command("ch-remote"))
            .args([
                &format!("--api-socket={src_api_socket}"),
                "send-migration",
                &format!("destination_url=unix:{migration_socket},memory_mode={memory_mode}"),
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        if wait_for_migration_command(send_migration, "send_migration") {
            Some(receive_migration)
        } else {
            let _ = receive_migration.kill();
            let _ = receive_migration.wait();
            None
        }
    }

    /// Helper to wait for `{send,receive}-migration` to exit.
    fn wait_for_migration_command(mut command: Child, command_name: &str) -> bool {
        let command_success =
            if let Some(status) = command.wait_timeout(Duration::from_secs(60)).unwrap() {
                status.success()
            } else {
                false
            };

        if !command_success {
            let _ = command.kill();
            let output = command.wait_with_output().unwrap();
            eprintln!(
                "\n\n==== Start '{command_name}' output ====\n\n---stdout---\n{}\n\n---stderr---\n{}\n\n==== End '{command_name}' output ====\n\n",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        command_success
    }

    // Odd length, so the pattern shifts against page boundaries
    const INTEGRITY_PATTERN: &[u8] =
        b"Cloud Hypervisor keeps every byte intact across a live migration.";
    // ~16 MiB, page aligned so that a disk image of chunks has whole sectors
    const INTEGRITY_CHUNK_SIZE: usize = INTEGRITY_PATTERN.len() * 258_048;
    // sha256 of the chunk, i.e., INTEGRITY_PATTERN repeated to
    // INTEGRITY_CHUNK_SIZE
    const INTEGRITY_CHUNK_SHA256: &str =
        "14da4c9bb7caa8e014ebf6e201372b71b4538624a3f8bca916d1a900151db00e";

    fn integrity_chunk() -> Vec<u8> {
        INTEGRITY_PATTERN.repeat(INTEGRITY_CHUNK_SIZE / INTEGRITY_PATTERN.len())
    }

    /// Moves known data into guest memory across a live migration, where
    /// the host writes it behind the dirty tracking of KVM.
    trait IntegrityCheck {
        fn start(guest: &Guest, api_socket: &str) -> Self;
        /// Checks every chunk the guest consumed.
        fn verify(self, guest: &Guest);
    }

    /// Streams a known chunk into the guest until stopped; the guest hashes
    /// every chunk. Data received across the migration must stay intact.
    struct NetIntegrityStream {
        stop: Arc<AtomicBool>,
        sender: thread::JoinHandle<usize>,
        receiver: thread::JoinHandle<Result<String, SshCommandError>>,
    }

    impl IntegrityCheck for NetIntegrityStream {
        fn start(guest: &Guest, _api_socket: &str) -> Self {
            const PORT: u16 = 5001;
            let chunk = integrity_chunk();

            let guest_ip = guest.network.guest_ip0.clone();
            let receiver = thread::spawn(move || {
                ssh_command_ip(
                    &format!("nc -l {PORT} | split -b {INTEGRITY_CHUNK_SIZE} --filter=sha256sum"),
                    &guest_ip,
                    DEFAULT_SSH_RETRIES,
                    DEFAULT_SSH_TIMEOUT,
                )
            });

            let addr = format!("{}:{PORT}", guest.network.guest_ip0);
            let mut stream = None;
            assert!(wait_until(Duration::from_secs(30), || {
                stream = TcpStream::connect(&addr).ok();
                stream.is_some()
            }));
            let mut stream = stream.unwrap();

            let stop = Arc::new(AtomicBool::new(false));
            let sender = {
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    let mut chunks = 0;
                    while !stop.load(Ordering::SeqCst) {
                        // Paced so the stream does not stall the pre-copy
                        for slice in chunk.chunks(1 << 20) {
                            stream.write_all(slice).unwrap();
                            thread::sleep(Duration::from_millis(10));
                        }
                        chunks += 1;
                    }
                    chunks
                })
            };

            Self {
                stop,
                sender,
                receiver,
            }
        }

        fn verify(self, _guest: &Guest) {
            self.stop.store(true, Ordering::SeqCst);
            let chunks = self.sender.join().expect("sender thread failed");
            let hashes = self.receiver.join().unwrap().unwrap();
            assert!(chunks > 0);
            assert_eq!(
                hashes.lines().count(),
                chunks,
                "guest hashed a different number of chunks than sent:\n{hashes}"
            );
            for line in hashes.lines() {
                assert!(
                    line.starts_with(INTEGRITY_CHUNK_SHA256),
                    "chunk received across the migration is corrupted: {line} != \
                     {INTEGRITY_CHUNK_SHA256}"
                );
            }
        }
    }

    /// Catches stale disk reads (VIRTIO_BLK_T_IN) across a live migration:
    /// the host kernel writes them into guest memory behind the dirty
    /// tracking. The guest hashes every chunk of a hot-plugged direct I/O
    /// disk in a loop.
    struct BlkIntegrityReader {
        reader: thread::JoinHandle<Result<String, SshCommandError>>,
    }

    impl BlkIntegrityReader {
        const DEVICE: &str = "/dev/disk/by-id/virtio-integrity";
        const STARTED_FILE: &str = "/tmp/integrity-started";
        const STOP_FILE: &str = "/tmp/stop-integrity";
        const CHUNKS: usize = 32;
    }

    impl IntegrityCheck for BlkIntegrityReader {
        fn start(guest: &Guest, api_socket: &str) -> Self {
            let path = guest.tmp_dir.as_path().join("integrity.img");
            let chunk = integrity_chunk();
            let mut image = File::create(&path).unwrap();
            for _ in 0..Self::CHUNKS {
                image.write_all(&chunk).unwrap();
            }
            let path = path.to_str().unwrap();
            assert!(remote_command(
                api_socket,
                "add-disk",
                Some(&format!(
                    "path={path},image_type=raw,readonly=on,direct=on,id=integrity,\
                     serial=integrity"
                )),
            ));

            // Wait for disk to appear
            assert!(wait_until(Duration::from_secs(30), || guest
                .ssh_command(&format!("ls {} 2>/dev/null || true", Self::DEVICE))
                .is_ok_and(|out| !out.trim().is_empty())));

            // A large readahead consumed slowly (1 MiB per 10 ms) keeps the
            // reads of the last pre-copy iterations unconsumed at switchover.
            guest
                .ssh_command(&format!("sudo blockdev --setra 524288 {}", Self::DEVICE))
                .unwrap();

            let script = format!(
                "sudo sh -c '
                    while [ ! -e {stop} ]; do
                        echo 3 > /proc/sys/vm/drop_caches
                        touch {started}
                        cat {dev} | for i in $(seq {mib}); do
                            dd bs=1M count=1 iflag=fullblock status=none
                            sleep 0.01
                        done | split -b {INTEGRITY_CHUNK_SIZE} --filter=sha256sum
                    done
                '",
                dev = Self::DEVICE,
                started = Self::STARTED_FILE,
                stop = Self::STOP_FILE,
                mib = (Self::CHUNKS * INTEGRITY_CHUNK_SIZE).div_ceil(1 << 20),
            );
            let guest_ip = guest.network.guest_ip0.clone();
            let reader = thread::spawn(move || {
                ssh_command_ip(&script, &guest_ip, DEFAULT_SSH_RETRIES, DEFAULT_SSH_TIMEOUT)
            });

            // Wait for reader to start
            assert!(
                wait_until(Duration::from_secs(30), || guest
                    .ssh_command(&format!(
                        "test -f {} && echo started || true",
                        Self::STARTED_FILE
                    ))
                    .is_ok_and(|out| out.trim() == "started")),
                "integrity reader did not start"
            );

            Self { reader }
        }

        fn verify(self, guest: &Guest) {
            guest
                .ssh_command(&format!("touch {}", Self::STOP_FILE))
                .unwrap();
            let hashes = self.reader.join().unwrap().unwrap();
            assert!(hashes.lines().count() > 0, "integrity disk was never read");
            for line in hashes.lines() {
                assert!(
                    line.starts_with(INTEGRITY_CHUNK_SHA256),
                    "disk read across the migration is corrupted: {line} != \
                     {INTEGRITY_CHUNK_SHA256}"
                );
            }
        }
    }

    /// Live-migrates a guest over TCP while `C` moves data into its memory.
    fn _test_live_migration_tcp_integrity<C: IntegrityCheck>() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let mut guest = Guest::new(Box::new(disk_config));
        // Disk hotplug needs ACPI on aarch64
        if cfg!(target_arch = "aarch64") {
            guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=on"));
        }
        let net_params = format!(
            "tap=,mac={},ip={},mask=255.255.255.128",
            guest.network.guest_mac0, guest.network.host_ip0
        );
        let dest_event_path = temp_event_monitor_path(&guest.tmp_dir);
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=1500M"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", &net_params])
            .args(["--api-socket", &src_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args(["--event-monitor", &format!("path={dest_event_path}")])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();
            let check = C::start(&guest, &src_api_socket);
            assert!(
                start_live_migration_tcp_with_flags(
                    &src_api_socket,
                    &dest_api_socket,
                    &dest_event_path,
                    // Caught the bugs more often than one connection
                    NonZeroU32::new(8).unwrap(),
                    // A 1 ms downtime is rarely met, so the pre-copy harvests
                    // the dirty log about every 40 ms while data is in
                    // flight. After 5 s, `Ignore` switches over instead of
                    // cancelling, which bounds the test duration.
                    &SendMigrationOptions {
                        downtime_ms: Some(1),
                        timeout_s: Some(5),
                        timeout_strategy: Some(TimeoutStrategy::Ignore),
                        ..Default::default()
                    },
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
            check
        }));
        let check = match r {
            Ok(check) => check,
            Err(_) => print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            ),
        };
        let _ = src_child.kill();
        let _ = src_child.wait();

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| check.verify(&guest)));
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);
    }

    fn _test_live_migration_tcp(connections: NonZeroU32, tls: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );
        let memory_param: &[&str] = &["--memory", "size=1500M,shared=on"];
        let boot_vcpus = 2;
        let max_vcpus = 4;
        let dest_event_path = temp_event_monitor_path(&guest.tmp_dir);
        let pmem_temp_file = pmem_backing_file(128 << 20);
        Command::new("mkfs.ext4")
            .arg(pmem_temp_file.as_path())
            .output()
            .expect("Expect creating disk image to succeed");
        let pmem_path = String::from("/dev/pmem0");
        // Start the source VM
        let src_vm_path = clh_command("cloud-hypervisor");
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);
        src_vm_cmd
            .args([
                "--cpus",
                format!("boot={boot_vcpus},max={max_vcpus}").as_str(),
            ])
            .args(memory_param)
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args([
                "--pmem",
                format!(
                    "file={},discard_writes=on",
                    pmem_temp_file.as_path().to_str().unwrap(),
                )
                .as_str(),
            ])
            .capture_output();
        let mut src_child = src_vm_cmd.spawn().unwrap();

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            // Ensure the source VM is running normally
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);
            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&src_api_socket);
            // Start TCP live migration
            assert!(
                start_live_migration_tcp_with_flags(
                    &src_api_socket,
                    &dest_api_socket,
                    &dest_event_path,
                    connections,
                    &SendMigrationOptions {
                        tls,
                        ..Default::default()
                    },
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors that occurred during live migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Source VM was not terminated successfully.",
            );
        }
        let src_output = src_child.wait_with_output().unwrap();

        // After live migration, ensure the destination VM is running normally
        let r = panic::catch_unwind(|| {
            // Perform the same checks to ensure the VM has migrated correctly
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);
            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&dest_api_socket);
        });

        // Clean up the destination VM and ensure it terminates properly
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);

        // Check if the expected `console_text` is present in the destination VM's output
        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&dest_output.stdout).contains(&console_text));
        });
        handle_child_output(r, &dest_output);

        if tls {
            let r = panic::catch_unwind(|| {
                assert!(
                    String::from_utf8_lossy(&src_output.stderr)
                        .contains("TLS handshake (client-side/sender) successful")
                );
            });
            handle_child_output(r, &src_output);
            let r = panic::catch_unwind(|| {
                assert!(
                    String::from_utf8_lossy(&dest_output.stderr)
                        .contains("TLS handshake (server-side/receiver) successful")
                );
            });
            handle_child_output(r, &dest_output);
        }
    }

    #[derive(Clone, Copy)]
    enum TlsOnlyOn {
        Sender,
        Receiver,
    }

    /// Verifies that a TCP migration fails without falling back to plain TCP
    /// when only one side uses TLS, and that the source VM keeps running.
    fn _test_live_migration_tcp_tls_one_sided(tls_only_on: TlsOnlyOn) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let net_params = guest.default_net_string();
        let event_path = temp_event_monitor_path(&guest.tmp_dir);
        let src_event_path = format!("{event_path}.src");
        let dest_event_path = format!("{event_path}.dst");
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let dest_api_socket = format!("{src_api_socket}.dest");

        let tls_arg = format!(",tls_dir={TLS_DIR}");
        let (send_tls_arg, receive_tls_arg) = match tls_only_on {
            TlsOnlyOn::Sender => (tls_arg.as_str(), ""),
            TlsOnlyOn::Receiver => ("", tls_arg.as_str()),
        };

        let mut src_child = GuestCommand::new(&guest)
            .args(["--memory", "size=1G"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args(["--event-monitor", format!("path={src_event_path}").as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let migration_port = get_available_port();
            let mut receive_migration = Command::new(clh_command("ch-remote"))
                .args([
                    &format!("--api-socket={dest_api_socket}"),
                    "receive-migration",
                    &format!("receiver_url=tcp:0.0.0.0:{migration_port}{receive_tls_arg}"),
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();

            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["migration-receive-ready"],
                &dest_event_path
            ));

            // send-migration only dispatches the migration, it reports the
            // failure through the event monitor.
            let send_migration = Command::new(clh_command("ch-remote"))
                .args([
                    &format!("--api-socket={src_api_socket}"),
                    "send-migration",
                    &format!("destination_url=tcp:127.0.0.1:{migration_port}{send_tls_arg}"),
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            assert!(wait_for_migration_command(send_migration, "send_migration"));

            // The timeout also catches both sides waiting on each other.
            let receive_status = receive_migration
                .wait_timeout(Duration::from_secs(60))
                .unwrap();
            if receive_status.is_none() {
                let _ = receive_migration.kill();
                let _ = receive_migration.wait();
            }
            assert!(
                receive_status.is_some_and(|status| !status.success()),
                "receive-migration should fail: {receive_status:?}"
            );

            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &["migration-failed"],
                &src_event_path
            ));
            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &["migration-receive-failed"],
                &dest_event_path
            ));

            assert_eq!(vm_state(&src_api_socket), "Running");
            guest.ssh_command("true").unwrap();
        });

        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during one-sided TLS live-migration",
            );
        }

        let _ = src_child.kill();
        let _ = dest_child.kill();
        let src_output = src_child.wait_with_output().unwrap();
        let dest_output = dest_child.wait_with_output().unwrap();

        // The migration must fail in the TLS setup, not later in the protocol.
        let (output, expected_error) = match tls_only_on {
            TlsOnlyOn::Sender => (&src_output, "Error creating TLS migration stream"),
            TlsOnlyOn::Receiver => (&dest_output, "Error setting up a TLS-encrypted connection"),
        };
        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stderr).contains(expected_error));
        });
        handle_child_output(r, output);
    }

    // Postcopy live migration. Verifies the destination boots a guest
    // that touches all of its memory, which forces every page to be
    // demand-faulted across the network.
    fn _test_live_migration_tcp_postcopy(connections: NonZeroU32) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let net_id = "netpc1";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );
        let memory_param: &[&str] = &["--memory", "size=512M"];
        let boot_vcpus = 2;

        let src_vm_path = clh_command("cloud-hypervisor");
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_child = GuestCommand::new_with_binary_path(&guest, &src_vm_path)
            .args(["--cpus", format!("boot={boot_vcpus}").as_str()])
            .args(memory_param)
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let dest_event_path = temp_event_monitor_path(&guest.tmp_dir);
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 400_000);
            guest.check_devices_common(None, Some(&console_text), None);

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&src_api_socket);

            assert!(
                start_live_migration_tcp_with_flags(
                    &src_api_socket,
                    &dest_api_socket,
                    &dest_event_path,
                    connections,
                    &SendMigrationOptions {
                        postcopy: true,
                        ..Default::default()
                    },
                ),
                "Postcopy live migration command failed."
            );
        });
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during postcopy live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(60), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Source VM (postcopy) was not terminated successfully.",
            );
        }

        let r = panic::catch_unwind(|| {
            // Probing the destination forces page faults across most of
            // guest memory. If the source serve loop drops bytes, these
            // checks fail.
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 400_000);
            guest.check_devices_common(None, Some(&console_text), None);

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&dest_api_socket);
        });

        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);

        let r = panic::catch_unwind(|| {
            let logs = format!(
                "{}\n{}",
                String::from_utf8_lossy(&dest_output.stdout),
                String::from_utf8_lossy(&dest_output.stderr)
            );
            assert!(
                logs.contains(&format!("UFFD: spawning {connections} handlers")),
                "Expected {connections} postcopy UFFD handlers. output: {logs}"
            );
        });
        handle_child_output(r, &dest_output);
    }

    // Postcopy live migration with a vhost-user-blk disk. The guest fills a
    // buffer before the migration and writes it to the disk with O_DIRECT,
    // one page at a time, across the migration, so the backend is the first
    // to touch the pages written once the destination runs.
    fn _test_live_migration_tcp_postcopy_vhost_user_blk() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let blk_img = guest.tmp_dir.as_path().join("blk.img");
        let blk_img = blk_img.to_str().unwrap();
        assert!(exec_host_command_status(&format!("truncate -s 32M {blk_img}")).success());
        // An absolute image path replaces the workloads directory.
        let (mut src_blk_child, vubd_socket_path) =
            prepare_vubd(&guest.tmp_dir, blk_img, 1, false, false);
        let blk_params = format!("vhost_user=true,socket={vubd_socket_path}");

        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=512M,shared=on"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--disk", blk_params.as_str()])
            .default_net()
            .args(["--api-socket", &src_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let dest_event_path = temp_event_monitor_path(&guest.tmp_dir);
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();
            guest
                .ssh_command(
                    "sudo python3 -c 'import mmap, os, time; \
                     m = mmap.mmap(-1, 32 << 20); \
                     m[:] = b\"\".join(i.to_bytes(4, \"little\") * 1024 for i in range(8192)); \
                     open(\"/tmp/filled\", \"w\").close(); \
                     fd = os.open(\"/dev/vdc\", os.O_WRONLY | os.O_DIRECT); \
                     v = memoryview(m)\n\
                     for i in range(8192): os.pwrite(fd, v[i << 12:(i + 1) << 12], i << 12); time.sleep(0.002)' \
                     > /dev/null 2>&1 & \
                     until [ -e /tmp/filled ]; do sleep 1; done",
                )
                .unwrap();

            thread::scope(|s| {
                // The source's backend exits and removes the socket once the
                // source disconnects from it during the migration.
                let dest_blk_child = s.spawn(|| {
                    assert!(wait_until(Duration::from_secs(60), || matches!(
                        src_blk_child.try_wait(),
                        Ok(Some(_))
                    )));
                    prepare_vubd(&guest.tmp_dir, blk_img, 1, false, false).0
                });
                assert!(
                    start_live_migration_tcp_with_flags(
                        &src_api_socket,
                        &dest_api_socket,
                        &dest_event_path,
                        NonZeroU32::new(1).unwrap(),
                        &SendMigrationOptions {
                            postcopy: true,
                            ..Default::default()
                        },
                    ),
                    "Postcopy live migration command failed."
                );
                dest_blk_child.join().unwrap()
            })
        }));
        let Ok(mut dest_blk_child) = r else {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during postcopy live-migration",
            );
        };

        let src_exited_ok = wait_until(Duration::from_secs(60), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Source VM (postcopy) was not terminated successfully.",
            );
        }

        let r = panic::catch_unwind(|| {
            assert!(wait_until(Duration::from_secs(120), || {
                let data = fs::read(blk_img).unwrap();
                for (i, page) in data.chunks(4096).enumerate() {
                    if page != (i as u32).to_le_bytes().repeat(1024) {
                        return false;
                    }
                }
                true
            }));
        });

        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        let _ = src_child.kill();
        let _ = src_child.wait();
        let _ = dest_blk_child.kill();
        let _ = dest_blk_child.wait();
        let _ = src_blk_child.kill();
        let _ = src_blk_child.wait();
        handle_child_output(r, &dest_output);
    }

    fn _test_live_migration_tcp_timeout(timeout_strategy: TimeoutStrategy) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let net_id = "net1337";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );
        let memory_size_mb = 1600;
        let memory_param: &[&str] = &["--memory", &format!("size={memory_size_mb}M,shared=on")];
        let boot_vcpus = 4;

        let src_vm_path = clh_command("cloud-hypervisor");
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);
        let src_event_path = format!("{event_path}.src");
        let dest_event_path = format!("{event_path}.dst");
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);
        src_vm_cmd
            .args(["--cpus", format!("boot={boot_vcpus}").as_str()])
            .args(memory_param)
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args(["--event-monitor", format!("path={src_event_path}").as_str()])
            .capture_output();
        let mut src_child = src_vm_cmd.spawn().unwrap();

        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);

            start_stress_in_vm(&guest);

            let migration_port = get_available_port();
            let host_ip = "127.0.0.1";

            let mut receive_migration = Command::new(clh_command("ch-remote"))
                .args([
                    &format!("--api-socket={dest_api_socket}"),
                    "receive-migration",
                    &format!("receiver_url=tcp:0.0.0.0:{migration_port}"),
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();

            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &["migration-receive-ready"],
                &dest_event_path
            ));

            // Use a tight downtime budget (1ms) combined with a 1s timeout so the
            // migration practically cannot converge regardless of strategy.
            let mut send_migration = Command::new(clh_command("ch-remote"))
                .args([
                    &format!("--api-socket={src_api_socket}"),
                    "send-migration",
                    &format!(
                        "destination_url=tcp:{host_ip}:{migration_port},downtime_ms=1,timeout_s=1,timeout_strategy={timeout_strategy:?}"
                    ),
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let send_status = send_migration
                .wait_timeout(Duration::from_secs(60))
                .unwrap();
            let send_dispatched = match send_status {
                Some(status) => status.success(),
                None => {
                    let _ = send_migration.kill();
                    let _ = send_migration.wait();
                    false
                }
            };
            assert!(
                send_dispatched,
                "send-migration should have dispatched successfully"
            );

            let receive_status = receive_migration
                .wait_timeout(Duration::from_secs(60))
                .unwrap()
                .map(|status| status.success());

            // Clean up receive-migration if it gets stuck for some reason.
            if receive_status.is_none() {
                let _ = receive_migration.kill();
                let _ = receive_migration.wait();
            }

            // Kill the stressor now that migration has completed or aborted,
            // to reduce system load during post-migration checks.
            guest.ssh_command("pkill -f 'stress --vm'").unwrap();

            match timeout_strategy {
                TimeoutStrategy::Cancel => {
                    assert!(
                        receive_status == Some(false),
                        "receive-migration should have failed because the migration was aborted: is {receive_status:?}"
                    );

                    assert!(wait_for_sequential_events_str(
                        Duration::from_secs(30),
                        &[
                            "migration-starting",
                            "migration-started",
                            "migration-failed"
                        ],
                        &src_event_path
                    ));

                    assert!(wait_for_sequential_events_str(
                        Duration::from_secs(30),
                        &[
                            "migration-receive-ready",
                            "migration-receive-starting",
                            "migration-receive-started",
                            "migration-receive-failed",
                        ],
                        &dest_event_path
                    ));

                    // Check that even after a few seconds, the VMM is still
                    // running and the VM responsive over SSH.
                    thread::sleep(Duration::from_secs(2));
                    assert!(
                        src_child.try_wait().unwrap().is_none(),
                        "VM should still be running on the source after a cancelled migration"
                    );
                    assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
                }
                TimeoutStrategy::Ignore => {
                    assert!(
                        receive_status == Some(true),
                        "receive-migration should have succeeded because the migration succeeded: is {receive_status:?}"
                    );

                    assert!(wait_for_sequential_events_str(
                        Duration::from_secs(30),
                        &[
                            "migration-starting",
                            "migration-started",
                            "migration-finished",
                        ],
                        &src_event_path
                    ));

                    assert!(wait_for_sequential_events_str(
                        Duration::from_secs(30),
                        &[
                            "migration-receive-ready",
                            "migration-receive-starting",
                            "migration-receive-started",
                            "migration-receive-finished",
                        ],
                        &dest_event_path
                    ));

                    assert!(
                        wait_until(Duration::from_secs(30), || {
                            matches!(src_child.try_wait(), Ok(Some(_)))
                        }),
                        "Source VMM should have terminated after a forced migration"
                    );

                    // Confirm the VM is still responsive over SSH on the new host
                    assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
                }
            }
        }));

        let _ = src_child.kill();
        let _ = src_child.wait();
        let src_output = src_child.wait_with_output().unwrap();
        let _ = dest_child.kill();
        let _ = dest_child.wait();
        let _dest_output = dest_child.wait_with_output().unwrap();

        handle_child_output(r, &src_output);
    }

    #[derive(Clone, Copy)]
    enum TestLiveMigrationFailure {
        UnixPrecopy,
        // UnixMemfds, // Near instant, currently not practical to write a failing test.
        // UnixPostcopy, // Needs https://github.com/cloud-hypervisor/cloud-hypervisor/issues/8891 fixed first.
        TcpPrecopy,
        TcpPrecopyParallelConnections,
        // TcpPostcopy, // Needs https://github.com/cloud-hypervisor/cloud-hypervisor/issues/8891 fixed first.
    }

    fn dispatch_live_migration_failure(
        test: TestLiveMigrationFailure,
        src_api_socket: &str,
        dest_api_socket: &str,
        dest_event_path: &str,
        migration_socket: &str,
    ) -> Option<Child> {
        match test {
            TestLiveMigrationFailure::UnixPrecopy => dispatch_live_migration_unix(
                src_api_socket,
                dest_api_socket,
                dest_event_path,
                migration_socket,
                "precopy",
            ),
            TestLiveMigrationFailure::TcpPrecopy => dispatch_live_migration_tcp_with_flags(
                src_api_socket,
                dest_api_socket,
                dest_event_path,
                NonZeroU32::new(1).unwrap(),
                &SendMigrationOptions::default(),
            ),
            TestLiveMigrationFailure::TcpPrecopyParallelConnections => {
                dispatch_live_migration_tcp_with_flags(
                    src_api_socket,
                    dest_api_socket,
                    dest_event_path,
                    NonZeroU32::new(8).unwrap(),
                    &SendMigrationOptions::default(),
                )
            }
        }
    }

    /// Exercises a failed live migration followed by a successful retry.
    ///
    /// The receiver is killed while the first migration is in flight. The
    /// source must keep running the VM and be able to migrate it to a fresh
    /// receiver afterwards.
    fn _test_live_migration_failure(test: TestLiveMigrationFailure) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let net_params = guest.default_net_string();
        // Enable enough stress worker to slow down migration.
        let boot_vcpus = 4;
        let event_path = temp_event_monitor_path(&guest.tmp_dir);
        let src_event_path = format!("{event_path}.src");
        let failed_dest_event_path = format!("{event_path}.failed-dest");
        let retry_dest_event_path = format!("{event_path}.retry-dest");
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let failed_dest_api_socket = format!("{src_api_socket}.fd");
        let retry_dest_api_socket = format!("{src_api_socket}.rd");
        let failed_migration_socket = guest
            .tmp_dir
            .as_path()
            .join("migration-f.sock")
            .to_str()
            .unwrap()
            .to_string();
        let retry_migration_socket = guest
            .tmp_dir
            .as_path()
            .join("migration-r.sock")
            .to_str()
            .unwrap()
            .to_string();

        let mut src_child = GuestCommand::new(&guest)
            .args(["--cpus", format!("boot={boot_vcpus}").as_str()])
            .args(["--memory", "size=1600M"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args(["--event-monitor", format!("path={src_event_path}").as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        // Start the dest VMM that will be killed during the first migration.
        let mut failed_dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &failed_dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={failed_dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let mut receive_migration = None;
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);

            // Start stress so we have more time until the migration converges
            start_stress_in_vm(&guest);

            // send-migration dispatches in background and finishes directly.
            // We keep the receive_migration API call handle (ch-remote).
            receive_migration = Some(
                dispatch_live_migration_failure(
                    test,
                    &src_api_socket,
                    &failed_dest_api_socket,
                    &failed_dest_event_path,
                    &failed_migration_socket,
                )
                .expect("send-migration should have been dispatched"),
            );

            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &["migration-starting", "migration-started"],
                &src_event_path
            ));

            // Kill the dest VMM as the migration is ongoing.
            failed_dest_child
                .kill()
                .expect("destination VMM should still be running");

            let mut receive_migration = receive_migration.take().unwrap();
            let receive_status = receive_migration
                .wait_timeout(Duration::from_secs(10))
                .unwrap();
            if receive_status.is_none() {
                let _ = receive_migration.kill();
                let _ = receive_migration.wait();
            }

            assert!(
                receive_status.is_some_and(|status| !status.success()),
                "receive-migration should fail after its VMM was killed: {receive_status:?}"
            );

            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &["migration-failed"],
                &src_event_path
            ));

            assert!(
                src_child.try_wait().unwrap().is_none(),
                "Source VMM should continue running even if the receiver was killed"
            );

            // TODO once we add postcopy failures, we need a switch here:
            // Reboot VM on postcopy, resume else.
            assert_eq!(vm_state(&src_api_socket), "Running");
            guest.ssh_command("pkill -f 'stress --vm'").unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
        }));

        if let Some(mut receive_migration) = receive_migration.take() {
            let _ = receive_migration.kill();
            let _ = receive_migration.wait();
        }

        if r.is_err() {
            print_and_panic(
                src_child,
                failed_dest_child,
                None,
                "Error occurred while killing the live-migration receiver",
            );
        }

        let _ = failed_dest_child.wait_with_output().unwrap();

        // Restart the destination VMM with a fresh receiver for the retry.
        let mut retry_dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &retry_dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={retry_dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Migrate again (expected to succeed)
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            let receive_migration = dispatch_live_migration_failure(
                test,
                &src_api_socket,
                &retry_dest_api_socket,
                &retry_dest_event_path,
                &retry_migration_socket,
            )
            .expect("follow-up send-migration should have been dispatched");
            assert!(
                wait_for_migration_command(receive_migration, "receive_migration"),
                "follow-up receive-migration should succeed"
            );

            // Both attempts share the source's event file. Other events
            // (pausing, shutdown, ...) are interleaved, so only match the
            // subsequence.
            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &[
                    "migration-starting",
                    "migration-failed",
                    "migration-starting",
                    "migration-started",
                    "migration-finished",
                ],
                &src_event_path
            ));
            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &[
                    "migration-receive-ready",
                    "migration-receive-starting",
                    "migration-receive-started",
                    "migration-receive-finished",
                ],
                &retry_dest_event_path
            ));
        }));

        if r.is_err() {
            print_and_panic(
                src_child,
                retry_dest_child,
                None,
                "Follow-up live-migration failed",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(60), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                retry_dest_child,
                None,
                "Source VMM was not terminated successfully after follow-up migration",
            );
        }

        let _ = src_child.wait_with_output().unwrap();

        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_for_ssh(Duration::from_secs(10)).unwrap();
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
        }));

        let _ = retry_dest_child.kill();
        let retry_dest_output = retry_dest_child.wait_with_output().unwrap();
        handle_child_output(r, &retry_dest_output);
    }

    #[test]
    fn test_live_migration_basic() {
        _test_live_migration(false, false, false);
    }

    #[test]
    fn test_live_migration_memfds() {
        _test_live_migration(false, true, false);
    }

    #[test]
    fn test_live_migration_basic_paused() {
        _test_live_migration(false, false, true);
    }

    #[test]
    fn test_live_migration_memfds_paused() {
        _test_live_migration(false, true, true);
    }

    #[test]
    fn test_live_migration_tcp() {
        _test_live_migration_tcp(NonZeroU32::new(1).unwrap(), false);
    }

    #[test]
    fn test_live_migration_tcp_parallel_connections() {
        _test_live_migration_tcp(NonZeroU32::new(8).unwrap(), false);
    }

    #[test]
    fn test_live_migration_tcp_tls() {
        _test_live_migration_tcp(NonZeroU32::new(1).unwrap(), true);
    }

    #[test]
    fn test_live_migration_tcp_tls_parallel_connections() {
        _test_live_migration_tcp(NonZeroU32::new(8).unwrap(), true);
    }

    #[test]
    fn test_live_migration_tcp_tls_only_sender() {
        _test_live_migration_tcp_tls_one_sided(TlsOnlyOn::Sender);
    }

    #[test]
    fn test_live_migration_tcp_tls_only_receiver() {
        _test_live_migration_tcp_tls_one_sided(TlsOnlyOn::Receiver);
    }

    // A management stack opens the tap on the destination and passes the FDs
    // to `receive-migration`. Here both VMMs share one tap, and once the source
    // exits, the guest is only reachable through the queues of the destination.
    #[test]
    fn test_live_migration_tcp_net_fds() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let net_id = "net123";
        // A multi-queue tap can be opened again while the source uses it.
        let num_queue_pairs: usize = 2;
        // use a name that does not conflict with tap dev created from other tests
        let tap_name = "chtap997";
        let open_taps = || {
            net_util::open_tap(
                Some(tap_name),
                Some(IpAddr::V4(guest.network.host_ip0.parse().unwrap())),
                None,
                None,
                None,
                num_queue_pairs,
                Some(libc::O_RDWR | libc::O_NONBLOCK),
            )
            .unwrap()
        };
        let fd_list = |taps: &[net_util::Tap]| {
            taps.iter()
                .map(|tap| tap.as_raw_fd().to_string())
                .collect::<Vec<_>>()
                .join(",")
        };

        let src_api_socket = temp_api_path(&guest.tmp_dir);
        // CH inherits the FDs, so ours close right after the spawn.
        let mut src_child = {
            let taps = open_taps();
            GuestCommand::new(&guest)
                .args(["--cpus", &format!("boot={num_queue_pairs}")])
                .default_memory()
                .default_kernel_cmdline()
                .default_disks()
                .args([
                    "--net",
                    &format!(
                        "id={net_id},fd=[{}],mac={},num_queues={}",
                        fd_list(&taps),
                        guest.network.guest_mac0,
                        num_queue_pairs * 2
                    ),
                ])
                .args(["--api-socket", &src_api_socket])
                .capture_output()
                .spawn()
                .unwrap()
        };

        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let dest_event_path = temp_event_monitor_path(&guest.tmp_dir);
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args(["--event-monitor", &format!("path={dest_event_path}")])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // ch-remote inherits these and sends them to the destination.
            let dest_taps = open_taps();

            // ch-remote always sends as many FDs as it lists, so ask the API
            // directly for all FDs and send only one.
            let body = serde_json::json!({
                "receiver_url": "tcp:0.0.0.0:0",
                "external_fds": [{
                    "target": { "Net": { "id": net_id } },
                    "expected_fds": num_queue_pairs,
                }],
            });
            let mut socket = UnixStream::connect(&dest_api_socket).unwrap();
            let result = api_client::simple_api_command_with_fds(
                &mut socket,
                "PUT",
                "receive-migration",
                Some(&body.to_string()),
                &[dest_taps[0].as_raw_fd()],
            );
            let Err(api_client::Error::ServerResponse(_, Some(errors))) = result else {
                panic!("receive-migration should fail with an error body: {result:?}");
            };
            let errors: Vec<String> = serde_json::from_str(&errors).unwrap();
            assert_eq!(
                errors,
                [
                    "Error from SCM_RIGHTS file descriptors".to_owned(),
                    format!("File descriptor count mismatch for net({net_id}) x{num_queue_pairs}"),
                    format!("Expected {num_queue_pairs}, received 1"),
                ]
            );

            // The rejected request leaves the destination ready for a retry.
            assert!(
                start_live_migration_tcp_with_flags(
                    &src_api_socket,
                    &dest_api_socket,
                    &dest_event_path,
                    NonZeroU32::new(1).unwrap(),
                    &SendMigrationOptions {
                        dest_external_fds: Some(format!(
                            "[net({net_id})@[{}]]",
                            fd_list(&dest_taps)
                        )),
                        ..Default::default()
                    },
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Source VM was not terminated successfully.",
            );
        }

        let r = panic::catch_unwind(|| {
            // Only the queues of the destination are left.
            assert_eq!(attached_tap_queues(tap_name), num_queue_pairs);
            assert_eq!(guest.get_cpu_count().unwrap(), num_queue_pairs as u32);
        });

        kill_child(&mut dest_child);
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);
    }

    const CONSOLE_MARKER: &str = "new-console-output-marker";
    const SERIAL_DEVICE: &str = if cfg!(target_arch = "x86_64") {
        "/dev/ttyS0"
    } else {
        "/dev/ttyAMA0"
    };

    fn write_console_marker(guest: &Guest, devices: &[&str]) {
        guest
            .ssh_command(&format!(
                "echo {CONSOLE_MARKER} | sudo tee {}",
                devices.join(" ")
            ))
            .unwrap();
    }

    /// Reads `stream` until the console marker arrives. The read timeout of
    /// `stream` bounds the wait.
    fn assert_stream_has_console_marker(stream: impl Read) {
        assert!(
            BufReader::new(stream).split(b'\n').any(|line| {
                let line = line.expect("should receive the console marker in time");
                String::from_utf8_lossy(&line).contains(CONSOLE_MARKER)
            }),
            "console stream should contain the console marker"
        );
    }

    fn assert_file_has_console_marker(path: &Path) {
        assert!(
            wait_until(Duration::from_secs(30), || {
                fs::read(path)
                    .is_ok_and(|data| String::from_utf8_lossy(&data).contains(CONSOLE_MARKER))
            }),
            "{} should contain the console marker",
            path.display()
        );
    }

    /// Migrates `guest` over TCP with `console_update` and runs `check` on the
    /// destination. Both VMMs run on one host, so a destination that ignores a
    /// new TCP or socket output cannot bind the one that the source holds.
    fn _test_live_migration_console_update(
        guest: &Guest,
        (serial, console): (String, String),
        extra_args: &[&str],
        console_update: String,
        check: impl FnOnce() -> thread::Result<()>,
    ) {
        let dest_event_path = temp_event_monitor_path(&guest.tmp_dir);
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let dest_api_socket = format!("{src_api_socket}.dest");

        let mut src_child = GuestCommand::new(guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--serial", &serial])
            .args(["--console", &console])
            .args(["--api-socket", &src_api_socket])
            .args(extra_args)
            .capture_output()
            .spawn()
            .unwrap();

        let mut dest_child = GuestCommand::new(guest)
            .args(["--api-socket", &dest_api_socket])
            .args(["--event-monitor", &format!("path={dest_event_path}")])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert!(
                start_live_migration_tcp_with_flags(
                    &src_api_socket,
                    &dest_api_socket,
                    &dest_event_path,
                    NonZeroU32::new(1).unwrap(),
                    &SendMigrationOptions {
                        dest_console_update: Some(console_update),
                        ..Default::default()
                    },
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }
        let _ = src_child.kill();
        let _ = src_child.wait();

        let r = check();

        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);
    }

    /// Moves a TCP serial console and a socket virtio console to new
    /// addresses.
    #[test]
    fn test_live_migration_console_new_outputs() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let old_socket = guest.tmp_dir.as_path().join("old.sock");
        let new_socket = guest.tmp_dir.as_path().join("new.sock");
        let new_port = get_available_port();

        _test_live_migration_console_update(
            &guest,
            (
                format!("tcp=127.0.0.1:{},server=on", get_available_port()),
                format!("socket={}", old_socket.display()),
            ),
            &[],
            format!(
                "serial_tcp=127.0.0.1:{new_port},console_socket={}",
                new_socket.display()
            ),
            || {
                panic::catch_unwind(|| {
                    let timeout = Some(Duration::from_secs(30));
                    let tcp = TcpStream::connect(("127.0.0.1", new_port)).unwrap();
                    tcp.set_read_timeout(timeout).unwrap();
                    let socket = UnixStream::connect(&new_socket).unwrap();
                    socket.set_read_timeout(timeout).unwrap();

                    write_console_marker(&guest, &[SERIAL_DEVICE, "/dev/hvc0"]);
                    assert_stream_has_console_marker(tcp);
                    assert_stream_has_console_marker(socket);
                })
            },
        );
    }

    /// Moves TCP and socket tee consoles to new endpoints and tee files.
    #[test]
    fn test_live_migration_console_tee() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let old_socket = guest.tmp_dir.as_path().join("old.sock");
        let new_socket = guest.tmp_dir.as_path().join("new.sock");
        let old_serial_log = guest.tmp_dir.as_path().join("old-serial.log");
        let new_serial_log = guest.tmp_dir.as_path().join("new-serial.log");
        let old_console_log = guest.tmp_dir.as_path().join("old-console.log");
        let new_console_log = guest.tmp_dir.as_path().join("new-console.log");
        let new_port = get_available_port();

        _test_live_migration_console_update(
            &guest,
            (
                format!(
                    "tee=[tcp=127.0.0.1:{},file={}]",
                    get_available_port(),
                    old_serial_log.display()
                ),
                format!(
                    "tee=[socket={},file={}]",
                    old_socket.display(),
                    old_console_log.display()
                ),
            ),
            &[],
            format!(
                "serial_tee=[tcp=127.0.0.1:{new_port},file={}],console_tee=[socket={},file={}]",
                new_serial_log.display(),
                new_socket.display(),
                new_console_log.display(),
            ),
            || {
                panic::catch_unwind(|| {
                    let timeout = Some(Duration::from_secs(30));
                    let tcp = TcpStream::connect(("127.0.0.1", new_port)).unwrap();
                    tcp.set_read_timeout(timeout).unwrap();
                    let socket = UnixStream::connect(&new_socket).unwrap();
                    socket.set_read_timeout(timeout).unwrap();

                    write_console_marker(&guest, &[SERIAL_DEVICE, "/dev/hvc0"]);
                    assert_stream_has_console_marker(tcp);
                    assert_stream_has_console_marker(socket);
                    assert_file_has_console_marker(&new_serial_log);
                    assert_file_has_console_marker(&new_console_log);
                })
            },
        );
    }

    /// A reboot creates the file output again, which under Landlock needs a
    /// rule for the new path. The update must therefore happen before Landlock.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_live_migration_new_file_landlock_reboot() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        // Outside of the --landlock-rules path, so that only a rule for the
        // updated output can allow the file.
        let new_dir = TempDir::new_with_prefix("/tmp/ch-console").unwrap();
        let new_file = new_dir.as_path().join("serial.log");
        let old_file = guest.tmp_dir.as_path().join("serial.log");
        let landlock_rules = format!("path={:?},access=rw", guest.tmp_dir.as_path());

        _test_live_migration_console_update(
            &guest,
            (format!("file={}", old_file.display()), "null".to_string()),
            &["--landlock", "--landlock-rules", &landlock_rules],
            format!("serial_file={}", new_file.display()),
            || {
                panic::catch_unwind(|| {
                    guest.reboot_linux(0);
                    write_console_marker(&guest, &[SERIAL_DEVICE]);
                    assert_file_has_console_marker(&new_file);
                })
            },
        );
    }

    #[test]
    fn test_live_migration_tcp_integrity_net() {
        _test_live_migration_tcp_integrity::<NetIntegrityStream>();
    }

    #[test]
    fn test_live_migration_tcp_integrity_block() {
        _test_live_migration_tcp_integrity::<BlkIntegrityReader>();
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_live_migration_tcp_postcopy() {
        _test_live_migration_tcp_postcopy(NonZeroU32::new(1).unwrap());
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_live_migration_tcp_postcopy_two_connections() {
        _test_live_migration_tcp_postcopy(NonZeroU32::new(2).unwrap());
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_live_migration_tcp_postcopy_vhost_user_blk() {
        _test_live_migration_tcp_postcopy_vhost_user_blk();
    }

    #[test]
    fn test_live_migration_tcp_timeout_cancel() {
        _test_live_migration_tcp_timeout(TimeoutStrategy::Cancel);
    }

    #[test]
    fn test_live_migration_tcp_timeout_ignore() {
        _test_live_migration_tcp_timeout(TimeoutStrategy::Ignore);
    }

    #[test]
    fn test_live_migration_failure_unix_precopy() {
        _test_live_migration_failure(TestLiveMigrationFailure::UnixPrecopy);
    }

    #[test]
    fn test_live_migration_failure_tcp_precopy() {
        _test_live_migration_failure(TestLiveMigrationFailure::TcpPrecopy);
    }

    #[test]
    fn test_live_migration_failure_tcp_precopy_parallel_connections() {
        _test_live_migration_failure(TestLiveMigrationFailure::TcpPrecopyParallelConnections);
    }

    #[derive(Clone, Copy)]
    enum TestCancellationStrategy {
        SingleConnectionImmediate,
        SingleConnectionAfterPrecopy,
        MultiConnectionImmediate,
        MultiConnectionAfterPrecopy,
    }

    /// Starts a VM, starts a TCP migration, cancels it, and migrates again.
    fn _test_live_migration_tcp_cancellation(strategy: TestCancellationStrategy) {
        let connections = match strategy {
            TestCancellationStrategy::SingleConnectionImmediate
            | TestCancellationStrategy::SingleConnectionAfterPrecopy => NonZeroU32::new(1).unwrap(),
            TestCancellationStrategy::MultiConnectionImmediate
            | TestCancellationStrategy::MultiConnectionAfterPrecopy => NonZeroU32::new(4).unwrap(),
        };

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );
        let memory_param: &[&str] = &["--memory", "size=1500M,shared=on"];
        let boot_vcpus = 4;
        let event_path = temp_event_monitor_path(&guest.tmp_dir);
        let src_event_path = format!("{event_path}.src");
        let dest_event_path = format!("{event_path}.dst");

        // Start the source VMM & boot the VM.
        let src_vm_path = clh_command("cloud-hypervisor");
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);

        src_vm_cmd
            .args(["--cpus", format!("boot={boot_vcpus}").as_str()])
            .args(memory_param)
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args(["--event-monitor", format!("path={src_event_path}").as_str()])
            .capture_output();

        let mut src_child = src_vm_cmd.spawn().unwrap();

        // Start the destination VMM.
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");

        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .args([
                "--event-monitor",
                format!("path={dest_event_path}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Start TCP live migration.
        let mut receive_migration = None;
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();

            // Ensure the source VM is running normally before migration.
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);

            start_stress_in_vm(&guest);

            // Keep precopy from converging while stress runs, so that the
            // migration is still ongoing when it is cancelled.
            receive_migration = Some(
                dispatch_live_migration_tcp_with_flags(
                    &src_api_socket,
                    &dest_api_socket,
                    &dest_event_path,
                    connections,
                    &SendMigrationOptions {
                        downtime_ms: Some(1),
                        ..Default::default()
                    },
                )
                .expect("Unsuccessful command: 'send-migration'."),
            );
        }));

        if r.is_err() {
            if let Some(mut receive_migration) = receive_migration.take() {
                let _ = receive_migration.kill();
                let _ = receive_migration.wait();
            }
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        // Cancel the ongoing migration and verify the source recovers, then
        // perform a follow-up migration that must succeed.
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            let mut expected_events = vec![
                // This event is guaranteed to be fired when the send-migration
                // API call returned. It is the earliest time we can cancel.
                MetaEvent {
                    event: "migration-starting".to_string(),
                    device_id: None,
                },
            ];

            match strategy {
                TestCancellationStrategy::SingleConnectionAfterPrecopy
                | TestCancellationStrategy::MultiConnectionAfterPrecopy => {
                    expected_events.push(MetaEvent {
                        event: "migration-memory-iteration".to_string(),
                        device_id: None,
                    });
                }
                _ => {}
            }

            assert!(wait_for_sequential_events(
                Duration::from_secs(30),
                expected_events.iter().collect::<Vec<_>>().as_slice(),
                &src_event_path,
            ));

            // Cancel the migration on the source side.
            let cancel_begin = Instant::now();
            assert!(remote_command(&src_api_socket, "cancel-migration", None));

            let expected_events = [&MetaEvent {
                event: "migration-cancelled".to_string(),
                device_id: None,
            }];
            assert!(wait_for_sequential_events(
                Duration::from_secs(30),
                &expected_events,
                &src_event_path,
            ));
            let cancel_ack_duration = cancel_begin.elapsed();
            assert!(
                cancel_ack_duration < Duration::from_secs(2),
                "Migration cancellation was only acknowledged after {cancel_ack_duration:?}"
            );

            // The destination aborts once the source tears down the migration
            // connections. Waiting for the failure also ensures the
            // destination VMM is ready for another migration.
            let receive_status = receive_migration
                .take()
                .unwrap()
                .wait_timeout(Duration::from_secs(60))
                .unwrap();
            assert!(
                receive_status.is_some_and(|status| !status.success()),
                "'receive-migration' should have failed after the cancellation: {receive_status:?}"
            );

            // The source VMM must still be alive.
            assert!(
                src_child.try_wait().unwrap().is_none(),
                "Source VMM exited after migration cancellation"
            );

            // The guest must still be reachable and healthy on the source side.
            guest.wait_for_ssh(Duration::from_secs(10)).unwrap();
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);

            // Stop the stress workload so the follow-up migration converges.
            guest.ssh_command("pkill -f 'stress --vm'").unwrap();

            // The follow-up migration must succeed.
            assert!(
                start_live_migration_tcp_with_flags(
                    &src_api_socket,
                    &dest_api_socket,
                    &dest_event_path,
                    connections,
                    &SendMigrationOptions::default(),
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );

            // The source event log must show the cancelled migration followed
            // by the successful one.
            let expected_events = [
                &MetaEvent {
                    event: "migration-started".to_string(),
                    device_id: None,
                },
                &MetaEvent {
                    event: "migration-cancelled".to_string(),
                    device_id: None,
                },
                &MetaEvent {
                    event: "migration-started".to_string(),
                    device_id: None,
                },
                &MetaEvent {
                    event: "migration-finished".to_string(),
                    device_id: None,
                },
            ];
            assert!(wait_for_sequential_events(
                Duration::from_secs(30),
                &expected_events,
                &src_event_path,
            ));
        }));

        if let Some(mut receive_migration) = receive_migration.take() {
            let _ = receive_migration.kill();
            let _ = receive_migration.wait();
        }

        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred while cancelling live-migration",
            );
        }

        // After the successful follow-up migration, the source VMM terminates
        // on its own.
        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Source VM was not terminated successfully.",
            );
        }

        let src_output = src_child.wait_with_output().unwrap();

        // "Migration cancelled" is logged exclusively when the migration
        // worker fails with `MigratableError::Cancelled`.
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            let expected_log = "Migration cancelled";
            assert!(
                String::from_utf8_lossy(&src_output.stderr).contains(expected_log),
                "Source VMM log does not contain '{expected_log}'"
            );
            // This message is only permitted for migrations that really failed.
            let unexpected_log = "Migration failed:";
            assert!(
                !String::from_utf8_lossy(&src_output.stderr).contains(unexpected_log),
                "Source VMM log contains '{unexpected_log}'"
            );
        }));
        if r.is_err() {
            let _ = dest_child.kill();
            let _ = dest_child.wait();
        }
        handle_child_output(r, &src_output);

        // After the follow-up live migration, ensure the destination VM is
        // running normally.
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);
        }));

        // Clean up the destination VM and ensure it terminates properly.
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);
    }

    #[test]
    fn test_live_migration_tcp_cancel_immediately() {
        _test_live_migration_tcp_cancellation(TestCancellationStrategy::SingleConnectionImmediate);
    }

    #[test]
    fn test_live_migration_tcp_cancel_immediately_parallel_connections() {
        _test_live_migration_tcp_cancellation(TestCancellationStrategy::MultiConnectionImmediate);
    }

    #[test]
    fn test_live_migration_tcp_cancel_during_precopy() {
        _test_live_migration_tcp_cancellation(
            TestCancellationStrategy::SingleConnectionAfterPrecopy,
        );
    }

    #[test]
    fn test_live_migration_tcp_cancel_during_precopy_parallel_connections() {
        _test_live_migration_tcp_cancellation(
            TestCancellationStrategy::MultiConnectionAfterPrecopy,
        );
    }

    // TODO: Add test of live upgrade paused vm after cloud-hypervisor-static
    // version is updated.
    #[test]
    fn test_live_upgrade_basic() {
        _test_live_migration(true, false, false);
    }

    #[test]
    fn test_live_upgrade_memfds() {
        _test_live_migration(true, true, false);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_live_migration_with_landlock() {
        _test_live_migration_with_landlock();
    }

    fn _test_live_migration_virtio_fs(memfds: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let shared_dir = guest.tmp_dir.as_path().join("virtiofs_shared");
        fs::create_dir(&shared_dir).unwrap();

        let (daemon_child, virtiofsd_socket_path) =
            prepare_virtiofsd(&guest.tmp_dir, shared_dir.to_str().unwrap());

        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let src_event_path = temp_event_monitor_path(&guest.tmp_dir);
        // Start the source VM
        let mut src_child = GuestCommand::new(&guest)
            .args(["--api-socket", &src_api_socket])
            .args(["--event-monitor", format!("path={src_event_path}").as_str()])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=512M,shared=on"])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args([
                "--fs",
                format!("socket={virtiofsd_socket_path},tag=myfs,num_queues=1,queue_size=1024")
                    .as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Start the destination VMs: first an aborted migration to failed_dest,
        // then source -> dest -> dest2 so both failed-migration recovery and
        // migrating a restored vhost-user device are exercised.
        let mut failed_dest_api_socket = temp_api_path(&guest.tmp_dir);
        failed_dest_api_socket.push_str(".failed_dest");
        let failed_dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &failed_dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        // Each migration makes the sending VM save DEVICE_STATE and then
        // disconnect, causing its virtiofsd to exit. The receiving VM needs a
        // fresh virtiofsd to load DEVICE_STATE, so keep replacing the daemon
        // whenever it exits until the test is done. The socket file is
        // removed before each migration so the receiving VM cannot
        // accidentally connect to the old instance.
        let daemon = Arc::new(Mutex::new(daemon_child));
        let stop = Arc::new(AtomicBool::new(false));
        let hold_respawn = Arc::new(AtomicBool::new(false));
        let monitor = {
            let daemon = Arc::clone(&daemon);
            let stop = Arc::clone(&stop);
            let hold_respawn = Arc::clone(&hold_respawn);
            let socket_path = virtiofsd_socket_path.clone();
            let shared_dir = shared_dir.to_str().unwrap().to_string();
            thread::spawn(move || {
                loop {
                    // Checked under the lock, so a daemon killed by
                    // stop_daemon() is never mistaken for one that exited
                    // after a migration.
                    let mut daemon = daemon.lock().unwrap();
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if !hold_respawn.load(Ordering::SeqCst)
                        && matches!(daemon.try_wait(), Ok(Some(_)))
                    {
                        let mut path = dirs::home_dir().unwrap();
                        path.push("workloads");
                        path.push("virtiofsd");
                        *daemon = Command::new(path)
                            .args(["--shared-dir", &shared_dir])
                            .args(["--socket-path", &socket_path])
                            .args(["--cache", "never"])
                            .args(["--tag", "myfs"])
                            .spawn()
                            .unwrap();
                        wait_for_virtiofsd_socket(&socket_path);
                    }
                    drop(daemon);
                    thread::sleep(Duration::from_millis(100));
                }
            })
        };
        let stop_daemon = || {
            let mut daemon = daemon.lock().unwrap();
            stop.store(true, Ordering::SeqCst);
            let _ = daemon.kill();
            let _ = daemon.wait();
        };

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Mount virtiofs and verify it works
            guest
                .ssh_command("mkdir -p mount_dir && sudo mount -t virtiofs myfs mount_dir/")
                .unwrap();

            // Write a test file through virtiofs before migration
            guest
                .ssh_command(
                    "sudo bash -c 'echo pre_migration_data > mount_dir/migration_test_file'",
                )
                .unwrap();

            // Verify the file is accessible
            assert_eq!(
                guest
                    .ssh_command("cat mount_dir/migration_test_file")
                    .unwrap()
                    .trim(),
                "pre_migration_data"
            );

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&src_api_socket);

            // Fail a migration during destination restore, after the source has
            // saved DEVICE_STATE and released its virtiofsd socket.
            {
                let _guard = daemon.lock().unwrap();
                hold_respawn.store(true, Ordering::SeqCst);
            }
            let _ = fs::remove_file(&virtiofsd_socket_path);
            let reject_listener = UnixListener::bind(&virtiofsd_socket_path).unwrap();
            let reject = {
                let socket_path = virtiofsd_socket_path.clone();
                let hold_respawn = Arc::clone(&hold_respawn);
                thread::spawn(move || {
                    let (mut stream, _) = reject_listener.accept().unwrap();
                    let _ = fs::remove_file(&socket_path);
                    hold_respawn.store(false, Ordering::SeqCst);

                    let mut requests = [0u8; 24];
                    stream.read_exact(&mut requests).unwrap();
                    let mut reply = [0u8; 20];
                    // Reply to GET_FEATURES (1) with version 1 | REPLY (5),
                    // payload size 8, and 0 features so restore fails
                    // immediately without retrying.
                    reply[0..4].copy_from_slice(&1u32.to_ne_bytes());
                    reply[4..8].copy_from_slice(&5u32.to_ne_bytes());
                    reply[8..12].copy_from_slice(&8u32.to_ne_bytes());
                    stream.write_all(&reply).unwrap();
                })
            };

            let failed_migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration-failed.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                !start_live_migration(
                    &failed_migration_socket,
                    &src_api_socket,
                    &failed_dest_api_socket,
                    memfds,
                    false,
                    false
                ),
                "Migration with an incompatible destination backend should fail."
            );
            reject.join().unwrap();

            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &["migration-failed"],
                &src_event_path
            ));
            assert_eq!(vm_state(&src_api_socket), "Running");

            // Uncached reads and writes verify the source reconnected and
            // restored its FUSE session on the replacement virtiofsd.
            assert_eq!(
                guest
                    .ssh_command("cat mount_dir/migration_test_file")
                    .unwrap()
                    .trim(),
                "pre_migration_data"
            );
            guest
                .ssh_command(
                    "sudo bash -c 'echo failed_migration_data > mount_dir/failed_migration_file'",
                )
                .unwrap();
            assert_eq!(
                fs::read_to_string(shared_dir.join("failed_migration_file"))
                    .unwrap()
                    .trim(),
                "failed_migration_data"
            );

            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            // Remove the socket so the destination cannot connect to
            // the old virtiofsd (which is still running).  The source's
            // existing connection uses an already-accepted fd.
            let _ = fs::remove_file(&virtiofsd_socket_path);

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    memfds,
                    false,
                    false
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            stop_daemon();
            print_and_panic(
                src_child,
                dest_child,
                Some(failed_dest_child),
                "Error occurred during live-migration with virtio-fs",
            );
        }

        let mut failed_dest_child = failed_dest_child;
        let _ = failed_dest_child.kill();
        let _ = failed_dest_child.wait();

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            stop_daemon();
            print_and_panic(
                src_child,
                dest_child,
                None,
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration checks
        let r = panic::catch_unwind(|| {
            // Verify virtiofs still works after migration
            // Read the files written before and after the failed migration
            assert_eq!(
                guest
                    .ssh_command("cat mount_dir/migration_test_file")
                    .unwrap()
                    .trim(),
                "pre_migration_data"
            );
            assert_eq!(
                guest
                    .ssh_command("cat mount_dir/failed_migration_file")
                    .unwrap()
                    .trim(),
                "failed_migration_data"
            );

            // Write a new file after migration
            guest
                .ssh_command(
                    "sudo bash -c 'echo post_migration_data > mount_dir/post_migration_file'",
                )
                .unwrap();

            // Verify the new file exists on the host
            let post_content = fs::read_to_string(shared_dir.join("post_migration_file")).unwrap();
            assert_eq!(post_content.trim(), "post_migration_data");

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&dest_api_socket);
        });

        if r.is_err() {
            stop_daemon();
            let _ = dest_child.kill();
            let dest_output = dest_child.wait_with_output().unwrap();
            handle_child_output(r, &dest_output);
            return;
        }

        // Migrate the restored VM once more, dest -> dest2
        let mut dest2_api_socket = temp_api_path(&guest.tmp_dir);
        dest2_api_socket.push_str(".dest2");
        let mut dest2_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest2_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration-2.sock")
                    .to_str()
                    .unwrap(),
            );

            let _ = fs::remove_file(&virtiofsd_socket_path);

            // Wait for the VMM to create its API socket
            let deadline = Instant::now() + Duration::from_secs(10);
            while !Path::new(&dest2_api_socket).exists() {
                assert!(
                    Instant::now() < deadline,
                    "dest2 API socket did not appear within 10s"
                );
                thread::sleep(Duration::from_millis(50));
            }

            assert!(
                start_live_migration(
                    &migration_socket,
                    &dest_api_socket,
                    &dest2_api_socket,
                    memfds,
                    false,
                    false
                ),
                "Unsuccessful second 'send-migration' or 'receive-migration'."
            );
        });

        if r.is_err() {
            stop_daemon();
            print_and_panic(
                dest_child,
                dest2_child,
                None,
                "Error occurred during the second live-migration with virtio-fs",
            );
        }

        let dest_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(dest_child.try_wait(), Ok(Some(_)))
        }) && dest_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !dest_exited_ok {
            stop_daemon();
            print_and_panic(
                dest_child,
                dest2_child,
                None,
                "first destination VM was not terminated successfully.",
            );
        }

        let r = panic::catch_unwind(|| {
            assert_eq!(
                guest
                    .ssh_command("cat mount_dir/post_migration_file")
                    .unwrap()
                    .trim(),
                "post_migration_data"
            );

            guest
                .ssh_command(
                    "sudo bash -c 'echo second_migration_data > mount_dir/second_migration_file'",
                )
                .unwrap();

            let content = fs::read_to_string(shared_dir.join("second_migration_file")).unwrap();
            assert_eq!(content.trim(), "second_migration_data");
        });

        // Clean up
        stop_daemon();
        monitor.join().unwrap();
        let _ = dest2_child.kill();
        let dest2_output = dest2_child.wait_with_output().unwrap();
        let _ = fs::remove_file(shared_dir.join("migration_test_file"));
        let _ = fs::remove_file(shared_dir.join("failed_migration_file"));
        let _ = fs::remove_file(shared_dir.join("post_migration_file"));
        let _ = fs::remove_file(shared_dir.join("second_migration_file"));

        handle_child_output(r, &dest2_output);
    }

    #[test]
    fn test_live_migration_virtio_fs() {
        _test_live_migration_virtio_fs(false);
    }

    #[test]
    fn test_live_migration_virtio_fs_memfds() {
        _test_live_migration_virtio_fs(true);
    }

    fn _test_live_migration_balloon(upgrade_test: bool, memfds: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );

        let memory_param: &[&str] = if memfds {
            &[
                "--memory",
                "size=4G,hotplug_method=virtio-mem,hotplug_size=8G,shared=on",
                "--balloon",
                "size=0",
            ]
        } else {
            &[
                "--memory",
                "size=4G,hotplug_method=virtio-mem,hotplug_size=8G",
                "--balloon",
                "size=0",
            ]
        };

        let boot_vcpus = 2;
        let max_vcpus = 4;

        let pmem_temp_file = pmem_backing_file(128 << 20);
        Command::new("mkfs.ext4")
            .arg(pmem_temp_file.as_path())
            .output()
            .expect("Expect creating disk image to succeed");
        let pmem_path = String::from("/dev/pmem0");

        // Start the source VM
        let src_vm_path = if upgrade_test {
            cloud_hypervisor_release_path()
        } else {
            clh_command("cloud-hypervisor")
        };
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);
        src_vm_cmd
            .args([
                "--cpus",
                format!(
                    "boot={boot_vcpus},max={max_vcpus}{}",
                    if cfg!(target_arch = "aarch64") {
                        ",nested=off"
                    } else {
                        ""
                    }
                )
                .as_str(),
            ])
            .args(memory_param)
            .default_kernel_cmdline()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args([
                "--pmem",
                format!("file={}", pmem_temp_file.as_path().to_str().unwrap(),).as_str(),
            ]);
        if upgrade_test {
            src_vm_cmd.args(["--seccomp", "false"]);
        }
        src_vm_cmd.default_disks();
        let mut src_child = src_vm_cmd.capture_output().spawn().unwrap();

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Make sure the source VM is functional
            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);

            // Check the guest RAM
            assert!(guest.get_total_memory().unwrap_or_default() > 3_840_000);
            // Increase the guest RAM
            resize_command(&src_api_socket, None, Some(6 << 30), None, None);
            assert!(wait_until(Duration::from_secs(30), || {
                guest.get_total_memory().unwrap_or_default() > 5_760_000
            }));
            assert!(guest.get_total_memory().unwrap_or_default() > 5_760_000);
            // Use balloon to remove RAM from the VM
            resize_command(&src_api_socket, None, None, Some(1 << 30), None);
            assert!(wait_until(Duration::from_secs(5), || {
                let total_memory = guest.get_total_memory().unwrap_or_default();
                total_memory > 4_800_000 && total_memory < 5_760_000
            }));
            let total_memory = guest.get_total_memory().unwrap_or_default();
            assert!(total_memory > 4_800_000);
            assert!(total_memory < 5_760_000);

            // Check the guest virtio-devices, e.g. block, rng, console, and net
            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&src_api_socket);

            // Start the live-migration
            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    memfds,
                    false,
                    upgrade_test
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration check to make sure the destination VM is functional
        let r = panic::catch_unwind(|| {
            // Perform same checks to validate VM has been properly migrated
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 3_840_000);

            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            // Perform checks on guest RAM using balloon
            let total_memory = guest.get_total_memory().unwrap_or_default();
            assert!(total_memory > 4_800_000);
            assert!(total_memory < 5_760_000);
            // Deflate balloon to restore entire RAM to the VM
            resize_command(&dest_api_socket, None, None, Some(0), None);
            thread::sleep(Duration::new(5, 0));
            assert!(guest.get_total_memory().unwrap_or_default() > 5_760_000);
            // Decrease guest RAM with virtio-mem
            resize_command(&dest_api_socket, None, Some(5 << 30), None, None);
            thread::sleep(Duration::new(5, 0));
            let total_memory = guest.get_total_memory().unwrap_or_default();
            assert!(total_memory > 4_800_000);
            assert!(total_memory < 5_760_000);

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&dest_api_socket);
        });

        // Clean-up the destination VM and make sure it terminated correctly
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);

        // Check the destination VM has the expected 'console_text' from its output
        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&dest_output.stdout).contains(&console_text));
        });
        handle_child_output(r, &dest_output);
    }

    #[test]
    fn test_live_migration_balloon() {
        _test_live_migration_balloon(false, false);
    }

    #[test]
    fn test_live_migration_balloon_memfds() {
        _test_live_migration_balloon(false, true);
    }

    #[test]
    fn test_live_upgrade_balloon() {
        _test_live_migration_balloon(true, false);
    }

    #[test]
    fn test_live_upgrade_balloon_memfds() {
        _test_live_migration_balloon(true, true);
    }

    fn _test_live_migration_numa(upgrade_test: bool, memfds: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );

        let memory_param: &[&str] = if memfds {
            &[
                "--memory",
                "size=0,hotplug_method=virtio-mem,shared=on",
                "--memory-zone",
                "id=mem0,size=1G,hotplug_size=4G,shared=on",
                "id=mem1,size=1G,hotplug_size=4G,shared=on",
                "id=mem2,size=2G,hotplug_size=4G,shared=on",
                "--numa",
                "guest_numa_id=0,cpus=[0-2,9],distances=[1@15,2@20],memory_zones=mem0",
                "guest_numa_id=1,cpus=[3-4,6-8],distances=[0@20,2@25],memory_zones=mem1",
                "guest_numa_id=2,cpus=[5,10-11],distances=[0@25,1@30],memory_zones=mem2",
            ]
        } else {
            &[
                "--memory",
                "size=0,hotplug_method=virtio-mem",
                "--memory-zone",
                "id=mem0,size=1G,hotplug_size=4G",
                "id=mem1,size=1G,hotplug_size=4G",
                "id=mem2,size=2G,hotplug_size=4G",
                "--numa",
                "guest_numa_id=0,cpus=[0-2,9],distances=[1@15,2@20],memory_zones=mem0",
                "guest_numa_id=1,cpus=[3-4,6-8],distances=[0@20,2@25],memory_zones=mem1",
                "guest_numa_id=2,cpus=[5,10-11],distances=[0@25,1@30],memory_zones=mem2",
            ]
        };

        let boot_vcpus = 6;
        let max_vcpus = 12;

        let pmem_temp_file = pmem_backing_file(128 << 20);
        Command::new("mkfs.ext4")
            .arg(pmem_temp_file.as_path())
            .output()
            .expect("Expect creating disk image to succeed");
        let pmem_path = String::from("/dev/pmem0");

        // Start the source VM
        let src_vm_path = if upgrade_test {
            cloud_hypervisor_release_path()
        } else {
            clh_command("cloud-hypervisor")
        };
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);
        src_vm_cmd
            .args([
                "--cpus",
                format!(
                    "boot={boot_vcpus},max={max_vcpus}{}",
                    if cfg!(target_arch = "aarch64") {
                        ",nested=off"
                    } else {
                        ""
                    }
                )
                .as_str(),
            ])
            .args(memory_param)
            .default_kernel_cmdline()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args([
                "--pmem",
                format!("file={}", pmem_temp_file.as_path().to_str().unwrap(),).as_str(),
            ]);
        if upgrade_test {
            src_vm_cmd.args(["--seccomp", "false"]);
        }
        src_vm_cmd.default_disks();
        let mut src_child = src_vm_cmd.capture_output().spawn().unwrap();

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Make sure the source VM is functional
            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);

            // Check the guest RAM
            assert!(guest.get_total_memory().unwrap_or_default() > 2_880_000);

            // Check the guest virtio-devices, e.g. block, rng, console, and net
            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            // Check the NUMA parameters are applied correctly and resize
            // each zone to test the case where we migrate a VM with the
            // virtio-mem regions being used.
            {
                guest.check_numa_common(
                    Some(&[960_000, 960_000, 1_920_000]),
                    Some(&[&[0, 1, 2], &[3, 4], &[5]]),
                    Some(&["10 15 20", "20 10 25", "25 30 10"]),
                );

                // AArch64 currently does not support hotplug, and therefore we only
                // test hotplug-related function on x86_64 here.
                #[cfg(target_arch = "x86_64")]
                {
                    guest.enable_memory_hotplug();

                    // Resize every memory zone and check each associated NUMA node
                    // has been assigned the right amount of memory.
                    resize_zone_command(&src_api_socket, "mem0", "2G");
                    resize_zone_command(&src_api_socket, "mem1", "2G");
                    resize_zone_command(&src_api_socket, "mem2", "3G");

                    guest.check_numa_common(Some(&[1_920_000, 1_920_000, 1_920_000]), None, None);
                }
            }

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&src_api_socket);

            // Start the live-migration
            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    memfds,
                    false,
                    upgrade_test
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration check to make sure the destination VM is functional
        let r = panic::catch_unwind(|| {
            // Perform same checks to validate VM has been properly migrated
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            #[cfg(target_arch = "x86_64")]
            assert!(guest.get_total_memory().unwrap_or_default() > 6_720_000);
            #[cfg(target_arch = "aarch64")]
            assert!(guest.get_total_memory().unwrap_or_default() > 3_840_000);

            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            // Perform NUMA related checks
            {
                #[cfg(target_arch = "aarch64")]
                {
                    guest.check_numa_common(
                        Some(&[960_000, 960_000, 1_920_000]),
                        Some(&[&[0, 1, 2], &[3, 4], &[5]]),
                        Some(&["10 15 20", "20 10 25", "25 30 10"]),
                    );
                }

                // AArch64 currently does not support hotplug, and therefore we only
                // test hotplug-related function on x86_64 here.
                #[cfg(target_arch = "x86_64")]
                {
                    guest.check_numa_common(
                        Some(&[1_920_000, 1_920_000, 2_880_000]),
                        Some(&[&[0, 1, 2], &[3, 4], &[5]]),
                        Some(&["10 15 20", "20 10 25", "25 30 10"]),
                    );

                    guest.enable_memory_hotplug();

                    // Resize every memory zone and check each associated NUMA node
                    // has been assigned the right amount of memory.
                    resize_zone_command(&dest_api_socket, "mem0", "4G");
                    resize_zone_command(&dest_api_socket, "mem1", "4G");
                    resize_zone_command(&dest_api_socket, "mem2", "4G");
                    // Resize to the maximum amount of CPUs and check each NUMA
                    // node has been assigned the right CPUs set.
                    resize_command(&dest_api_socket, Some(max_vcpus), None, None, None);

                    guest.check_numa_common(
                        Some(&[3_840_000, 3_840_000, 3_840_000]),
                        Some(&[&[0, 1, 2, 9], &[3, 4, 6, 7, 8], &[5, 10, 11]]),
                        None,
                    );
                }
            }

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&dest_api_socket);
        });

        // Clean-up the destination VM and make sure it terminated correctly
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);

        // Check the destination VM has the expected 'console_text' from its output
        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&dest_output.stdout).contains(&console_text));
        });
        handle_child_output(r, &dest_output);
    }

    #[test]
    fn test_live_migration_numa() {
        _test_live_migration_numa(false, false);
    }

    #[test]
    fn test_live_migration_numa_memfds() {
        _test_live_migration_numa(false, true);
    }

    #[test]
    fn test_live_upgrade_numa() {
        _test_live_migration_numa(true, false);
    }

    #[test]
    fn test_live_upgrade_numa_memfds() {
        _test_live_migration_numa(true, true);
    }

    fn _test_live_migration_watchdog(upgrade_test: bool, memfds: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );

        let memory_param: &[&str] = if memfds {
            &["--memory", "size=1500M,shared=on"]
        } else {
            &["--memory", "size=1500M"]
        };

        let boot_vcpus = 2;
        let max_vcpus = 4;

        let pmem_temp_file = pmem_backing_file(128 << 20);
        Command::new("mkfs.ext4")
            .arg(pmem_temp_file.as_path())
            .output()
            .expect("Expect creating disk image to succeed");
        let pmem_path = String::from("/dev/pmem0");

        // Start the source VM
        let src_vm_path = if upgrade_test {
            cloud_hypervisor_release_path()
        } else {
            clh_command("cloud-hypervisor")
        };
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);
        src_vm_cmd
            .args([
                "--cpus",
                format!("boot={boot_vcpus},max={max_vcpus}").as_str(),
            ])
            .args(memory_param)
            .default_kernel_cmdline()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args([
                "--pmem",
                format!("file={}", pmem_temp_file.as_path().to_str().unwrap(),).as_str(),
            ])
            .args(["--watchdog"]);
        if upgrade_test {
            src_vm_cmd.args(["--seccomp", "false"]);
        }
        src_vm_cmd.default_disks();
        let mut src_child = src_vm_cmd.capture_output().spawn().unwrap();

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Make sure the source VM is functional
            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            // Check the guest RAM
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);
            // Check the guest virtio-devices, e.g. block, rng, console, and net
            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            // Enable watchdog and ensure its functional
            let expected_reboot_count = 1;
            // Enable the watchdog with a 15s timeout
            enable_guest_watchdog(&guest, 15);

            assert_eq!(get_reboot_count(&guest), expected_reboot_count);
            assert_eq!(
                guest
                    .ssh_command("sudo journalctl | grep -c -- \"Watchdog started\"")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );
            // Allow some normal time to elapse to check we don't get spurious reboots
            thread::sleep(Duration::new(40, 0));
            // Check no reboot
            assert_eq!(get_reboot_count(&guest), expected_reboot_count);

            // Start the live-migration
            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    memfds,
                    false,
                    upgrade_test
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration check to make sure the destination VM is functional
        let r = panic::catch_unwind(|| {
            // Perform same checks to validate VM has been properly migrated
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 1_400_000);

            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            // Perform checks on watchdog
            let mut expected_reboot_count = 1;

            // Allow some normal time to elapse to check we don't get spurious reboots
            thread::sleep(Duration::new(40, 0));
            // Check no reboot
            assert_eq!(get_reboot_count(&guest), expected_reboot_count);

            // Trigger a panic (sync first). We need to do this inside a screen with a delay so the SSH command returns.
            guest.ssh_command("screen -dmS reboot sh -c \"sleep 5; echo s | tee /proc/sysrq-trigger; echo c | sudo tee /proc/sysrq-trigger\"").unwrap();
            // Allow some time for the watchdog to trigger (max 30s) and reboot to happen
            guest.wait_vm_boot_custom_timeout(120).unwrap();
            // Check a reboot is triggered by the watchdog
            expected_reboot_count += 1;
            assert_eq!(get_reboot_count(&guest), expected_reboot_count);

            #[cfg(target_arch = "x86_64")]
            {
                // Now pause the VM and remain offline for 30s
                assert!(remote_command(&dest_api_socket, "pause", None));
                thread::sleep(Duration::new(30, 0));
                assert!(remote_command(&dest_api_socket, "resume", None));

                // Check no reboot
                assert_eq!(get_reboot_count(&guest), expected_reboot_count);
            }
        });

        // Clean-up the destination VM and make sure it terminated correctly
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);

        // Check the destination VM has the expected 'console_text' from its output
        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&dest_output.stdout).contains(&console_text));
        });
        handle_child_output(r, &dest_output);
    }

    #[test]
    fn test_watchdog() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        _test_watchdog(&guest);
    }

    #[test]
    fn test_live_migration_watchdog() {
        _test_live_migration_watchdog(false, false);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_memory_mergeable_on() {
        test_memory_mergeable(true);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_uffd_hugepage_zone() {
        if !exec_host_command_status(
            "grep -q '^Hugepagesize:[[:space:]]*2048 kB' /proc/meminfo && test $(awk '/HugePages_Free/ {print $2}' /proc/meminfo) -ge 256",
        )
        .success()
        {
            println!("SKIPPED: not enough free 2MiB hugepages for UFFD restore test");
            return;
        }

        // reserve=on opts the hugepage-backed zone out of MAP_NORESERVE, so
        // the 2MiB pages are reserved from the pool at mmap time. Hugepages
        // are the most likely place to want this, and exercising it here keeps
        // the reserve path covered across both the source boot and the
        // demand-paged UFFD restore. The skip guard above already requires the
        // 256 free pages this zone needs, and the source VM is killed before
        // restore, so the pool only ever has to back one VM at a time.
        snapshot_restore_common::_test_snapshot_restore_uffd(
            "size=0",
            &["id=mem0,size=512M,hugepages=on,hugepage_size=2M,reserve=on"],
            480_000,
            None,
        );
    }

    #[test]
    fn test_snapshot_restore_virtio_fs() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let kernel_path = direct_kernel_boot_path();

        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));

        let shared_dir = guest.tmp_dir.as_path().join("virtiofs_shared");
        fs::create_dir(&shared_dir).unwrap();
        fs::write(shared_dir.join("file1"), "foo\n").unwrap();

        let (mut daemon_child, virtiofsd_socket_path) =
            prepare_virtiofsd(&guest.tmp_dir, shared_dir.to_str().unwrap());

        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_source])
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=512M,shared=on"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .default_disks()
            .default_net()
            .args([
                "--fs",
                format!("socket={virtiofsd_socket_path},tag=myfs,num_queues=1,queue_size=1024")
                    .as_str(),
            ])
            .args(["--cmdline", DIRECT_KERNEL_BOOT_CMDLINE])
            .capture_output()
            .spawn()
            .unwrap();

        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Mount virtiofs and write a test file
            guest
                .ssh_command("mkdir -p mount_dir && sudo mount -t virtiofs myfs mount_dir/")
                .unwrap();

            // Verify the shared directory is accessible
            assert_eq!(
                guest.ssh_command("cat mount_dir/file1").unwrap().trim(),
                "foo"
            );

            // Write a file from the guest
            guest
                .ssh_command(
                    "sudo bash -c 'echo snapshot_test_data > mount_dir/snapshot_test_file'",
                )
                .unwrap();
            snapshot_restore_common::snapshot_and_check_events(
                &api_socket_source,
                &snapshot_dir,
                &event_path,
            );
        });

        // Shutdown the source VM
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        // Kill the old virtiofsd
        let _ = daemon_child.kill();
        let _ = daemon_child.wait();

        // Start a fresh virtiofsd (reusing the same socket path)
        let (mut daemon_child, _) = prepare_virtiofsd(&guest.tmp_dir, shared_dir.to_str().unwrap());

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = format!("{}.2", temp_event_monitor_path(&guest.tmp_dir));

        // Restore the VM from the snapshot
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--event-monitor",
                format!("path={event_path_restored}").as_str(),
            ])
            .args([
                "--restore",
                format!("source_url=file://{snapshot_dir}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Wait for the VM to be restored
        assert!(wait_until(Duration::from_secs(30), || {
            remote_command(&api_socket_restored, "info", None)
        }));

        let latest_events = [&MetaEvent {
            event: "restored".to_string(),
            device_id: None,
        }];
        assert!(wait_for_latest_events_exact(
            Duration::from_secs(30),
            &latest_events,
            &event_path_restored
        ));

        // Remove the snapshot dir
        let _ = remove_dir_all(snapshot_dir.as_str());

        let r = panic::catch_unwind(|| {
            // Resume the VM
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored,
                "info",
                None
            )));
            assert!(remote_command(&api_socket_restored, "resume", None));
            thread::sleep(Duration::new(5, 0));

            // Verify virtiofs still works after restore
            // Read the file written before snapshot
            assert_eq!(
                guest
                    .ssh_command("cat mount_dir/snapshot_test_file")
                    .unwrap()
                    .trim(),
                "snapshot_test_data"
            );

            // Read the pre-existing shared file
            assert_eq!(
                guest.ssh_command("cat mount_dir/file1").unwrap().trim(),
                "foo"
            );

            // Write a new file after restore
            guest
                .ssh_command("sudo bash -c 'echo post_restore_data > mount_dir/post_restore_file'")
                .unwrap();

            // Verify the new file exists on the host
            let post_restore_content =
                fs::read_to_string(shared_dir.join("post_restore_file")).unwrap();
            assert_eq!(post_restore_content.trim(), "post_restore_data");
        });

        // Shutdown the target VM
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        // Clean up virtiofsd
        let _ = daemon_child.kill();
        let _ = daemon_child.wait();
    }

    // One rx-* entry on the host per attached tap queue.
    fn attached_tap_queues(tap_name: &str) -> usize {
        fs::read_dir(format!("/sys/class/net/{tap_name}/queues"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("rx-")
            })
            .count()
    }

    // Name of the guest interface with this MAC.
    fn guest_iface(guest: &Guest, mac: &str) -> String {
        guest
            .ssh_command(&format!(
                "basename \"$(dirname \"$(grep -lx {mac} /sys/class/net/*/address)\")\""
            ))
            .unwrap()
            .trim()
            .to_string()
    }

    // Receive queues the guest driver is using on the interface.
    fn guest_rx_queues(guest: &Guest, iface: &str) -> usize {
        guest
            .ssh_command(&format!("ls /sys/class/net/{iface}/queues | grep -c rx-"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn test_snapshot_restore_net_queue_pairs() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let kernel_path = direct_kernel_boot_path();

        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));

        let net_id = "net123";
        // Four pairs need four vCPUs, but with one CPU online the guest
        // negotiates a single pair.
        let num_queue_pairs: usize = 4;
        // use a name that does not conflict with tap dev created from other tests
        let tap_name = "chtap998";
        use std::str::FromStr;
        let open_taps = || {
            net_util::open_tap(
                Some(tap_name),
                Some(IpAddr::V4(
                    Ipv4Addr::from_str(&guest.network.host_ip0).unwrap(),
                )),
                None,
                None,
                None,
                num_queue_pairs,
                Some(libc::O_RDWR | libc::O_NONBLOCK),
            )
            .unwrap()
        };
        let fd_list = |taps: &[net_util::Tap]| {
            taps.iter()
                .map(|tap| tap.as_raw_fd().to_string())
                .collect::<Vec<_>>()
                .join(",")
        };

        let taps = open_taps();
        let net_params = format!(
            "id={},fd=[{}],mac={},ip={},mask=255.255.255.128,num_queues={}",
            net_id,
            fd_list(&taps),
            guest.network.guest_mac0,
            guest.network.host_ip0,
            num_queue_pairs * 2
        );

        let cloudinit_params = format!(
            "path={},iommu=on,image_type=raw",
            guest.disk_config.disk(DiskType::CloudInit).unwrap()
        );

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_source])
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=512M"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args([
                "--disk",
                format!(
                    "path={},image_type=raw",
                    guest.disk_config.disk(DiskType::OperatingSystem).unwrap()
                )
                .as_str(),
                cloudinit_params.as_str(),
            ])
            .args(["--net", net_params.as_str()])
            .args([
                "--cmdline",
                format!("{DIRECT_KERNEL_BOOT_CMDLINE} maxcpus=1").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            let iface = guest_iface(&guest, &guest.network.guest_mac0);

            // One pair negotiated, so one tap queue attached out of four.
            assert_eq!(guest_rx_queues(&guest, &iface), 1);
            assert_eq!(attached_tap_queues(tap_name), 1);

            // Raise it through the control queue to a value that is neither the
            // default nor the maximum, for the restore to preserve.
            guest
                .ssh_command(&format!("sudo ethtool -L {iface} combined 3"))
                .unwrap();
            assert_eq!(guest_rx_queues(&guest, &iface), 3);
            assert_eq!(attached_tap_queues(tap_name), 3);

            assert!(remote_command(&api_socket_source, "pause", None));
            assert!(remote_command(
                &api_socket_source,
                "snapshot",
                Some(format!("file://{snapshot_dir}").as_str()),
            ));
        });

        // CH holds its own copies; drop ours so the tap goes away with the VM.
        drop(taps);
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = temp_event_monitor_path(&guest.tmp_dir);

        // Restore the VM from the snapshot
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args(["--event-monitor", &format!("path={event_path_restored}")])
            .capture_output()
            .spawn()
            .unwrap();

        let taps = open_taps();
        let restore_params = format!(
            "source_url=file://{},net_fds=[{}@[{}]]",
            snapshot_dir,
            net_id,
            fd_list(&taps)
        );

        let r = panic::catch_unwind(|| {
            assert!(wait_for_sequential_events_str(
                Duration::from_secs(30),
                &["started"],
                &event_path_restored,
            ));

            // A fresh tap comes with every queue attached.
            assert_eq!(attached_tap_queues(tap_name), num_queue_pairs);

            assert!(remote_command(
                &api_socket_restored,
                "restore",
                Some(restore_params.as_str())
            ));

            // Wait for the VM to be restored
            assert!(wait_until(Duration::from_secs(20), || {
                remote_command(&api_socket_restored, "info", None)
            }));

            assert!(remote_command(&api_socket_restored, "resume", None));

            // The guest did not renegotiate, and the device kept its count.
            let iface = guest_iface(&guest, &guest.network.guest_mac0);
            assert_eq!(guest_rx_queues(&guest, &iface), 3);
            assert_eq!(attached_tap_queues(tap_name), 3);

            // A reboot rebuilds the device on the same taps, and the driver starts
            // over at one pair.
            guest.reboot_linux(0);
            assert_eq!(guest_rx_queues(&guest, &iface), 1);
            assert_eq!(attached_tap_queues(tap_name), 1);
        });

        let _ = remove_dir_all(snapshot_dir.as_str());

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(target_arch = "riscv64"))]
    fn test_fw_cfg_snapshot_restore() {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let api_socket = temp_api_path(&guest.tmp_dir);
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);
        let file = guest.tmp_dir.as_path().join("fw-cfg-item");
        fs::write(&file, "snapshot contents").unwrap();
        let mut memory = guest.default_memory_string();
        if cfg!(target_arch = "x86_64") {
            memory.push_str(",hotplug_method=virtio-mem,hotplug_size=2G,hotplugged_size=128M");
        }
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .default_cpus()
            .args(["--memory", &memory])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args([
                "--fw-cfg-config",
                &format!(
                    "initramfs=off,items=[name=opt/test,file={}]",
                    file.display()
                ),
            ])
            .capture_output()
            .spawn()
            .unwrap();
        let read_item = "sudo cat /sys/firmware/qemu_fw_cfg/by_name/opt/test/raw";
        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert_eq!(guest.ssh_command(read_item).unwrap(), "snapshot contents");
            #[cfg(target_arch = "x86_64")]
            guest
                .ssh_command(
                    "sudo cp /sys/firmware/qemu_fw_cfg/by_name/etc/e820/raw /tmp/boot-e820",
                )
                .unwrap();
            assert!(remote_command(&api_socket, "pause", None));
            assert!(remote_command(
                &api_socket,
                "snapshot",
                Some(&format!("file://{snapshot_dir}"))
            ));
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let event_path_restored = temp_event_monitor_path(&guest.tmp_dir);
        let mut child = GuestCommand::new(&guest)
            .args(["--event-monitor", &format!("path={event_path_restored}")])
            .args([
                "--restore",
                &format!("source_url=file://{snapshot_dir},resume=on"),
            ])
            .capture_output()
            .spawn()
            .unwrap();
        let r = panic::catch_unwind(|| {
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["resumed"],
                &event_path_restored,
            ));
            guest.wait_for_ssh(Duration::from_secs(30)).unwrap();
            assert_eq!(
                guest.ssh_command(read_item).unwrap(),
                "snapshot contents",
                "Restored fw_cfg content should equal the original content"
            );
            #[cfg(target_arch = "x86_64")]
            ssh_command_ip(
                "sudo cmp /tmp/boot-e820 /sys/firmware/qemu_fw_cfg/by_name/etc/e820/raw",
                &guest.network.guest_ip0,
                1,
                0,
            )
            .unwrap();
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(target_arch = "riscv64"))]
    fn test_fw_cfg() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut cmd = GuestCommand::new(&guest);

        let kernel_path = direct_kernel_boot_path();
        let cmd_line = DIRECT_KERNEL_BOOT_CMDLINE;

        let test_file = guest.tmp_dir.as_path().join("test-file");
        fs::write(&test_file, "test-file-content").unwrap();

        cmd.args(["--cpus", "boot=4"])
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args(["--cmdline", cmd_line])
            .default_disks()
            .default_net()
            .args([
                "--fw-cfg-config",
                &format!(
                    "initramfs=off,items=[name=opt/org.test/test-file,file={}]",
                    test_file.to_str().unwrap()
                ),
            ])
            .capture_output();

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            // Wait a while for guest
            thread::sleep(Duration::new(3, 0));
            let result = guest
                .ssh_command(
                    "sudo cat /sys/firmware/qemu_fw_cfg/by_name/opt/org.test/test-file/raw",
                )
                .unwrap();
            assert_eq!(result, "test-file-content");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn test_firmware_kernel_boot_disk_hotplug() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let test_disk_path = guest.tmp_dir.as_path().join("hotplug.raw");
        File::create(&test_disk_path)
            .unwrap()
            .set_len(16 << 20)
            .unwrap();

        let cmdline = format!("{DIRECT_KERNEL_BOOT_CMDLINE} fw_cfg_kernel_boot=1");
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory()
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args(["--cmdline", &cmdline])
            .args(["--fw-cfg-config", "initramfs=off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            guest
                .ssh_command("grep -qw fw_cfg_kernel_boot=1 /proc/cmdline")
                .unwrap();
            guest
                .ssh_command("test -f /sys/firmware/acpi/tables/DSDT")
                .unwrap();
            guest.ssh_command("test ! -e /dev/vdc").unwrap();

            let (cmd_success, cmd_output, cmd_error) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some(
                    format!(
                        "path={},id=test0,readonly=true,image_type=raw",
                        test_disk_path.to_str().unwrap()
                    )
                    .as_str(),
                ),
            );
            assert!(
                cmd_success,
                "disk hotplug failed: {}",
                String::from_utf8_lossy(&cmd_error)
            );
            assert!(String::from_utf8_lossy(&cmd_output).contains("\"id\":\"test0\""));

            assert!(wait_until(Duration::from_secs(10), || {
                guest
                    .ssh_command("lsblk | grep vdc | grep -c 16M")
                    .is_ok_and(|s| s.trim().parse::<u32>().unwrap_or_default() == 1)
            }));
            guest
                .ssh_command("sudo dd if=/dev/vdc of=/dev/null bs=1M iflag=direct count=16")
                .unwrap();
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(target_arch = "riscv64"))]
    fn test_fw_cfg_string() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut cmd = GuestCommand::new(&guest);

        let kernel_path = direct_kernel_boot_path();
        let cmd_line = DIRECT_KERNEL_BOOT_CMDLINE;

        cmd.args(["--cpus", "boot=4"])
            .default_memory()
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args(["--cmdline", cmd_line])
            .default_disks()
            .default_net()
            .args([
                "--fw-cfg-config",
                "initramfs=off,items=[name=opt/org.test/test-string,string=hello-from-vmm]",
            ])
            .capture_output();

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            thread::sleep(Duration::new(3, 0));
            let result = guest
                .ssh_command(
                    "sudo cat /sys/firmware/qemu_fw_cfg/by_name/opt/org.test/test-string/raw",
                )
                .unwrap();
            assert_eq!(result, "hello-from-vmm");
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(target_arch = "riscv64"))]
    fn test_fw_cfg_firmware_boot() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut cmd = GuestCommand::new(&guest);

        let test_file = guest.tmp_dir.as_path().join("test-file");
        fs::write(&test_file, "test-file-content").unwrap();

        cmd.args(["--cpus", "boot=4"])
            .default_memory()
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .default_disks()
            .default_net()
            .args([
                "--fw-cfg-config",
                &format!(
                    "e820=off,kernel=off,cmdline=off,initramfs=off,\
                     items=[name=opt/org.test/test-file,file={}]",
                    test_file.to_str().unwrap()
                ),
            ])
            .capture_output();

        let mut child = cmd.spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            thread::sleep(Duration::new(3, 0));
            let acpi = guest
                .ssh_command("ls /sys/bus/acpi/devices/ | grep QEMU0002 || echo NONE")
                .unwrap();
            eprintln!("fw_cfg ACPI device(s): {acpi}");
            assert!(
                acpi.contains("QEMU0002"),
                "fw_cfg device was not advertised to the guest via ACPI: {acpi}"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_snapshot_restore_hotplug_virtiomem() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                use_hotplug: true,
                ..Default::default()
            },
        );
    }

    #[test]
    fn test_snapshot_restore_basic() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest::default(),
        );
    }

    #[test]
    fn test_snapshot_restore_prefault() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                use_prefault: true,
                ..Default::default()
            },
        );
    }

    #[test]
    fn test_snapshot_restore_prefault_virtio_mem() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let source_api_socket = format!("{api_socket}.1");
        let restore_api_socket = format!("{api_socket}.2");
        let snapshot_url = format!("file://{}", temp_snapshot_dir_path(&guest.tmp_dir));

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &source_api_socket])
            .args(["--cpus", "boot=2"])
            .args([
                "--memory",
                "size=512M,hotplug_method=virtio-mem,hotplug_size=2G,thp=off",
            ])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            guest.enable_memory_hotplug();
            assert!(resize_command(
                &source_api_socket,
                None,
                Some(1 << 30),
                None,
                None,
            ));
            assert!(
                wait_until(Duration::from_secs(10), || {
                    guest.get_total_memory().unwrap_or_default() > 900_000
                }),
                "virtio-mem hotplug did not complete"
            );
            assert!(remote_command(&source_api_socket, "pause", None));
            assert!(remote_command(
                &source_api_socket,
                "snapshot",
                Some(&snapshot_url),
            ));
        });
        kill_child(&mut child);
        handle_child_output(r, &child.wait_with_output().unwrap());

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &restore_api_socket])
            .args([
                "--restore",
                &format!("source_url={snapshot_url},prefault=on"),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            assert!(
                wait_until(Duration::from_secs(30), || {
                    let (success, output, _) =
                        remote_command_w_output(&restore_api_socket, "info", None);
                    success
                        && serde_json::from_slice::<serde_json::Value>(&output)
                            .is_ok_and(|info| info["state"] == "Paused")
                }),
                "restored guest did not reach the paused state"
            );

            // The peak includes memory discarded before the restore finishes.
            let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
            let peak_rss_kib: u64 = status
                .lines()
                .find_map(|line| line.strip_prefix("VmHWM:"))
                .and_then(|value| value.split_whitespace().next())
                .expect("Missing peak RSS in VMM process status")
                .parse()
                .unwrap();
            // Allow 512 MiB of VMM overhead on top of the guest's 1 GiB of RAM.
            let max_peak_rss_kib = 1536 * 1024;
            assert!(
                peak_rss_kib < max_peak_rss_kib,
                "Restore used {peak_rss_kib} KiB of host RAM at peak, expected less than {max_peak_rss_kib} KiB"
            );

            assert!(remote_command(&restore_api_socket, "resume", None));
            assert!(
                wait_until(Duration::from_secs(10), || {
                    guest.get_total_memory().unwrap_or_default() > 900_000
                }),
                "restored guest lost hotplugged RAM"
            );
        });
        kill_child(&mut child);
        handle_child_output(r, &child.wait_with_output().unwrap());
    }

    #[test]
    fn test_snapshot_restore_vmgenid() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                check_vmgenid: true,
                ..Default::default()
            },
        );
    }

    #[test]
    fn test_snapshot_restore_new_console_file() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                use_new_console_file: true,
                ..Default::default()
            },
        );
    }

    #[test]
    fn test_snapshot_restore_with_resume() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                use_resume_option: true,
                ..Default::default()
            },
        );
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_copyonwrite() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                memory_restore_mode: Some("copyonwrite"),
                ..Default::default()
            },
        );
    }

    // Takes and restores delta snapshots of a VM restored copy-on-write
    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_delta() {
        use vmm::memory_manager::SNAPSHOT_DELTA_FILENAME;

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = |n: u32| format!("{}.{n}", temp_api_path(&guest.tmp_dir));
        let template_dir = temp_snapshot_dir_path(&guest.tmp_dir);
        let new_dir = |name: &str| {
            let dir = guest.tmp_dir.as_path().join(name);
            fs::create_dir(&dir).unwrap();
            String::from(dir.to_str().unwrap())
        };
        let delta_dir = new_dir("delta");
        let delta_dir2 = new_dir("delta2");

        let restore = |api_socket: &str, dir: &str, mode: &str| {
            GuestCommand::new(&guest)
                .args(["--api-socket", api_socket])
                .args([
                    "--restore",
                    format!("source_url=file://{dir},memory_restore_mode={mode}").as_str(),
                ])
                .capture_output()
                .spawn()
                .unwrap()
        };
        let resume = |api_socket: &str| {
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                api_socket, "info", None
            )));
            assert!(remote_command(api_socket, "resume", None));
            guest.wait_for_ssh(Duration::from_secs(30)).unwrap();
        };
        let checksum = || {
            guest
                .ssh_command("md5sum /dev/shm/data")
                .unwrap()
                .trim()
                .to_string()
        };
        let delta_snapshot = |api_socket: &str, dir: &str| {
            assert!(remote_command(api_socket, "pause", None));
            let output = Command::new(clh_command("ch-remote"))
                .arg(format!("--api-socket={api_socket}"))
                .args(["snapshot", "--mode", "delta"])
                .arg(format!("file://{dir}"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "delta snapshot failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );

            // The caller provides the base, the snapshot does not write it
            assert!(!Path::new(&format!("{dir}/{SNAPSHOT_FILENAME}")).exists());

            let delta = fs::metadata(format!("{dir}/{SNAPSHOT_DELTA_FILENAME}")).unwrap();
            assert!(delta.len() >= 64 << 20, "delta is {} bytes", delta.len());
            assert!(delta.len() < 512 << 20, "delta is {} bytes", delta.len());
        };

        // Every delta snapshot has the template memory file as its base
        let provide_base = |dir: &str| {
            fs::hard_link(
                format!("{template_dir}/{SNAPSHOT_FILENAME}"),
                format!("{dir}/{SNAPSHOT_FILENAME}"),
            )
            .unwrap();
        };
        let restore_fails = |api_socket: &str, dir: &str, mode: &str, error: &str| {
            let mut child = restore(api_socket, dir, mode);
            let status = child.wait_timeout(Duration::from_secs(10)).unwrap();
            if status.is_none() {
                kill_child(&mut child);
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                status.is_some_and(|s| !s.success()),
                "{mode} restore did not fail with {error}"
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains(error));
        };

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket(1)])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=1G"])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();
        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert!(remote_command(&api_socket(1), "pause", None));
            // A VM that was not restored copy-on-write cannot take a delta snapshot
            let output = Command::new(clh_command("ch-remote"))
                .arg(format!("--api-socket={}", api_socket(1)))
                .args(["snapshot", "--mode", "delta"])
                .arg(format!("file://{delta_dir}"))
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(fs::read_dir(&delta_dir).unwrap().next().is_none());
            assert!(remote_command(
                &api_socket(1),
                "snapshot",
                Some(format!("file://{template_dir}").as_str()),
            ));
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let mut child = restore(&api_socket(2), &template_dir, "copyonwrite");
        let r = panic::catch_unwind(|| {
            resume(&api_socket(2));
            guest
                .ssh_command("head -c 64M /dev/urandom > /dev/shm/data")
                .unwrap();
            let sum = checksum();
            assert!(sum.ends_with("/dev/shm/data"), "md5sum printed {sum:?}");
            delta_snapshot(&api_socket(2), &delta_dir);
            sum
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        let sum = r.as_ref().cloned().unwrap_or_default();
        handle_child_output(r.map(drop), &output);

        restore_fails(
            &api_socket(3),
            &delta_dir,
            "copyonwrite",
            "Delta snapshot has no base",
        );
        provide_base(&delta_dir);

        let mut child = restore(&api_socket(3), &delta_dir, "copyonwrite");
        let pid = child.id();
        let r = panic::catch_unwind(|| {
            resume(&api_socket(3));
            let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
            assert!(maps.contains(&format!("{delta_dir}/{SNAPSHOT_FILENAME}")));
            assert_eq!(checksum(), sum);
            delta_snapshot(&api_socket(3), &delta_dir2);
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        provide_base(&delta_dir2);
        for mode in ["ondemand", "ondemand_no_background_fetch_pages"] {
            restore_fails(
                &api_socket(4),
                &delta_dir2,
                mode,
                "A delta snapshot cannot be restored with an on-demand memory_restore_mode",
            );
        }

        let mut child = restore(&api_socket(5), &delta_dir2, "copy");
        let r = panic::catch_unwind(|| {
            resume(&api_socket(5));
            assert_eq!(checksum(), sum);
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_check_guest_time() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                use_resume_option: true,
                check_clock: Some(SnapshotClockMode::Advance),
                ..Default::default()
            },
        );
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_check_guest_time_preserve() {
        snapshot_restore_common::_test_snapshot_restore(
            snapshot_restore_common::SnapshotRestoreTest {
                use_resume_option: true,
                check_clock: Some(SnapshotClockMode::Preserve),
                ..Default::default()
            },
        );
    }

    // aarch64 same-host pause/resume must keep the guest clock correct: the
    // architected counter free-runs across the pause, so the resume clock path
    // must not perturb it. The test network is isolated, so the guest cannot
    // NTP-correct itself -- any drift would be the pause path's doing. x86_64
    // has its own kvmclock path and is covered separately.
    #[test]
    #[cfg(all(not(feature = "mshv"), target_arch = "aarch64"))]
    fn test_pause_resume_guest_time() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let kernel_path = direct_kernel_boot_path();

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=1G"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .default_disks()
            .args(["--net", guest.default_net_string().as_str()])
            .args(["--cmdline", DIRECT_KERNEL_BOOT_CMDLINE])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Pause for an off-host interval, then resume on the same host.
            assert!(remote_command(&api_socket, "pause", None));
            thread::sleep(Duration::from_secs(
                snapshot_restore_common::CLOCK_DOWNTIME_SECS,
            ));
            assert!(remote_command(&api_socket, "resume", None));

            // The counter advanced across the pause, so the guest wall clock must
            // still match the host.
            let host_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let guest_secs = guest
                .ssh_command("date -u +%s")
                .unwrap()
                .trim()
                .parse::<i64>()
                .unwrap();
            let skew = (host_secs - guest_secs).abs();
            assert!(
                skew <= snapshot_restore_common::CLOCK_SKEW_TOLERANCE_SECS,
                "guest clock is {skew}s from host after pause/resume \
                 (host={host_secs}, guest={guest_secs})"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_uffd() {
        snapshot_restore_common::_test_snapshot_restore_uffd(
            "size=2G",
            &[],
            1_920_000,
            Some(NonZeroU32::new(1).unwrap()),
        );
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_uffd_with_two_handlers() {
        snapshot_restore_common::_test_snapshot_restore_uffd(
            "size=512M",
            &[],
            480_000,
            Some(NonZeroU32::new(2).unwrap()),
        );
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_snapshot_restore_uffd_shared_memory() {
        snapshot_restore_common::_test_snapshot_restore_uffd(
            "size=512M,shared=on",
            &[],
            480_000,
            None,
        );
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn test_snapshot_restore_pvpanic() {
        snapshot_restore_common::_test_snapshot_restore_devices(true);
    }

    #[test]
    fn test_virtio_pmem_persist_writes() {
        test_virtio_pmem(false, false);
    }

    #[test]
    #[cfg(not(target_arch = "riscv64"))]
    fn test_acpi_tad() {
        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let acpi = if cfg!(target_arch = "aarch64") {
            " acpi=on"
        } else {
            ""
        };
        guest.kernel_cmdline = Some(format!(
            "{DIRECT_KERNEL_BOOT_CMDLINE}{acpi} systemd.mask=systemd-timesyncd.service"
        ));

        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            for (path, expected) in [
                ("/sys/class/rtc/rtc0/name", "acpi-tad ACPI000E:00"),
                ("/sys/class/rtc/rtc0/hctosys", "1"),
                ("/sys/bus/platform/devices/ACPI000E:00/caps", "0x04"),
            ] {
                let value = guest.ssh_command(&format!("cat {path}")).unwrap();
                assert_eq!(value.trim(), expected, "{path}");
            }

            let before = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let rtc = guest
                .ssh_command("cat /sys/class/rtc/rtc0/since_epoch")
                .unwrap()
                .trim()
                .parse::<i64>()
                .unwrap();
            let after = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            assert!(
                (before - 2..=after + 2).contains(&rtc),
                "RTC time {rtc} does not match host time {before}..={after}"
            );
            guest
                .ssh_command("test ! -e /sys/class/rtc/rtc0/wakealarm")
                .unwrap();

            // Exercise the epoch, a leap day and the 32-bit seconds rollover.
            for (date, expected) in [
                ("1970-01-01 00:00:00", 0),
                ("2000-02-29 12:34:56", 951_827_696),
                ("2106-02-07 06:28:16", 4_294_967_296),
            ] {
                let start = Instant::now();
                guest
                    .ssh_command(&format!(
                        "sudo hwclock --rtc /dev/rtc0 --utc --noadjfile --set --date '{date}'"
                    ))
                    .unwrap();
                let rtc = guest
                    .ssh_command("cat /sys/class/rtc/rtc0/since_epoch")
                    .unwrap()
                    .trim()
                    .parse::<i64>()
                    .unwrap();
                // Account for hwclock's one-second adjustment and the RTC's
                // one-second resolution in addition to the elapsed time.
                let latest = expected + start.elapsed().as_secs() as i64 + 2;
                assert!(
                    (expected..=latest).contains(&rtc),
                    "RTC time {rtc} is outside {expected}..={latest} after setting {date}"
                );
            }

            let start = Instant::now();
            let before = guest
                .ssh_command("cat /sys/class/rtc/rtc0/since_epoch")
                .unwrap()
                .trim()
                .parse::<i64>()
                .unwrap();
            // These values pass the ACPI TAD driver's checks and must be
            // rejected by the device without changing the clock offset.
            for invalid in [
                "2001:2:29:12:34:56:2047:0",
                "2000:2:29:12:34:56:60:0",
                "2000:2:29:12:34:56:2047:1",
            ] {
                guest
                    .ssh_command(&format!(
                        "! echo '{invalid}' | sudo tee \
                         /sys/bus/platform/devices/ACPI000E:00/time > /dev/null"
                    ))
                    .unwrap();
            }
            let after = guest
                .ssh_command("cat /sys/class/rtc/rtc0/since_epoch")
                .unwrap()
                .trim()
                .parse::<i64>()
                .unwrap();
            assert!((before..=before + start.elapsed().as_secs() as i64 + 1).contains(&after));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(target_arch = "riscv64"))]
    fn test_acpi_tad_snapshot_restore() {
        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        let acpi = if cfg!(target_arch = "aarch64") {
            " acpi=on"
        } else {
            ""
        };
        guest.kernel_cmdline = Some(format!(
            "{DIRECT_KERNEL_BOOT_CMDLINE}{acpi} systemd.mask=systemd-timesyncd.service"
        ));

        let api_socket = temp_api_path(&guest.tmp_dir);
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .default_cpus()
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            guest
                .ssh_command(
                    "sudo hwclock --rtc /dev/rtc0 --utc --noadjfile --set --date '+1 hour'",
                )
                .unwrap();
            assert!(remote_command(&api_socket, "pause", None));
            assert!(remote_command(
                &api_socket,
                "snapshot",
                Some(&format!("file://{snapshot_dir}")),
            ));
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        // Exceed the clock tolerance so a frozen RTC fails after restore.
        thread::sleep(Duration::from_secs(5));
        let event_path_restored = temp_event_monitor_path(&guest.tmp_dir);
        let mut child = GuestCommand::new(&guest)
            .args(["--event-monitor", &format!("path={event_path_restored}")])
            .args([
                "--restore",
                &format!("source_url=file://{snapshot_dir},resume=on"),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["resumed"],
                &event_path_restored,
            ));
            guest.wait_for_ssh(Duration::from_secs(30)).unwrap();
            let before = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let rtc = guest
                .ssh_command("cat /sys/class/rtc/rtc0/since_epoch")
                .unwrap()
                .trim()
                .parse::<i64>()
                .unwrap();
            let after = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            assert!(
                (before + 3600 - 2..=after + 3600 + 2).contains(&rtc),
                "RTC time {rtc} does not match host time {before}..={after} with offset 3600"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }
}

mod dbus_api {
    use crate::*;

    // Start cloud-hypervisor with no VM parameters, running both the HTTP
    // and DBus APIs. Alternate calls to the external APIs (HTTP and DBus)
    // to create a VM, boot it, and verify that it can be shut down and then
    // booted again.
    #[test]
    fn test_api_dbus_and_http_interleaved() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let dbus_api = TargetApi::new_dbus_api(&guest.tmp_dir);
        let http_api = TargetApi::new_http_api(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(dbus_api.guest_args())
            .args(http_api.guest_args())
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        assert!(wait_for_sequential_events_str(
            Duration::from_secs(10),
            &["starting", "started"],
            &event_path,
        ));

        // Verify API servers are running
        assert!(dbus_api.remote_command("ping", None));
        assert!(http_api.remote_command("ping", None));

        // Create the VM first
        let request_body = guest.api_create_body();

        let temp_config_path = guest.tmp_dir.as_path().join("config");
        fs::write(&temp_config_path, request_body).unwrap();
        let create_config = temp_config_path.as_os_str().to_str().unwrap();

        let r = panic::catch_unwind(|| {
            // Create the VM
            assert!(dbus_api.remote_command("create", Some(create_config),));

            // Then boot it
            assert!(http_api.remote_command("boot", None));
            guest.wait_vm_boot().unwrap();

            // Check that the VM booted as expected
            guest.validate_cpu_count(None);
            guest.validate_memory(None);

            // Sync and shutdown without powering off to prevent filesystem
            // corruption.
            guest.ssh_command("sync").unwrap();
            guest.ssh_command("sudo shutdown -H now").unwrap();

            // Wait for the guest to be fully shutdown
            assert!(guest.wait_for_ssh_unresponsive(Duration::from_secs(20)));

            // Then shutdown the VM
            assert!(dbus_api.remote_command("shutdown", None));

            // Then boot it again
            assert!(http_api.remote_command("boot", None));
            guest.wait_vm_boot().unwrap();

            // Check that the VM booted as expected
            guest.validate_cpu_count(None);
            guest.validate_memory(None);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_api_dbus_create_boot() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = GuestFactory::new_regular_guest_factory()
            .create_guest(Box::new(disk_config))
            .with_cpu(4);

        let target_api = TargetApi::new_dbus_api(&guest.tmp_dir);
        _test_api_create_boot(&target_api, &guest);
    }

    #[test]
    fn test_api_dbus_shutdown() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = GuestFactory::new_regular_guest_factory()
            .create_guest(Box::new(disk_config))
            .with_cpu(4);

        let target_api = TargetApi::new_dbus_api(&guest.tmp_dir);
        _test_api_shutdown(&target_api, &guest);
    }

    #[test]
    fn test_api_dbus_delete() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = GuestFactory::new_regular_guest_factory()
            .create_guest(Box::new(disk_config))
            .with_cpu(4);

        let target_api = TargetApi::new_dbus_api(&guest.tmp_dir);
        _test_api_delete(&target_api, &guest);
    }

    #[test]
    fn test_api_dbus_pause_resume() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = GuestFactory::new_regular_guest_factory()
            .create_guest(Box::new(disk_config))
            .with_cpu(4);

        let target_api = TargetApi::new_dbus_api(&guest.tmp_dir);
        _test_api_pause_resume(&target_api, &guest);
    }
}

mod ivshmem {
    use std::fs::remove_dir_all;
    use std::process::Command;

    use test_infra::{Guest, GuestCommand, UbuntuDiskConfig, handle_child_output, kill_child};

    use crate::*;

    fn _test_live_migration_ivshmem(memfds: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );

        let memory_param: &[&str] = if memfds {
            &["--memory", "size=4G,shared=on"]
        } else {
            &["--memory", "size=4G"]
        };

        let boot_vcpus = 2;
        let max_vcpus = 4;

        let pmem_temp_file = pmem_backing_file(128 << 20);
        Command::new("mkfs.ext4")
            .arg(pmem_temp_file.as_path())
            .output()
            .expect("Expect creating disk image to succeed");
        let pmem_path = String::from("/dev/pmem0");

        let ivshmem_file_path = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("ivshmem.data")
                .to_str()
                .unwrap(),
        );
        let file_size = "1M";

        // Create a file to be used as the shared memory
        Command::new("dd")
            .args([
                "if=/dev/zero",
                format!("of={ivshmem_file_path}").as_str(),
                format!("bs={file_size}").as_str(),
                "count=1",
            ])
            .status()
            .unwrap();

        // Start the source VM
        let src_vm_path = clh_command("cloud-hypervisor");
        let src_api_socket = temp_api_path(&guest.tmp_dir);
        let mut src_vm_cmd = GuestCommand::new_with_binary_path(&guest, &src_vm_path);
        src_vm_cmd
            .args([
                "--cpus",
                format!("boot={boot_vcpus},max={max_vcpus}").as_str(),
            ])
            .args(memory_param)
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .args(["--api-socket", &src_api_socket])
            .args([
                "--pmem",
                format!("file={}", pmem_temp_file.as_path().to_str().unwrap(),).as_str(),
            ])
            .args([
                "--ivshmem",
                format!("path={ivshmem_file_path},size={file_size}").as_str(),
            ]);
        let mut src_child = src_vm_cmd.capture_output().spawn().unwrap();

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Make sure the source VM is functional
            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            // Check the guest RAM
            assert!(guest.get_total_memory().unwrap_or_default() > 3_840_000);
            // Check the guest virtio-devices, e.g. block, rng, console, and net
            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            // Check ivshmem device in src guest.
            _test_ivshmem(&guest, &ivshmem_file_path, file_size);

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&src_api_socket);

            // Start the live-migration
            let migration_socket = String::from(
                guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    memfds,
                    false,
                    false
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                None,
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration check to make sure the destination VM is functional
        let r = panic::catch_unwind(|| {
            // Perform same checks to validate VM has been properly migrated
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), boot_vcpus);
            assert!(guest.get_total_memory().unwrap_or_default() > 3_840_000);

            guest.check_devices_common(None, Some(&console_text), Some(&pmem_path));

            // Check ivshmem device
            _test_ivshmem(&guest, &ivshmem_file_path, file_size);

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&dest_api_socket);
        });

        // Clean-up the destination VM and make sure it terminated correctly
        let _ = dest_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &dest_output);

        // Check the destination VM has the expected 'console_text' from its output
        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&dest_output.stdout).contains(&console_text));
        });
        handle_child_output(r, &dest_output);
    }

    #[test]
    fn test_ivshmem() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let ivshmem_file_path = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("ivshmem.data")
                .to_str()
                .unwrap(),
        );
        let file_size = "1M";

        // Create a file to be used as the shared memory
        Command::new("dd")
            .args([
                "if=/dev/zero",
                format!("of={ivshmem_file_path}").as_str(),
                format!("bs={file_size}").as_str(),
                "count=1",
            ])
            .status()
            .unwrap();

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=2"])
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args([
                "--ivshmem",
                format!("path={ivshmem_file_path},size={file_size}").as_str(),
            ])
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            _test_ivshmem(&guest, &ivshmem_file_path, file_size);
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_snapshot_restore_ivshmem() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let kernel_path = direct_kernel_boot_path();

        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));

        let ivshmem_file_path = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("ivshmem.data")
                .to_str()
                .unwrap(),
        );
        let file_size = "1M";

        // Create a file to be used as the shared memory
        Command::new("dd")
            .args([
                "if=/dev/zero",
                format!("of={ivshmem_file_path}").as_str(),
                format!("bs={file_size}").as_str(),
                "count=1",
            ])
            .status()
            .unwrap();

        let socket = temp_vsock_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_source])
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=1G"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .default_disks()
            .default_net()
            .args(["--vsock", format!("cid=3,socket={socket}").as_str()])
            .args(["--cmdline", DIRECT_KERNEL_BOOT_CMDLINE])
            .args([
                "--ivshmem",
                format!("path={ivshmem_file_path},size={file_size}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let console_text = String::from("On a branch floating down river a cricket, singing.");
        // Create the snapshot directory
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);

            snapshot_restore_common::snapshot_and_check_events(
                &api_socket_source,
                &snapshot_dir,
                &event_path,
            );
        });

        // Shutdown the source VM and check console output
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        // Remove the vsock socket file.
        Command::new("rm")
            .arg("-f")
            .arg(socket.as_str())
            .output()
            .unwrap();

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = format!("{}.2", temp_event_monitor_path(&guest.tmp_dir));

        // Restore the VM from the snapshot
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--event-monitor",
                format!("path={event_path_restored}").as_str(),
            ])
            .args([
                "--restore",
                format!("source_url=file://{snapshot_dir}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Wait for the restored event to show up in the monitor file.
        assert!(wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["restored"],
            &event_path_restored
        ));

        // Remove the snapshot dir
        let _ = remove_dir_all(snapshot_dir.as_str());

        let r = panic::catch_unwind(|| {
            // Resume the VM
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored,
                "info",
                None
            )));
            assert!(remote_command(&api_socket_restored, "resume", None));
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["resuming", "resumed"],
                &event_path_restored
            ));

            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);
            guest.check_devices_common(Some(&socket), Some(&console_text), None);
            _test_ivshmem(&guest, &ivshmem_file_path, file_size);
        });
        // Shutdown the target VM and check console output
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stdout).contains(&console_text));
        });

        handle_child_output(r, &output);
    }

    #[test]
    fn test_live_migration_ivshmem() {
        _test_live_migration_ivshmem(false);
    }

    #[test]
    fn test_live_migration_ivshmem_memfds() {
        _test_live_migration_ivshmem(true);
    }
}

mod snapshot_restore_common {
    use std::fs::{read_to_string, remove_dir_all};
    use std::num::NonZeroU32;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::*;

    // Sum the guest ACPI GED interrupt count across all CPUs.
    fn ged_interrupt_count(guest: &Guest) -> u64 {
        guest
            .ssh_command(
                "grep 'ACPI:Ged' /proc/interrupts | \
                 awk '{s=0; for(i=2;i<=NF;i++) if($i~/^[0-9]+$/) s+=$i; print s}'",
            )
            .ok()
            .and_then(|c| c.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    // Off-host interval simulated between snapshot and restore, and the maximum
    // guest-vs-host clock skew tolerated afterwards. The interval must exceed the
    // tolerance so a guest that fails to advance on restore is caught.
    pub(crate) const CLOCK_DOWNTIME_SECS: u64 = 30;
    pub(crate) const CLOCK_SKEW_TOLERANCE_SECS: i64 = 15;

    pub(crate) fn snapshot_and_check_events(
        api_socket: &str,
        snapshot_dir: &str,
        event_path: &str,
    ) {
        // Pause the VM
        assert!(remote_command(api_socket, "pause", None));
        assert!(wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["pausing", "paused"],
            event_path
        ));

        // Take a snapshot from the VM
        assert!(remote_command(
            api_socket,
            "snapshot",
            Some(format!("file://{snapshot_dir}").as_str()),
        ));

        assert!(wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["snapshotting", "snapshotted"],
            event_path
        ));
    }

    /// Easy disambiguation between snapshot/restore variants.
    #[derive(Clone, Copy, Default)]
    pub(crate) struct SnapshotRestoreTest {
        pub use_hotplug: bool,
        pub use_resume_option: bool,
        pub check_clock: Option<SnapshotClockMode>,
        pub memory_restore_mode: Option<&'static str>,
        pub use_prefault: bool,
        pub check_vmgenid: bool,
        pub use_new_console_file: bool,
    }

    pub(crate) fn _test_snapshot_restore(cfg: SnapshotRestoreTest) {
        let SnapshotRestoreTest {
            use_hotplug,
            use_resume_option,
            check_clock,
            memory_restore_mode,
            use_prefault,
            check_vmgenid,
            use_new_console_file,
        } = cfg;
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let kernel_path = direct_kernel_boot_path();

        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));

        let net_id = "net123";
        let net_params = format!(
            "id={},tap=,mac={},ip={},mask=255.255.255.128",
            net_id, guest.network.guest_mac0, guest.network.host_ip0
        );
        let mut mem_params = "size=1G";

        if use_hotplug {
            mem_params = "size=2G,hotplug_method=virtio-mem,hotplug_size=32G";
        }

        let cloudinit_params = format!(
            "path={},iommu=on,image_type=raw",
            guest.disk_config.disk(DiskType::CloudInit).unwrap()
        );

        let socket = temp_vsock_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        // Exercise kvmclock on x86_64 and the architected counter on aarch64.
        let mut boot_cmdline = DIRECT_KERNEL_BOOT_CMDLINE.to_string();
        if check_clock.is_some() && cfg!(target_arch = "x86_64") {
            boot_cmdline.push_str(" clocksource=kvm-clock");
        }
        // aarch64 needs acpi=on to reach ACPI over the FDT on a direct boot.
        #[cfg(target_arch = "aarch64")]
        if check_vmgenid {
            boot_cmdline.push_str(" acpi=on");
        }

        // The source VM writes to file 1, and the restored VM to file 2.
        let console_file = |n: u8| guest.tmp_dir.as_path().join(format!("console.{n}"));
        let console_output = |stdout: &[u8], n: u8| {
            if use_new_console_file {
                read_to_string(console_file(n)).unwrap()
            } else {
                String::from_utf8_lossy(stdout).into_owned()
            }
        };
        let console = if use_new_console_file {
            format!("file={}", console_file(1).display())
        } else {
            "tty".to_string()
        };

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_source])
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .args(["--cpus", "boot=4"])
            .args(["--memory", mem_params])
            .args(["--balloon", "size=0"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args([
                "--disk",
                format!(
                    "path={},image_type=raw",
                    guest.disk_config.disk(DiskType::OperatingSystem).unwrap()
                )
                .as_str(),
                cloudinit_params.as_str(),
            ])
            .args(["--net", net_params.as_str()])
            .args(["--vsock", format!("cid=3,socket={socket}").as_str()])
            .args(["--cmdline", &boot_cmdline])
            .args(["--console", &console])
            .capture_output()
            .spawn()
            .unwrap();

        let console_text = String::from("On a branch floating down river a cricket, singing.");
        // Create the snapshot directory
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);

        // AtomicU64 so the baseline crosses the catch_unwind closures below.
        let ged_baseline = AtomicU64::new(0);

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            if check_vmgenid {
                ged_baseline.store(ged_interrupt_count(&guest), Ordering::Relaxed);
            }

            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 4);
            // Check the guest RAM
            let total_memory = guest.get_total_memory().unwrap_or_default();
            if use_hotplug {
                assert!(total_memory > 1_900_000, "total memory: {total_memory}");
            } else {
                assert!(total_memory > 900_000, "total memory: {total_memory}");
            }
            if use_hotplug {
                // Increase guest RAM with virtio-mem
                resize_command(
                    &api_socket_source,
                    None,
                    Some(6 << 30),
                    None,
                    Some(&event_path),
                );
                thread::sleep(Duration::new(5, 0));
                assert!(guest.get_total_memory().unwrap_or_default() > 5_760_000);
                // Use balloon to remove RAM from the VM
                resize_command(
                    &api_socket_source,
                    None,
                    None,
                    Some(1 << 30),
                    Some(&event_path),
                );
                thread::sleep(Duration::new(5, 0));
                let total_memory = guest.get_total_memory().unwrap_or_default();
                assert!(total_memory > 4_800_000, "total_memory is {total_memory}");
                assert!(total_memory < 5_760_000, "total_memory is {total_memory}");
            }
            // Check the guest virtio-devices, e.g. block, rng, vsock, console, and net
            guest.check_devices_common(Some(&socket), Some(&console_text), None);

            #[cfg(target_arch = "x86_64")]
            guest.add_test_disk(&api_socket_source);

            snapshot_restore_common::snapshot_and_check_events(
                &api_socket_source,
                &snapshot_dir,
                &event_path,
            );
        });

        // Shutdown the source VM and check console output
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(console_output(&output.stdout, 1).contains(&console_text));
        });

        handle_child_output(r, &output);

        let snapshot_memory_checksum = if memory_restore_mode == Some("copyonwrite") {
            let memory_file_path = Path::new(&snapshot_dir).join(SNAPSHOT_FILENAME);
            let mut memory_file = File::open(&memory_file_path).unwrap();
            let memory_file_size = memory_file.metadata().unwrap().len();
            Some((
                memory_file_path,
                memory_file_size,
                compute_file_checksum(&mut memory_file, memory_file_size),
            ))
        } else {
            None
        };

        // Remove the vsock socket file.
        Command::new("rm")
            .arg("-f")
            .arg(socket.as_str())
            .output()
            .unwrap();

        // Make the off-host interval long enough to distinguish the two modes.
        if check_clock.is_some() {
            thread::sleep(Duration::from_secs(CLOCK_DOWNTIME_SECS));
        }

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = format!("{}.2", temp_event_monitor_path(&guest.tmp_dir));

        let mut restore_params =
            format!("source_url=file://{snapshot_dir},resume={use_resume_option}");
        if check_clock == Some(SnapshotClockMode::Preserve) {
            restore_params.push_str(",clock_restore_mode=preserve");
        }
        if let Some(mode) = memory_restore_mode {
            restore_params.push_str(&format!(",memory_restore_mode={mode}"));
        }
        if use_prefault {
            restore_params.push_str(",prefault=on");
        }
        if use_new_console_file {
            restore_params.push_str(&format!(",console_file={}", console_file(2).display()));
        }

        // Restore the VM from the snapshot
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--event-monitor",
                format!("path={event_path_restored}").as_str(),
            ])
            .args(["--restore", restore_params.as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        let expected_events = [
            &MetaEvent {
                event: "starting".to_string(),
                device_id: None,
            },
            &MetaEvent {
                event: "started".to_string(),
                device_id: None,
            },
            &MetaEvent {
                event: "activated".to_string(),
                device_id: Some("__console".to_string()),
            },
            &MetaEvent {
                event: "activated".to_string(),
                device_id: Some("__rng".to_string()),
            },
            &MetaEvent {
                event: "restoring".to_string(),
                device_id: None,
            },
        ];
        assert!(wait_for_sequential_events(
            Duration::from_secs(30),
            &expected_events,
            &event_path_restored
        ));
        if use_resume_option {
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["restored", "resuming", "resumed"],
                &event_path_restored
            ));
        } else {
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["restored"],
                &event_path_restored
            ));
        }

        // Wait until the restored VM API is ready before issuing follow-up requests.
        assert!(wait_until(Duration::from_secs(30), || remote_command(
            &api_socket_restored,
            "info",
            None
        )));

        if memory_restore_mode == Some("copyonwrite") {
            // Copy-on-write restore must map the snapshot file itself (a silent
            // fallback to copy keeps RAM anonymous), and the mapped file must
            // outlive the VM.
            let maps = read_to_string(format!("/proc/{}/maps", child.id())).unwrap();
            assert!(maps.contains(&format!("{snapshot_dir}/{SNAPSHOT_FILENAME}")));
        } else {
            // Remove the snapshot dir
            let _ = remove_dir_all(snapshot_dir.as_str());
        }

        let r = panic::catch_unwind(|| {
            if use_resume_option {
                // VM was automatically resumed via restore option, just wait for events
                thread::sleep(Duration::new(1, 0));
            } else {
                // Resume the VM manually
                assert!(wait_until(Duration::from_secs(30), || remote_command(
                    &api_socket_restored,
                    "info",
                    None
                )));
                assert!(remote_command(&api_socket_restored, "resume", None));

                assert!(wait_for_latest_events_exact_str(
                    Duration::from_secs(30),
                    &["resuming", "resumed"],
                    &event_path_restored
                ));
            }

            // Perform same checks to validate VM has been properly restored
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 4);
            let total_memory = guest.get_total_memory().unwrap_or_default();
            if use_hotplug {
                assert!(total_memory > 4_800_000, "total_memory is {total_memory}");
                assert!(total_memory < 5_760_000, "total_memory is {total_memory}");
                // Deflate balloon to restore entire RAM to the VM
                resize_command(&api_socket_restored, None, None, Some(0), None);
                thread::sleep(Duration::new(5, 0));
                assert!(guest.get_total_memory().unwrap_or_default() > 5_760_000);
                // Decrease guest RAM with virtio-mem
                resize_command(&api_socket_restored, None, Some(5 << 30), None, None);
                thread::sleep(Duration::new(5, 0));
                let total_memory = guest.get_total_memory().unwrap_or_default();
                assert!(total_memory > 4_800_000, "total_memory is {total_memory}");
                assert!(total_memory < 5_760_000, "total_memory is {total_memory}");
            } else {
                assert!(total_memory > 900_000, "total memory: {total_memory}");
            }

            guest.check_devices_common(Some(&socket), Some(&console_text), None);

            if memory_restore_mode == Some("copyonwrite") {
                guest
                    .ssh_command(
                        "sudo dd if=/dev/urandom of=/dev/shm/cow-test bs=1M count=64 conv=fsync \
                         && sudo dd if=/dev/shm/cow-test of=/dev/null bs=1M count=64",
                    )
                    .expect("Failed to write and read guest memory during COW restore");
            }

            #[cfg(target_arch = "x86_64")]
            guest.remove_test_disk(&api_socket_restored);

            if check_vmgenid {
                // Restore must raise the GED count above the earlier baseline.
                let before = ged_baseline.load(Ordering::Relaxed);
                let after = ged_interrupt_count(&guest);
                assert!(
                    after > before,
                    "GED interrupt did not fire on restore (before: {before}, after: {after})"
                );

                // The vmgenid driver reseeds the kernel RNG on that notification.
                assert!(
                    wait_until(Duration::from_secs(20), || {
                        guest
                            .ssh_command(
                                "sudo dmesg | grep -c 'crng reseeded due to virtual machine fork'",
                            )
                            .is_ok_and(|c| c.trim() != "0")
                    }),
                    "guest did not reseed its RNG after the VM Generation ID changed"
                );
            }

            if let Some(mode) = check_clock {
                // The guest has no NTP access on the isolated test network.
                let host_secs = || {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                };
                let (before, guest_secs, after) = (0..3)
                    .find_map(|_| {
                        let before = host_secs();
                        let guest_secs = guest
                            .ssh_command("date -u +%s")
                            .unwrap()
                            .trim()
                            .parse::<i64>()
                            .unwrap();
                        let after = host_secs();
                        // Retry if SSH took too long to distinguish the two modes.
                        (after - before < CLOCK_SKEW_TOLERANCE_SECS)
                            .then_some((before, guest_secs, after))
                    })
                    .expect("Could not sample the guest clock within the skew tolerance");
                match mode {
                    SnapshotClockMode::Advance => assert!(
                        (before - CLOCK_SKEW_TOLERANCE_SECS..=after + CLOCK_SKEW_TOLERANCE_SECS)
                            .contains(&guest_secs),
                        "guest time {guest_secs} did not catch up to host time {before}..={after}"
                    ),
                    SnapshotClockMode::Preserve => {
                        // The deliberate sleep is a lower bound on time spent off host.
                        let min_lag = CLOCK_DOWNTIME_SECS as i64 - CLOCK_SKEW_TOLERANCE_SECS;
                        assert!(
                            before - guest_secs >= min_lag,
                            "expected guest time {guest_secs} to lag host time {before}..={after} by at least {min_lag}s"
                        );
                    }
                }
            }
        });
        // Shutdown the target VM and check console output
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(console_output(&output.stdout, 2).contains(&console_text));
            if use_prefault {
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("Prefaulted 1 memory regions"),
                    "restore did not report prefault completion"
                );
            }
        });

        handle_child_output(r, &output);

        if let Some((memory_file_path, initial_size, initial_checksum)) = snapshot_memory_checksum {
            let mut memory_file = File::open(&memory_file_path).unwrap();
            let memory_file_size = memory_file.metadata().unwrap().len();
            assert_eq!(
                memory_file_size, initial_size,
                "Copy-on-write restore changed the snapshot memory file size"
            );
            assert_eq!(
                initial_checksum,
                compute_file_checksum(&mut memory_file, memory_file_size),
                "Copy-on-write restore modified the snapshot memory file"
            );
        }
    }

    #[cfg(not(feature = "mshv"))]
    pub(crate) fn _test_snapshot_restore_uffd(
        memory_config: &str,
        memory_zone_config: &[&str],
        min_total_memory_kib: u32,
        num_ondemand_handlers: Option<NonZeroU32>,
    ) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));

        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);
        let socket = temp_vsock_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        let mut source_cmd = GuestCommand::new(&guest);
        source_cmd
            .args(["--api-socket", &api_socket_source])
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .args(["--cpus", "boot=4"])
            .args(["--memory", memory_config]);

        if !memory_zone_config.is_empty() {
            source_cmd.args(["--memory-zone"]).args(memory_zone_config);
        }

        let mut child = source_cmd
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--vsock", format!("cid=3,socket={socket}").as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 4);
            assert!(guest.get_total_memory().unwrap_or_default() > min_total_memory_kib);

            guest.check_devices_common(Some(&socket), Some(&console_text), None);

            snapshot_and_check_events(&api_socket_source, &snapshot_dir, &event_path);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stdout).contains(&console_text));
        });
        handle_child_output(r, &output);

        Command::new("rm")
            .arg("-f")
            .arg(socket.as_str())
            .output()
            .unwrap();

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = format!("{}.2", temp_event_monitor_path(&guest.tmp_dir));
        let snapshot_dir2 =
            String::from(guest.tmp_dir.as_path().join("snapshot2").to_str().unwrap());
        fs::create_dir(&snapshot_dir2).unwrap();

        let mut handlers_config = String::new();
        let mut expected_pagefault_handlers = 1;
        if let Some(num_ondemand_handlers) = num_ondemand_handlers {
            handlers_config = format!(",num_ondemand_handlers={num_ondemand_handlers}");
            expected_pagefault_handlers = num_ondemand_handlers.get();
        }
        let restore_config = format!(
            "source_url=file://{snapshot_dir},memory_restore_mode=ondemand{handlers_config}"
        );

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--event-monitor",
                format!("path={event_path_restored}").as_str(),
            ])
            .args(["--restore", restore_config.as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        assert!(wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["restored"],
            &event_path_restored
        ));

        let r = panic::catch_unwind(|| {
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored,
                "info",
                None
            )));

            // Snapshot the still-restoring VM: refused until prefault completes.
            assert!(wait_until(Duration::from_secs(120), || remote_command(
                &api_socket_restored,
                "snapshot",
                Some(format!("file://{snapshot_dir2}").as_str()),
            )));

            assert!(remote_command(&api_socket_restored, "resume", None));

            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["resuming", "resumed"],
                &event_path_restored
            ));

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 4);
            assert!(guest.get_total_memory().unwrap_or_default() > min_total_memory_kib);

            guest.check_devices_common(Some(&socket), Some(&console_text), None);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stdout).contains(&console_text));

            let logs = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                logs.contains("UFFD restore: demand-paged restore enabled"),
                "Expected UFFD restore path to be enabled. output: {logs}"
            );
        });
        handle_child_output(r, &output);

        // Restore the 2nd snapshot into a fresh VM to prove no guest RAM was dropped.
        Command::new("rm")
            .arg("-f")
            .arg(socket.as_str())
            .output()
            .unwrap();

        let api_socket_restored2 = format!("{}.3", temp_api_path(&guest.tmp_dir));
        let event_path_restored2 = format!("{}.3", temp_event_monitor_path(&guest.tmp_dir));

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored2])
            .args([
                "--event-monitor",
                format!("path={event_path_restored2}").as_str(),
            ])
            .args([
                "--restore",
                format!("source_url=file://{snapshot_dir2}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        assert!(wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["restored"],
            &event_path_restored2
        ));

        let r = panic::catch_unwind(|| {
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored2,
                "info",
                None
            )));
            assert!(remote_command(&api_socket_restored2, "resume", None));

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 4);
            assert!(guest.get_total_memory().unwrap_or_default() > min_total_memory_kib);

            guest.check_devices_common(Some(&socket), Some(&console_text), None);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        Command::new("rm")
            .arg("-f")
            .arg(socket.as_str())
            .output()
            .unwrap();

        let api_socket_restored3 = format!("{}.4", temp_api_path(&guest.tmp_dir));
        let event_path_restored3 = format!("{}.4", temp_event_monitor_path(&guest.tmp_dir));

        // Without background fetch, every handler is still running while the VM stays paused.
        let restore_config = format!(
            "source_url=file://{snapshot_dir},\
             memory_restore_mode=ondemand_no_background_fetch_pages{handlers_config}"
        );
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored3])
            .args([
                "--event-monitor",
                format!("path={event_path_restored3}").as_str(),
            ])
            .args(["--restore", restore_config.as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["restored"],
                &event_path_restored3
            ));
            assert_eq!(
                fs::read_dir(format!("/proc/{}/task", child.id()))
                    .unwrap()
                    .filter_map(|task| fs::read_to_string(task.unwrap().path().join("comm")).ok())
                    .filter(|name| name.starts_with("uffd-handler-"))
                    .count(),
                expected_pagefault_handlers as usize,
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let _ = remove_dir_all(snapshot_dir.as_str());
        let _ = remove_dir_all(snapshot_dir2.as_str());
    }

    pub(crate) fn _test_snapshot_restore_devices(pvpanic: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let kernel_path = direct_kernel_boot_path();

        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));

        let device_params = {
            let mut data = vec![];
            if pvpanic {
                data.push(String::from("--pvpanic"));
            }
            data
        };

        let socket = temp_vsock_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_source])
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=1G"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .default_disks()
            .default_net()
            .args(["--vsock", format!("cid=3,socket={socket}").as_str()])
            .args(["--cmdline", DIRECT_KERNEL_BOOT_CMDLINE])
            .args(device_params)
            .capture_output()
            .spawn()
            .unwrap();

        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);

            snapshot_and_check_events(&api_socket_source, &snapshot_dir, &event_path);
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        Command::new("rm")
            .arg("-f")
            .arg(socket.as_str())
            .output()
            .unwrap();

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = format!("{}.2", temp_event_monitor_path(&guest.tmp_dir));

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--event-monitor",
                format!("path={event_path_restored}").as_str(),
            ])
            .args([
                "--restore",
                format!("source_url=file://{snapshot_dir}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        assert!(wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["restored"],
            &event_path_restored
        ));

        let _ = remove_dir_all(snapshot_dir.as_str());

        let r = panic::catch_unwind(|| {
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored,
                "info",
                None
            )));
            assert!(remote_command(&api_socket_restored, "resume", None));
            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["resuming", "resumed"],
                &event_path_restored
            ));

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);
            guest.check_devices_common(Some(&socket), Some(&console_text), None);

            if pvpanic {
                make_guest_panic(&guest);

                let expected_sequential_events = [&MetaEvent {
                    event: "panic".to_string(),
                    device_id: None,
                }];
                assert!(wait_for_latest_events_exact(
                    Duration::from_secs(30),
                    &expected_sequential_events,
                    &event_path_restored
                ));
            }
        });
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stdout).contains(&console_text));
        });

        handle_child_output(r, &output);
    }

    // Round-trip via the reference offload daemon over the existing
    // `vm.send-migration memory_mode=memfds` / `vm.receive-migration`
    // endpoints, proving parity with `vm.snapshot`/`vm.restore`.
    pub(crate) fn _test_snapshot_restore_offload(
        virtio_mem: bool,
        ondemand: bool,
        connections: Option<NonZeroU32>,
    ) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));
        let console_text = String::from("On a branch floating down river a cricket, singing.");
        let offload_dir = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("offload-store")
                .to_str()
                .unwrap(),
        );
        fs::create_dir(&offload_dir).unwrap();
        let snapshot_socket = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("snapshot-offload.sock")
                .to_str()
                .unwrap(),
        );

        // Shared memory required: offload runs over local live migration.
        // With virtio_mem, expose a hotpluggable zone so the test can plug
        // RAM before the snapshot and check it survives the round-trip.
        let mem_params = if virtio_mem {
            "size=512M,hotplug_method=virtio-mem,hotplug_size=2G,shared=on"
        } else {
            "size=512M,shared=on"
        };
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_source])
            .args(["--cpus", "boot=2"])
            .args(["--memory", mem_params])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let snap_daemon: Mutex<Option<Child>> = Mutex::new(None);
        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);
            assert!(guest.get_total_memory().unwrap_or_default() > 400_000);
            guest.check_devices_common(None, Some(&console_text), None);

            if virtio_mem {
                // Plug additional RAM via virtio-mem before snapshotting so the
                // offload round-trip has plugged blocks to preserve.
                resize_command(&api_socket_source, None, Some(1 << 30), None, None);
                thread::sleep(Duration::from_secs(5));
                assert!(
                    guest.get_total_memory().unwrap_or_default() > 900_000,
                    "virtio-mem plug before snapshot did not take effect"
                );
            }

            // Daemon binds the socket and listens.
            let daemon = Command::new(clh_command("offload_daemon"))
                .args([
                    "snapshot",
                    "--socket",
                    &snapshot_socket,
                    "--output-dir",
                    &offload_dir,
                ])
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            *snap_daemon.lock().unwrap() = Some(daemon);
            // Give the daemon a moment to bind.
            assert!(wait_until(Duration::from_secs(5), || Path::new(
                &snapshot_socket
            )
            .exists()));

            // Pause explicitly to mirror typical operator usage.
            assert!(remote_command(&api_socket_source, "pause", None));

            // Source exits on success, as with any local live migration.
            assert!(remote_command(
                &api_socket_source,
                "send-migration",
                Some(format!("destination_url=unix:{snapshot_socket},memory_mode=memfds").as_str(),),
            ));

            // The daemon should exit cleanly after persisting the snapshot.
            let daemon_output = snap_daemon
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .wait_with_output()
                .unwrap();
            assert!(
                daemon_output.status.success(),
                "offload daemon (snapshot) failed: stderr={}",
                String::from_utf8_lossy(&daemon_output.stderr)
            );
        });

        if let Some(mut daemon) = snap_daemon.into_inner().unwrap() {
            let _ = daemon.kill();
            let _ = daemon.wait();
        }
        let _ = fs::remove_file(&snapshot_socket);

        // Source VM should have exited cleanly on its own.
        let source_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(child.try_wait(), Ok(Some(_)))
        }) && child.try_wait().unwrap().is_some_and(|s| s.success());
        if !source_exited_ok {
            kill_child(&mut child);
        }
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        // Now bring up a fresh VMM and restore through the offload daemon.
        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let restore_socket = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("restore-offload.sock")
                .to_str()
                .unwrap(),
        );

        let mut expected_connections = 1;
        if let Some(connections) = connections {
            expected_connections = connections.get();
        }

        let mut dest_child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            // Wait for the destination VMM to be up and responsive.
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored,
                "ping",
                None
            )));

            // receive-migration blocks until done. Run it in a thread so
            // we can start the daemon as the sender in parallel. The daemon
            // announces on-demand (postcopy) mode through the migration
            // protocol, so the receive call is identical in both modes.
            let api_socket_restored_clone = api_socket_restored.clone();
            let restore_socket_clone = restore_socket.clone();
            let restore_thread = thread::spawn(move || {
                let arg = format!("receiver_url=unix:{restore_socket_clone}");
                remote_command(&api_socket_restored_clone, "receive-migration", Some(&arg))
            });

            // Wait for CH to bind the socket before starting the daemon.
            assert!(wait_until(Duration::from_secs(10), || {
                Path::new(&restore_socket).exists()
            }));

            // Daemon in restore (sender) mode with --resume so the
            // guest is live when we probe it. On demand mode adds --ondemand and
            // keeps the daemon connected to serve PageFault requests.
            let mut restore_args = vec![
                "restore".to_string(),
                "--socket".to_string(),
                restore_socket.clone(),
                "--input-dir".to_string(),
                offload_dir.clone(),
                "--resume".to_string(),
            ];
            if ondemand {
                restore_args.push("--ondemand".to_string());
            }
            if let Some(connections) = connections {
                restore_args.push("--connections".to_string());
                restore_args.push(connections.to_string());
            }
            let daemon = Command::new(clh_command("offload_daemon"))
                .args(&restore_args)
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            if ondemand {
                drop(daemon);
            } else {
                let daemon_output = daemon.wait_with_output().unwrap();
                assert!(
                    daemon_output.status.success(),
                    "offload daemon (restore) failed: stderr={}",
                    String::from_utf8_lossy(&daemon_output.stderr)
                );
            }

            assert!(
                restore_thread.join().unwrap(),
                "ch-remote receive-migration command failed"
            );

            // Restored VM should be functional.
            guest.wait_for_ssh(Duration::from_secs(30)).unwrap();
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);
            guest.check_devices_common(None, Some(&console_text), None);

            if virtio_mem {
                // The plugged virtio-mem blocks must survive the offload
                // snapshot/restore round-trip.
                assert!(
                    guest.get_total_memory().unwrap_or_default() > 900_000,
                    "virtio-mem plugged RAM was lost across offload restore"
                );
            }
        });

        kill_child(&mut dest_child);
        let output = dest_child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        if ondemand {
            let r = panic::catch_unwind(|| {
                let logs = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    logs.contains(&format!("UFFD: spawning {expected_connections} handlers")),
                    "Expected {expected_connections} offload UFFD handlers. output: {logs}"
                );
            });
            handle_child_output(r, &output);
        }

        let _ = remove_dir_all(offload_dir.as_str());
    }

    // Offload snapshot with the source VM preserved.
    pub(crate) fn _test_snapshot_restore_offload_preserve_source() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let offload_dir = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("offload-store")
                .to_str()
                .unwrap(),
        );
        fs::create_dir(&offload_dir).unwrap();
        let snapshot_socket = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("snapshot-offload.sock")
                .to_str()
                .unwrap(),
        );

        // Second round uses its own dir and socket to avoid path contention.
        let offload_dir2 = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("offload-store2")
                .to_str()
                .unwrap(),
        );
        fs::create_dir(&offload_dir2).unwrap();
        let snapshot_socket2 = String::from(
            guest
                .tmp_dir
                .as_path()
                .join("snapshot-offload2.sock")
                .to_str()
                .unwrap(),
        );

        let num_queues = 2;
        let (mut blk_daemon_child, vubd_socket_path) =
            prepare_vubd(&guest.tmp_dir, "blk.img", num_queues, false, false);

        let blk_params = format!(
            "vhost_user=true,socket={vubd_socket_path},num_queues={num_queues},queue_size=128",
        );

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2"])
            .args(["--memory", "size=512M,shared=on"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--disk", blk_params.as_str()])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let snap_daemon: Mutex<Option<Child>> = Mutex::new(None);
        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), 2);

            // The vhost-user-block device shows up as /dev/vdc (after the OS and
            // cloud-init disks).
            assert_eq!(
                guest
                    .ssh_command("lsblk | grep -c vdc")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );

            // Read the whole block device with direct I/O so the request always
            // reaches the backend rather than the guest page cache.
            let read_vhost_user_blk = || {
                assert_eq!(
                    guest
                        .ssh_command(
                            "sudo dd if=/dev/vdc of=/dev/null bs=1M count=16 iflag=direct \
                             > /dev/null 2>&1 && echo ok"
                        )
                        .unwrap()
                        .trim(),
                    "ok"
                );
            };

            // Baseline read before any snapshot.
            read_vhost_user_blk();

            // Snapshot the paused source, resume and prove the vhost-user-block
            // device still serves I/O.
            let snapshot_round = |snapshot_socket: &str, offload_dir: &str| {
                // Daemon binds the socket and listens for the snapshot.
                let daemon = Command::new(clh_command("offload_daemon"))
                    .args([
                        "snapshot",
                        "--socket",
                        snapshot_socket,
                        "--output-dir",
                        offload_dir,
                    ])
                    .stderr(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                *snap_daemon.lock().unwrap() = Some(daemon);
                assert!(wait_until(Duration::from_secs(5), || Path::new(
                    snapshot_socket
                )
                .exists()));

                // Pause, then snapshot while asking to preserve the source.
                assert!(remote_command(&api_socket, "pause", None));
                // Deliberately uses the deprecated `local=on` flag so the
                // compatibility layer stays covered end-to-end.
                assert!(remote_command(
                    &api_socket,
                    "send-migration",
                    Some(
                        format!(
                            "destination_url=unix:{snapshot_socket},local=on,preserve_source=on"
                        )
                        .as_str(),
                    ),
                ));

                // The daemon should exit cleanly after persisting the snapshot.
                let daemon_output = snap_daemon
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .wait_with_output()
                    .unwrap();
                assert!(
                    daemon_output.status.success(),
                    "offload daemon (snapshot) failed: stderr={}",
                    String::from_utf8_lossy(&daemon_output.stderr)
                );

                // The source VMM must not have exited.
                thread::sleep(Duration::from_secs(2));
                assert!(
                    remote_command(&api_socket, "ping", None),
                    "source VMM exited after preserve_source snapshot"
                );

                // The VM must be left paused, and be resumable.
                assert_eq!(vm_state(&api_socket), "Paused");
                assert!(remote_command(&api_socket, "resume", None));
                assert_eq!(vm_state(&api_socket), "Running");

                // A direct read succeeds only if the vhost-user-block vrings
                // resumed after the snapshot.
                guest.wait_for_ssh(Duration::from_secs(30)).unwrap();
                read_vhost_user_blk();
            };

            // Exercises the device state save and resume path.
            snapshot_round(&snapshot_socket, &offload_dir);
            // Second round proves vring re-initialization stays correct across
            // repeated snapshots, otherwise the second save would capture
            // mismatched bases and resume would fail.
            snapshot_round(&snapshot_socket2, &offload_dir2);
        });

        if let Some(mut daemon) = snap_daemon.into_inner().unwrap() {
            let _ = daemon.kill();
            let _ = daemon.wait();
        }
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        let _ = blk_daemon_child.kill();
        let _ = blk_daemon_child.wait();
        let _ = fs::remove_file(&snapshot_socket);
        let _ = fs::remove_file(&snapshot_socket2);
        let _ = remove_dir_all(offload_dir.as_str());
        let _ = remove_dir_all(offload_dir2.as_str());
        handle_child_output(r, &output);
    }
}

mod common_sequential {
    use std::fs::remove_dir_all;
    use std::net::{IpAddr, Ipv4Addr};

    use crate::*;

    #[test]
    fn test_snapshot_restore_with_fd() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let kernel_path = direct_kernel_boot_path();

        let api_socket_source = format!("{}.1", temp_api_path(&guest.tmp_dir));

        let net_id = "net123";
        let num_queue_pairs: usize = 2;
        // use a name that does not conflict with tap dev created from other tests
        let tap_name = "chtap999";
        use std::str::FromStr;
        let taps = net_util::open_tap(
            Some(tap_name),
            Some(IpAddr::V4(
                Ipv4Addr::from_str(&guest.network.host_ip0).unwrap(),
            )),
            None,
            None,
            None,
            num_queue_pairs,
            Some(libc::O_RDWR | libc::O_NONBLOCK),
        )
        .unwrap();
        let net_params = format!(
            "id={},fd=[{},{}],mac={},ip={},mask=255.255.255.128,num_queues={}",
            net_id,
            taps[0].as_raw_fd(),
            taps[1].as_raw_fd(),
            guest.network.guest_mac0,
            guest.network.host_ip0,
            num_queue_pairs * 2
        );

        let cloudinit_params = format!(
            "path={},iommu=on,image_type=raw",
            guest.disk_config.disk(DiskType::CloudInit).unwrap()
        );

        let n_cpu = 2;
        let event_path = temp_event_monitor_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_source])
            .args(["--event-monitor", format!("path={event_path}").as_str()])
            .args(["--cpus", format!("boot={n_cpu}").as_str()])
            .args(["--memory", "size=1G"])
            .args(["--kernel", kernel_path.to_str().unwrap()])
            .args([
                "--disk",
                format!(
                    "path={},image_type=raw",
                    guest.disk_config.disk(DiskType::OperatingSystem).unwrap()
                )
                .as_str(),
                cloudinit_params.as_str(),
            ])
            .args(["--net", net_params.as_str()])
            .args(["--cmdline", DIRECT_KERNEL_BOOT_CMDLINE])
            .capture_output()
            .spawn()
            .unwrap();

        let console_text = String::from("On a branch floating down river a cricket, singing.");
        // Create the snapshot directory
        let snapshot_dir = temp_snapshot_dir_path(&guest.tmp_dir);

        let mut taps = Some(taps);
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            guest.wait_vm_boot().unwrap();

            // close the fds after VM boots, as CH duplicates them before using
            drop(taps.take());

            // Check the number of vCPUs
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), n_cpu);
            // Check the guest RAM
            assert!(guest.get_total_memory().unwrap_or_default() > 960_000);

            // Check the guest virtio-devices, e.g. block, rng, vsock, console, and net
            guest.check_devices_common(None, Some(&console_text), None);

            snapshot_restore_common::snapshot_and_check_events(
                &api_socket_source,
                &snapshot_dir,
                &event_path,
            );
        }));

        // Shutdown the source VM and check console output
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stdout).contains(&console_text));
        });

        handle_child_output(r, &output);

        let api_socket_restored = format!("{}.2", temp_api_path(&guest.tmp_dir));
        let event_path_restored = format!("{}.2", temp_event_monitor_path(&guest.tmp_dir));

        // Restore the VM from the snapshot
        let mut child = GuestCommand::new(&guest)
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--event-monitor",
                format!("path={event_path_restored}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();
        assert!(wait_for_sequential_events_str(
            Duration::from_secs(10),
            &["starting", "started"],
            &event_path_restored,
        ));

        let taps = net_util::open_tap(
            Some(tap_name),
            Some(IpAddr::V4(
                Ipv4Addr::from_str(&guest.network.host_ip0).unwrap(),
            )),
            None,
            None,
            None,
            num_queue_pairs,
            Some(libc::O_RDWR | libc::O_NONBLOCK),
        )
        .unwrap();
        let restore_params = format!(
            "source_url=file://{},net_fds=[{}@[{},{}]]",
            snapshot_dir,
            net_id,
            taps[0].as_raw_fd(),
            taps[1].as_raw_fd()
        );
        assert!(remote_command(
            &api_socket_restored,
            "restore",
            Some(restore_params.as_str())
        ));

        // Wait for the VM to be restored
        assert!(wait_until(Duration::from_secs(20), || {
            remote_command(&api_socket_restored, "info", None)
        }));

        // close the fds as CH duplicates them before using
        drop(taps);

        let expected_events = [
            &MetaEvent {
                event: "starting".to_string(),
                device_id: None,
            },
            &MetaEvent {
                event: "started".to_string(),
                device_id: None,
            },
            &MetaEvent {
                event: "activated".to_string(),
                device_id: Some("__console".to_string()),
            },
            &MetaEvent {
                event: "activated".to_string(),
                device_id: Some("__rng".to_string()),
            },
            &MetaEvent {
                event: "restoring".to_string(),
                device_id: None,
            },
        ];
        // Wait for the restore event sequence to be recorded.
        assert!(wait_for_sequential_events(
            Duration::from_secs(30),
            &expected_events,
            &event_path_restored
        ));
        assert!(wait_for_latest_events_exact_str(
            Duration::from_secs(30),
            &["restored"],
            &event_path_restored
        ));

        // Remove the snapshot dir
        let _ = remove_dir_all(snapshot_dir.as_str());

        let r = panic::catch_unwind(|| {
            // Resume the VM
            assert!(wait_until(Duration::from_secs(20), || remote_command(
                &api_socket_restored,
                "info",
                None
            )));
            assert!(remote_command(&api_socket_restored, "resume", None));

            assert!(wait_for_latest_events_exact_str(
                Duration::from_secs(30),
                &["resuming", "resumed"],
                &event_path_restored
            ));

            // Perform same checks to validate VM has been properly restored
            assert_eq!(guest.get_cpu_count().unwrap_or_default(), n_cpu);
            assert!(guest.get_total_memory().unwrap_or_default() > 960_000);

            guest.check_devices_common(None, Some(&console_text), None);
        });
        // Shutdown the target VM and check console output
        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);

        let r = panic::catch_unwind(|| {
            assert!(String::from_utf8_lossy(&output.stdout).contains(&console_text));
        });

        handle_child_output(r, &output);
    }

    #[cfg(not(feature = "mshv"))]
    fn _test_live_migration_ovs_dpdk(upgrade_test: bool, memfds: bool) {
        let ovs_disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let ovs_guest = Guest::new(Box::new(ovs_disk_config));

        let migration_disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let migration_guest = Guest::new(Box::new(migration_disk_config));
        let src_api_socket = temp_api_path(&migration_guest.tmp_dir);

        // Start two VMs that are connected through ovs-dpdk and one of the VMs is the source VM for live-migration
        let (mut ovs_child, mut src_child) =
            setup_ovs_dpdk_guests(&ovs_guest, &migration_guest, &src_api_socket, upgrade_test);

        // Start the destination VM
        let mut dest_api_socket = temp_api_path(&migration_guest.tmp_dir);
        dest_api_socket.push_str(".dest");
        let mut dest_child = GuestCommand::new(&migration_guest)
            .args(["--api-socket", &dest_api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            // Give it '1s' to make sure the 'dest_api_socket' file is properly created
            thread::sleep(Duration::new(1, 0));

            // Start the live-migration
            let migration_socket = String::from(
                migration_guest
                    .tmp_dir
                    .as_path()
                    .join("live-migration.sock")
                    .to_str()
                    .unwrap(),
            );

            assert!(
                start_live_migration(
                    &migration_socket,
                    &src_api_socket,
                    &dest_api_socket,
                    memfds,
                    false,
                    upgrade_test
                ),
                "Unsuccessful command: 'send-migration' or 'receive-migration'."
            );
        });

        // Check and report any errors occurred during the live-migration
        if r.is_err() {
            print_and_panic(
                src_child,
                dest_child,
                Some(ovs_child),
                "Error occurred during live-migration",
            );
        }

        let src_exited_ok = wait_until(Duration::from_secs(30), || {
            matches!(src_child.try_wait(), Ok(Some(_)))
        }) && src_child.try_wait().unwrap().is_some_and(|s| s.success());
        if !src_exited_ok {
            print_and_panic(
                src_child,
                dest_child,
                Some(ovs_child),
                "source VM was not terminated successfully.",
            );
        }

        // Post live-migration check to make sure the destination VM is functional
        let r = panic::catch_unwind(|| {
            // Perform same checks to validate VM has been properly migrated
            // Spawn a new netcat listener in the OVS VM
            let guest_ip = ovs_guest.network.guest_ip0.clone();
            thread::spawn(move || {
                ssh_command_ip(
                    "nc -l 12345",
                    &guest_ip,
                    DEFAULT_SSH_RETRIES,
                    DEFAULT_SSH_TIMEOUT,
                )
                .unwrap();
            });

            // Wait for the server to be listening
            thread::sleep(Duration::new(5, 0));

            // And check the connection is still functional after live-migration
            migration_guest
                .ssh_command("nc -vz -w 10 172.100.0.1 12345")
                .unwrap();
        });

        // Clean-up the destination VM and OVS VM, and make sure they terminated correctly
        let _ = dest_child.kill();
        let _ = ovs_child.kill();
        let dest_output = dest_child.wait_with_output().unwrap();
        let ovs_output = ovs_child.wait_with_output().unwrap();

        cleanup_ovs_dpdk();

        handle_child_output(r, &dest_output);
        handle_child_output(Ok(()), &ovs_output);
    }

    // Require to run ovs-dpdk tests sequentially because they rely on the same ovs-dpdk setup
    #[test]
    #[ignore = "See #5532"]
    #[cfg(target_arch = "x86_64")]
    #[cfg(not(feature = "mshv"))]
    fn test_live_migration_ovs_dpdk() {
        _test_live_migration_ovs_dpdk(false, false);
    }

    #[test]
    #[ignore = "See #5532 and #7689"]
    #[cfg(target_arch = "x86_64")]
    #[cfg(not(feature = "mshv"))]
    fn test_live_migration_ovs_dpdk_memfds() {
        _test_live_migration_ovs_dpdk(false, true);
    }

    #[test]
    #[ignore = "See #5532"]
    #[cfg(target_arch = "x86_64")]
    #[cfg(not(feature = "mshv"))]
    fn test_live_upgrade_ovs_dpdk() {
        _test_live_migration_ovs_dpdk(true, false);
    }

    #[test]
    #[ignore = "See #5532"]
    #[cfg(target_arch = "x86_64")]
    #[cfg(not(feature = "mshv"))]
    fn test_live_upgrade_ovs_dpdk_memfds() {
        _test_live_migration_ovs_dpdk(true, true);
    }
}

mod windows {
    use std::sync::LazyLock;

    use crate::*;

    static NEXT_DISK_ID: LazyLock<Mutex<u8>> = LazyLock::new(|| Mutex::new(1));

    struct WindowsGuest {
        guest: Guest,
        auth: PasswordAuth,
    }

    trait FsType {
        const FS_FAT: u8;
        const FS_NTFS: u8;
    }
    impl FsType for WindowsGuest {
        const FS_FAT: u8 = 0;
        const FS_NTFS: u8 = 1;
    }

    impl WindowsGuest {
        fn new() -> Self {
            let disk = WindowsDiskConfig::new(WINDOWS_IMAGE_NAME.to_string());
            let guest = Guest::new(Box::new(disk));
            let auth = PasswordAuth {
                username: String::from("administrator"),
                password: String::from("Admin123"),
            };

            WindowsGuest { guest, auth }
        }

        fn guest(&self) -> &Guest {
            &self.guest
        }

        fn ssh_cmd(&self, cmd: &str) -> String {
            ssh_command_ip_with_auth_retry(
                cmd,
                &self.auth,
                &self.guest.network.guest_ip0,
                DEFAULT_SSH_RETRIES,
                DEFAULT_SSH_TIMEOUT,
            )
            .unwrap()
        }

        fn cpu_count(&self) -> u8 {
            self.ssh_cmd("powershell -Command \"(Get-CimInstance win32_computersystem).NumberOfLogicalProcessors\"")
                .trim()
                .parse::<u8>()
                .unwrap_or(0)
        }

        fn ram_size(&self) -> usize {
            self.ssh_cmd("powershell -Command \"(Get-CimInstance win32_computersystem).TotalPhysicalMemory\"")
                .trim()
                .parse::<usize>()
                .unwrap_or(0)
        }

        fn netdev_count(&self) -> u8 {
            self.ssh_cmd("powershell -Command \"netsh int ipv4 show interfaces | Select-String ethernet | Measure-Object -Line | Format-Table -HideTableHeaders\"")
                .trim()
                .parse::<u8>()
                .unwrap_or(0)
        }

        fn disk_count(&self) -> u8 {
            self.ssh_cmd("powershell -Command \"Get-Disk | Measure-Object -Line | Format-Table -HideTableHeaders\"")
                .trim()
                .parse::<u8>()
                .unwrap_or(0)
        }

        fn tpm_status(&self) -> String {
            self.ssh_cmd(
                "powershell -NoProfile -Command \"(Get-PnpDevice -Class SecurityDevices | \
                 Where-Object { $_.FriendlyName -match 'Trusted Platform Module|TPM' } | \
                 Select-Object -First 1 -ExpandProperty Status)\"",
            )
            .trim()
            .to_string()
        }

        fn reboot(&self) {
            let _ = self.ssh_cmd("shutdown /r /t 0");
        }

        fn shutdown(&self) {
            let _ = self.ssh_cmd("shutdown /s /t 0");
        }

        fn run_dnsmasq(&self) -> Child {
            let listen_address = format!("--listen-address={}", self.guest.network.host_ip0);
            let dhcp_host = format!(
                "--dhcp-host={},{}",
                self.guest.network.guest_mac0, self.guest.network.guest_ip0
            );
            let dhcp_range = format!(
                "--dhcp-range=eth,{},{}",
                self.guest.network.guest_ip0, self.guest.network.guest_ip0
            );

            Command::new("dnsmasq")
                .arg("--no-daemon")
                .arg("--log-queries")
                .arg(listen_address.as_str())
                .arg("--except-interface=lo")
                .arg("--bind-dynamic") // Allow listening to host_ip while the interface is not ready yet.
                .arg("--conf-file=/dev/null")
                .arg(dhcp_host.as_str())
                .arg(dhcp_range.as_str())
                .spawn()
                .unwrap()
        }

        // A second dnsmasq for the dedicated KDNET debug NIC so the KDNET
        // target can obtain an address and reach the debugger host address.
        fn run_dnsmasq_debug(&self) -> Child {
            let listen_address = format!("--listen-address={}", self.guest.network.host_ip1);
            let dhcp_host = format!(
                "--dhcp-host={},{}",
                self.guest.network.guest_mac1, self.guest.network.guest_ip1
            );
            let dhcp_range = format!(
                "--dhcp-range=eth,{},{}",
                self.guest.network.guest_ip1, self.guest.network.guest_ip1
            );

            Command::new("dnsmasq")
                .arg("--no-daemon")
                .arg("--log-queries")
                .arg(listen_address.as_str())
                .arg("--except-interface=lo")
                .arg("--bind-dynamic")
                .arg("--conf-file=/dev/null")
                .arg(dhcp_host.as_str())
                .arg(dhcp_range.as_str())
                .spawn()
                .unwrap()
        }

        // Return the "bus.device.function" of the NIC with the given MAC. KDNET
        // selects the debug adapter with this value (bcdedit busparams). Windows
        // reports the MAC uppercased with dashes and the PCI location as e.g.
        // "PCI bus 0, device 3, function 0".
        fn nic_busparams(&self, mac: &str) -> String {
            let win_mac = mac.to_uppercase().replace(':', "-");
            let location = self.ssh_cmd(&format!(
                "powershell -Command \"Get-NetAdapter | Where-Object {{ $_.MacAddress -eq '{win_mac}' }} | ForEach-Object {{ (Get-PnpDeviceProperty -InstanceId $_.PnpDeviceID -KeyName DEVPKEY_Device_LocationInfo).Data }}\""
            ));
            let nums: Vec<&str> = location
                .split(|c: char| !c.is_ascii_digit())
                .filter(|s| !s.is_empty())
                .collect();
            assert!(
                nums.len() >= 3,
                "unexpected NIC location '{location}' for mac {mac}"
            );
            format!("{}.{}.{}", nums[0], nums[1], nums[2])
        }

        fn disk_new(&self, fs: u8, sz: usize) -> String {
            let mut guard = NEXT_DISK_ID.lock().unwrap();
            let id = *guard;
            *guard = id + 1;

            let img = self
                .guest
                .tmp_dir
                .as_path()
                .join(format!("test-hotplug-{id}.raw"));
            let _ = fs::remove_file(&img);

            // Create an image file
            let out = QemuImgCommand::new()
                .create("raw", "")
                .args(&[img.to_str().unwrap(), &format!("{sz}m")])
                .run("qemu-img command failed")
                .stdout;
            println!("{out:?}");

            // Associate image to a loop device
            let out = Command::new("losetup")
                .args(["--show", "-f", img.to_str().unwrap()])
                .output()
                .expect("failed to create loop device")
                .stdout;
            let _tmp = String::from_utf8_lossy(&out);
            let loop_dev = _tmp.trim();
            println!("{out:?}");

            // Create a partition table
            // echo 'type=7' | sudo sfdisk "${LOOP}"
            let mut child = Command::new("sfdisk")
                .args([loop_dev])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let stdin = child.stdin.as_mut().expect("failed to open stdin");
            stdin
                .write_all("type=7".as_bytes())
                .expect("failed to write stdin");
            let out = child.wait_with_output().expect("sfdisk failed").stdout;
            println!("{out:?}");

            // Disengage the loop device
            let out = Command::new("losetup")
                .args(["-d", loop_dev])
                .output()
                .expect("loop device not found")
                .stdout;
            println!("{out:?}");

            // Re-associate loop device pointing to the partition only
            let out = Command::new("losetup")
                .args([
                    "--show",
                    "--offset",
                    (512 * 2048).to_string().as_str(),
                    "-f",
                    img.to_str().unwrap(),
                ])
                .output()
                .expect("failed to create loop device")
                .stdout;
            let _tmp = String::from_utf8_lossy(&out);
            let loop_dev = _tmp.trim();
            println!("{out:?}");

            // Create filesystem.
            let fs_cmd = match fs {
                WindowsGuest::FS_FAT => "mkfs.msdos",
                WindowsGuest::FS_NTFS => "mkfs.ntfs",
                _ => panic!("Unknown filesystem type '{fs}'"),
            };
            let out = Command::new(fs_cmd)
                .args([&loop_dev])
                .output()
                .unwrap_or_else(|_| panic!("{fs_cmd} failed"))
                .stdout;
            println!("{out:?}");

            // Disengage the loop device
            let out = Command::new("losetup")
                .args(["-d", loop_dev])
                .output()
                .unwrap_or_else(|_| panic!("loop device '{loop_dev}' not found"))
                .stdout;
            println!("{out:?}");

            img.to_str().unwrap().to_string()
        }

        fn disks_set_rw(&self) {
            let _ = self.ssh_cmd("powershell -Command \"Get-Disk | Where-Object IsOffline -eq $True | Set-Disk -IsReadOnly $False\"");
        }

        fn disks_online(&self) {
            let _ = self.ssh_cmd("powershell -Command \"Get-Disk | Where-Object IsOffline -eq $True | Set-Disk -IsOffline $False\"");
        }

        fn disk_file_put(&self, fname: &str, data: &str) {
            let _ = self.ssh_cmd(&format!(
                "powershell -Command \"'{data}' | Set-Content -Path {fname}\""
            ));
        }

        fn disk_file_read(&self, fname: &str) -> String {
            self.ssh_cmd(&format!(
                "powershell -Command \"Get-Content -Path {fname}\""
            ))
        }

        fn wait_for_boot(&self) -> Result<(), WaitForSshError> {
            let out = wait_for_ssh(
                "dir /b c:\\ | find \"Windows\"",
                &self.auth,
                &self.guest.network.guest_ip0,
                Duration::from_secs(180),
            )?;

            if out.trim() == "Windows" {
                Ok(())
            } else {
                panic!("Unexpected Windows boot probe output: {:?}", out.trim());
            }
        }
    }

    fn vcpu_threads_count(pid: u32) -> u8 {
        // ps -T -p 12345 | grep vcpu | wc -l
        let out = Command::new("ps")
            .args(["-T", "-p", format!("{pid}").as_str()])
            .output()
            .expect("ps command failed")
            .stdout;
        String::from_utf8_lossy(&out).matches("vcpu").count() as u8
    }

    fn netdev_ctrl_threads_count(pid: u32) -> u8 {
        // ps -T -p 12345 | grep "_net[0-9]*_ctrl" | wc -l
        let out = Command::new("ps")
            .args(["-T", "-p", format!("{pid}").as_str()])
            .output()
            .expect("ps command failed")
            .stdout;
        let mut n = 0;
        String::from_utf8_lossy(&out)
            .split_whitespace()
            .for_each(|s| n += (s.starts_with("_net") && s.ends_with("_ctrl")) as u8); // _net1_ctrl
        n
    }

    fn disk_ctrl_threads_count(pid: u32) -> u8 {
        // ps -T -p 15782  | grep "_disk[0-9]*_q0" | wc -l
        let out = Command::new("ps")
            .args(["-T", "-p", format!("{pid}").as_str()])
            .output()
            .expect("ps command failed")
            .stdout;
        let mut n = 0;
        String::from_utf8_lossy(&out)
            .split_whitespace()
            .for_each(|s| n += (s.starts_with("_disk") && s.ends_with("_q0")) as u8); // _disk0_q0, don't care about multiple queues as they're related to the same hdd
        n
    }

    #[test]
    fn test_windows_guest() {
        let windows_guest = WindowsGuest::new();

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let fd = child.stdout.as_ref().unwrap().as_raw_fd();
        let pipesize = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };
        let fd = child.stderr.as_ref().unwrap().as_raw_fd();
        let pipesize1 = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };

        assert!(pipesize >= PIPE_SIZE && pipesize1 >= PIPE_SIZE);

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    // Verify Windows kernel network debugging (KDNET) works over a Cloud
    // Hypervisor virtio-net device. Configure KDNET on a dedicated virtio-net
    // NIC and confirm the debuggee actually transmits KDNET packets to the
    // debugger host address. Receiving such a packet exercises the whole device
    // data path: discovery, feature negotiation, virtqueue setup and the TX
    // doorbell. A real debugger is not needed because KDNET connections are
    // initiated by the target, which polls the debugger host address on boot.
    #[test]
    #[cfg(not(target_arch = "aarch64"))]
    fn test_windows_guest_kdnet_virtio_net() {
        use std::net::UdpSocket;
        use std::time::Instant;

        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let port = 50000u16;
        // Dedicated debug NIC. KDNET takes exclusive ownership of the NIC it
        // uses, so keep it separate from the management NIC used for SSH. Its
        // host tap address doubles as the KDNET debugger host address.
        let debug_net = format!(
            "tap=,mac={},ip={},mask=255.255.255.128",
            windows_guest.guest().network.guest_mac1,
            windows_guest.guest().network.host_ip1
        );

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .args(["--net", debug_net.as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        let fd = child.stdout.as_ref().unwrap().as_raw_fd();
        let pipesize = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };
        let fd = child.stderr.as_ref().unwrap().as_raw_fd();
        let pipesize1 = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };

        assert!(pipesize >= PIPE_SIZE && pipesize1 >= PIPE_SIZE);

        let mut child_dnsmasq = windows_guest.run_dnsmasq();
        let mut child_dnsmasq_debug = windows_guest.run_dnsmasq_debug();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up.
            windows_guest.wait_for_boot().unwrap();

            // Enable KDNET on the dedicated virtio-net NIC, selected by its PCI
            // bus params, pointing at the host tap address as the debugger.
            let busparams = windows_guest.nic_busparams(&windows_guest.guest().network.guest_mac1);
            windows_guest.ssh_cmd(&format!(
                "bcdedit /dbgsettings net hostip:{} port:{} key:1.2.3.4",
                windows_guest.guest().network.host_ip1,
                port
            ));
            windows_guest.ssh_cmd(&format!(
                "bcdedit /set \"{{dbgsettings}}\" busparams {busparams}"
            ));
            windows_guest.ssh_cmd("bcdedit /debug on");

            // Reboot so the KDNET transport takes over the debug NIC, then wait
            // for Windows to come back (over the unaffected management NIC).
            windows_guest.reboot();
            windows_guest.wait_for_boot().unwrap();

            // Listen on the debugger host address and wait for the KDNET target
            // to poll it. Any datagram from the debuggee proves the virtio-net
            // TX path works end to end.
            let socket =
                UdpSocket::bind((windows_guest.guest().network.host_ip1.as_str(), port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let mut buf = [0u8; 1500];
            let deadline = Instant::now() + Duration::from_secs(120);
            let mut received = false;
            while Instant::now() < deadline {
                match socket.recv_from(&mut buf) {
                    Ok((n, src))
                        if n > 0
                            && src.ip().to_string() == windows_guest.guest().network.guest_ip1 =>
                    {
                        received = true;
                        break;
                    }
                    _ => {}
                }
            }
            assert!(
                received,
                "no KDNET packet received from the debuggee over virtio-net"
            );

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();
        let _ = child_dnsmasq_debug.kill();
        let _ = child_dnsmasq_debug.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn test_windows_guest_tpm() {
        let windows_guest = WindowsGuest::new();
        let (mut swtpm_command, swtpm_socket_path) =
            prepare_swtpm_daemon(&windows_guest.guest().tmp_dir);

        let mut swtpm_child = swtpm_command.spawn().unwrap();
        assert!(wait_until(Duration::from_secs(10), || {
            Path::new(&swtpm_socket_path).exists()
        }));

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .args(["--tpm", &format!("socket={swtpm_socket_path}")])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let fd = child.stdout.as_ref().unwrap().as_raw_fd();
        let pipesize = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };
        let fd = child.stderr.as_ref().unwrap().as_raw_fd();
        let pipesize1 = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };

        assert!(pipesize >= PIPE_SIZE && pipesize1 >= PIPE_SIZE);

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            assert_eq!(windows_guest.tpm_status(), "OK");
            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        let _ = swtpm_child.kill();
        let _ = swtpm_child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_windows_guest_multiple_queues() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--cpus", "boot=4,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .args([
                "--disk",
                format!(
                    "path={},num_queues=4,image_type=raw",
                    windows_guest
                        .guest()
                        .disk_config
                        .disk(DiskType::OperatingSystem)
                        .unwrap()
                )
                .as_str(),
            ])
            .args([
                "--net",
                format!(
                    "tap=,mac={},ip={},mask=255.255.255.128,num_queues=8",
                    windows_guest.guest().network.guest_mac0,
                    windows_guest.guest().network.host_ip0
                )
                .as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let fd = child.stdout.as_ref().unwrap().as_raw_fd();
        let pipesize = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };
        let fd = child.stderr.as_ref().unwrap().as_raw_fd();
        let pipesize1 = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };

        assert!(pipesize >= PIPE_SIZE && pipesize1 >= PIPE_SIZE);

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    #[cfg_attr(target_arch = "aarch64", ignore = "See #4327")]
    fn test_windows_guest_snapshot_restore() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let tmp_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let api_socket_source = format!("{}.1", temp_api_path(&tmp_dir));

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket_source])
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let fd = child.stdout.as_ref().unwrap().as_raw_fd();
        let pipesize = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };
        let fd = child.stderr.as_ref().unwrap().as_raw_fd();
        let pipesize1 = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };

        assert!(pipesize >= PIPE_SIZE && pipesize1 >= PIPE_SIZE);

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        // Wait to make sure Windows boots up
        windows_guest.wait_for_boot().unwrap();

        let snapshot_dir = temp_snapshot_dir_path(&tmp_dir);

        // Pause the VM
        assert!(remote_command(&api_socket_source, "pause", None));

        // Take a snapshot from the VM
        assert!(remote_command(
            &api_socket_source,
            "snapshot",
            Some(format!("file://{snapshot_dir}").as_str()),
        ));

        let snapshot_state_path = Path::new(&snapshot_dir).join("state.json");
        let snapshot_config_path = Path::new(&snapshot_dir).join("config.json");
        assert!(wait_until(Duration::from_secs(30), || {
            snapshot_state_path.exists() && snapshot_config_path.exists()
        }));

        let _ = child.kill();
        child.wait().unwrap();

        let api_socket_restored = format!("{}.2", temp_api_path(&tmp_dir));

        // Restore the VM from the snapshot
        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket_restored])
            .args([
                "--restore",
                format!("source_url=file://{snapshot_dir}").as_str(),
            ])
            .capture_output()
            .spawn()
            .unwrap();

        // Wait for the VM to be restored
        assert!(wait_until(Duration::from_secs(30), || {
            remote_command(&api_socket_restored, "info", None)
        }));

        let r = panic::catch_unwind(|| {
            // Resume the VM
            assert!(wait_until(Duration::from_secs(30), || remote_command(
                &api_socket_restored,
                "info",
                None
            )));
            assert!(remote_command(&api_socket_restored, "resume", None));

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    #[cfg(not(target_arch = "aarch64"))]
    fn test_windows_guest_cpu_hotplug() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let tmp_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let api_socket = temp_api_path(&tmp_dir);

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2,max=8,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            let vcpu_num = 2;
            // Check the initial number of CPUs the guest sees
            assert_eq!(windows_guest.cpu_count(), vcpu_num);
            // Check the initial number of vcpu threads in the CH process
            assert_eq!(vcpu_threads_count(child.id()), vcpu_num);

            let vcpu_num = 6;
            // Hotplug some CPUs
            resize_command(&api_socket, Some(vcpu_num), None, None, None);
            // Wait for Windows to report the hotplugged CPUs.
            assert!(wait_until(Duration::from_secs(10), || windows_guest
                .cpu_count()
                == vcpu_num));
            // Check the guest sees the correct number
            assert_eq!(windows_guest.cpu_count(), vcpu_num);
            // Check the CH process has the correct number of vcpu threads
            assert_eq!(vcpu_threads_count(child.id()), vcpu_num);

            let vcpu_num = 4;
            // Remove some CPUs. Note that Windows doesn't support hot-remove.
            resize_command(&api_socket, Some(vcpu_num), None, None, None);
            thread::sleep(Duration::new(10, 0));

            // Reboot to let Windows catch up
            windows_guest.reboot();
            // Wait for Windows to come back after the reboot.
            windows_guest.wait_for_boot().unwrap();
            // Wait for Windows to reflect the unplugged CPU count.
            assert!(wait_until(Duration::from_secs(60), || windows_guest
                .cpu_count()
                == vcpu_num));
            // Check the guest sees the correct number
            assert_eq!(windows_guest.cpu_count(), vcpu_num);
            // Check the CH process has the correct number of vcpu threads
            assert_eq!(vcpu_threads_count(child.id()), vcpu_num);

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    #[cfg(not(target_arch = "aarch64"))]
    fn test_windows_guest_ram_hotplug() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let tmp_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let api_socket = temp_api_path(&tmp_dir);

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=2G,hotplug_method=acpi,hotplug_size=5G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            let ram_size = 2 * 1024 * 1024 * 1024;
            // Check the initial number of RAM the guest sees
            let current_ram_size = windows_guest.ram_size();
            // This size seems to be reserved by the system and thus the
            // reported amount differs by this constant value.
            let reserved_ram_size = ram_size - current_ram_size;
            // Verify that there's not more than 4mb constant diff wasted
            // by the reserved ram.
            assert!(reserved_ram_size < 4 * 1024 * 1024);

            let ram_size = 4 * 1024 * 1024 * 1024;
            // Hotplug some RAM
            resize_command(&api_socket, None, Some(ram_size), None, None);
            // Wait for Windows to report the hotplugged memory.
            assert!(wait_until(Duration::from_secs(10), || windows_guest
                .ram_size()
                == ram_size - reserved_ram_size));

            let ram_size = 3 * 1024 * 1024 * 1024;
            // Unplug some RAM. Note that hot-remove most likely won't work.
            resize_command(&api_socket, None, Some(ram_size), None, None);
            // Reboot to let Windows catch up
            windows_guest.reboot();
            // Wait for Windows to come back after the reboot.
            windows_guest.wait_for_boot().unwrap();
            // Wait for Windows to reflect the unplugged RAM amount.
            assert!(wait_until(Duration::from_secs(60), || windows_guest
                .ram_size()
                == ram_size - reserved_ram_size));
            // Check the guest sees the correct number
            assert_eq!(windows_guest.ram_size(), ram_size - reserved_ram_size);

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    fn test_windows_guest_netdev_hotplug() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let tmp_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let api_socket = temp_api_path(&tmp_dir);

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            // Initially present network device
            let netdev_num = 1;
            assert_eq!(windows_guest.netdev_count(), netdev_num);
            assert_eq!(netdev_ctrl_threads_count(child.id()), netdev_num);

            // Hotplug network device
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-net",
                Some(windows_guest.guest().default_net_string().as_str()),
            );
            assert!(cmd_success);
            assert!(String::from_utf8_lossy(&cmd_output).contains("\"id\":\"_net2\""));
            // Wait for Windows to enumerate the added network device.
            assert!(wait_until(Duration::from_secs(5), || windows_guest
                .netdev_count()
                == 2
                && netdev_ctrl_threads_count(child.id()) == 2));
            // Verify the device  is on the system
            let netdev_num = 2;
            assert_eq!(windows_guest.netdev_count(), netdev_num);
            assert_eq!(netdev_ctrl_threads_count(child.id()), netdev_num);

            // Remove network device
            let cmd_success = remote_command(&api_socket, "remove-device", Some("_net2"));
            assert!(cmd_success);
            // Wait for Windows to drop the removed network device.
            assert!(wait_until(Duration::from_secs(5), || windows_guest
                .netdev_count()
                == 1
                && netdev_ctrl_threads_count(child.id()) == 1));
            // Verify the device has been removed
            let netdev_num = 1;
            assert_eq!(windows_guest.netdev_count(), netdev_num);
            assert_eq!(netdev_ctrl_threads_count(child.id()), netdev_num);

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    #[cfg(not(target_arch = "aarch64"))]
    fn test_windows_guest_disk_hotplug() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let tmp_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let api_socket = temp_api_path(&tmp_dir);

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let disk = windows_guest.disk_new(WindowsGuest::FS_FAT, 100);

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            // Initially present disk device
            let disk_num = 1;
            assert_eq!(windows_guest.disk_count(), disk_num);
            assert_eq!(disk_ctrl_threads_count(child.id()), disk_num);

            // Hotplug disk device
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some(format!("path={disk},readonly=off,image_type=raw").as_str()),
            );
            assert!(cmd_success);
            assert!(String::from_utf8_lossy(&cmd_output).contains("\"id\":\"_disk2\""));
            // Wait for Windows to enumerate the added disk.
            assert!(wait_until(Duration::from_secs(5), || windows_guest
                .disk_count()
                == 2
                && disk_ctrl_threads_count(child.id()) == 2));
            // Online disk device
            windows_guest.disks_set_rw();
            windows_guest.disks_online();
            // Verify the device is on the system
            let disk_num = 2;
            assert_eq!(windows_guest.disk_count(), disk_num);
            assert_eq!(disk_ctrl_threads_count(child.id()), disk_num);

            let data = "hello";
            let fname = "d:\\world";
            windows_guest.disk_file_put(fname, data);

            // Unmount disk device
            let cmd_success = remote_command(&api_socket, "remove-device", Some("_disk2"));
            assert!(cmd_success);
            // Wait for Windows to drop the removed disk.
            assert!(wait_until(Duration::from_secs(5), || windows_guest
                .disk_count()
                == 1
                && disk_ctrl_threads_count(child.id()) == 1));
            // Verify the device has been removed
            let disk_num = 1;
            assert_eq!(windows_guest.disk_count(), disk_num);
            assert_eq!(disk_ctrl_threads_count(child.id()), disk_num);

            // Remount and check the file exists with the expected contents
            let (cmd_success, _cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-disk",
                Some(format!("path={disk},readonly=off,image_type=raw").as_str()),
            );
            assert!(cmd_success);
            // Wait for Windows to mount the re-added disk again.
            assert!(wait_until(Duration::from_secs(5), || windows_guest
                .disk_file_read(fname)
                .trim()
                == data));
            let out = windows_guest.disk_file_read(fname);
            assert_eq!(data, out.trim());

            // Intentionally no unmount, it'll happen at shutdown.

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    #[cfg(not(target_arch = "aarch64"))]
    fn test_windows_guest_disk_hotplug_multi() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let tmp_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let api_socket = temp_api_path(&tmp_dir);

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        // Predefined data to used at various test stages
        let disk_test_data: [[String; 4]; 2] = [
            [
                "_disk2".to_string(),
                windows_guest.disk_new(WindowsGuest::FS_FAT, 123),
                "d:\\world".to_string(),
                "hello".to_string(),
            ],
            [
                "_disk3".to_string(),
                windows_guest.disk_new(WindowsGuest::FS_NTFS, 333),
                "e:\\hello".to_string(),
                "world".to_string(),
            ],
        ];

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            // Initially present disk device
            let disk_num = 1;
            assert_eq!(windows_guest.disk_count(), disk_num);
            assert_eq!(disk_ctrl_threads_count(child.id()), disk_num);

            for it in &disk_test_data {
                let disk_id = it[0].as_str();
                let disk = it[1].as_str();

                let expected_disk_num = windows_guest.disk_count() + 1;
                let expected_ctrl_threads = disk_ctrl_threads_count(child.id()) + 1;

                // Hotplug disk device
                let (cmd_success, cmd_output, _) = remote_command_w_output(
                    &api_socket,
                    "add-disk",
                    Some(format!("path={disk},readonly=off,image_type=raw").as_str()),
                );
                assert!(cmd_success);
                assert!(
                    String::from_utf8_lossy(&cmd_output)
                        .contains(format!("\"id\":\"{disk_id}\"").as_str())
                );

                // Wait for disk to appear
                assert!(wait_until(Duration::from_secs(5), || {
                    windows_guest.disk_count() == expected_disk_num
                        && disk_ctrl_threads_count(child.id()) == expected_ctrl_threads
                }));

                // Online disk devices
                windows_guest.disks_set_rw();
                windows_guest.disks_online();
            }
            // Verify the devices are on the system
            let disk_num = (disk_test_data.len() + 1) as u8;
            assert_eq!(windows_guest.disk_count(), disk_num);
            assert_eq!(disk_ctrl_threads_count(child.id()), disk_num);

            // Put test data
            for it in &disk_test_data {
                let fname = it[2].as_str();
                let data = it[3].as_str();
                windows_guest.disk_file_put(fname, data);
            }

            // Unmount disk devices
            for it in &disk_test_data {
                let disk_id = it[0].as_str();
                let cmd_success = remote_command(&api_socket, "remove-device", Some(disk_id));
                assert!(cmd_success);
            }

            // Wait for Windows to drop all removed disks.
            assert!(wait_until(Duration::from_secs(5), || windows_guest
                .disk_count()
                == 1
                && disk_ctrl_threads_count(child.id()) == 1));
            // Verify the devices have been removed
            let disk_num = 1;
            assert_eq!(windows_guest.disk_count(), disk_num);
            assert_eq!(disk_ctrl_threads_count(child.id()), disk_num);

            // Remount
            for it in &disk_test_data {
                let disk = it[1].as_str();
                let (cmd_success, _cmd_output, _) = remote_command_w_output(
                    &api_socket,
                    "add-disk",
                    Some(format!("path={disk},readonly=off,image_type=raw").as_str()),
                );
                assert!(cmd_success);
            }

            // Wait for Windows to enumerate the re-added disks.
            assert!(wait_until(Duration::from_secs(5), || {
                windows_guest.disk_count() == 3 && disk_ctrl_threads_count(child.id()) == 3
            }));
            // Check the files exists with the expected contents
            for it in &disk_test_data {
                let fname = it[2].as_str();
                let data = it[3].as_str();
                let out = windows_guest.disk_file_read(fname);
                assert_eq!(data, out.trim());
            }

            // Intentionally no unmount, it'll happen at shutdown.

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(not(feature = "mshv"))]
    #[cfg(not(target_arch = "aarch64"))]
    fn test_windows_guest_netdev_multi() {
        let windows_guest = WindowsGuest::new();

        let mut ovmf_path = dirs::home_dir().unwrap();
        ovmf_path.push("workloads");
        ovmf_path.push(OVMF_NAME);

        let tmp_dir = TempDir::new_with_prefix("/tmp/ch").unwrap();
        let api_socket = temp_api_path(&tmp_dir);

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--api-socket", &api_socket])
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", ovmf_path.to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .default_disks()
            // The multi net dev config is borrowed from test_multiple_network_interfaces
            .args([
                "--net",
                windows_guest.guest().default_net_string().as_str(),
                "tap=,mac=8a:6b:6f:5a:de:ac,ip=192.168.3.1,mask=255.255.255.0",
                "tap=mytap42,mac=fe:1f:9e:e1:60:f2,ip=192.168.4.1,mask=255.255.255.0",
            ])
            .capture_output()
            .spawn()
            .unwrap();

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            // Wait to make sure Windows boots up
            windows_guest.wait_for_boot().unwrap();

            let netdev_num = 3;
            assert_eq!(windows_guest.netdev_count(), netdev_num);
            assert_eq!(netdev_ctrl_threads_count(child.id()), netdev_num);

            let tap_count = exec_host_command_output("ip link | grep -c mytap42");
            assert_eq!(String::from_utf8_lossy(&tap_count.stdout).trim(), "1");

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_windows_guest_qcow2_backing_direct() {
        let windows_guest = WindowsGuest::new();

        let qcow2_path = windows_guest.guest().disk_config.qcow2_disk().unwrap();

        let mut child = GuestCommand::new(windows_guest.guest())
            .args(["--cpus", "boot=2,kvm_hyperv=on"])
            .args(["--memory", "size=4G"])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--serial", "tty"])
            .args(["--console", "off"])
            .args([
                "--disk",
                format!("path={qcow2_path},image_type=qcow2,backing_files=on,direct=on").as_str(),
            ])
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let fd = child.stdout.as_ref().unwrap().as_raw_fd();
        let pipesize = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };
        let fd = child.stderr.as_ref().unwrap().as_raw_fd();
        let pipesize1 = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, PIPE_SIZE) };

        assert!(pipesize >= PIPE_SIZE && pipesize1 >= PIPE_SIZE);

        let mut child_dnsmasq = windows_guest.run_dnsmasq();

        let r = panic::catch_unwind(|| {
            windows_guest.wait_for_boot().unwrap();

            // Write and read back files through qcow2 + direct I/O.
            for i in 0..5 {
                let fname = format!("c:\\test-dio-{i}.bin");
                let fname2 = format!("c:\\test-dio-{i}-copy.bin");
                let size = (i + 1) * 4 * 1024 * 1024;
                windows_guest.ssh_cmd(&format!(
                    "powershell -Command \"\
                    $r = New-Object byte[] {size}; \
                    (New-Object Random {i}).NextBytes($r); \
                    [IO.File]::WriteAllBytes('{fname}', $r)\""
                ));
                let hash_write = windows_guest.ssh_cmd(&format!(
                    "powershell -Command \"(Get-FileHash '{fname}' -Algorithm SHA256).Hash\""
                ));
                windows_guest.ssh_cmd(&format!("copy {fname} {fname2}"));
                let hash_read = windows_guest.ssh_cmd(&format!(
                    "powershell -Command \"(Get-FileHash '{fname2}' -Algorithm SHA256).Hash\""
                ));
                assert_eq!(hash_write.trim(), hash_read.trim());
            }

            windows_guest.shutdown();
        });

        let _ = child.wait_timeout(Duration::from_secs(60));
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        let _ = child_dnsmasq.kill();
        let _ = child_dnsmasq.wait();

        handle_child_output(r, &output);
    }
}

#[cfg(target_arch = "x86_64")]
mod vfio {
    use std::io;

    use crate::*;

    const NVIDIA_VFIO_DEVICE: &str = "/sys/bus/pci/devices/0002:00:01.0";
    const IORESOURCE_MEM: u64 = 0x0000_0200;
    const IORESOURCE_PREFETCH: u64 = 0x0000_2000;

    fn nvidia_vfio_device_ready() -> bool {
        if !Path::new(NVIDIA_VFIO_DEVICE).exists() {
            println!("SKIPPED: VFIO device {NVIDIA_VFIO_DEVICE} not found");
            return false;
        }

        let driver_path = format!("{NVIDIA_VFIO_DEVICE}/driver");
        if let Ok(driver) = fs::read_link(&driver_path) {
            let driver_name = driver.file_name().unwrap_or_default().to_string_lossy();
            if driver_name != "vfio-pci" {
                println!(
                    "SKIPPED: VFIO device {NVIDIA_VFIO_DEVICE} bound to {driver_name}, not vfio-pci"
                );
                return false;
            }
        } else {
            println!("SKIPPED: VFIO device {NVIDIA_VFIO_DEVICE} not bound to any driver");
            return false;
        }

        true
    }

    fn largest_nvidia_prefetchable_memory_bar() -> Option<u8> {
        let resource_path = format!("{NVIDIA_VFIO_DEVICE}/resource");
        let resource = match fs::read_to_string(&resource_path) {
            Ok(resource) => resource,
            Err(e) => {
                println!("SKIPPED: failed to read {resource_path}: {e}");
                return None;
            }
        };

        let mut selected_bar = None;
        let mut selected_size = 0;
        for (index, line) in resource.lines().take(6).enumerate() {
            let mut fields = line.split_whitespace();
            let Some(start) = fields.next() else {
                continue;
            };
            let Some(end) = fields.next() else {
                continue;
            };
            let Some(flags) = fields.next() else {
                continue;
            };

            let parse_hex = |value: &str| u64::from_str_radix(value.trim_start_matches("0x"), 16);
            let Ok(start) = parse_hex(start) else {
                continue;
            };
            let Ok(end) = parse_hex(end) else {
                continue;
            };
            let Ok(flags) = parse_hex(flags) else {
                continue;
            };

            if flags & IORESOURCE_MEM == 0 || end < start || (start == 0 && end == 0) {
                continue;
            }
            if flags & IORESOURCE_PREFETCH == 0 {
                continue;
            }

            let size = end - start + 1;
            if size > selected_size {
                selected_bar = Some(index as u8);
                selected_size = size;
            }
        }

        if selected_bar.is_none() {
            println!(
                "SKIPPED: no non-empty prefetchable memory BAR found for {NVIDIA_VFIO_DEVICE}"
            );
        }
        selected_bar
    }

    fn platform_cfg(iommufd: bool) -> String {
        if iommufd {
            "vfio_p2p_dma=off".to_string()
        } else {
            "iommufd=off".to_string()
        }
    }

    fn test_nvidia_card_memory_hotplug(hotplug_method: &str, iommufd: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_VFIO_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args([
                "--memory",
                format!("size=4G,hotplug_size=4G,hotplug_method={hotplug_method}").as_str(),
            ])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--platform", &platform_cfg(iommufd)])
            .args(["--device", format!("path={NVIDIA_VFIO_DEVICE}").as_str()])
            .args(["--api-socket", &api_socket])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(guest.get_total_memory().unwrap_or_default() > 3_840_000);

            // Verify the VFIO device works before memory hotplug
            guest.check_nvidia_gpu();

            guest.enable_memory_hotplug();

            // Add RAM to the VM
            let desired_ram = 6 << 30;
            resize_command(&api_socket, None, Some(desired_ram), None, None);
            assert!(wait_until(Duration::from_secs(15), || {
                guest.get_total_memory().unwrap_or_default() > 5_760_000
            }));

            // Check the VFIO device works when RAM is increased to 6GiB.
            // After guest memory hotplug, the VMM must refresh VFIO/iommufd DMA
            // mappings for the passthrough GPU.
            assert!(wait_until(Duration::from_secs(10), || guest.check_nvidia_gpu()));
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_nvidia_card_memory_hotplug_acpi() {
        test_nvidia_card_memory_hotplug("acpi", false);
    }

    #[test]
    fn test_nvidia_card_memory_hotplug_virtio_mem() {
        test_nvidia_card_memory_hotplug("virtio-mem", false);
    }

    #[test]
    fn test_iommufd_nvidia_card_memory_hotplug_acpi() {
        test_nvidia_card_memory_hotplug("acpi", true);
    }

    #[test]
    fn test_iommufd_nvidia_card_memory_hotplug_virtio_mem() {
        test_nvidia_card_memory_hotplug("virtio-mem", true);
    }

    fn test_nvidia_card_pci_hotplug_common(iommufd: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_VFIO_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=1G"])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--platform", &platform_cfg(iommufd)])
            .args(["--api-socket", &api_socket])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Hotplug the card to the VM
            let (cmd_success, cmd_output, _) = remote_command_w_output(
                &api_socket,
                "add-device",
                Some(format!("id=vfio0,path={NVIDIA_VFIO_DEVICE}").as_str()),
            );
            assert!(cmd_success);
            assert!(
                String::from_utf8_lossy(&cmd_output)
                    .contains("{\"id\":\"vfio0\",\"bdf\":\"0000:00:06.0\"}")
            );

            // Check the VFIO device works after hotplug
            assert!(wait_until(Duration::from_secs(10), || guest.check_nvidia_gpu()));
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_nvidia_card_pci_hotplug() {
        test_nvidia_card_pci_hotplug_common(false);
    }

    #[test]
    #[ignore = "See #8548"]
    fn test_iommufd_nvidia_card_pci_hotplug() {
        test_nvidia_card_pci_hotplug_common(true);
    }

    fn test_nvidia_card_reboot_common(iommufd: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_VFIO_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=1G"])
            .args(["--platform", &platform_cfg(iommufd)])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args([
                "--device",
                format!("path={NVIDIA_VFIO_DEVICE},iommu=on").as_str(),
            ])
            .args(["--api-socket", &api_socket])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Check the VFIO device works after boot
            assert!(guest.check_nvidia_gpu());

            guest.reboot_linux(0);

            // Check the VFIO device works after reboot
            assert!(guest.check_nvidia_gpu());
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_nvidia_card_reboot() {
        test_nvidia_card_reboot_common(false);
    }

    #[test]
    fn test_iommufd_nvidia_card_reboot() {
        test_nvidia_card_reboot_common(true);
    }

    // Pass the NVIDIA card to the guest via an externally-opened
    // /dev/vfio/devices/<n> FD instead of a sysfs path, and verify it
    // survives a guest reboot. Mirrors `_test_tap_from_fd` for VFIO.
    #[test]
    fn test_iommufd_nvidia_card_reboot_from_fd() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_VFIO_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        // Discover the cdev for the NVIDIA card. The directory has a
        // single entry whose name (e.g. "vfio0") is also the basename
        // of the corresponding /dev/vfio/devices/<n> node.
        let vfio_dev_dir = format!("{NVIDIA_VFIO_DEVICE}/vfio-dev");
        let cdev_name = fs::read_dir(&vfio_dev_dir)
            .unwrap_or_else(|e| panic!("read_dir({vfio_dev_dir}) failed: {e}"))
            .next()
            .expect("no vfio-dev entry")
            .unwrap()
            .file_name();
        let cdev_path = Path::new("/dev/vfio/devices").join(&cdev_name);

        let cdev_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&cdev_path)
            .unwrap_or_else(|e| panic!("open({cdev_path:?}) failed: {e}"));
        let iommufd_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/iommu")
            .unwrap_or_else(|e| panic!("open(/dev/iommu) failed: {e}"));
        // OpenOptions sets FD_CLOEXEC by default; clear it for both fds
        // so they're inherited by the VMM child via spawn().
        for f in [&cdev_file, &iommufd_file] {
            // SAFETY: FFI call to fcntl on a valid fd we own.
            let ret = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETFD, 0) };
            assert!(
                ret >= 0,
                "fcntl(F_SETFD, 0) failed: {}",
                io::Error::last_os_error()
            );
        }

        let platform = format!(
            "{},iommufd_fd={}",
            platform_cfg(true),
            iommufd_file.as_raw_fd()
        );

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=1G"])
            .args(["--platform", &platform])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args([
                "--device",
                format!("fd={},iommu=on", cdev_file.as_raw_fd()).as_str(),
            ])
            .args(["--api-socket", &api_socket])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // VFIO device works after boot from an externally-opened FD.
            assert!(guest.check_nvidia_gpu());

            guest.reboot_linux(0);

            // Both FDs survive a VM reboot
            assert!(guest.check_nvidia_gpu());
        });

        drop(cdev_file);
        drop(iommufd_file);

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    fn test_nvidia_card_iommu_address_width_common(iommufd: bool) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_VFIO_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        let platform = format!(
            "num_pci_segments=2,iommu_segments=1,iommu_address_width=42,{}",
            platform_cfg(iommufd)
        );

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=1G"])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--device", format!("path={NVIDIA_VFIO_DEVICE}").as_str()])
            .args(["--platform", &platform])
            .args(["--api-socket", &api_socket])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert!(
                guest
                    .ssh_command("sudo dmesg")
                    .unwrap()
                    .contains("input address: 42 bits")
            );

            // Check the VFIO device works after boot
            guest.check_nvidia_gpu();
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_nvidia_card_iommu_address_width() {
        test_nvidia_card_iommu_address_width_common(false);
    }

    #[test]
    fn test_iommufd_nvidia_card_iommu_address_width() {
        test_nvidia_card_iommu_address_width_common(true);
    }

    fn test_nvidia_card_x_exclude_mmap_bars_common(iommufd: bool) {
        if !nvidia_vfio_device_ready() {
            return;
        }

        let Some(bar) = largest_nvidia_prefetchable_memory_bar() else {
            return;
        };

        let disk_config = UbuntuDiskConfig::new(JAMMY_VFIO_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=1G"])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--platform", &platform_cfg(iommufd)])
            .args([
                "--device",
                format!("path={NVIDIA_VFIO_DEVICE},x_exclude_mmap_bars=[{bar}]").as_str(),
            ])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert!(wait_until(Duration::from_secs(10), || guest.check_nvidia_gpu()));
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            stderr.contains("Skipping VFIO BAR mmap"),
            "Expected x_exclude_mmap_bars log in stderr: {stderr}"
        );
        assert!(
            stderr.contains(format!("BAR {bar}").as_str()),
            "Expected skipped BAR index in stderr: {stderr}"
        );

        handle_child_output(r, &output);
    }

    #[test]
    fn test_nvidia_card_x_exclude_mmap_bars() {
        test_nvidia_card_x_exclude_mmap_bars_common(false);
    }

    #[test]
    #[ignore = "See #8549"]
    fn test_iommufd_nvidia_card_x_exclude_mmap_bars() {
        test_nvidia_card_x_exclude_mmap_bars_common(true);
    }

    fn test_nvidia_guest_numa_generic_initiator_common(iommufd: bool) {
        if !nvidia_vfio_device_ready() {
            return;
        }

        let disk_config = UbuntuDiskConfig::new(JAMMY_VFIO_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);

        // x86_64: Direct kernel boot
        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", "boot=4"])
            .args(["--memory", "size=0"])
            .args(["--memory-zone", "id=mem0,size=1G", "id=mem1,size=1G"])
            .args([
                "--numa",
                "guest_numa_id=0,cpus=[0-1],distances=[1@20,2@25],memory_zones=mem0",
                "guest_numa_id=1,cpus=[2-3],distances=[0@20,2@30],memory_zones=mem1",
                "guest_numa_id=2,device_id=vfio0,distances=[0@25,1@30]",
            ])
            .args(["--platform", &platform_cfg(iommufd)])
            .args([
                "--device",
                &format!("id=vfio0,path={NVIDIA_VFIO_DEVICE},iommu=on"),
            ])
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .args(["--api-socket", &api_socket])
            .capture_output()
            .default_disks()
            .default_net()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            // Verify NUMA topology is correct
            guest.check_numa_common(
                Some(&[960_000, 960_000]),
                Some(&[&[0, 1], &[2, 3]]),
                Some(&["10 20 25", "20 10 30", "25 30 10"]),
            );

            // Verify Generic Initiator support is present
            // Linux kernel sets has_generic_initiator when it parses Type 5 SRAT entries
            let has_gi = guest
                .ssh_command(
                    "cat /sys/devices/system/node/has_generic_initiator 2>/dev/null || echo 0",
                )
                .unwrap()
                .trim()
                .to_string();

            assert_eq!(
                has_gi, "2",
                "Generic Initiator support should be detected by kernel"
            );

            // Verify SRAT table contains Generic Initiator entry (Type 5)
            // We'll check that /sys/firmware/acpi/tables/SRAT exists and contains our entry
            let srat_check = guest
                .ssh_command(
                    "[ -f /sys/firmware/acpi/tables/SRAT ] && echo 'exists' || echo 'missing'",
                )
                .unwrap()
                .trim()
                .to_string();

            assert_eq!(
                srat_check, "exists",
                "SRAT table should exist in guest firmware"
            );

            // Use hexdump to verify Type 5 entry is present
            // Type 5 (0x05) should appear in the SRAT table
            let srat_has_type5 = guest
                .ssh_command("sudo hexdump -C /sys/firmware/acpi/tables/SRAT | grep -q '05 20' && echo 'found' || echo 'not_found'")
                .unwrap()
                .trim()
                .to_string();

            assert_eq!(
                srat_has_type5, "found",
                "SRAT table should contain Generic Initiator Affinity Structure (Type 5, Length 0x20/32)"
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_nvidia_guest_numa_generic_initiator() {
        test_nvidia_guest_numa_generic_initiator_common(false);
    }

    #[test]
    fn test_iommufd_nvidia_guest_numa_generic_initiator() {
        test_nvidia_guest_numa_generic_initiator_common(true);
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64_acpi {
    use crate::*;

    fn test_direct_kernel_boot(acpi: bool) {
        let guest = basic_regular_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        let cmdline = format!(
            "{DIRECT_KERNEL_BOOT_CMDLINE} acpi={}",
            if acpi { "on" } else { "off" }
        );
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--kernel", direct_kernel_boot_path().to_str().unwrap()])
            .args(["--cmdline", &cmdline])
            .default_disks()
            .default_net()
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(guest.get_cpu_count().unwrap(), 2);
            assert!(guest.get_total_memory().unwrap() > 400_000);

            let systab = guest
                .ssh_command("sudo cat /sys/firmware/efi/systab")
                .unwrap();
            for table in ["ACPI20=", "SMBIOS3="] {
                assert!(
                    systab.lines().any(|line| line.starts_with(table)),
                    "Missing {table} in EFI configuration tables: {systab}"
                );
            }
            assert_eq!(
                guest
                    .ssh_command("cat /sys/class/dmi/id/sys_vendor")
                    .unwrap()
                    .trim(),
                "Cloud Hypervisor"
            );

            if acpi {
                guest
                    .ssh_command("test -f /sys/firmware/acpi/tables/DSDT")
                    .unwrap();
                guest
                    .ssh_command("test ! -d /sys/firmware/devicetree/base")
                    .unwrap();
            } else {
                guest.ssh_command("test ! -d /sys/firmware/acpi").unwrap();
                assert!(
                    guest
                        .ssh_command("cat /sys/class/rtc/rtc0/name")
                        .unwrap()
                        .starts_with("rtc-pl031 ")
                );
            }
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    fn test_direct_kernel_boot_acpi() {
        test_direct_kernel_boot(true);
    }

    #[test]
    fn test_direct_kernel_boot_acpi_off() {
        test_direct_kernel_boot(false);
    }

    #[test]
    fn test_direct_kernel_boot_acpi_disk_hotplug() {
        let mut guest = basic_regular_guest!(JAMMY_IMAGE_NAME);
        guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=on"));
        _test_disk_hotplug(&guest, false, false);
    }

    fn kvm_exposes_split_l1_cache() -> bool {
        const CTR_EL0_IDC: u64 = 1 << 28;
        const CTR_EL0_DIC: u64 = 1 << 29;

        let ctr_el0: u64;
        // SAFETY: CTR_EL0 is read-only and this touches no memory or stack.
        unsafe {
            std::arch::asm!(
                "mrs {}, ctr_el0",
                out(reg) ctr_el0,
                options(nomem, nostack, preserves_flags),
            );
        }

        ctr_el0 & (CTR_EL0_IDC | CTR_EL0_DIC) == 0
    }

    #[test]
    fn test_simple_launch_acpi() {
        let jammy = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());

        vec![Box::new(jammy)].drain(..).for_each(|disk_config| {
            let guest = Guest::new(disk_config);

            let mut child = GuestCommand::new(&guest)
                .default_cpus()
                .default_memory()
                .args(["--firmware", edk2_path().to_str().unwrap()])
                .default_disks()
                .default_net()
                .args(["--serial", "tty", "--console", "off"])
                .capture_output()
                .spawn()
                .unwrap();

            let r = panic::catch_unwind(|| {
                guest.wait_vm_boot().unwrap();

                assert_eq!(guest.get_cpu_count().unwrap_or_default(), 1);
                assert!(guest.get_total_memory().unwrap_or_default() > 400_000);
                assert_eq!(guest.get_pci_bridge_class().unwrap_or_default(), "0x060000");
            });

            let _ = child.kill();
            let output = child.wait_with_output().unwrap();

            handle_child_output(r, &output);
        });
    }

    #[test]
    fn test_pmu_on_acpi() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let mut child = GuestCommand::new(&guest)
            .default_cpus()
            .default_memory()
            .args(["--firmware", edk2_path().to_str().unwrap()])
            .default_disks()
            .default_net()
            .args(["--serial", "tty", "--console", "off"])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            assert_eq!(
                guest
                    .ssh_command(GREP_PMU_IRQ_CMD)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap_or_default(),
                1
            );
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();

        handle_child_output(r, &output);
    }

    #[test]
    fn test_guest_numa_nodes_acpi() {
        _test_guest_numa_nodes(true);
    }

    #[test]
    fn test_cpu_topology_421_acpi() {
        test_cpu_topology(4, 2, 1, true);
    }

    #[test]
    fn test_cpu_topology_142_acpi() {
        test_cpu_topology(1, 4, 2, true);
    }

    #[test]
    fn test_cpu_topology_262_acpi() {
        test_cpu_topology(2, 6, 2, true);
    }

    #[test]
    fn test_power_button_acpi() {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = GuestFactory::new_regular_guest_factory().create_guest(Box::new(disk_config));
        _test_power_button(&guest, true);
    }

    #[test]
    fn test_virtio_iommu() {
        _test_virtio_iommu(true);
    }

    #[test]
    fn test_cache_topology() {
        if !kvm_exposes_split_l1_cache() {
            println!("SKIPPED: KVM does not expose a split L1 data and instruction cache");
            return;
        }

        let jammy = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());

        vec![Box::new(jammy)].drain(..).for_each(|disk_config| {
            let guest = Guest::new(disk_config);

            let mut child = GuestCommand::new(&guest)
                .default_cpus()
                .default_memory()
                .args(["--firmware", edk2_path().to_str().unwrap()])
                .default_disks()
                .default_net()
                .args(["--serial", "tty", "--console", "off"])
                .capture_output()
                .spawn()
                .unwrap();

            let r = panic::catch_unwind(|| {
                guest.wait_vm_boot().unwrap();

                let cache_levels = ["L1d", "L1i", "L2", "L3"];
                for level in cache_levels {
                    let host_sz = exec_host_command_output(&format!(
                        "lscpu -C=NAME,ONE-SIZE | grep \"{level}\" | awk '{{print $2}}'"
                    ));
                    let guest_sz = guest
                        .ssh_command(&format!(
                            "lscpu -C=NAME,ONE-SIZE | grep \"{level}\" | awk '{{print $2}}'"
                        ))
                        .unwrap();
                    assert_eq!(
                        String::from_utf8_lossy(&host_sz.stdout).trim(),
                        guest_sz.trim(),
                        "Cache size mismatch for {level}"
                    );
                }
            });

            let _ = child.kill();
            let output = child.wait_with_output().unwrap();

            handle_child_output(r, &output);
        });
    }
}

mod rate_limiter {
    use super::*;

    const NET_RATE_LIMITER_RUNTIME: u32 = 20;
    const BLOCK_RATE_LIMITER_RUNTIME: u32 = 20;
    const BLOCK_RATE_LIMITER_RAMP_TIME: u32 = 5;

    // Check if the 'measured' rate is within the expected 'difference' (in percentage)
    // compared to given 'limit' rate.
    fn check_rate_limit(measured: f64, limit: f64, difference: f64) -> bool {
        let upper_limit = limit * (1_f64 + difference);
        let lower_limit = limit * (1_f64 - difference);

        if measured > lower_limit && measured < upper_limit {
            return true;
        }

        eprintln!(
            "\n\n==== Start 'check_rate_limit' failed ==== \
            \n\nmeasured={measured}, , lower_limit={lower_limit}, upper_limit={upper_limit} \
            \n\n==== End 'check_rate_limit' failed ====\n\n"
        );

        false
    }

    fn _test_rate_limiter_net(rx: bool, burst: Option<(u64, u64)>) {
        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));

        let num_queues = 2;
        let queue_size = 256;
        let bw_size = 104857600_u64; // bytes
        let bw_refill_time = 1000; // ms
        let limit_bytes = burst.map_or(bw_size * 1000 / bw_refill_time, |(rate, _)| rate);
        let limit_bps = (limit_bytes * 8) as f64;

        let mut net_params = format!(
            "tap=,mac={},ip={},mask=255.255.255.128,num_queues={},queue_size={},bw_size={},bw_one_time_burst=0,bw_refill_time={}",
            guest.network.guest_mac0,
            guest.network.host_ip0,
            num_queues,
            queue_size,
            bw_size,
            bw_refill_time,
        );
        if let Some((burst_rate, burst_seconds)) = burst {
            net_params += &format!(",bw_burst_rate={burst_rate},bw_burst_seconds={burst_seconds}");
        }

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", &format!("boot={}", num_queues / 2)])
            .args(["--memory", "size=1G"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--net", net_params.as_str()])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            let measured_bps = measure_virtio_net_throughput(
                NET_RATE_LIMITER_RUNTIME,
                num_queues / 2,
                &guest,
                rx,
                true,
            )
            .unwrap();
            assert!(check_rate_limit(measured_bps, limit_bps, 0.1));
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    fn test_rate_limiter_net_rx() {
        _test_rate_limiter_net(true, None);
    }

    #[test]
    fn test_rate_limiter_net_tx() {
        _test_rate_limiter_net(false, None);
    }

    // At twice the sustained rate, the 60 s burst outlasts the 20 s run.
    #[test]
    fn test_rate_limiter_net_rx_burst() {
        _test_rate_limiter_net(true, Some((209715200, 60)));
    }

    #[test]
    fn test_rate_limiter_net_tx_burst() {
        _test_rate_limiter_net(false, Some((209715200, 60)));
    }

    fn block_rate_limiter_fio_command(fio_ops: &FioOps, num_queues: u16, ramp_time: u32) -> String {
        format!(
            "sudo fio --filename=/dev/vdc --name=test --output-format=json \
            --direct=1 --bs=4k --ioengine=io_uring --iodepth=64 \
            --rw={fio_ops} --runtime={BLOCK_RATE_LIMITER_RUNTIME} \
            --ramp_time={ramp_time} --numjobs={num_queues}",
        )
    }

    fn _test_rate_limiter_block(bandwidth: bool, num_queues: u16, burst: Option<(u64, u64, u64)>) {
        let fio_ops = FioOps::RandRW;

        let bw_size = if bandwidth {
            104857600_u64 // bytes
        } else {
            1000_u64 // I/O
        };
        let bw_refill_time = 1000; // ms
        let limit_rate = burst.map_or(
            (bw_size * 1000) as f64 / bw_refill_time as f64,
            |(_, _, expected_rate)| expected_rate as f64,
        );

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let test_img_dir = TempDir::new_with_prefix("/var/tmp/ch").unwrap();
        let blk_rate_limiter_test_img =
            String::from(test_img_dir.as_path().join("blk.img").to_str().unwrap());

        // Create the test block image
        assert!(
            exec_host_command_output(&format!(
                "dd if=/dev/zero of={blk_rate_limiter_test_img} bs=1M count=1024"
            ))
            .status
            .success()
        );

        let mut test_blk_params = if bandwidth {
            format!(
                "path={blk_rate_limiter_test_img},num_queues={num_queues},bw_size={bw_size},bw_one_time_burst=0,bw_refill_time={bw_refill_time},image_type=raw"
            )
        } else {
            format!(
                "path={blk_rate_limiter_test_img},num_queues={num_queues},ops_size={bw_size},ops_one_time_burst=0,ops_refill_time={bw_refill_time},image_type=raw"
            )
        };
        if let Some((burst_rate, burst_seconds, _)) = burst {
            test_blk_params +=
                &format!(",ops_burst_rate={burst_rate},ops_burst_seconds={burst_seconds}");
        }

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", &format!("boot={num_queues}")])
            .args(["--memory", "size=1G"])
            .default_kernel_cmdline()
            .default_disks()
            .args(["--disk", test_blk_params.as_str()])
            .default_net()
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let fio_command =
                block_rate_limiter_fio_command(&fio_ops, num_queues, BLOCK_RATE_LIMITER_RAMP_TIME);
            let output = guest.ssh_command(&fio_command).unwrap();

            // Parse fio output
            let measured_rate = if bandwidth {
                parse_fio_output(&output, &fio_ops, num_queues as u32).unwrap()
            } else {
                parse_fio_output_iops(&output, &fio_ops, num_queues as u32).unwrap()
            };
            assert!(check_rate_limit(measured_rate, limit_rate, 0.1));
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    fn _test_rate_limiter_group_block(bandwidth: bool, num_queues: u16, num_disks: u32) {
        let fio_ops = FioOps::RandRW;

        let bw_size = if bandwidth {
            104857600_u64 // bytes
        } else {
            1000_u64 // I/O
        };
        let bw_refill_time = 1000; // ms
        let limit_rate = (bw_size * 1000) as f64 / bw_refill_time as f64;

        let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
        let guest = Guest::new(Box::new(disk_config));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let test_img_dir = TempDir::new_with_prefix("/var/tmp/ch").unwrap();

        let rate_limit_group_arg = if bandwidth {
            format!(
                "id=group0,bw_size={bw_size},bw_one_time_burst=0,bw_refill_time={bw_refill_time}"
            )
        } else {
            format!(
                "id=group0,ops_size={bw_size},ops_one_time_burst=0,ops_refill_time={bw_refill_time}"
            )
        };

        let mut test_disks = vec!["--disk".to_string()];

        for i in 0..num_disks {
            let test_img_path = String::from(
                test_img_dir
                    .as_path()
                    .join(format!("blk{i}.img"))
                    .to_str()
                    .unwrap(),
            );

            assert!(
                exec_host_command_output(&format!(
                    "dd if=/dev/zero of={test_img_path} bs=1M count=1024"
                ))
                .status
                .success()
            );

            test_disks.push(format!(
                "path={test_img_path},num_queues={num_queues},rate_limit_group=group0,image_type=raw"
            ));
        }

        let mut child = GuestCommand::new(&guest)
            .args(["--cpus", &format!("boot={}", num_queues as u32 * num_disks)])
            .args(["--memory", "size=1G"])
            .default_kernel_cmdline()
            .args(["--rate-limit-group", &rate_limit_group_arg])
            .default_disks()
            .args(test_disks)
            .default_net()
            .args(["--api-socket", &api_socket])
            .capture_output()
            .spawn()
            .unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();

            let mut fio_command = format!(
                "sudo fio --name=global --output-format=json \
                --direct=1 --bs=4k --ioengine=io_uring --iodepth=64 \
                --rw={fio_ops} --runtime={BLOCK_RATE_LIMITER_RUNTIME} \
                --ramp_time={BLOCK_RATE_LIMITER_RAMP_TIME} --numjobs={num_queues}",
            );

            // Generate additional argument for each disk:
            // --name=job0 --filename=/dev/vdc \
            // --name=job1 --filename=/dev/vdd \
            // --name=job2 --filename=/dev/vde \
            // ...
            for i in 0..num_disks {
                let c: char = 'c';
                let arg = format!(
                    " --name=job{i} --filename=/dev/vd{}",
                    char::from_u32((c as u32) + i).unwrap()
                );
                fio_command += &arg;
            }
            let output = guest.ssh_command(&fio_command).unwrap();

            // Parse fio output
            let measured_rate = if bandwidth {
                parse_fio_output(&output, &fio_ops, num_queues as u32 * num_disks).unwrap()
            } else {
                parse_fio_output_iops(&output, &fio_ops, num_queues as u32 * num_disks).unwrap()
            };
            assert!(check_rate_limit(measured_rate, limit_rate, 0.2));
        });

        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    fn test_rate_limiter_block_bandwidth() {
        _test_rate_limiter_block(true, 1, None);
        _test_rate_limiter_block(true, 2, None);
    }

    #[test]
    fn test_rate_limiter_group_block_bandwidth() {
        _test_rate_limiter_group_block(true, 1, 1);
        _test_rate_limiter_group_block(true, 2, 1);
        _test_rate_limiter_group_block(true, 1, 2);
        _test_rate_limiter_group_block(true, 2, 2);
    }

    #[test]
    fn test_rate_limiter_block_iops() {
        _test_rate_limiter_block(false, 1, None);
        _test_rate_limiter_block(false, 2, None);
    }

    #[test]
    fn test_rate_limiter_block_iops_burst() {
        // At 2000 IOPS, the 120000-token depth lasts 120 s, covering ramp and runtime.
        _test_rate_limiter_block(false, 1, Some((2000, 60, 2000)));
    }

    #[test]
    fn test_rate_limiter_block_iops_burst_exhausted() {
        // At 2000 IOPS, the 2000-token depth is exhausted within the 5 s fio ramp.
        _test_rate_limiter_block(false, 1, Some((2000, 1, 1000)));
    }

    #[test]
    fn test_rate_limiter_block_iops_burst_recharge() {
        let fio_ops = FioOps::RandRW;
        let num_queues = 1;

        for burst_recharge_seconds in [Some(4), None] {
            let disk_config = UbuntuDiskConfig::new(JAMMY_IMAGE_NAME.to_string());
            let guest = Guest::new(Box::new(disk_config));
            let api_socket = temp_api_path(&guest.tmp_dir);
            let test_img_dir = TempDir::new_with_prefix("/var/tmp/ch").unwrap();
            let test_img_path = test_img_dir.as_path().join("blk.img");
            let test_img_path = test_img_path.to_str().unwrap();

            assert!(
                exec_host_command_output(&format!(
                    "dd if=/dev/zero of={test_img_path} bs=1M count=1024"
                ))
                .status
                .success()
            );

            let mut test_blk_params = format!(
                "path={test_img_path},num_queues={num_queues},ops_size=500,ops_refill_time=1000,\
                ops_burst_rate=5000,ops_burst_seconds=2,image_type=raw"
            );
            if let Some(recharge_seconds) = burst_recharge_seconds {
                test_blk_params += &format!(",ops_burst_recharge_seconds={recharge_seconds}");
            }

            let mut child = GuestCommand::new(&guest)
                .args(["--cpus", &format!("boot={num_queues}")])
                .args(["--memory", "size=1G"])
                .default_kernel_cmdline()
                .default_disks()
                .args(["--disk", test_blk_params.as_str()])
                .default_net()
                .args(["--api-socket", &api_socket])
                .capture_output()
                .spawn()
                .unwrap();

            let r = panic::catch_unwind(|| {
                guest.wait_vm_boot().unwrap();

                let fio_command = block_rate_limiter_fio_command(
                    &fio_ops,
                    num_queues,
                    BLOCK_RATE_LIMITER_RAMP_TIME,
                );
                let output = guest.ssh_command(&fio_command).unwrap();
                let measured_iops =
                    parse_fio_output_iops(&output, &fio_ops, num_queues.into()).unwrap();
                // D = 10000 ops drains within the 5 s ramp; sustained R = 500 IOPS.
                assert!(check_rate_limit(measured_iops, 500.0, 0.1));

                // Keep the recharge gap in the guest command.
                let fio_command = format!(
                    "sleep 5 && {} --time_based",
                    block_rate_limiter_fio_command(&fio_ops, num_queues, 0)
                );
                let output = guest.ssh_command(&fio_command).unwrap();
                let measured_iops =
                    parse_fio_output_iops(&output, &fio_ops, num_queues.into()).unwrap();
                if burst_recharge_seconds.is_some() {
                    // P = 4 restores D: (10000 + 500 * 20) / 20 = 1000 IOPS.
                    assert!(check_rate_limit(measured_iops, 1000.0, 0.1));
                } else {
                    // Implicit D/R = 20 s: a 5-6 s gap restores only ~625-650 IOPS.
                    assert!(
                        measured_iops < 900.0,
                        "Implicit recharge unexpectedly reached {measured_iops} IOPS"
                    );
                }
            });

            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            handle_child_output(r, &output);
        }
    }

    #[test]
    fn test_rate_limiter_group_block_iops() {
        _test_rate_limiter_group_block(false, 1, 1);
        _test_rate_limiter_group_block(false, 2, 1);
        _test_rate_limiter_group_block(false, 1, 2);
        _test_rate_limiter_group_block(false, 2, 2);
    }
}
