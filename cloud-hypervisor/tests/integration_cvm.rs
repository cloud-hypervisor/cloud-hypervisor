// Copyright 2026 The Cloud Hypervisor Authors. All rights reserved.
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
pub mod common {
    include!("common/mod.rs");
    pub(crate) mod tests_wrappers;
    pub(crate) mod utils;
}

#[cfg(any(feature = "sev_snp", feature = "pkvm"))]
mod common_cvm {
    use block::ImageType;
    use common::tests_wrappers::*;
    use common::utils::*;
    use test_infra::*;
    const NUM_PCI_SEGMENTS: u16 = 8;

    use super::*;
    macro_rules! basic_cvm_guest {
        ($image_name:expr) => {{
            let disk_config = UbuntuDiskConfig::new($image_name.to_string());
            GuestFactory::new_confidential_guest_factory().create_guest(Box::new(disk_config))
        }};
    }

    #[cfg(target_arch = "aarch64")]
    fn aarch64_direct_acpi_boot(mut guest: Guest) -> Guest {
        guest.kernel_cmdline = Some(format!("{DIRECT_KERNEL_BOOT_CMDLINE} acpi=on"));
        guest
    }

    #[cfg(not(target_arch = "aarch64"))]
    fn aarch64_direct_acpi_boot(guest: Guest) -> Guest {
        guest
    }

    #[test]
    fn test_jammy_simple_launch() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);

        _test_simple_launch(&guest, false);
    }

    #[test]
    fn test_api_http_create_boot() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(4);
        let target_api = TargetApi::new_http_api(&guest.tmp_dir);
        _test_api_create_boot(&target_api, &guest);
    }

    #[test]
    fn test_api_http_shutdown() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(4);

        let target_api = TargetApi::new_http_api(&guest.tmp_dir);
        _test_api_shutdown(&target_api, &guest);
    }

    #[test]
    fn test_api_http_delete() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        let target_api = TargetApi::new_http_api(&guest.tmp_dir);
        _test_api_delete(&target_api, &guest);
    }

    #[test]
    fn test_power_button() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_power_button(&guest, false);
    }

    #[test]
    fn test_virtio_vsock() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_vsock(&guest, false);
    }

    fn test_virtio_fs(hotplug: bool) {
        use std::time::Duration;
        use std::{fs, panic};

        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        let guest = if hotplug {
            aarch64_direct_acpi_boot(guest)
        } else {
            guest
        };
        let api_socket = temp_api_path(&guest.tmp_dir);
        let event_path = temp_event_monitor_path(&guest.tmp_dir);
        let shared_dir = guest.tmp_dir.as_path().join("virtiofs_shared");
        fs::create_dir(&shared_dir).unwrap();
        // Exercise transfers spanning multiple pages, with a partial final page.
        let data: Vec<u8> = (0..128 * 1024 + 17).map(|i| (i % 251) as u8).collect();
        fs::write(shared_dir.join("input"), &data).unwrap();

        let (mut daemon_child, socket_path) =
            prepare_virtiofsd(&guest.tmp_dir, shared_dir.to_str().unwrap());
        let fs_params =
            format!("socket={socket_path},tag=myfs,id=myfs0,num_queues=1,queue_size=1024");
        let mut command = GuestCommand::new(&guest);
        command
            .default_cpus()
            .args([
                "--memory",
                &format!("{},shared=on", guest.default_memory_string()),
            ])
            .default_kernel_cmdline()
            .default_disks()
            .default_net()
            .args(["--api-socket", &api_socket])
            .args(["--event-monitor", &format!("path={event_path}")]);
        if !hotplug {
            command.args(["--fs", &fs_params]);
        }
        let mut child = command.capture_output().spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            if hotplug {
                assert!(remote_command(&api_socket, "add-fs", Some(&fs_params)));
            }
            guest
                .wait_for_ssh_command(
                    "mkdir -p mount_dir && sudo mount -t virtiofs myfs mount_dir",
                    Duration::from_secs(10),
                )
                .unwrap();

            guest
                .ssh_command(
                    "sudo dd if=mount_dir/input of=/tmp/virtiofs-input bs=4096 status=none && \
                     sudo dd if=/tmp/virtiofs-input of=mount_dir/output bs=4096 conv=fsync status=none && \
                     sudo cmp /tmp/virtiofs-input mount_dir/output",
                )
                .unwrap();
            assert_eq!(fs::read(shared_dir.join("output")).unwrap(), data);

            guest
                .ssh_command("sudo mv mount_dir/output mount_dir/renamed")
                .unwrap();
            assert!(!shared_dir.join("output").exists());
            assert_eq!(fs::read(shared_dir.join("renamed")).unwrap(), data);
            guest
                .ssh_command("sudo rm mount_dir/renamed && sudo umount mount_dir")
                .unwrap();
            assert!(!shared_dir.join("renamed").exists());

            if hotplug {
                assert!(remote_command(&api_socket, "remove-device", Some("myfs0")));
                let removed_event = MetaEvent {
                    event: "device-removed".to_string(),
                    device_id: Some("myfs0".to_string()),
                };
                assert!(wait_for_sequential_events(
                    Duration::from_secs(10),
                    &[&removed_event],
                    &event_path,
                ));
            }
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        let _ = daemon_child.kill();
        let _ = daemon_child.wait();
        handle_child_output(r, &output);
    }

    #[test]
    fn test_virtio_fs_boot() {
        test_virtio_fs(false);
    }

    #[test]
    fn test_virtio_fs_hotplug() {
        test_virtio_fs(true);
    }

    #[test]
    fn test_multi_cpu() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_multi_cpu(&guest);
    }

    #[cfg(all(feature = "sev_snp", feature = "kvm", feature = "fw_cfg"))]
    fn test_cpu_resize(boot_vcpus: u8, max_vcpus: u8) {
        use std::panic;
        use std::time::Duration;

        assert!(boot_vcpus > 0 && boot_vcpus < max_vcpus);
        let cpu_range = |vcpus: u8| {
            if vcpus == 1 {
                "0".to_string()
            } else {
                format!("0-{}", vcpus - 1)
            }
        };
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(u32::from(boot_vcpus));
        let api_socket = temp_api_path(&guest.tmp_dir);
        let mut command = GuestCommand::new(&guest);
        command
            .args(["--api-socket", &api_socket])
            .args(["--cpus", &format!("boot={boot_vcpus},max={max_vcpus}")])
            .default_memory()
            .default_kernel_cmdline()
            .default_disks()
            .default_net();
        let mut child = command.capture_output().spawn().unwrap();

        let r = panic::catch_unwind(|| {
            guest.wait_vm_boot().unwrap();
            assert_eq!(guest.get_cpu_count().unwrap(), u32::from(boot_vcpus));
            assert_eq!(
                guest
                    .ssh_command("cat /sys/devices/system/cpu/present")
                    .unwrap()
                    .trim(),
                cpu_range(boot_vcpus)
            );

            for desired_vcpus in [max_vcpus, boot_vcpus] {
                assert!(resize_command(
                    &api_socket,
                    Some(desired_vcpus),
                    None,
                    None,
                    None
                ));
                let present = cpu_range(desired_vcpus);
                assert!(
                    wait_until(Duration::from_secs(10), || {
                        guest
                            .ssh_command("cat /sys/devices/system/cpu/present")
                            .is_ok_and(|cpus| cpus.trim() == present)
                    }),
                    "Guest CPU presence did not change to {present}"
                );
                if desired_vcpus == max_vcpus {
                    for cpu in boot_vcpus..max_vcpus {
                        // Do not repeat a failed AP start: report the first
                        // failure together with the guest's kernel log.
                        ssh_command_ip(
                            &format!("echo 1 | sudo tee /sys/devices/system/cpu/cpu{cpu}/online"),
                            &guest.network.guest_ip0,
                            1,
                            DEFAULT_SSH_TIMEOUT,
                        )
                        .unwrap_or_else(|error| {
                            let dmesg = guest.ssh_command("sudo dmesg").unwrap_or_default();
                            panic!("Failed to online CPU {cpu}: {error:?}\n{dmesg}");
                        });
                    }
                }
                assert!(wait_until(Duration::from_secs(10), || {
                    guest.get_cpu_count().unwrap_or_default() == u32::from(desired_vcpus)
                }));
                // Run work on every CPU to check that inserted CPUs execute.
                guest
                    .ssh_command(&format!(
                        "for cpu in $(seq 0 {}); do taskset -c $cpu true || exit 1; done",
                        desired_vcpus - 1
                    ))
                    .unwrap();
            }
        });

        kill_child(&mut child);
        let output = child.wait_with_output().unwrap();
        handle_child_output(r, &output);
    }

    #[test]
    #[cfg(all(feature = "sev_snp", feature = "kvm", feature = "fw_cfg"))]
    fn test_cpu_hotplug() {
        test_cpu_resize(2, 4);
    }

    #[test]
    fn test_cpu_affinity() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        _test_cpu_affinity(&guest);
    }

    #[test]
    fn test_virtio_queue_affinity() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(4);
        _test_virtio_queue_affinity(&guest);
    }

    #[test]
    fn test_pci_msi() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_pci_msi(&guest);
    }

    #[test]
    fn test_virtio_net_ctrl_queue() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_net_ctrl_queue(&guest);
    }

    #[test]
    #[cfg(not(feature = "kvm"))]
    fn test_pci_multiple_segments() {
        // Use 8 segments to test the multiple segment support since it's more than the default 6
        //  supported by Linux
        // IGVM file used by Sev-Snp Guest now support up to 8 segments, so we can use 8 segments for testing.
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_pci_multiple_segments(&guest, NUM_PCI_SEGMENTS, 5);
    }

    #[test]
    fn test_direct_kernel_boot() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_direct_kernel_boot(&guest);
    }

    #[test]
    fn test_virtio_block_io_uring() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME,
        );
        _test_virtio_block(&guest, false, true, false, false, ImageType::Raw);
    }

    #[test]
    fn test_virtio_block_aio() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME,
        );
        _test_virtio_block(&guest, true, false, false, false, ImageType::Raw);
    }

    #[test]
    fn test_virtio_block_sync() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME,
        );
        _test_virtio_block(&guest, true, true, false, false, ImageType::Raw);
    }

    #[test]
    fn test_virtio_block_qcow2() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME_QCOW2,
        );
        _test_virtio_block(&guest, false, false, true, false, ImageType::Qcow2);
    }

    #[test]
    fn test_virtio_block_qcow2_zlib() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME,
        );
        compress_os_disk(&guest, "zlib");
        _test_virtio_block(&guest, false, false, true, false, ImageType::Qcow2);
    }

    #[test]
    fn test_virtio_block_qcow2_zstd() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME,
        );
        compress_os_disk(&guest, "zstd");
        _test_virtio_block(&guest, false, false, true, false, ImageType::Qcow2);
    }

    #[test]
    fn test_virtio_block_qcow2_backing_zstd_file() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME,
        );
        compress_os_disk(&guest, "zstd");
        overlay_os_disk(&guest, "qcow2");
        _test_virtio_block(&guest, false, false, true, true, ImageType::Qcow2);
    }

    #[test]
    fn test_virtio_block_qcow2_backing_uncompressed_file() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME_QCOW2,
        );
        overlay_os_disk(&guest, "qcow2");
        _test_virtio_block(&guest, false, false, true, true, ImageType::Qcow2);
    }

    #[test]
    fn test_virtio_block_qcow2_backing_raw_file() {
        let guest = make_virtio_block_guest(
            &GuestFactory::new_confidential_guest_factory(),
            JAMMY_IMAGE_NAME,
        );
        overlay_os_disk(&guest, "raw");
        _test_virtio_block(&guest, false, false, true, true, ImageType::Qcow2);
    }

    #[test]
    fn test_virtio_block_dynamic_vhdx_expand() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_block_dynamic_vhdx_expand(&guest);
    }

    #[test]
    #[cfg(feature = "sev_snp")]
    fn test_split_irqchip() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_split_irqchip(&guest);
    }

    #[test]
    #[cfg(not(feature = "kvm"))]
    fn test_dmi_uuid() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_dmi_uuid(&guest);
    }

    #[test]
    #[cfg(not(feature = "kvm"))]
    fn test_dmi_oem_strings() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_dmi_oem_strings(&guest);
    }

    #[test]
    #[cfg(not(feature = "kvm"))]
    fn test_dmi_system_and_chassis() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_dmi_system_and_chassis(&guest);
    }

    #[test]
    fn test_multiple_network_interfaces() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_multiple_network_interfaces(&guest);
    }

    #[test]
    fn test_serial_off() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_serial_off(&guest);
    }

    #[test]
    fn test_virtio_console() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_virtio_console(&guest);
    }

    #[test]
    fn test_console_file() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_console_file(&guest);
    }

    #[test]
    fn test_direct_kernel_boot_noacpi() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_direct_kernel_boot_noacpi(&guest);
    }

    #[test]
    #[cfg(feature = "sev_snp")]
    fn test_pci_bar_reprogramming() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_pci_bar_reprogramming(&guest);
    }

    #[test]
    fn test_memory_overhead() {
        let guest_memory_size_kb: u32 = 512 * 1024;
        let guest =
            basic_cvm_guest!(JAMMY_IMAGE_NAME).with_memory(&format!("{guest_memory_size_kb}K"));
        _test_memory_overhead(&guest, guest_memory_size_kb);
    }

    #[test]
    fn test_landlock() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_landlock(&guest);
    }

    #[test]
    fn test_disk_hotplug() {
        let guest = aarch64_direct_acpi_boot(basic_cvm_guest!(JAMMY_IMAGE_NAME));
        _test_disk_hotplug(&guest, false, false);
    }

    #[test]
    #[cfg(feature = "sev_snp")]
    fn test_net_hotplug() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_net_hotplug(&guest, NUM_PCI_SEGMENTS, None);
    }

    #[test]
    fn test_counters() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_counters(&guest);
    }

    #[test]
    fn test_watchdog() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_watchdog(&guest);
    }

    #[test]
    fn test_pvpanic() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME);
        _test_pvpanic(&guest);
    }

    #[test]
    fn test_tap_from_fd() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        _test_tap_from_fd(&guest);
    }

    #[test]
    fn test_macvtap() {
        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        _test_macvtap(&guest, false, "guestmacvtap0", "hostmacvtap0");
    }

    #[test]
    fn test_macvtap_hotplug() {
        let guest = aarch64_direct_acpi_boot(basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(2));
        _test_macvtap(&guest, true, "guestmacvtap1", "hostmacvtap1");
    }

    #[test]
    #[cfg(not(feature = "kvm"))]
    fn test_vdpa_block() {
        assert!(exec_host_command_status("lsmod | grep vdpa_sim_blk").success());

        let guest = basic_cvm_guest!(JAMMY_IMAGE_NAME).with_cpu(2);
        _test_vdpa_block(&guest);
    }
}
