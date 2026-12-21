# How to use virtio-fs

In the context of virtualization, it is always convenient to be able to share a
directory from the host with the guest.

__virtio-fs__, also known as __vhost-user-fs__ when served by a vhost-user
daemon, is a virtual device defined by the VIRTIO specification which allows
any VMM to perform filesystem sharing.

Cloud Hypervisor supports two virtio-fs backends:

- An external `virtiofsd` daemon reached through a vhost-user socket
  (`socket=`).
- An in-process FUSE server based on `fuse-backend-rs`, which serves a host
  directory directly from the VMM process (`shared_dir=`).

## Pre-requisites

### The daemon (vhost-user backend)

This virtual device relies on the _vhost-user_ protocol, which assumes the
backend (device emulation) is handled by a dedicated process running on the
host. This daemon is called __virtiofsd__ and needs to be present on the host.

_Build virtiofsd_
```bash
git clone https://gitlab.com/virtio-fs/virtiofsd
pushd virtiofsd
cargo build --release
sudo setcap cap_sys_admin+epi target/release/virtiofsd
```

_Create shared directory_
```bash
mkdir /tmp/shared_dir
```
_Run virtiofsd_
```bash
./virtiofsd \
    --log-level debug \
    --socket-path=/tmp/virtiofs \
    --shared-dir=/tmp/shared_dir \
    --cache=never \
    --thread-pool-size=$N
```

The example uses the `cache=never` option, which prevents the use of the host
page cache, reducing the overall footprint on host memory. This increases the
maximum density of virtual machines that can be launched on a single host.
Without the option, `virtiofsd` defaults to `cache=auto`.

The `cache=always` option will allow the host page cache to be used, which can
result in better performance for the guest's workload at the cost of increasing
the footprint on host memory.

The `thread-pool-size` option controls how many IO threads are spawned. For
very fast storage like NVMe spawning enough worker threads is critical to
getting an acceptable performance compared to native.

### The built-in backend

The built-in backend needs no external process. Cloud Hypervisor serves the
shared directory itself with the `fuse-backend-rs` crate, one worker thread
per virtio queue. The host directory is passed with `shared_dir=`:

```bash
mkdir /tmp/shared_dir
./cloud-hypervisor \
    --cpus boot=1 \
    --memory size=1G \
    --disk path=focal-server-cloudimg-amd64.raw,image_type=raw \
    --kernel vmlinux \
    --cmdline "console=hvc0 root=/dev/vda1 rw" \
    --fs tag=myfs,shared_dir=/tmp/shared_dir,num_queues=1,queue_size=512
```

`socket=` and `shared_dir=` are mutually exclusive.

Because the FUSE server runs inside the VMM process, the shared directory is
accessed with the privileges and the Landlock rules of Cloud Hypervisor. Guest
requests are served with the guest's UID/GID, which requires the VMM to run
with `CAP_SETUID`/`CAP_SETGID` when the guest uses non-root IDs (this matches
the behaviour of `virtiofsd`). Hard links are created with
`linkat(AT_EMPTY_PATH)`, which the kernel only allows for a process holding
`CAP_DAC_READ_SEARCH`, so `ln` inside the guest fails with `ENOENT` unless the
VMM runs as root. Like `virtiofsd`, the backend clears the process umask so
that the guest requested file modes are applied to the shared directory, which
also affects the permissions of the files the VMM creates afterwards, and it
keeps one host file descriptor per cached inode. The VMM's `RLIMIT_NOFILE` must
therefore be sized for the guest's working set, otherwise the guest sees
`EMFILE` once it has created as many files as the limit allows. File handles
are not part of the device snapshot: restoring a VM re-opens the directory and
the guest must tolerate losing cached file descriptors, so only take a snapshot
at a quiescent point.

The backend writes into guest memory without going through the VMM dirty-page
tracking, so pages it fills while a live migration is in progress are not
resent to the destination. Keep the guest from accessing the share while
migrating.

### Kernel support

Modern Linux kernels (at least v5.10) have support for virtio-fs. Use of older
kernels, with additional patches, are not supported.

## How to share directories with cloud-hypervisor

### Start the VM

Once the daemon is running, the option `--fs` from Cloud Hypervisor needs
to be used.

Both direct kernel boot and EFI firmware can be used to boot a VM with
virtio-fs, given that the cloud image contains a recent enough kernel.

The vhost-user backend requires `--memory shared=on` to facilitate
interprocess memory sharing. The built-in backend does not need it.

Assuming you have `focal-server-cloudimg-amd64.raw` and `vmlinux` on your
system, here is the Cloud Hypervisor command you need to run:
```bash
./cloud-hypervisor \
    --cpus boot=1 \
    --memory size=1G,shared=on \
    --disk path=focal-server-cloudimg-amd64.raw,image_type=raw \
    --kernel vmlinux \
    --cmdline "console=hvc0 root=/dev/vda1 rw" \
    --fs tag=myfs,socket=/tmp/virtiofs,num_queues=1,queue_size=512
```

### Mount the shared directory

The last step is to mount the shared directory inside the guest, using the
`virtiofs` filesystem type.

```bash
mkdir mount_dir
mount -t virtiofs myfs mount_dir/
```

The `tag` needs to be consistent with what has been provided through the
Cloud Hypervisor command line, which happens to be `myfs` in this example.

### Hotplug and hot-unplug

Both backends can be added to and removed from a running VM through the API.
Use `id=` so the device can be removed by name:

```bash
./ch-remote --api-socket=/tmp/ch-socket add-fs \
    id=myfs0,tag=myfs,shared_dir=/tmp/shared_dir,num_queues=1,queue_size=512
# Or, with an external virtiofsd:
./ch-remote --api-socket=/tmp/ch-socket add-fs \
    id=myfs0,tag=myfs,socket=/tmp/virtiofs,num_queues=1,queue_size=512
```

The vhost-user backend still requires `--memory shared=on`; the built-in
backend does not.

Unmount the share in the guest before removing it, then call:

```bash
./ch-remote --api-socket=/tmp/ch-socket remove-device myfs0
```

`remove-device` only marks the PCI device as removable and notifies the guest;
the device is actually ejected (and the `vm.device-removed` event is emitted)
after the guest handles the ACPI hotplug request. Wait for that event before
re-adding a device with the same `id`. The built-in backend stops and joins its
per-queue worker threads during ejection, just like the vhost-user backend
shuts down its virtiofsd connection.

## DAX feature

Given the DAX feature is not stable yet from a daemon standpoint, it is not
available in Cloud Hypervisor.
