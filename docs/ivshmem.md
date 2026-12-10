# Inter-VM shared memory device

The Inter-VM shared memory device (ivshmem) is designed to share a memory
region between a guest and the host. In order for all guests to be able to
pick up the shared memory area, it is modeled as a PCI device exposing said
memory to the guest as a PCI BAR.

Device Specification is available
at https://www.qemu.org/docs/master/specs/ivshmem-spec.html.

Now we support setting a backend file to share data between host and guest.
In other words, we only support ivshmem-plain and ivshmem-doorbell is not
supported yet.

## Enabling ivshmem

The ivshmem device requires the `ivshmem` feature at build time. It is not
enabled by default or in the release binaries.

## Usage

`--ivshmem`, an optional argument, can be passed to enable ivshmem device.
This argument takes a file as a `path` value and a file size as a `size` value.
The `size` value must be a power of 2 and a multiple of the host page size. See
`cloud-hypervisor --help` for the syntax.

## Example

Create a file that is at least as large as the `size` passed to
`cloud-hypervisor`:

```
truncate -s 1M /tmp/ivshmem.data
```

Start application to mmap the file data to a memory region:

```
./cloud-hypervisor \
    --api-socket /tmp/cloud-hypervisor.sock \
    --kernel vmlinux \
    --disk path=focal-server-cloudimg-amd64.raw,image_type=raw \
    --cpus boot=4 \
    --memory size=1024M \
    --ivshmem path=/tmp/ivshmem.data,size=1M
```

Insmod an ivshmem device driver to enable the device. The file data will be
mmapped to the PCI `bar2` of ivshmem device,
guest can r/w data by accessing this memory.

The shared memory is mapped once the guest enables memory decoding for the
device. Without a driver, enable the device through sysfs before accessing
`bar2`, for example with `echo 1 > /sys/bus/pci/devices/<bdf>/enable`.

A simple example of ivshmem driver can be obtained from:
https://github.com/lisongqian/clh-linux/commits/ch-6.12.8-ivshmem

The host process can r/w this data by remapping the `/tmp/ivshmem.data`.
