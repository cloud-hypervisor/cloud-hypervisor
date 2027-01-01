// Copyright © 2026, Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0

//! Flat VMDK extent layout: opens the data extents referenced by the
//! descriptor and maps the virtual disk onto them.

use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::mem::replace;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::io::RawFd;
use std::path::Component;
use std::path::Path;
use std::sync::Arc;

use log::warn;

use crate::AlignedFile;
use crate::DiskTopology;
use crate::formats::vmdk::descriptor::ExtentAccess;
use crate::formats::vmdk::descriptor::VmdkDescriptor;
use crate::query_device_size;

const VMDK_SECTOR_SIZE: u64 = 512;

/// A single Flat VMDK extent
///
/// `twoGbMaxExtentFlat` images concatenate several of these to form the full
/// virtual disk, `monolithicFlat` images have exactly one.
#[derive(Debug)]
pub(crate) struct VmdkExtent {
    /// Open, alignment-aware handle to this extent's data file. `None` for
    /// `NoAccess` extents, which are never opened because they cannot be
    /// accessed.
    ///
    /// The handle is wrapped in an [`AlignedFile`]
    pub file: Option<AlignedFile>,
    /// Access mode declared for this extent in the descriptor.
    pub access: ExtentAccess,
    /// First virtual-disk offset (in bytes) backed by this extent.
    pub virtual_start: u64,
    /// Length (in bytes) of the virtual-disk range backed by this extent.
    pub length: u64,
    /// Starting offset (in bytes) within the backing file for this extent.
    /// Non-zero when several extents reference the same file at growing
    /// offsets (e.g. a >2GB file split under `twoGbMaxExtentFlat`).
    pub file_base_offset: u64,
}

#[derive(Debug)]
pub(super) struct FlatVmdk {
    descriptor: Arc<VmdkDescriptor>,
    // Open handle to the VMDK descriptor file.
    descriptor_file: Arc<File>,
    // All opened data extents, in virtual-disk order.
    extents: Arc<Vec<VmdkExtent>>,
    size: u64,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

// open_how.resolve flags from openat2(2). The libc crate does not export
// them, so they are defined here with the values from the kernel UAPI
// (include/uapi/linux/openat2.h).
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_BENEATH: u64 = 0x08;

// Symlinks followed while resolving one extent
// matches kernel's MAXSYMLINKS.
const MAX_SYMLINK_HOPS: u32 = 40;

// Splits an untrusted extent `filename` into its path components for the
// fallback walk, rejecting `.` and empty names.
fn extent_components(filename: &str) -> io::Result<Vec<&OsStr>> {
    let mut components = Vec::new();
    for component in Path::new(filename).components() {
        match component {
            Component::Normal(name) => components.push(name),
            Component::ParentDir => components.push(component.as_os_str()),
            Component::RootDir => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "VMDK extent filename '{filename}' must not contain '.' path components"
                    ),
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("VMDK extent filename '{filename}' is empty"),
        ));
    }
    Ok(components)
}

// Opens a single VMDK data extent for the descriptor whose directory is
// base_path.
//
// The extent name may be relative to the descriptor or an absolute path:
//   - relative -> resolved against the descriptor directory
//   - absolute -> resolved from the filesystem root
//
// Resolution prefers openat2(2). On kernels without it (< 5.6, ENOSYS) or
// where it is blocked (EPERM, e.g. a seccomp filter), it falls back to a
// per-component openat walk. Both confine relative names beneath the
// descriptor directory and reject a symlinked final component (O_NOFOLLOW).
fn open_extent(
    base_path: &str,
    filename: &str,
    writable: bool,
    direct: bool,
) -> io::Result<AlignedFile> {
    let is_absolute = Path::new(filename).is_absolute();
    let anchor = if is_absolute { "/" } else { base_path };

    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(anchor)?;

    match open_extent_openat2(dir.as_raw_fd(), filename, writable, direct) {
        Ok(file) => Ok(AlignedFile::new(file, direct)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOSYS) | Some(libc::EPERM)
            ) =>
        {
            let components = extent_components(filename)?;
            open_extent_walk(dir, &components, writable, direct, !is_absolute)
        }
        Err(e) => Err(e),
    }
}

fn open_extent_openat2(
    dir_fd: RawFd,
    filename: &str,
    writable: bool,
    direct: bool,
) -> io::Result<File> {
    let cname = CString::new(filename).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "VMDK extent filename contains an interior NUL byte",
        )
    })?;

    let access = if writable {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };

    let mut flags = access | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    if direct {
        flags |= libc::O_DIRECT;
    }

    // Confine a relative extent name beneath the descriptor directory. An
    // absolute name is anchored at the filesystem root by the caller and its
    // policy is deliberately left unchanged here, so RESOLVE_BENEATH (which
    // rejects absolute pathnames outright) is not applied to it.
    let mut resolve = RESOLVE_NO_MAGICLINKS;
    if !Path::new(filename).is_absolute() {
        resolve |= RESOLVE_BENEATH;
    }
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve,
    };

    // SAFETY: FFI syscall. `cname` is NUL-terminated and outlives the call,
    // `how` is a correctly sized `open_how` passed by pointer, and `dir_fd` is
    // a valid directory fd.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd,
            cname.as_ptr(),
            &how as *const OpenHow,
            size_of::<OpenHow>(),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat2` returned a fresh descriptor we now own exclusively.
    Ok(unsafe { File::from_raw_fd(ret as RawFd) })
}

fn read_link_at(dir: &File, name: &CStr) -> io::Result<OsString> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `dir` is a valid directory fd, `name` is NUL-terminated and
    // `buf` is writable for `buf.len()` bytes.
    let len = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = len as usize;
    // readlinkat silently truncates, so a full buffer may be a partial target.
    if len == buf.len() {
        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    buf.truncate(len);
    Ok(OsString::from_vec(buf))
}

// Fallback when openat2 is unavailable. With beneath, the kernel never
// follows a symlink. Each one is read and its relative target walked from the
// directory holding it, so resolution cannot leave the anchor.
fn open_extent_walk(
    mut dir: File,
    components: &[&OsStr],
    writable: bool,
    direct: bool,
    beneath: bool,
) -> io::Result<AlignedFile> {
    // Names still to resolve, next one last.
    let mut pending: Vec<OsString> =
        components.iter().rev().map(|c| c.to_os_string()).collect();
    let mut parents: Vec<File> = Vec::new();
    let mut hops = 0;

    while let Some(mut name) = pending.pop() {
        if beneath && name == ".." {
            dir = parents
                .pop()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EXDEV))?;
            if !pending.is_empty() {
                continue;
            }
            name = OsString::from(".");
        }

        let cname = CString::new(name.into_vec()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMDK extent filename contains an interior NUL byte",
            )
        })?;

        if pending.is_empty() {
            // Final component: the extent file, opened with the declared access
            // and cache mode, and O_NOFOLLOW so it may not be a symlink either.
            let access = if writable {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            };
            let mut flags = access | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            if direct {
                flags |= libc::O_DIRECT;
            }
            // SAFETY: `dir` is a valid open directory fd and `cname` is a
            // NUL-terminated C string that outlives the call.
            let fd =
                unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a freshly opened descriptor we now own
            // exclusively.
            return Ok(AlignedFile::new(
                unsafe { File::from_raw_fd(fd) },
                direct,
            ));
        }

        let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        if beneath {
            flags |= libc::O_NOFOLLOW;
        }
        // SAFETY: `dir` is a valid open directory fd and `cname` is a
        // NUL-terminated C string that outlives the call.
        let fd =
            unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: `fd` is a freshly opened descriptor we now own
            // exclusively.
            parents.push(replace(&mut dir, unsafe { File::from_raw_fd(fd) }));
            continue;
        }

        let err = io::Error::last_os_error();
        // O_DIRECTORY | O_NOFOLLOW on a symlink fails with ENOTDIR.
        if !beneath
            || !matches!(
                err.raw_os_error(),
                Some(libc::ENOTDIR) | Some(libc::ELOOP)
            )
        {
            return Err(err);
        }
        let target = match read_link_at(&dir, &cname) {
            Ok(target) => target,
            // Not a symlink, so the original error stands.
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                return Err(err);
            }
            Err(e) => return Err(e),
        };

        hops += 1;
        if hops > MAX_SYMLINK_HOPS {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }

        let target = Path::new(&target);
        if target.is_absolute() {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        for component in target.components().rev() {
            match component {
                Component::Normal(part) => pending.push(part.to_os_string()),
                Component::ParentDir => pending.push(OsString::from("..")),
                Component::CurDir => {}
                _ => return Err(io::Error::from_raw_os_error(libc::EXDEV)),
            }
        }
    }

    unreachable!("extent_components guarantees at least one component")
}

// Builds the error returned when a sector count/offset from the (untrusted)
// descriptor, scaled to bytes, does not fit in a u64.
fn overflow_error(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("VMDK {what} overflows a 64-bit byte count"),
    )
}

impl FlatVmdk {
    /// Opens a flat VMDK image from its already-open descriptor file.
    pub(super) fn new(
        file: File,
        path: &Path,
        readonly: bool,
        direct: bool,
    ) -> io::Result<Self> {
        let descriptor = VmdkDescriptor::new(&file, path)?;

        if descriptor.extents_list.extents.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMDK descriptor lists no extents",
            ));
        }

        // Open every data extent and record the virtual-disk byte range it
        // backs.
        let mut extents: Vec<VmdkExtent> =
            Vec::with_capacity(descriptor.extents_list.extents.len());
        let mut virtual_start: u64 = 0;
        for extent in &descriptor.extents_list.extents {
            // A flat extent is a fixed, pre-allocated region, a zero-sector
            // extent would back an empty virtual range that can never be read
            // or written
            if extent.size_in_sectors == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMDK flat extent has zero size",
                ));
            }

            let length = extent
                .size_in_sectors
                .checked_mul(VMDK_SECTOR_SIZE)
                .ok_or_else(|| overflow_error("extent size"))?;
            let file_base_offset = extent
                .offset_in_sectors
                .checked_mul(VMDK_SECTOR_SIZE)
                .ok_or_else(|| overflow_error("extent file offset"))?;
            file_base_offset
                .checked_add(length)
                .ok_or_else(|| overflow_error("extent file range"))?;

            // Downgrade "RW" to read-only if the caller requested a read-only
            // open.
            let access = if readonly
                && matches!(extent.access, ExtentAccess::ReadWrite)
            {
                ExtentAccess::ReadOnly
            } else {
                extent.access
            };

            let extent_file = match access {
                ExtentAccess::ReadWrite => Some(open_extent(
                    &descriptor.base_path,
                    &extent.filename,
                    true,
                    direct,
                )?),
                ExtentAccess::ReadOnly => Some(open_extent(
                    &descriptor.base_path,
                    &extent.filename,
                    false,
                    direct,
                )?),
                ExtentAccess::NoAccess => None,
            };

            extents.push(VmdkExtent {
                file: extent_file,
                access,
                virtual_start,
                length,
                file_base_offset,
            });

            virtual_start = virtual_start
                .checked_add(length)
                .ok_or_else(|| overflow_error("total virtual size"))?;
        }

        // The virtual disk size is the end offset of the last extent.
        let total_disk_size = virtual_start;

        Ok(Self {
            descriptor: Arc::new(descriptor),
            descriptor_file: Arc::new(file),
            extents: Arc::new(extents),
            size: total_disk_size,
        })
    }

    pub(super) fn virtual_block_size(&self) -> u64 {
        self.size
    }

    /// Shared handle to the opened data extents, used to build the I/O worker.
    pub(super) fn extents(&self) -> Arc<Vec<VmdkExtent>> {
        Arc::clone(&self.extents)
    }

    /// Host allocation size: the sum of every opened extent's actually
    /// allocated storage (`st_blocks * 512` for regular files, device size for
    /// block devices), so sparse extents are reported correctly. `NoAccess`
    /// extents (no open file) contribute 0, as does any extent whose size
    /// cannot be queried.
    pub(super) fn physical_block_size(&self) -> u64 {
        self.extents
            .iter()
            .filter_map(|extent| extent.file.as_ref())
            .map(|f| {
                query_device_size(f.file()).map_or(0, |(_, physical)| physical)
            })
            .sum()
    }

    /// Sector/cluster geometry reported to the guest.
    pub(super) fn topology(&self) -> DiskTopology {
        self.extents
            .iter()
            .find_map(|extent| extent.file.as_ref())
            .map(|f| {
                DiskTopology::probe(f.file()).unwrap_or_else(|_| {
                    warn!("Unable to get VMDK extent topology. Using default topology");
                    DiskTopology::default()
                })
            })
            .unwrap_or_default()
    }
}

// Expose the descriptor file's fd as the disk's representative fd.
impl AsRawFd for FlatVmdk {
    fn as_raw_fd(&self) -> RawFd {
        self.descriptor_file.as_raw_fd()
    }
}

impl Clone for FlatVmdk {
    fn clone(&self) -> Self {
        Self {
            descriptor: Arc::clone(&self.descriptor),
            descriptor_file: Arc::clone(&self.descriptor_file),
            extents: Arc::clone(&self.extents),
            size: self.size,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn extent_components_allows_bare_name() {
        // The common flat-VMDK case: a single co-located extent file.
        let comps = extent_components("disk-flat.vmdk").unwrap();
        assert_eq!(comps, [OsStr::new("disk-flat.vmdk")]);
    }

    #[test]
    fn extent_components_rejects_curdir_and_empty() {
        // `.` and empty names are refused. (An absolute path is
        // decomposed into its Normal components, the leading `/` is skipped and
        // the caller anchors the walk at the filesystem root.)
        extent_components("./s001.vmdk").unwrap_err();
        extent_components("").unwrap_err();
    }

    #[test]
    fn extent_components_decomposes_absolute_path() {
        // A leading `/` is skipped, the remaining Normal components are walked
        // from the filesystem root by the caller.
        let comps = extent_components("/var/lib/layer.erofs").unwrap();
        assert_eq!(
            comps,
            [
                OsStr::new("var"),
                OsStr::new("lib"),
                OsStr::new("layer.erofs")
            ]
        );
    }

    // Opens `path` as a directory anchor fd, mirroring how `open_extent` opens
    // its anchor.
    fn open_dir(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
            .unwrap()
    }

    // Returns false when `openat2(2)` is unavailable.
    fn openat2_available(res: &io::Result<File>) -> bool {
        !matches!(
            res.as_ref().err().and_then(|e| e.raw_os_error()),
            Some(libc::ENOSYS) | Some(libc::EPERM)
        )
    }

    // Opens the same anchor + `filename` with BOTH extent-open implementations
    // so a single scenario asserts they behave identically:
    fn open_both(
        base_path: &Path,
        filename: &str,
        writable: bool,
        direct: bool,
    ) -> (io::Result<File>, io::Result<AlignedFile>) {
        let anchor: &Path = if Path::new(filename).is_absolute() {
            Path::new("/")
        } else {
            base_path
        };

        let openat2_dir = open_dir(anchor);
        let openat2_res = open_extent_openat2(
            openat2_dir.as_raw_fd(),
            filename,
            writable,
            direct,
        );

        let walk_dir = open_dir(anchor);
        let beneath = !Path::new(filename).is_absolute();
        let walk_res = match extent_components(filename) {
            Ok(components) => open_extent_walk(
                walk_dir,
                &components,
                writable,
                direct,
                beneath,
            ),
            Err(e) => Err(e),
        };

        (openat2_res, walk_res)
    }

    // Asserts openat2.
    fn check_openat2(res: &io::Result<File>, expect_ok: bool) {
        if !openat2_available(res) {
            return;
        }
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "openat2 result did not match expectation (expected ok = {expect_ok})"
        );
    }

    // Asserts the per-component walk result.
    fn check_walk(res: &io::Result<AlignedFile>, expect_ok: bool) {
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "walk result did not match expectation (expected ok = {expect_ok})"
        );
    }

    #[test]
    fn open_extent_opens_regular_file() {
        use vmm_sys_util::tempdir::TempDir;

        let dir = TempDir::new_with_prefix("/tmp/vmdk-regular-test").unwrap();
        let base = dir.as_path();
        fs::write(base.join("disk-flat.vmdk"), b"data").unwrap();

        let (openat2_res, walk_res) =
            open_both(base, "disk-flat.vmdk", false, false);
        check_openat2(&openat2_res, true);
        check_walk(&walk_res, true);
    }

    #[test]
    fn open_extent_opens_file_in_subdirectory() {
        use vmm_sys_util::tempdir::TempDir;

        // A relative sub-path resolves beneath the descriptor directory.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-subdir-test").unwrap();
        let base = dir.as_path();
        fs::create_dir(base.join("extents")).unwrap();
        fs::write(base.join("extents").join("s001.vmdk"), b"data").unwrap();

        let (openat2_res, walk_res) =
            open_both(base, "extents/s001.vmdk", false, false);
        check_openat2(&openat2_res, true);
        check_walk(&walk_res, true);
    }

    #[test]
    fn open_extent_opens_absolute_path_within_descriptor_dir() {
        use vmm_sys_util::tempdir::TempDir;

        let dir = TempDir::new_with_prefix("/tmp/vmdk-abs-in-test").unwrap();
        let base = dir.as_path();
        fs::write(base.join("gpt_meta_head.img"), b"data").unwrap();
        let abs = base.join("gpt_meta_head.img");

        let (openat2_res, walk_res) =
            open_both(base, abs.to_str().unwrap(), false, false);
        check_openat2(&openat2_res, true);
        check_walk(&walk_res, true);
    }

    #[test]
    fn open_extent_opens_absolute_path_outside_descriptor_dir() {
        use vmm_sys_util::tempdir::TempDir;

        let desc_dir = TempDir::new_with_prefix("/tmp/vmdk-desc-test").unwrap();
        let layer_dir =
            TempDir::new_with_prefix("/tmp/vmdk-layer-test").unwrap();
        fs::write(layer_dir.as_path().join("layer.erofs"), b"data").unwrap();
        let abs = layer_dir.as_path().join("layer.erofs");

        let (openat2_res, walk_res) =
            open_both(desc_dir.as_path(), abs.to_str().unwrap(), false, false);
        check_openat2(&openat2_res, true);
        check_walk(&walk_res, true);
    }

    #[test]
    fn open_extent_rejects_symlinked_final_component_relative() {
        use std::os::unix::fs::symlink;

        use vmm_sys_util::tempdir::TempDir;

        // A bare-named extent that is actually a symlink to a file the guest
        // must never reach. Both implementations refuse it via O_NOFOLLOW.
        let dir = TempDir::new_with_prefix("/tmp/vmdk-symlink-test").unwrap();
        let base = dir.as_path();
        let target = base.join("target-secret");
        fs::write(&target, b"secret").unwrap();
        symlink(&target, base.join("disk-flat.vmdk")).unwrap();

        let (openat2_res, walk_res) =
            open_both(base, "disk-flat.vmdk", true, false);
        check_openat2(&openat2_res, false);
        check_walk(&walk_res, false);
    }

    #[test]
    fn open_extent_rejects_symlinked_final_component_absolute() {
        use std::os::unix::fs::symlink;

        use vmm_sys_util::tempdir::TempDir;

        // Even for absolute paths, the extent file itself may not be a symlink.
        let dir =
            TempDir::new_with_prefix("/tmp/vmdk-abs-finalsym-test").unwrap();
        let base = dir.as_path();
        let target = base.join("target-secret");
        fs::write(&target, b"secret").unwrap();
        let link = base.join("extent-link.vmdk");
        symlink(&target, &link).unwrap();

        let (openat2_res, walk_res) =
            open_both(base, link.to_str().unwrap(), true, false);
        check_openat2(&openat2_res, false);
        check_walk(&walk_res, false);
    }

    #[test]
    fn open_extent_follows_in_tree_intermediate_symlink_relative() {
        use std::os::unix::fs::symlink;

        use vmm_sys_util::tempdir::TempDir;

        // `latest -> v1` stays beneath the descriptor directory, so both
        // implementations must follow it, as RESOLVE_BENEATH does.
        let dir =
            TempDir::new_with_prefix("/tmp/vmdk-rel-intree-test").unwrap();
        let base = dir.as_path();
        fs::create_dir(base.join("v1")).unwrap();
        fs::write(base.join("v1").join("disk1.vmdk"), b"data").unwrap();
        symlink("v1", base.join("latest")).unwrap();

        let (openat2_res, walk_res) =
            open_both(base, "latest/disk1.vmdk", false, false);
        check_openat2(&openat2_res, true);
        check_walk(&walk_res, true);
    }

    #[test]
    fn open_extent_walk_allows_symlinked_base_directory() {
        use std::os::unix::fs::symlink;

        use vmm_sys_util::tempdir::TempDir;

        let real = TempDir::new_with_prefix("/tmp/vmdk-realbase-test").unwrap();
        fs::write(real.as_path().join("s001.vmdk"), b"data").unwrap();

        let link_parent =
            TempDir::new_with_prefix("/tmp/vmdk-linkbase-test").unwrap();
        let base_link = link_parent.as_path().join("base");
        symlink(real.as_path(), &base_link).unwrap();

        let walk_dir = open_dir(&base_link);
        let components = extent_components("s001.vmdk").unwrap();
        let res = open_extent_walk(walk_dir, &components, false, false, true);
        assert!(
            res.is_ok(),
            "a symlinked base directory must still resolve its (real) extents"
        );
    }

    #[test]
    fn open_extent_openat2_rejects_relative_symlink_escape() {
        use std::os::unix::fs::symlink;

        use vmm_sys_util::tempdir::TempDir;

        let outside =
            TempDir::new_with_prefix("/tmp/vmdk-escape-outside").unwrap();
        fs::write(outside.as_path().join("s001.vmdk"), b"secret").unwrap();

        let dir = TempDir::new_with_prefix("/tmp/vmdk-escape-anchor").unwrap();
        let base = dir.as_path();
        symlink(outside.as_path(), base.join("sub")).unwrap();

        let anchor = open_dir(base);
        let res = open_extent_openat2(
            anchor.as_raw_fd(),
            "sub/s001.vmdk",
            false,
            false,
        );
        check_openat2(&res, false);
    }

    #[test]
    fn open_extent_follows_symlinked_intermediate_directory_absolute() {
        use std::os::unix::fs::symlink;

        use vmm_sys_util::tempdir::TempDir;

        // An absolute path may likewise traverse a symlinked intermediate
        // directory (common in container deployments).
        let real =
            TempDir::new_with_prefix("/tmp/vmdk-abs-realdir-test").unwrap();
        fs::write(real.as_path().join("layer.erofs"), b"data").unwrap();

        let dir =
            TempDir::new_with_prefix("/tmp/vmdk-abs-linkdir-test").unwrap();
        let base = dir.as_path();
        symlink(real.as_path(), base.join("link")).unwrap();

        let via_symlink = base.join("link").join("layer.erofs");
        let (openat2_res, walk_res) =
            open_both(base, via_symlink.to_str().unwrap(), false, false);
        check_openat2(&openat2_res, true);
        check_walk(&walk_res, true);
    }

    #[test]
    fn open_extent_rejects_relative_traversal() {
        use vmm_sys_util::tempdir::TempDir;

        let outer =
            TempDir::new_with_prefix("/tmp/vmdk-traversal-test").unwrap();
        fs::write(outer.as_path().join("escape.vmdk"), b"secret").unwrap();
        let base = outer.as_path().join("descriptor-dir");
        fs::create_dir(&base).unwrap();
        fs::create_dir(base.join("sub")).unwrap();

        for name in [
            "../escape.vmdk",
            "./../escape.vmdk",
            "sub/../../escape.vmdk",
        ] {
            let (openat2_res, walk_res) = open_both(&base, name, true, false);
            check_openat2(&openat2_res, false);
            check_walk(&walk_res, false);
        }

        let err =
            open_extent(base.to_str().unwrap(), "../escape.vmdk", true, false)
                .unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EXDEV),
            "extent traversal must fail with EXDEV, not fall back to the walk"
        );
    }

    #[test]
    fn open_extent_walk_rejects_intermediate_symlink_escape() {
        use std::os::unix::fs::symlink;

        use vmm_sys_util::tempdir::TempDir;

        let outside =
            TempDir::new_with_prefix("/tmp/vmdk-walk-escape-outside").unwrap();
        fs::write(outside.as_path().join("s001.vmdk"), b"secret").unwrap();

        let dir =
            TempDir::new_with_prefix("/tmp/vmdk-walk-escape-anchor").unwrap();
        let base = dir.as_path();
        symlink(outside.as_path(), base.join("sub")).unwrap();

        let walk_dir = open_dir(base);
        let components = extent_components("sub/s001.vmdk").unwrap();
        let res = open_extent_walk(walk_dir, &components, false, false, true);
        assert!(
            res.is_err(),
            "fallback walk must reject an intermediate symlink escaping the descriptor directory"
        );
    }
}
