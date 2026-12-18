#!/usr/bin/env bash

# Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# Copyright © 2020 Intel Corporation
# SPDX-License-Identifier: Apache-2.0

CLI_NAME="Cloud Hypervisor"

CTR_IMAGE_TAG="ghcr.io/cloud-hypervisor/cloud-hypervisor"

# Needs to match explicit version in docker-image.yaml workflow
CTR_IMAGE_VERSION="20261211-0"
: "${CTR_IMAGE:=${CTR_IMAGE_TAG}:${CTR_IMAGE_VERSION}}"

DOCKER_RUNTIME="docker"

# Host paths
CLH_SCRIPTS_DIR=$(cd "$(dirname "$0")" && pwd)
CLH_ROOT_DIR=$(cd "${CLH_SCRIPTS_DIR}/.." && pwd)
CLH_BUILD_DIR="${CLH_ROOT_DIR}/build"
CLH_CARGO_TARGET="${CLH_BUILD_DIR}/cargo_target"
CLH_DOCKERFILE="${CLH_SCRIPTS_DIR}/../resources/Dockerfile"
CLH_CTR_BUILD_DIR="/tmp/cloud-hypervisor-${USER}/ctr-build"
CLH_INTEGRATION_WORKLOADS="${HOME}/workloads"
CLH_CI_TMPFS_DIR="/tmp/cloud-hypervisor-${USER}/ci-tmpfs"
CLH_CI_TMP_DIR="/tmp/cloud-hypervisor-${USER}/ci-tmp"

# Container paths
CTR_CLH_ROOT_DIR="/cloud-hypervisor"
CTR_CLH_CARGO_BUILT_DIR="${CTR_CLH_ROOT_DIR}/build"
CTR_CLH_CARGO_TARGET="${CTR_CLH_CARGO_BUILT_DIR}/cargo_target"
CTR_CLH_INTEGRATION_WORKLOADS="/root/workloads"
SRC_IGVM_FILES_PATH="/usr/share/cloud-hypervisor/cvm"
DEST_IGVM_FILES_PATH="$CLH_INTEGRATION_WORKLOADS/igvm_files"
CTR_IGVM_FILES_PATH="/igvm_files"

# Container networking option
CTR_CLH_NET="bridge"

# Cargo paths
# Full path to the cargo registry dir on the host. This appears on the host
# because we want to persist the cargo registry across container invocations.
# Otherwise, any rust crates from crates.io would be downloaded again each time
# we build or test.
CARGO_REGISTRY_DIR="${CLH_BUILD_DIR}/cargo_registry"

# Full path to the cargo git registry on the host. This serves the same purpose
# as CARGO_REGISTRY_DIR, for crates downloaded from GitHub repos instead of
# crates.io.
CARGO_GIT_REGISTRY_DIR="${CLH_BUILD_DIR}/cargo_git_registry"

# Full path to the cargo target dir on the host.
CARGO_TARGET_DIR="${CLH_BUILD_DIR}/cargo_target"

# Let tests know that the special environment is set up.
RUSTFLAGS="${RUSTFLAGS} --cfg devcli_testenv"

# Container name used for cleanup on signal. The PID makes it unique per
# invocation so parallel runs do not collide.
CLH_CTR_NAME="clh-dev-$$"

# PID of the docker run process launched by run_container().
CLH_CTR_PID=""

# Cleanup handler: kill the running container (if any) and all child
# processes, then exit.
cleanup() {
    echo "[$CLI_NAME] Caught signal, terminating..."
    # Disable the trap to prevent recursion
    trap - INT TERM
    # Kill the Docker/Podman container by name and wait for it to stop so
    # any bind mounts are released before EXIT traps run.
    if $DOCKER_RUNTIME kill "$CLH_CTR_NAME" >/dev/null 2>&1; then
        $DOCKER_RUNTIME wait "$CLH_CTR_NAME" >/dev/null 2>&1
    fi
    if $DOCKER_RUNTIME kill "${CLH_CTR_NAME}-fix" >/dev/null 2>&1; then
        $DOCKER_RUNTIME wait "${CLH_CTR_NAME}-fix" >/dev/null 2>&1
    fi
    # Kill the docker run process tracked by run_container()
    [ -n "$CLH_CTR_PID" ] && kill -TERM "$CLH_CTR_PID" 2>/dev/null
    # Kill any remaining child processes
    pkill -TERM -P $$ 2>/dev/null
    wait 2>/dev/null
    exit 1
}

trap cleanup INT TERM

# Run a command in the background and wait for it.  Bash defers trap
# handling while a foreground process is running, which makes Ctrl+C
# unresponsive during long-running container commands (wget, qemu-img,
# cargo build, etc).  By backgrounding the command and using `wait`,
# the trap fires immediately when a signal arrives.
run_container() {
    "$@" &
    CLH_CTR_PID=$!
    wait $CLH_CTR_PID
    local rc=$?
    CLH_CTR_PID=""
    return $rc
}

# Send a decorated message to stdout, followed by a new line
#
say() {
    [ -t 1 ] && [ -n "$TERM" ] &&
        echo "$(tput setaf 2)[$CLI_NAME]$(tput sgr0) $*" ||
        echo "[$CLI_NAME] $*"
}

# Send a decorated message to stdout, without a trailing new line
#
say_noln() {
    [ -t 1 ] && [ -n "$TERM" ] &&
        echo -n "$(tput setaf 2)[$CLI_NAME]$(tput sgr0) $*" ||
        echo "[$CLI_NAME] $*"
}

# Send a text message to stderr
#
say_err() {
    [ -t 2 ] && [ -n "$TERM" ] &&
        echo "$(tput setaf 1)[$CLI_NAME] $*$(tput sgr0)" 1>&2 ||
        echo "[$CLI_NAME] $*" 1>&2
}

# Send a warning-highlighted text to stdout
say_warn() {
    [ -t 1 ] && [ -n "$TERM" ] &&
        echo "$(tput setaf 3)[$CLI_NAME] $*$(tput sgr0)" ||
        echo "[$CLI_NAME] $*"
}

# Exit with an error message and (optional) code
# Usage: die [-c <error code>] <error message>
#
die() {
    code=1
    [[ "$1" = "-c" ]] && {
        code="$2"
        shift 2
    }
    say_err "$@"
    exit "$code"
}

# Exit with an error message if the last exit code is not 0
#
ok_or_die() {
    code=$?
    [[ $code -eq 0 ]] || die -c $code "$@"
}

# Auto-detect the host hypervisor device node and echo its path:
# /dev/mshv for MSHV, /dev/kvm for KVM. Echoes nothing if neither is
# present; callers are expected to validate the result.
detect_hypervisor_device() {
    if [ -e /dev/mshv ]; then
        echo "/dev/mshv"
    elif [ -e /dev/kvm ]; then
        echo "/dev/kvm"
    fi
}

# Resolve the hypervisor device node path. With an explicit hypervisor
# name (kvm|mshv) in $1, map to its device node; with an empty $1,
# auto-detect from the host. Echoes nothing for an unknown name or when
# no device is found, letting the caller report the error.
resolve_hypervisor_device() {
    case "$1" in
    kvm) echo "/dev/kvm" ;;
    mshv) echo "/dev/mshv" ;;
    "") detect_hypervisor_device ;;
    esac
}

# Make sure the build/ dirs are available. Exit if we can't create them.
# Upon returning from this call, the caller can be certain the build/ dirs exist.
#
ensure_build_dir() {
    for dir in "$CLH_BUILD_DIR" \
        "$CLH_INTEGRATION_WORKLOADS" \
        "$CLH_CTR_BUILD_DIR" \
        "$CARGO_TARGET_DIR" \
        "$CARGO_REGISTRY_DIR" \
        "$CARGO_GIT_REGISTRY_DIR"; do
        mkdir -p "$dir" || die "Error: cannot create dir $dir"
        [ -x "$dir" ] && [ -w "$dir" ] ||
            {
                say "Wrong permissions for $dir. Attempting to fix them ..."
                chmod +x+w "$dir"
            } ||
            die "Error: wrong permissions for $dir. Should be +x+w"
    done
}

# Make sure we're using the latest dev container, by just pulling it.
ensure_latest_ctr() {
    if [ "$CTR_IMAGE_VERSION" = "local" ]; then
        build_container
    else
        if ! $DOCKER_RUNTIME pull "$CTR_IMAGE"; then
            build_container
        fi

        ok_or_die "Error pulling/building container image. Aborting."
    fi
}

# Fix main directory permissions after a container ran as root.
# Since the container ran as root, any files it creates will be owned by root.
# This fixes that by recursively changing the ownership of /cloud-hypervisor to the
# current user.
#
fix_dir_perms() {
    # Yes, running Docker to get elevated privileges, just to chown some files
    # is a dirty hack.
    $DOCKER_RUNTIME run \
        --name "${CLH_CTR_NAME}-fix" \
        --workdir "$CTR_CLH_ROOT_DIR" \
        --rm \
        --volume /dev:/dev \
        --volume "$CLH_ROOT_DIR:$CTR_CLH_ROOT_DIR" \
        ${exported_volumes:+$exported_volumes} \
        "$CTR_IMAGE" \
        chown -R "$(id -u):$(id -g)" "$CTR_CLH_ROOT_DIR"

    return "$1"
}
# Process exported volumes argument, separate the volumes and make docker compatible
# Sample input: --volumes /a:/a#/b:/b
# Sample output: --volume /a:/a --volume /b:/b
#
process_volumes_args() {
    if [ -z "$arg_vols" ]; then
        return
    fi
    exported_volumes=""
    IFS='#' read -ra arr_vols <<<"$arg_vols"
    for var in "${arr_vols[@]}"; do
        dev=$(echo "$var" | cut -d ':' -f 1)
        if [[ ! -e "$dev" ]]; then
            echo "The volume $dev does not exist."
            exit 1
        fi
        exported_volumes="$exported_volumes --volume $var"
    done
}

# Copy IGVM files to the workloads directory
# This is needed for the IGVM integration tests to run
#   $1 - source path
#   $2 - destination path
copy_igvm_files() {
    src=$1
    dest=$2

    if [ -d "$src" ]; then
        say "Copying IGVM files from $src to $dest"
        cp "$src"/* "$dest"
    else
        say_err "IGVM File path '$src' not found on host"
        exit 1
    fi
}

# Prepare the IGVM directory for confidential VM tests.
# When running on KVM the image is generated in the container.
# On MSHV the image is copied from the host.
prepare_igvm_files() {
    exported_device="$(resolve_hypervisor_device "$hypervisor")"
    if [ "$exported_device" = "/dev/kvm" ]; then
        DEST_IGVM_FILES_PATH="$CLH_INTEGRATION_WORKLOADS/igvm_files-kvm"
        mkdir -p "$DEST_IGVM_FILES_PATH" || die "Failed to create the KVM CVM directory"
    else
        DEST_IGVM_FILES_PATH="$CLH_INTEGRATION_WORKLOADS/igvm_files"
        mkdir -p "$DEST_IGVM_FILES_PATH"
        copy_igvm_files "$SRC_IGVM_FILES_PATH" "$DEST_IGVM_FILES_PATH"
    fi
}

# Set up the XFS filesystem used as /tmp by the integration tests with --ci.
# The tests copy guest images within it using reflinks, rather than each
# taking a full copy in memory. It is backed by a tmpfs and removed again on
# exit.
setup_ci_tmp() {
    # Remove a filesystem left behind by an earlier run that was killed.
    teardown_ci_tmp || die "Failed to tear down the previous CI tmp filesystem"
    trap teardown_ci_tmp EXIT

    local image="$CLH_CI_TMPFS_DIR/xfs.img"
    local loop_device

    mkdir -p "$CLH_CI_TMPFS_DIR" "$CLH_CI_TMP_DIR" || die "Failed to create the CI tmp directories"
    sudo mount -t tmpfs -o size=50% tmpfs "$CLH_CI_TMPFS_DIR" || die "Failed to mount the CI tmpfs"
    # An image filling the tmpfs makes XFS run out of space before the tmpfs.
    truncate -s "$(findmnt -bno SIZE "$CLH_CI_TMPFS_DIR")" "$image" || die "Failed to create the CI XFS image"
    sudo mkfs.xfs -q -m reflink=1 "$image" || die "Failed to create the CI XFS filesystem"
    loop_device=$(sudo losetup --find --show --direct-io=on "$image") || die "Failed to attach the CI XFS image"
    # Discarding the blocks of deleted files frees their memory in the tmpfs.
    sudo mount -o discard "$loop_device" "$CLH_CI_TMP_DIR" || die "Failed to mount the CI XFS filesystem"
    sudo chmod 1777 "$CLH_CI_TMP_DIR" || die "Failed to set the CI tmp directory permissions"
    say "Using $(findmnt -rno FSTYPE,SOURCE "$CLH_CI_TMP_DIR") backed by $image for /tmp"
}

teardown_ci_tmp() {
    local image="$CLH_CI_TMPFS_DIR/xfs.img"
    local container
    local loop_device
    local attempts

    # Stop any container still holding the XFS bind mount in its mount
    # namespace, otherwise losetup -d only marks the loop device autoclear
    # and the backing tmpfs stays busy.
    while read -r container; do
        [ -n "$container" ] || continue
        say "Stopping leftover container $container using $CLH_CI_TMP_DIR"
        $DOCKER_RUNTIME kill "$container" >/dev/null 2>&1
        $DOCKER_RUNTIME wait "$container" >/dev/null 2>&1
    done < <($DOCKER_RUNTIME ps -q --filter "volume=$CLH_CI_TMP_DIR" 2>/dev/null)

    while mountpoint -q "$CLH_CI_TMP_DIR"; do
        sudo umount "$CLH_CI_TMP_DIR" || return 1
    done

    while read -r loop_device; do
        [ -n "$loop_device" ] || continue
        sudo losetup -d "$loop_device"
    done < <(sudo losetup -j "$image" | cut -d : -f 1)

    attempts=0
    while mountpoint -q "$CLH_CI_TMPFS_DIR"; do
        if [ -z "$(sudo losetup -j "$image")" ] && sudo umount "$CLH_CI_TMPFS_DIR" 2>/dev/null; then
            attempts=0
            continue
        fi
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 50 ]; then
            sudo umount "$CLH_CI_TMPFS_DIR" || return 1
            attempts=0
            continue
        fi
        sleep 0.1
    done
}

cmd_help() {
    echo ""
    echo "Cloud Hypervisor $(basename "$0")"
    echo "Usage: $(basename "$0") [flags] <command> [<command args>]"
    echo ""
    echo "Available flags":
    echo ""
    echo "    --local        Set the container image version being used to \"local\"."
    echo ""
    echo "Available commands:"
    echo ""
    echo "    build [--debug|--release] [--libc musl|gnu] [--features <features>] [-- [<cargo args>]]"
    echo "        Build the Cloud Hypervisor binaries."
    echo "        --debug               Build the debug binaries. This is the default."
    echo "        --release             Build the release binaries."
    echo "        --libc                Select the C library Cloud Hypervisor will be built against. Default is gnu"
    echo "        --volumes             Hash separated volumes to be exported. Example --volumes /mnt:/mnt#/myvol:/myvol"
    echo "        --hypervisor          Underlying hypervisor. Options kvm, mshv. Auto-detected from the host device node when omitted."
    echo "        --features            Additional cargo features to build with."
    echo "        --runtime             Container runtime. Options docker, podman. Default is docker"
    echo ""
    echo "    tests [<test type (see below)>] [--libc musl|gnu] [-- [<test scripts args>] [-- [<test binary args>]]] "
    echo "        Run the Cloud Hypervisor tests."
    echo "        --unit                       Run the unit tests."
    echo "        --integration                Run the integration tests."
    echo "        --integration-vfio           Run the VFIO integration tests."
    echo "        --integration-windows        Run the Windows guest integration tests."
    echo "        --integration-rate-limiter   Run the rate-limiter integration tests."
    echo "        --integration-cvm            Run the Confidential VM integration tests."
    echo "        --libc                       Select the C library Cloud Hypervisor will be built against. Default is gnu"
    echo "        --metrics                    Generate performance metrics"
    echo "        --coverage                   Generate code coverage information"
    echo "        --volumes                    Hash separated volumes to be exported. Example --volumes /mnt:/mnt#/myvol:/myvol"
    echo "        --hypervisor                 Underlying hypervisor. Options kvm, mshv. Auto-detected from the host device node when omitted."
    echo "        --vm-type                    Type of VM to run. Options regular, confidential"
    echo "        --ci                         Use an XFS filesystem on a tmpfs as /tmp so that copies of guest images are reflinks. Needs sudo and xfsprogs."
    echo "        --all                        Run all tests."
    echo "        --page-size                  Guest kernel page size: 4k (default) or 64k (aarch64 only)."
    echo ""
    echo "    build-container [--type]"
    echo "        Build the Cloud Hypervisor container."
    echo ""
    echo "    clean [<cargo args>]]"
    echo "        Remove the Cloud Hypervisor artifacts."
    echo ""
    echo "    shell"
    echo "        Run the development container into an interactive, privileged BASH shell."
    echo "        --volumes             Hash separated volumes to be exported. Example --volumes /mnt:/mnt#/myvol:/myvol"
    echo ""
    echo "    fetch-workloads [--test TEST]... [--verify-only]"
    echo "        Download workload assets needed for integration tests."
    echo ""
    echo "    help"
    echo "        Display this help message."
    echo ""
}

cmd_build() {
    build="debug"
    libc="gnu"
    hypervisor=""
    features_build=()
    while [ $# -gt 0 ]; do
        case "$1" in
        "-h" | "--help") {
            cmd_help
            exit 1
        } ;;
        "--debug") { build="debug"; } ;;
        "--release") { build="release"; } ;;
        "--runtime")
            shift
            DOCKER_RUNTIME="$1"
            export DOCKER_RUNTIME
            ;;
        "--libc")
            shift
            [[ "$1" =~ ^(musl|gnu)$ ]] ||
                die "Invalid libc: $1. Valid options are \"musl\" and \"gnu\"."
            libc="$1"
            ;;
        "--volumes")
            shift
            arg_vols="$1"
            ;;
        "--hypervisor")
            shift
            hypervisor="$1"
            ;;
        "--features")
            shift
            features_build=(--features "$1")
            ;;
        "--") {
            shift
            break
        } ;;
        *)
            die "Unknown build argument: $1. Please use --help for help."
            ;;
        esac
        shift
    done

    ensure_build_dir
    ensure_latest_ctr

    process_volumes_args
    exported_device="$(resolve_hypervisor_device "$hypervisor")"
    [ -n "$exported_device" ] ||
        die "No hypervisor device found; pass --hypervisor kvm|mshv or ensure /dev/kvm or /dev/mshv exists"
    target="$(uname -m)-unknown-linux-${libc}"

    cargo_args=("$@")
    [ $build = "release" ] && cargo_args+=("--release")
    cargo_args+=(--target "$target")

    # shellcheck disable=SC2153
    rustflags="$RUSTFLAGS"
    target_cc=""
    if [ "$(uname -m)" = "aarch64" ] && [ "$libc" = "musl" ]; then
        rustflags="$rustflags -C link-args=-Wl,-Bstatic -C link-args=-lc"
    fi

    run_container "$DOCKER_RUNTIME" run \
        --name "$CLH_CTR_NAME" \
        --user "$(id -u):$(id -g)" \
        --workdir "$CTR_CLH_ROOT_DIR" \
        --rm \
        --volume "$exported_device" \
        --volume "$CLH_ROOT_DIR:$CTR_CLH_ROOT_DIR" \
        ${exported_volumes:+$exported_volumes} \
        --env RUSTFLAGS="$rustflags" \
        --env TARGET_CC="$target_cc" \
        "$CTR_IMAGE" \
        cargo build --all "${features_build[@]}" \
        --target-dir "$CTR_CLH_CARGO_TARGET" \
        "${cargo_args[@]}" && say "Binaries placed under $CLH_CARGO_TARGET/$target/$build"
}

cmd_clean() {
    cargo_args=("$@")

    ensure_build_dir
    ensure_latest_ctr

    run_container "$DOCKER_RUNTIME" run \
        --name "$CLH_CTR_NAME" \
        --user "$(id -u):$(id -g)" \
        --workdir "$CTR_CLH_ROOT_DIR" \
        --rm \
        --volume "$CLH_ROOT_DIR:$CTR_CLH_ROOT_DIR" \
        ${exported_volumes:+$exported_volumes} \
        "$CTR_IMAGE" \
        cargo clean \
        --target-dir "$CTR_CLH_CARGO_TARGET" \
        "${cargo_args[@]}"
}

cmd_tests() {
    unit=false
    integration=false
    integration_vfio=false
    integration_windows=false
    integration_rate_limiter=false
    integration_cvm=false
    metrics=false
    coverage=false
    ci=false
    libc="gnu"
    arg_vols=""
    hypervisor=""
    page_size="4k"
    while [ $# -gt 0 ]; do
        case "$1" in
        "-h" | "--help") {
            cmd_help
            exit 1
        } ;;
        "--unit") { unit=true; } ;;
        "--integration") { integration=true; } ;;
        "--integration-vfio") { integration_vfio=true; } ;;
        "--integration-windows") { integration_windows=true; } ;;
        "--integration-rate-limiter") { integration_rate_limiter=true; } ;;
        "--integration-cvm") { integration_cvm=true; } ;;
        "--metrics") { metrics=true; } ;;
        "--coverage") { coverage=true; } ;;
        "--ci") { ci=true; } ;;
        "--libc")
            shift
            [[ "$1" =~ ^(musl|gnu)$ ]] ||
                die "Invalid libc: $1. Valid options are \"musl\" and \"gnu\"."
            libc="$1"
            ;;
        "--volumes")
            shift
            arg_vols="$1"
            ;;
        "--hypervisor")
            shift
            hypervisor="$1"
            ;;
        "--all") {
            unit=true
            integration=true
        } ;;
        "--vm-type")
            shift
            [[ "$1" =~ ^(regular|confidential)$ ]] ||
                die "Invalid VM type: $1. Valid options are \"regular\" and \"confidential\"."
            vm_type="$1"
            ;;
        "--page-size")
            shift
            [[ "$1" =~ ^(4k|64k)$ ]] ||
                die "Invalid guest page size: $1. Valid options are \"4k\" and \"64k\"."
            if [ "$1" = 64k ] && [ "$(uname -m)" != aarch64 ]; then
                die "64k guest pages require aarch64"
            fi
            page_size="$1"
            ;;
        "--") {
            shift
            break
        } ;;
        *)
            die "Unknown tests argument: $1. Please use --help for help."
            ;;
        esac
        shift
    done
    exported_device="$(resolve_hypervisor_device "$hypervisor")"
    [ -n "$exported_device" ] ||
        die "No hypervisor device found; pass --hypervisor kvm|mshv or ensure /dev/kvm or /dev/mshv exists"
    if [ ! -e "$exported_device" ]; then
        die "$exported_device does not exist on the system"
    fi
    # Forward an explicitly selected hypervisor to the test scripts; when
    # omitted they auto-detect it from the same device node.
    if [ -n "$hypervisor" ]; then
        set -- '--hypervisor' "$hypervisor" "$@"
    fi

    ensure_build_dir
    ensure_latest_ctr

    process_volumes_args

    local workload_args=()
    [ "$integration" = true ] && workload_args+=(--test integration)
    [ "$integration_vfio" = true ] && workload_args+=(--test vfio)
    [ "$integration_windows" = true ] && workload_args+=(--test windows)
    [ "$integration_rate_limiter" = true ] && workload_args+=(--test rate-limiter)
    [ "$metrics" = true ] && workload_args+=(--test metrics)
    if [ "$integration_cvm" = true ]; then
        if [ "$exported_device" = /dev/mshv ]; then
            # MSHV uses a prebuilt IGVM from the host.
            workload_args+=(--test cvm-mshv)
        else
            workload_args+=(--test cvm)
        fi
    fi
    if ((${#workload_args[@]})); then
        say "Fetching workloads..."
        python3 "$CLH_SCRIPTS_DIR/fetch_workloads.py" "${workload_args[@]}" \
            --workloads-dir "$CLH_INTEGRATION_WORKLOADS" || die "Failed to fetch workloads"
    fi

    target="$(uname -m)-unknown-linux-${libc}"

    rustflags="$RUSTFLAGS"
    target_cc=""
    if [ "$(uname -m)" = "aarch64" ] && [ "$libc" = "musl" ]; then
        rustflags="$rustflags -C link-args=-Wl,-Bstatic -C link-args=-lc"
    fi

    # Common base runtime args shared by all test container runs.
    common_args=(
        --name "$CLH_CTR_NAME"
        --workdir "$CTR_CLH_ROOT_DIR"
        --rm
        --security-opt seccomp=unconfined
        --volume "$CLH_ROOT_DIR:$CTR_CLH_ROOT_DIR"
        ${exported_volumes:+$exported_volumes}
    )

    # Common base environment variables shared by all test container runs.
    common_env_args=(
        --env BUILD_TARGET="$target"
        --env RUSTFLAGS="$rustflags"
        --env TARGET_CC="$target_cc"
    )

    if [[ "$unit" = true ]]; then
        say "Running unit tests for $target..."
        local unit_rustflags="$rustflags"
        local unit_profile_file="${LLVM_PROFILE_FILE:-}"
        if [[ "$coverage" = true ]]; then
            unit_rustflags="$unit_rustflags -C instrument-coverage"
            unit_profile_file=${unit_profile_file:-ch-%p-%m.profraw}
        fi
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            --device "$exported_device" \
            --device /dev/net/tun \
            --cap-add net_admin \
            --env BUILD_TARGET="$target" \
            --env RUSTFLAGS="$unit_rustflags" \
            --env TARGET_CC="$target_cc" \
            --env LLVM_PROFILE_FILE="$unit_profile_file" \
            "$CTR_IMAGE" \
            ./scripts/run_unit_tests.sh "$@" || fix_dir_perms $? || exit $?
    fi

    # Copy custom kernel/firmware into the workloads directory on the
    # host so they are visible inside the container at the default
    # paths.  Each variable is independent; only set vars are copied.
    if [ -n "$CH_CUSTOM_KERNEL" ]; then
        say "Copying custom kernel from $CH_CUSTOM_KERNEL"
        if [ "$(uname -m)" = "aarch64" ]; then
            cp "$CH_CUSTOM_KERNEL" "$CLH_INTEGRATION_WORKLOADS/Image-arm64" || die "Failed to copy custom kernel from $CH_CUSTOM_KERNEL"
        else
            cp "$CH_CUSTOM_KERNEL" "$CLH_INTEGRATION_WORKLOADS/vmlinux-x86_64" || die "Failed to copy custom kernel from $CH_CUSTOM_KERNEL"
        fi
    fi
    if [ -n "$CH_CUSTOM_BZIMAGE" ]; then
        say "Copying custom bzImage from $CH_CUSTOM_BZIMAGE"
        if [ "$(uname -m)" = "x86_64" ]; then
            cp "$CH_CUSTOM_BZIMAGE" "$CLH_INTEGRATION_WORKLOADS/bzImage-x86_64"
        fi
    fi

    if [ -n "$CH_CUSTOM_FIRMWARE" ]; then
        say "Copying custom firmware from $CH_CUSTOM_FIRMWARE"
        cp "$CH_CUSTOM_FIRMWARE" "$CLH_INTEGRATION_WORKLOADS/hypervisor-fw"
    fi
    if [ -n "$CH_CUSTOM_OVMF" ]; then
        say "Copying custom OVMF from $CH_CUSTOM_OVMF"
        if [ "$(uname -m)" = "aarch64" ]; then
            cp "$CH_CUSTOM_OVMF" "$CLH_INTEGRATION_WORKLOADS/CLOUDHV_EFI.fd"
        else
            cp "$CH_CUSTOM_OVMF" "$CLH_INTEGRATION_WORKLOADS/CLOUDHV.fd"
        fi
    fi

    # Extend common_args with integration-specific runtime settings.
    local tmp_args=(--mount "type=tmpfs,destination=/tmp")
    if [ "$ci" = true ]; then
        setup_ci_tmp
        tmp_args=(--volume "$CLH_CI_TMP_DIR:/tmp")
    fi
    common_args+=(
        --privileged
        --ipc=host
        --net="$CTR_CLH_NET"
        "${tmp_args[@]}"
        --volume /dev:/dev
        --volume "$CLH_INTEGRATION_WORKLOADS:$CTR_CLH_INTEGRATION_WORKLOADS"
    )

    # Extend common_env_args with integration-specific settings.
    common_env_args+=(
        --env USER="root"
        --env AUTH_DOWNLOAD_TOKEN="$AUTH_DOWNLOAD_TOKEN"
        --env CH_CUSTOM_KERNEL="$CH_CUSTOM_KERNEL"
        --env CH_CUSTOM_BZIMAGE="$CH_CUSTOM_BZIMAGE"
        --env CH_CUSTOM_FIRMWARE="$CH_CUSTOM_FIRMWARE"
        --env CH_CUSTOM_OVMF="$CH_CUSTOM_OVMF"
        --env CH_NVIDIA_VFIO_DEVICE_PATH="${CH_NVIDIA_VFIO_DEVICE_PATH:-}"
        --env CH_GUEST_PAGE_SIZE="$page_size"
        --env VM_TYPE="$vm_type"
    )

    if [ "$integration" = true ]; then
        say "Running integration tests for $target..."
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            "${common_env_args[@]}" \
            --env PARALLEL_INTEGRATION_TESTS_NUM="${PARALLEL_INTEGRATION_TESTS_NUM:-}" \
            --env LLVM_PROFILE_FILE="$LLVM_PROFILE_FILE" \
            "$CTR_IMAGE" \
            dbus-run-session ./scripts/run_integration_tests_"$(uname -m)".sh "$@" || fix_dir_perms $? || exit $?
    fi

    if [ "$integration_cvm" = true ]; then
        local igvm_volume_args=()
        if [ "$(uname -m)" = "x86_64" ]; then
            prepare_igvm_files
            igvm_volume_args=(--volume "$DEST_IGVM_FILES_PATH:$CTR_IGVM_FILES_PATH")
        fi
        say "Running CVM integration tests for $target..."
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            "${igvm_volume_args[@]}" \
            "${common_env_args[@]}" \
            --env LLVM_PROFILE_FILE="$LLVM_PROFILE_FILE" \
            "$CTR_IMAGE" \
            ./scripts/run_integration_tests_cvm.sh "$@" || fix_dir_perms $? || exit $?
    fi

    if [ "$integration_vfio" = true ]; then
        say "Running VFIO integration tests for $target..."
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            "${common_env_args[@]}" \
            "$CTR_IMAGE" \
            ./scripts/run_integration_tests_vfio.sh "$@" || fix_dir_perms $? || exit $?
    fi

    if [ "$integration_windows" = true ]; then
        say "Running Windows integration tests for $target..."
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            "${common_env_args[@]}" \
            "$CTR_IMAGE" \
            ./scripts/run_integration_tests_windows_"$(uname -m)".sh "$@" || fix_dir_perms $? || exit $?
    fi

    if [ "$integration_rate_limiter" = true ]; then
        say "Running 'rate limiter' integration tests for $target..."
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            "${common_env_args[@]}" \
            "$CTR_IMAGE" \
            ./scripts/run_integration_tests_rate_limiter.sh "$@" || fix_dir_perms $? || exit $?
    fi

    if [ "$metrics" = true ]; then
        local igvm_volume_args=()
        if [ "$vm_type" = "confidential" ]; then
            prepare_igvm_files
            igvm_volume_args=(--volume "$DEST_IGVM_FILES_PATH:$CTR_IGVM_FILES_PATH")
        fi
        say "Generating performance metrics for $target..."
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            "${common_env_args[@]}" \
            --env RUST_BACKTRACE="${RUST_BACKTRACE}" \
            "${igvm_volume_args[@]}" \
            "$CTR_IMAGE" \
            ./scripts/run_metrics.sh "$@" || fix_dir_perms $? || exit $?
    fi

    if [ "$coverage" = true ]; then
        say "Generating code coverage information for $target..."
        coverage_args=("$@")
        if [ -z "$hypervisor" ]; then
            coverage_args=(--hypervisor "${exported_device##*/}" "$@")
        fi
        run_container "$DOCKER_RUNTIME" run \
            "${common_args[@]}" \
            "${common_env_args[@]}" \
            "$CTR_IMAGE" \
            dbus-run-session ./scripts/run_coverage.sh "${coverage_args[@]}" || fix_dir_perms $? || exit $?
    fi

    fix_dir_perms $?
}

build_container() {
    ensure_build_dir

    cp "$CLH_DOCKERFILE" "$CLH_CTR_BUILD_DIR"

    [ "$(uname -m)" = "aarch64" ] && TARGETARCH="arm64"
    [ "$(uname -m)" = "x86_64" ] && TARGETARCH="amd64"

    $DOCKER_RUNTIME build \
        --target dev \
        -t "$CTR_IMAGE" \
        -f "$CLH_CTR_BUILD_DIR/Dockerfile" \
        --build-arg TARGETARCH="$TARGETARCH" \
        "$CLH_CTR_BUILD_DIR"
}

cmd_fetch-workloads() {
    ensure_build_dir
    python3 "$CLH_SCRIPTS_DIR/fetch_workloads.py" \
        --workloads-dir "$CLH_INTEGRATION_WORKLOADS" "$@"
}

cmd_build-container() {
    while [ $# -gt 0 ]; do
        case "$1" in
        "-h" | "--help") {
            cmd_help
            exit 1
        } ;;
        "--") {
            shift
            break
        } ;;
        *)
            die "Unknown build-container argument: $1. Please use --help for help."
            ;;
        esac
        shift
    done

    build_container
}

cmd_shell() {
    while [ $# -gt 0 ]; do
        case "$1" in
        "-h" | "--help") {
            cmd_help
            exit 1
        } ;;
        "--volumes")
            shift
            arg_vols="$1"
            ;;
        "--") {
            shift
            break
        } ;;
        *) ;;

        esac
        shift
    done
    ensure_build_dir
    ensure_latest_ctr
    process_volumes_args

    # Remaining args after -- are passed as a command to bash -c.
    # With no args, an interactive shell is started.
    tty_args="-ti"
    shell_args=()
    if [ $# -gt 0 ]; then
        tty_args=""
        shell_args+=("-c" "$*")
    else
        say_warn "Starting a privileged shell prompt as root ..."
        say_warn "WARNING: Your $CLH_ROOT_DIR folder will be bind-mounted in the container under $CTR_CLH_ROOT_DIR"
    fi

    $DOCKER_RUNTIME run \
        --name "$CLH_CTR_NAME" \
        $tty_args \
        --workdir "$CTR_CLH_ROOT_DIR" \
        --rm \
        --privileged \
        --security-opt seccomp=unconfined \
        --ipc=host \
        --net="$CTR_CLH_NET" \
        --tmpfs /tmp:exec \
        --volume /dev:/dev \
        --volume "$CLH_ROOT_DIR:$CTR_CLH_ROOT_DIR" \
        ${exported_volumes:+$exported_volumes} \
        --volume "$CLH_INTEGRATION_WORKLOADS:$CTR_CLH_INTEGRATION_WORKLOADS" \
        --env USER="root" \
        --entrypoint bash \
        "$CTR_IMAGE" \
        "${shell_args[@]}"

    fix_dir_perms $?
}

if [ $# = 0 ]; then
    cmd_help
    say_err "Please specify command to run!"
    exit 1
fi

# Parse main command line args.
#
while [ $# -gt 0 ]; do
    case "$1" in
    -h | --help) {
        cmd_help
        exit 1
    } ;;
    --local) {
        CTR_IMAGE_VERSION="local"
        CTR_IMAGE="${CTR_IMAGE_TAG}:${CTR_IMAGE_VERSION}"
    } ;;
    -*)
        die "Unknown arg: $1. Please use \`$0 help\` for help."
        ;;
    *)
        break
        ;;
    esac
    shift
done

# $1 is now a command name. Check if it is a valid command and, if so,
# run it.
#
declare -f "cmd_$1" >/dev/null
ok_or_die "Unknown command: $1. Please use \`$0 help\` for help."

cmd=cmd_$1
shift

$cmd "$@"
