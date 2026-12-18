#!/usr/bin/env bash
# shellcheck disable=SC2048,SC2086,SC2154,SC1094
set -x

# shellcheck source=/dev/null
source "$HOME"/.cargo/env
source "$(dirname "${BASH_SOURCE[0]}")/test-util.sh"

WORKLOADS_DIR="$HOME/workloads"
mkdir -p "$WORKLOADS_DIR"
mkdir -p "$WORKLOADS_DIR/junit"

process_common_args "$@"

case "$(uname -m)" in
aarch64)
    if [ "$hypervisor" != "kvm" ]; then
        echo "ERROR: Arm pKVM CVM integration tests require --hypervisor kvm" >&2
        exit 1
    fi
    if [ ! -e /dev/kvm ] || ! grep -Eq '(^| )kvm[-_]arm\.mode=protected( |$)' /proc/cmdline; then
        echo "ERROR: Host is not booted in Arm pKVM protected mode (need Linux >= 7.1 with kvm-arm.mode=protected)" >&2
        exit 1
    fi

    JAMMY_OS_RAW_IMAGE="$WORKLOADS_DIR/jammy-server-cloudimg-arm64-custom-20220329-0.raw"
    JAMMY_OS_QCOW2_IMAGE="$WORKLOADS_DIR/jammy-server-cloudimg-arm64-custom-20220329-0.qcow2"
    for required in "$JAMMY_OS_RAW_IMAGE" "$JAMMY_OS_QCOW2_IMAGE"; do
        if [ ! -f "$required" ]; then
            echo "Missing: $required — run: python3 scripts/fetch_workloads.py --test cvm" >&2
            exit 1
        fi
    done
    if [ ! -f "$WORKLOADS_DIR/Image-arm64" ]; then
        echo "Missing: $WORKLOADS_DIR/Image-arm64 — pass CH_CUSTOM_KERNEL=/path/to/Image (Linux >= 7.3 with CONFIG_ARM_PKVM_GUEST=y)" >&2
        exit 1
    fi

    build_features="kvm,pkvm"
    ;;
x86_64)
    if [ "$hypervisor" = "mshv" ]; then
        build_features="mshv,igvm,sev_snp"
    else # kvm
        build_features="kvm,igvm,sev_snp,fw_cfg"
        BUILDIGVM_DIR="/tmp/buildigvm"
        BUILDIGVM_TARGET_DIR="$WORKLOADS_DIR/buildigvm/target"
        BUILDIGVM_COMMIT="58264592c62ca8828de4874870de0fd2e8ae3dbf"
        git clone https://gitlab.com/qemu-project/buildigvm.git "$BUILDIGVM_DIR" || exit 1
        git -C "$BUILDIGVM_DIR" checkout "$BUILDIGVM_COMMIT" || exit 1
        cargo build --release --locked --manifest-path="$BUILDIGVM_DIR/Cargo.toml" \
            --target-dir="$BUILDIGVM_TARGET_DIR" || exit 1

        CVM_TMP=$(mktemp -d /igvm_files/.prepare.XXXXXX) || exit 1
        # Remove the staging directory and any partial files when the script exits.
        trap 'rm -rf -- "$CVM_TMP"' EXIT
        cp "$WORKLOADS_DIR/bzImage-x86_64" "$CVM_TMP/bzImage" || exit 1
        "$BUILDIGVM_TARGET_DIR/release/buildigvm" \
            --firmware="$WORKLOADS_DIR/stage0_bin" --output="$CVM_TMP/stage0.igvm" \
            --cpucount=4 sev-snp || exit 1
        mv -f -- "$CVM_TMP/bzImage" /igvm_files/bzImage || exit 1
        mv -f -- "$CVM_TMP/stage0.igvm" /igvm_files/stage0.igvm || exit 1
    fi

    JAMMY_OS_IMAGE_NAME="jammy-server-cloudimg-amd64-custom-20241017-0.qcow2"
    JAMMY_OS_IMAGE="$WORKLOADS_DIR/$JAMMY_OS_IMAGE_NAME"
    if [ ! -f "$JAMMY_OS_IMAGE" ]; then
        echo "Missing: $JAMMY_OS_IMAGE — run: python3 scripts/fetch_workloads.py --test cvm" >&2
        exit 1
    fi

    JAMMY_OS_RAW_IMAGE_NAME="jammy-server-cloudimg-amd64-custom-20241017-0.raw"
    JAMMY_OS_RAW_IMAGE="$WORKLOADS_DIR/$JAMMY_OS_RAW_IMAGE_NAME"
    if [ ! -f "$JAMMY_OS_RAW_IMAGE" ]; then
        pushd "$WORKLOADS_DIR" || exit
        time qemu-img convert -p -f qcow2 -O raw $JAMMY_OS_IMAGE_NAME $JAMMY_OS_RAW_IMAGE_NAME || exit 1
        popd || exit
    fi
    ;;
*)
    echo "ERROR: CVM integration tests are not supported on $(uname -m)" >&2
    exit 1
    ;;
esac

test_features="--features $build_features"

VIRTIOFSD="$WORKLOADS_DIR/virtiofsd"
if [ ! -f "$VIRTIOFSD" ]; then
    cp /usr/local/bin/virtiofsd "$VIRTIOFSD" || exit 1
fi

BLK_IMAGE="$WORKLOADS_DIR/blk.img"
MNT_DIR="mount_image"
if [ ! -f "$BLK_IMAGE" ]; then
    pushd "$WORKLOADS_DIR" || exit
    fallocate -l 16M "$BLK_IMAGE"
    mkfs.ext4 -j "$BLK_IMAGE"
    mkdir $MNT_DIR
    sudo mount -t ext4 "$BLK_IMAGE" $MNT_DIR
    sudo bash -c "echo bar > $MNT_DIR/foo" || exit 1
    sudo umount "$BLK_IMAGE"
    rm -r $MNT_DIR
    popd || exit
fi

export CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
build_for_tests --features $build_features

export RUST_BACKTRACE=1
time cargo nextest run -p cloud-hypervisor $test_features --profile common_cvm --no-tests=pass --test-threads=$(($(nproc) / 4)) "$test_filter" -- ${test_binary_args[*]}
RES=$?

exit $RES
