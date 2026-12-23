#!/usr/bin/env bash
# Fix a black screen after login on Linux Mint 22.x laptops with AMD graphics,
# when a newer kernel broke amdgpu but an older installed kernel still works.
#
# Usage:
#   ./fix-black-screen.sh status      show kernel and GPU info (changes nothing)
#   sudo ./fix-black-screen.sh pin    make the kernel you are running the default
#   sudo ./fix-black-screen.sh psr    turn off panel self refresh for amdgpu
#   sudo ./fix-black-screen.sh undo   remove everything this script changed

set -euo pipefail

GRUB_CFG=/boot/grub/grub.cfg
DROPIN_DIR=/etc/default/grub.d
PIN_FILE=$DROPIN_DIR/98-amd-black-screen-pin.cfg
PSR_FILE=$DROPIN_DIR/99-amd-black-screen-psr.cfg
META_PACKAGES=(linux-generic-hwe-24.04 linux-image-generic-hwe-24.04 linux-headers-generic-hwe-24.04)

die() { echo "Error: $*" >&2; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run this with sudo"; }

installed() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed; }

amdgpu_active() {
    lspci -k 2>/dev/null | grep -EA3 'VGA|3D|Display' | grep -q 'Kernel driver in use: amdgpu'
}

# Print the GRUB menu path for a kernel version.
grub_entry() {
    local entry submenu
    entry=$(grep -oE "gnulinux-$1-advanced-[^' ]+" "$GRUB_CFG" | head -n1 || true)
    [ -n "$entry" ] || return 1
    submenu=$(grep -E '^submenu ' "$GRUB_CFG" | grep -oE "gnulinux-advanced-[^' ]+" | head -n1 || true)
    echo "${submenu:+$submenu>}$entry"
}

show_status() {
    echo "Running kernel: $(uname -r)"
    echo "Installed kernels:"
    dpkg-query -W -f='${db:Status-Status} ${Package}\n' 'linux-image-[0-9]*' 2>/dev/null \
        | awk '$1 == "installed" { print "  " $2 }' || true
    if amdgpu_active; then echo "amdgpu driver: active"; else echo "amdgpu driver: NOT active"; fi
    if grep -qw nomodeset /proc/cmdline; then echo "Booted with nomodeset (temporary workaround)"; fi
    if [ -f "$PIN_FILE" ]; then echo "Kernel pin: on"; else echo "Kernel pin: off"; fi
    if [ -f "$PSR_FILE" ]; then echo "PSR fix: on"; else echo "PSR fix: off"; fi
}

pin_kernel() {
    need_root
    local kernel entry pkg held=""
    kernel=$(uname -r)
    if grep -qw nomodeset /proc/cmdline; then
        die "you booted with nomodeset. Reboot into an older kernel without it, then run this again"
    fi
    amdgpu_active || die "amdgpu is not active on $kernel, so this kernel is not a proven fix"
    entry=$(grub_entry "$kernel") || die "no GRUB entry found for $kernel"

    # Keep the list from an earlier run so undo still releases those packages.
    if [ -f "$PIN_FILE" ]; then held=$(sed -n 's/^# held: *//p' "$PIN_FILE"); fi

    # Stop apt autoremove from deleting the working kernel.
    for pkg in "linux-image-$kernel" "linux-modules-$kernel" "linux-modules-extra-$kernel"; do
        if installed "$pkg"; then apt-mark manual "$pkg" >/dev/null; fi
    done

    # Stop new kernel versions from being pulled in.
    for pkg in "${META_PACKAGES[@]}"; do
        if installed "$pkg" && ! apt-mark showhold | grep -qx "$pkg"; then
            apt-mark hold "$pkg" >/dev/null
            held="${held:+$held }$pkg"
        fi
    done

    mkdir -p "$DROPIN_DIR"
    printf '# Added by fix-black-screen.sh\n# held: %s\nGRUB_DEFAULT="%s"\n' "$held" "$entry" > "$PIN_FILE"
    update-grub
    echo "Done. $kernel is now the default kernel. Reboot to check."
    echo "Kernel updates are on hold until you run: sudo $0 undo"
}

disable_psr() {
    need_root
    mkdir -p "$DROPIN_DIR"
    cat > "$PSR_FILE" <<'EOF'
# Added by fix-black-screen.sh
GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT amdgpu.dcdebugmask=0x10"
EOF
    update-grub
    echo "Done. Panel self refresh will be off after a reboot."
}

undo_all() {
    need_root
    local pkg held=""
    if [ -f "$PIN_FILE" ]; then held=$(sed -n 's/^# held: *//p' "$PIN_FILE"); fi
    for pkg in $held; do apt-mark unhold "$pkg" >/dev/null; done
    rm -f "$PIN_FILE" "$PSR_FILE"
    update-grub
    echo "Done. Defaults are back and kernel updates are on again."
}

case "${1:-}" in
    status) show_status ;;
    pin)    pin_kernel ;;
    psr)    disable_psr ;;
    undo)   undo_all ;;
    *)      sed -n '2,9s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac
