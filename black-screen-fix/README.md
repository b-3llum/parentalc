# Mint AMD black screen fix

A small script for Linux Mint 22.x laptops with AMD graphics that go black after login following a kernel update.

I ran into this on a Lenovo IdeaPad Slim 3 14AMN8 (AMD Mendocino graphics) with kernel 7.0.0-30. Booting with `nomodeset` brought the desktop back, which pointed to the `amdgpu` driver.

## Steps

1. Reboot and tap Esc once to open the GRUB menu.
2. Open **Advanced options for Linux Mint** and pick an older kernel. Don't add `nomodeset`.
3. If the desktop loads, run:

```
chmod +x fix-black-screen.sh
./fix-black-screen.sh status
sudo ./fix-black-screen.sh pin
sudo reboot
```

If every kernel is black, boot once with `nomodeset`, run `sudo ./fix-black-screen.sh psr`, and reboot.

## Commands

| Command | What it does |
| --- | --- |
| `status` | Shows kernel and GPU info, changes nothing |
| `pin` | Makes the running kernel the default and holds kernel updates |
| `psr` | Turns off panel self refresh with `amdgpu.dcdebugmask=0x10` |
| `undo` | Removes the settings above and allows kernel updates again |

`pin` refuses to run if you booted with `nomodeset` or if `amdgpu` isn't active.

## Good to know

`pin` also holds back kernel security updates. Run `undo` once in a while and test the newest kernel.

## Testing status

The script has only been tested against a simulated GRUB and apt setup so far, not on the laptop itself. The `psr` option is a known workaround for some AMD laptops, but it isn't confirmed on this model.
