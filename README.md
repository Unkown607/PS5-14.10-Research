# PS5 14.00 Jailbreak Research

Kernel R/W, Debug Settings, and unsigned code execution on PS5 firmware 14.00.
Supports both slim and fat/launch (CFI-1000) consoles.

## What Works

| Feature | Status |
|---------|--------|
| WebKit code execution | Proven on 14.00, 14.10 |
| Kernel read/write | Proven on 14.00 (GPU stale-PTE) |
| Debug Settings menu | Proven on 14.00 |
| Root (uid=0) | Proven on 14.00 |
| ELF64 loader | Proven on 14.00 |
| JIT code execution | Proven on 14.00 |
| Fat PS5 (CFI-1000) | Proven on 14.00 |
| Full jailbreak (FPKG) | In progress |

## Fat PS5 Support

Fat/launch PS5 consoles (CFI-1000 series) need two calibration changes:

- `winner_anchor`: 41 on slim, **43** on fat
- `fdAlign`: compensates for `firstDup=17` (vs 14 on slim) by adjusting the fd table geometry

Hit rate: approximately 3 fires after a fresh reboot.

## Exploit Chain

1. **WebKit UAF**: FontFace use-after-free, heap spray, carrier overlap
2. **ROP**: syscall dispatch via WebKit gadgets
3. **KASLR defeat**: AF_ROUTE socket leak (100% reliable)
4. **Kernel R/W**: GPU stale-PTE physical page redirect
5. **Privilege escalation**: ucred patch (uid=0, all caps)
6. **Debug Settings**: physical page write via GPU PTE
7. **Code execution**: jitshm + ELF64 loader

## Firmware Coverage

- **14.00**: full chain working (kernel R/W + debug + ELF)
- **14.01, 14.02**: expected compatible (same WebKit, untested)
- **14.10**: WebKit code execution proven, kernel R/W untested
- **14.20, 14.22, 14.23**: analysis only, no exploit chain

## Project Structure

```
document/en/ps5/src/
  webkit/arw.js        WebKit UAF exploit
  native/boot.js       ROP chain + syscall dispatch
  native/rop.js        ROP chain builder
  poc/payload.probe730.js   Kernel exploit + ELF loader
  firmware/offsets/     Per-firmware WebKit gadget addresses
  firmware/calibration/ Per-firmware heap geometry
kernel-exploits/       Kernel analysis, decompilations, plans
evidence/              Console logs from verified runs
host.py                Local HTTPS server with DNS redirect
```

## Running It

1. Set your PS5 DNS to your host machine's LAN IP
2. Run `python host.py --ip <your-lan-ip>`
3. Open the User's Guide on PS5
4. Wait for the "FORGE ELF HOME" notification
5. Press PS, open Settings, scroll to the bottom for Debug Settings

Tethered only. Reboot clears all kernel patches. Run the exploit again after each reboot.

## Credits

- [MotoSquid](https://github.com/MotoSquid/PS5-14.00-Debug-Menu): probe722 through probe730, the full exploit chain
- [mja00](https://github.com/mja00): 14.00 writeup, GPU stale-PTE kernel R/W technique
- [Andrew-dll](https://github.com/Andrew-dll/galberik-userland): WebKit userland exploit

## Legal

This research targets consoles owned by the researcher on an isolated LAN.
Not for piracy or DRM circumvention.
