# PS5 14.00 — Fat/Launch Model (CFI-1000) Support

Extends MotoSquid's 14.00 Debug Settings exploit to work on **fat/launch PS5 consoles** (CFI-1000 series).

The original release targets slim PS5 models. Fat launch consoles have a different memory controller layout that causes the WebKit exploit calibration and kernel fd table geometry to differ. This release patches both.

## What it does

- **Debug Settings menu** enabled via kernel flag write
- **Kernel R/W** via GPU stale-PTE physical page technique
- **Root** (uid=0) with ucred credential escalation
- **ELF execution** via jitshm code loader (346-byte proof payload)
- Works on **both slim and fat** PS5 consoles on firmware 14.00

## Changes from upstream release

### 1. WebKit calibration fix (`calibration/14.00.js`)

Fat PS5 consistently finds the WINNER carrier at heap index **43** instead of 41. Changed `winner_anchor` from 41 to 43. This makes the WebKit FontFace UAF exploit fire reliably on fat consoles.

### 2. fd table alignment (`payload.probe730.js`)

Fat PS5 starts with `firstDup=17` (slim starts at 14). The 3-fd offset misaligns the kernel fd table layout relative to the freed donor pages, causing `hit=-1` on every run.

The fix measures `firstDup` at runtime, computes `fdAlign = clamp(firstDup - 14, -8, 8)`, and adjusts the round-8 pre-dup count so `preEndFd` matches the geometry that the original release was tuned for. Also adds:
- cap16k validation for the fast path
- Near-fd scan (probes nearby fds within `fdAlign` range)
- `nearTails` diagnostic in the failure beacon

### 3. Payload selection (`index.html`)

Points to `payload.probe730.js` (the full ELF loader chain).

## Observed results on fat PS5

| Run | Result |
|-----|--------|
| PID 91-92 | `firstDup=17`, `preEndFd=4016` (unadjusted); no tail |
| PID 93 | Adjusted geometry, c2 tail found, but `hit=-1` |
| PID 79 (after reboot) | **Full hit**: `ready=1`, `hit=1024`, `rootFinal=1`, `CODEEXEC=1`, `elfOk=1` |

## Known limitations

- **Tethered**: reboot clears the kernel flag. Re-run the exploit after each reboot.
- **Probabilistic**: the kernel page reclaim is not guaranteed on every run. May take 1-5 attempts. A fresh reboot before attempting improves odds.
- **14.00 only**: not tested on other firmware versions.

## Setup

Follow the same setup as the original release (see upstream README). The only difference is the patched calibration and payload files included here.

## Credits

- **MotoSquid** — original PS5 14.00 Debug Settings exploit and ELF loader chain
- **mja00** — 14.00 kernel R/W writeup and GPU stale-PTE technique
- **Andrew-dll** — userland WebKit exploit
