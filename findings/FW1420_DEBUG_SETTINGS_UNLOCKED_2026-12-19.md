# FW 14.20 — ★ Debug Settings visible after physical LOAD2 security_flags write (2026-12-19)

Status: **reporter-grade POSITIVE result, direct-on-device [M]**. On a retail PS5 Pro
test console running FW 14.20, a physical GPU-DMA write to the kernel `LOAD2`
`security_flags` page made the hidden **`★ Debug Settings`** entry appear at the
bottom of Settings. The write is volatile and resets on reboot.

## Evidence

Sanitized beacon evidence: [`evidence/14.20-debug-settings-p12fd.log`](../evidence/14.20-debug-settings-p12fd.log)
(selected lines from three server-timestamped host beacon runs; host IPs, MACs,
timestamps, and unrelated probes removed).

Runs (2026-12-19, one PS5 Pro test console):

- `rmxumv2vs-24d04ca7e7021f92` — pre-write `security_flags`; GPU leaf patch + DMA copy; `VERDICT P12FD_GPU_WRITE`
- `rmxumvv2g-525220df6242fd8e` — post-write `security_flags` readback; `VERDICT P12FD_GPU_WRITE`
- `rmxumx4qh-cb342dfa5c099f9c` — repeated post-write readback; `VERDICT P12FD_GPU_WRITE`

The `LOAD2` page fields show the same four-field pattern as the 14.00 physical-write
milestone:

| Field | Before (`rmxumv2vs`) | After (`rmxumvv2g` / `rmxumx4qh`) |
|---|---:|---:|
| `flags` | `0x100000000000003` | `0x100000000000017` |
| `target` | `0xc20009202` | `0xc20008202` |
| `qa` | `0x0` | `0x10300` |
| `utoken` | `0x0` | `0x100000000` |

The write itself is recorded by the following lines in the evidence file:

- `p12fd-gpuw-leaf ... newLeaf=0x400089efb4177`
- `p12fd-gpu-leaf-patch ... wr=0x00000008`
- `p12fd-gpu-dma-submit ... io=0x00000000`
- `p12fd-gpu-dma-wait ... ns=0x00000000`
- `p12fd-gpu-leaf-restore ... newOk=1|restoreWr=0x00000008`
- `p12fd-gpu-leaf-verified ... ok=1`
- `p12fd-gpu-srccheck ... srcFlags=0x100000000000017|want=0x100000000000017`
- `VERDICT P12FD_GPU_WRITE ...`

On the console, after returning to Home and reopening Settings, **`★ Debug Settings`**
appeared at the bottom of the Settings list and the menu opened. This visible-menu
observation is user-confirmed, not beacon-instrumented. The flag change persists
while the console stays powered on and resets on reboot.

## Mechanism (high level)

The 14.20 test chain reaches kernel read/write through the WebKit FontFace/fontRanges
userland exploit and a stale-GPU-PTE fd-table reclaim, then:

1. derives the per-boot kernel slide from a leaked kernel object pointer;
2. walks the process CPU page tables to locate `security_flags` and its physical
   frame;
3. walks the process GPU `vmid` page table and patches an 8 KiB leaf to point a
   dedicated copy page at that physical frame;
4. performs GPU DMA `0x1000` from a modified copy of the `security_flags` page and
   restores the original leaf;
5. reads back the modified `LOAD2` page and verifies the four field values.

The 14.20-specific addresses and slide differ from 14.00; no code or calibration
changes are proposed in this finding. The result is independent of the open 14.20
Canvas2D UAF PR.

## Scope and limits

- **Only menu visibility is claimed here.** Individual Debug Settings options are not
  part of this result and were not functionally tested in this evidence set.
- **Volatile:** the physical `LOAD2` write resets on reboot; this is not a
  reboot-persistent jailbreak, HEN, rootfs modification, or package-execution claim.
- One console / one boot session; no hit-rate or cross-boot reliability measurement
  is claimed. The evidence log is a selected excerpt, not the full host capture.
- The `security_flags` addresses in the log are for the recorded boot
  (`slide=0x5d320000`); a different boot has a different slide.
