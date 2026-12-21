# PS5 14.20 WebKit chain payload (full, no kstuff)

Sanitized snapshot of the PS5 Pro FW 14.20 WebKit chain used for the
`evidence/14.20-debug-settings-p12fd.log` result in PR #397 and the later
sandbox-escape / jitshm / ELF-loader stages.

## Stages included

1. CSSFontFace fontRanges UAF -> P45 directed write -> K1 setjmp/longjmp SROP.
2. GPU stale-PTE fd-table reclaim -> fake struct file -> fake pipe kernel R/W.
3. ucred patch (uid/euid=0, authid/caps), KASLR recovery, PTE walk.
4. GPU vmid walk + 8KB leaf patch + GPU DMA physical write to the LOAD2
   `security_flags` page (`flags=...17`, `target=...8202`, `qa=0x10300`,
   `utoken=0x100000000`); volatile, resets on reboot.
5. allproc walk + SceShellUI page-table scan + filedesc `cdir/rdir/jdir`
   root-swap sandbox escape.
6. jitshm RWX mapping + native shellcode execution.
7. ELF loader: fetch `/elfldr.elf`, load into jitshm, execute entry with
   `payload_args`; elfldr starts socksrv on TCP 9021.

## Files

- `fontranges-native.html` - page entry (loads `src/main.js`)
- `src/main.js` - loads firmware modules, selects `boot.fast.js` by default;
  add `?full=1` / `?debug=1` / `?slow=1` to select `boot.original.js`
- `src/core.js`, `src/userland.js`, `src/firmware/*`, `src/webkit/*`
- `src/native/boot.fast.js` - active fast path (verified)
- `src/native/boot.original.js` and `src/native/boot.js` - original chain
  (byte-identical fallback)
- `src/native/rop.js`, `src/native/call.js`, `src/native/arena.js`
- `src/poc/payload.js`
- `elfldr.elf` - built from ps5-payload-dev/elfldr commit
  `569a642092ede64a5fc15f5f859d810bc20fe6e3` (v0.50); `bootstrap.elf` is
  embedded at link time
- `elfldr-src/` - matching source snapshot (GPL-3.0, see LICENSE)

## Runtime requirements

Serve this directory as the HTTPS document root for the PS5 User's Guide
route, with a `/beacon/*` sink (the chain posts beacons to `/beacon/*` and
fetches `/elfldr.elf` from the server root). The page requires a PS5 Pro
console on retail FW 14.20 and a fresh page load.

## Excluded

- kstuff / kstuff-ng / r0gdb / TF-free diagnostics and trees
- host beacon logs, console IPs/MACs, host.py

## Hashes

- `src/native/boot.fast.js`: `ad173131ab09aa8f2e4a930977f7977919e05f9e9e1dbc25b1488478ebf2f7eb`
- `src/native/boot.original.js` = `src/native/boot.js`: `47a3a95232c1f9e6cab0175158e56d0ebdf268165820c453f3ca6dcf6ce114d2`
- `elfldr.elf`: `414b08604a058c6a464b13bdbc43b1cc200096bdbd1b16412b31c360e3856b84`

## Verification

Verified on a retail PS5 Pro FW 14.20 on 2026-12-21, run
`rmxx7ovhz-9f8a44813089a780`, served from this bundle directory via the
WebKit host + User's Guide route:

- `p12fd-ucred-readback`: `auth=0x4800000000000007`,
  `caps0=caps1=0xffffffffffffffff`
- `p12fd-root-check`: `getuid=0x00000000|geteuid=0x00000000`
- `p12fd-secflags`: flags changed `0x100000000000003` → `0x100000000000017`
  (`p12fd-gpu-srccheck`, `srcFlags=0x100000000000017`)
- `p12sh-fds-test`: `swapWr=0x00000018|rootFd=0x0000080b|systemFd=0x0000080c`
- `p12esc2-verify`: `uid=0x00000000|is_in_sandbox=0x00000000`
- `p12esc2-jitshm-exec`: `mem=0x1122334455667788|ok=1`
- `p12esc2-elx-fetch`: `status=200|len=394480|magic=7f454c46`
- `p12esc2-elx-loaded`: `mainRet=0`
- `p12esc2-elx-ret`: `out=0`
- `VERDICT P12FD_GPU_WRITE`: `pass`
