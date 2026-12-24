# DiamondMxdzWebKit `pro/` — 14.05 lane (isolated)

14.05-only lane that grafts the proven 14.04 WebKit **sandbox/user bug** (from
`ps4proport-main`: `chain_afunix.js` + `core.js`/`mem.js`/`int64.js`/`rpc_worker.js`)
onto the 14.05 runtime-autocalibrated kernel lane (`kern-g.js` + `goldhen.bin`).
14.04 stays on the main `../launch.html` + `../jb-g.js` path and is untouched.

## How it runs on the console

Main page auto-routes a 14.05 console (`PlayStation 4/14.05` UA, or `?fw=14.05` /
`?fwv=1405`) to:

```
http://<PC-IP>:8000/pro/index.html?v=pro1405-1&fw=14.05
```

Direct URL:

```
http://<PC-IP>:8000/pro/index.html?v=pro1405-1&fw=14.05
```

Flow:

1. `pro/index.html` gates on PS4 + 14.05 (non-PS4 / non-14.05 shows a notice and a link
   to `../index.html`; `?ps4=1` allows a desktop debug load).
2. It publishes `window.__gr1404Query` =
   `h1=1&repl=1&verbose=1&slots=5000000&primattempts=3&fw=14.05` plus allowed tuning keys
   (`wkauto`, `wkscan`, `wkbase`, `wkshift`, `wkwindow`, `payload`, `tries`, `manual`,
   `netlog`, `iters`, `spray`, `attempts`, `patchsettle`, `payloadsettle`, `shots`,
   `verbose`). `h1=1` keeps the JS chain userland-only (no `patches/` / `payload.bin`
   fetch); `repl=1` parks after the primitive with the eval hook alive.
3. It loads `pro/chain_afunix.js` as a module and polls `window.__gr1404ReplUp`.
4. Once up, it evaluates a small async function through `window.__gr1404Eval` that
   dynamically imports `pro/kern-g.js` and calls `runHen(agCtx, { tries: 4 })` with
   `agCtx = { p, callAddr, bufAddr, errno, params, keepAlive, mark, state:{},
   libkernelBase, webkitBase, stubAddr, off, prepareMany:null, runPrepared:null }`.
   `errno` is synthesized in the chain closure as
   `p.read4(callAddr(libkernelBase.add32(off.k__error)))`.

Options on the `pro/index.html` URL:

- `?manual=1` — wait for a button (`RUN 14.05 KERNEL (GoldHEN)`) instead of auto-running.
- `?tries=N` — kernel `runHen` tries, clamped 1..8 (default 4).
- `?payload=probe` — `kern-g.js` runs the 24-byte `probe.bin` preflight path instead of
  the payload thread.
- `?wkauto=0`, `?wkscan=0`, `?wkbase=<hex>`, `?wkshift=<hex>`, `?wkwindow=<hex>` —
  same WebKit calibration knobs as `../jb-g.js`.
- `?netlog=1` — re-enable the chain's `POST t` log beacon (off by default on static
  hosting; `window.__gr1404LogNet=false`).

## What is in this folder

| File | Role |
|---|---|
| `index.html` | 14.05-only gate, query merge, log UI, REPL poll, kernel launcher |
| `chain_afunix.js` | Proven user-bug chain; patched with `?fw` handling, 14.05 WebKit autocalibration (`WK-AUTOCAL` / `WK-BASE-1405` / `WK-RVA` / `WK-RVA-GATE`), static-host `post()` guard; appends calibration helpers ported from `jb-g.js` v346 |
| `core.js` | Pro memory-layout primitive; `leakScopeObject()` now tries p1 first then p2..p7 alternate shapes, logs `globalThis.__LEAKDBG`, throws `scope-not-leaked <dbg>` |
| `mem.js`, `int64.js`, `rpc_worker.js` | Pro companion modules — **keep `core.js`/`mem.js` as this pair** (`mem.js` imports `./core.js?v=11`) |
| `ps4_offsets.js` | Pro table + appended `PS4["14.05"]` row (`alias_of:"14.05-runtime-calibrated"`, `kpatch:null`, measured 14.05 WebKit/kernel container fields) and `offsetsFor(ua, fwOverride)` |
| `kern-g.js` | 14.05 kernel lane (`pipe`/`kqueue`); forces `goldhen.bin`, fails closed before kernel writes on signature/stock mismatch |
| `goldhen.bin` | GoldHEN v2.4b19.2 (326,584 B, sha256 `490516BB…E773142`) — default payload on 14.05 |
| `probe.bin` | 24-byte preflight probe (`?payload=probe`) |

Not copied here on purpose (14.04-only kernel material): `stages/01_fire_bh.js`,
`stages/02_hen_def.js`, `patches/*`, `bin/goldhen_b19.bin`, `fw14_patch_kexec_1404.js`.

## Expected log markers

- `USE=p?` (only when p1 fails and p2..p7 wins) and `p1:... p2:...` diagnostics in
  `__LEAKDBG` if the user bug does not leak.
- `WK-AUTOCAL`, `WK-BASE-1405 shift=... base=... imp=... stubs=...`, `BASES ... method=14.05-autocalibrated`.
- `WK-RVA delta=... picked=15/15 ...`, `WK-RVA-GATE 15/15 before GADGETS byte gate`,
  `gadget-table-fits-module 15/15 gated`.
- `STUB-SCAN`, `PRIMITIVE-OK`, `REPL UP`, `AG-KERNEL`, then `KERN ...` lines and
  `DIAG SUMMARY` / `AG-KERNEL-DONE ok=...`.

Every failure before the kernel gate stops without writing kernel memory (bad base,
<15/15 RVA gate, gadget byte mismatch, missing syscall stubs, kern-g preflight/signature
failures).

## Verification state

Static checks passed on PC (bun 1.4.5, 2026-12-23):

- All `pro/*.js` parse/bundle (browser `?v=` import specifiers stripped for bun only).
- `offsetsFor`: `"PlayStation 4/14.05"` → `14.05` (alias `14.05-runtime-calibrated`,
  `wk_text_size=0x3ad0460`, `wk___imp___error=0x3cf8cc8`,
  `wk___imp___pthread_create=0x3cf9c00`, `kpatch=null`); `?fw=14.05`/`1405` override works;
  14.04 row unchanged (`wk_text_size` undefined, `alias_of:"14.00"`).
- `core.js` `leakScopeObject()` runs p1..p7 without throwing on a stock JS engine and
  reports `p1:t1/r=undef/p=foo/o=undef ...` in `__LEAKDBG` (no leak on desktop is expected;
  the leak is the PS4 WebKit bug).
- `launch.js` routing mock: 14.05 UA → `pro/index.html?...&fw=14.05`; 14.04 UA → legacy
  `launch.html`; `?fw=14.04` override on 14.05 UA → legacy; desktop shows debug button.
- `pro/index.html` logic test: gate, merged query, manual vs auto, synthetic errno, and
  real `kern-g.js` `runHen` call reaching preflight and returning `false` safely with zero
  kernel writes (relative `goldhen.bin` fetch fails off-console as expected).

**NOT yet verified on a real 14.05 console** (requires loading `pro/index.html` via
BinLoader/browser on `192.168.1.199`): the user-bug leak shape on 14.05 WebKit, the
`WK-BASE-1405` sweep/accept, `WK-RVA` 15/15 scan, and `kern-g.js` running with
autocalibrated bases. If 14.05 WebKit moved further than the sweep/scan windows, the lane
fails closed and the log shows where; pass manual `wkbase`/`wkshift` to help locate it.

## Static server check

From `DiamondMxdzWebKit/`:

```bash
python server.py 8000
# then GET /pro/index.html, /pro/chain_afunix.js, /pro/core.js, /pro/mem.js,
# /pro/int64.js, /pro/rpc_worker.js, /pro/ps4_offsets.js, /pro/kern-g.js,
# /pro/goldhen.bin, /probe.bin, /pro/probe.bin, /diamond-logo.png, /diamondmxdz-bg.jpg
```

For research on hardware you own.
