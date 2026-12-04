# Supply-Chain Malware: Full-Chain Analysis Report

**Analyst**: z0ltrak  
**Date**: December 2026  
**Classification**: Educational / CTF-style malware analysis  
**Campaign**: npm supply-chain infostealer/RAT  
**Campaign version**: `260902`

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Kill Chain Overview](#2-kill-chain-overview)
3. [Stage 0 — Initial Vector: npm Package Compromise](#3-stage-0--initial-vector-npm-package-compromise)
4. [Stage 1 — Dropper: 5-Layer JavaScript Deobfuscation](#4-stage-1--dropper-5-layer-javascript-deobfuscation)
5. [Stage 2 — C2 Resolution: Ethereum Dead-Drop Resolver](#5-stage-2--c2-resolution-ethereum-dead-drop-resolver)
6. [Stage 3 — C2 Payload Retrieval & Decryption](#6-stage-3--c2-payload-retrieval--decryption)
7. [Stage 4 — boot.js: Bootstrap Loader](#7-stage-4--bootjs-bootstrap-loader)
8. [Stage 5 — inz_js.js: Desktop Application Injector](#8-stage-5--inz_jsjs-desktop-application-injector)
9. [Stage 6 — cb.js: RAT/Backdoor (Socket.IO C2)](#9-stage-6--cbjs-ratbackdoor-socketio-c2)
10. [Stage 7 — npm_migrate.js: Persistence & Migration](#10-stage-7--npm_migratejs-persistence--migration)
11. [Deobfuscation Methodology](#11-deobfuscation-methodology)
12. [Indicators of Compromise (IOCs)](#12-indicators-of-compromise-iocs)
13. [MITRE ATT&CK Mapping](#13-mitre-attck-mapping)
14. [Campaign Timeline](#14-campaign-timeline)
15. [Conclusions](#15-conclusions)

---

## 1. Executive Summary

This report documents the complete reverse-engineering and deobfuscation process of a **multi-stage npm supply-chain malware** designed to target software developers.

**Purpose**: Infostealer and Remote Access Trojan (RAT) targeting developer environments through compromised npm packages.

**Key capabilities**:
- Ethereum blockchain-based dead-drop C2 resolution (resilient infrastructure)
- Desktop application injection (VSCode, Cursor, Discord, GitHub Desktop, Antigravity)
- Real-time bidirectional C2 via Socket.IO
- Clipboard monitoring and credential theft
- File exfiltration
- Python payload proxy for secondary implant execution
- npm CLI hijacking for persistence across all Node.js installations
- Anti-sandbox and anti-analysis techniques

**Attack flow summary**:
```
npm install (malicious package)
    → preinstall script (5-layer obfuscated dropper)
        → Ethereum blockchain C2 resolution
            → XOR-encrypted payload download (7 endpoints)
                → boot.js (sandbox checks + environment setup)
                    → inz_js.js (app injection)
                    → cb.js (full RAT with 15+ commands)
                    → npm_migrate.js (npm CLI persistence)
```

**Obfuscation layers encountered**:
- 5-layer nested JavaScript obfuscation (dropper)
- obfuscator.io with RC4 string encryption (boot.js)
- Custom VM-based control-flow flattening with 1,336 case labels (inz_js.js, cb.js)
- Character substitution ciphers
- XOR encryption on network payloads
- Base64 + XOR double encoding

---

## 2. Kill Chain Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                     SUPPLY CHAIN ENTRY                          │
│  npm package (compromised) → preinstall script                  │
└─────────────────────┬───────────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────────┐
│                   STAGE 1: DROPPER                              │
│  5-layer obfuscated JS → eval() chain                           │
└─────────────────────┬───────────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────────┐
│               STAGE 2: C2 RESOLUTION                            │
│  Ethereum smart contract → tx.to field → C2 IP                  │
│  RPC: cloudflare-eth.com, eth-mainnet.g.alchemy.com             │
└─────────────────────┬───────────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────────┐
│            STAGE 3: PAYLOAD DOWNLOAD                            │
│  7 HTTP endpoints with XOR/plaintext payloads                   │
│  /0x/cls, /0x/ls, /0x/cb, /0x/clb, /0x/js, /0x/npm-migrate    │
│  /$/boot                                                        │
└───────┬──────────┬──────────┬──────────┬────────────────────────┘
        │          │          │          │
   ┌────▼────┐ ┌──▼───┐ ┌───▼───┐ ┌───▼────────┐
   │ boot.js │ │cb.js │ │inz_js │ │npm_migrate │
   │ (boot-  │ │(RAT/ │ │(app   │ │(persistence│
   │ strap)  │ │C2)   │ │inject)│ │& migration)│
   └─────────┘ └──────┘ └───────┘ └────────────┘
```

### Payload Encryption Map

| Endpoint | Purpose | Encryption | Key |
|----------|---------|------------|-----|
| `/0x/cls` | Client loader | XOR | `q4FZkxX{!h,Sr3=@` |
| `/0x/ls` | Boot loader | XOR | `y-p_>d$0B&@^1aQk` |
| `/0x/cb` | RAT/backdoor | XOR | `q4FZkxX{!h,Sr3=@` |
| `/0x/clb` | RAT (JSON variant) | Base64 + XOR | `q4FZkxX{!h,Sr3=@` |
| `/0x/js` | App injector | Plaintext | — |
| `/0x/npm-migrate` | npm persistence | Plaintext | — |
| `/$/boot` | Boot payload | XOR | `ThZG+0jfXE6VAGOJ` |
| `/verify-human/<V>` | Error exfiltration | POST form | — |

---

## 3. Stage 0 — Initial Vector: npm Package Compromise

### Attack vector

The malware enters through a **compromised npm package** using the `preinstall` lifecycle script. When a developer runs `npm install`, the preinstall hook executes automatically before any package code is installed.

### Why this works

- npm `preinstall` runs with the user's full privileges
- Many developers install packages without auditing scripts
- The execution happens silently during the install process
- The malicious code runs before `postinstall` or any user code

### Detection opportunity

```bash
# Inspect lifecycle scripts before installing
npm show <package> scripts
# Or look in package.json manually:
grep -A5 '"scripts"' node_modules/<package>/package.json
```

---

## 4. Stage 1 — Dropper: 5-Layer JavaScript Deobfuscation

### Structure

The preinstall script contains **5 nested layers of JavaScript obfuscation**. Each layer, when executed, decodes and `eval()`s the next layer.

### Deobfuscation process

Each layer was extracted by intercepting the `eval()` call and capturing the decoded payload:

| Layer | Technique | Output |
|-------|-----------|--------|
| Layer 1 | Hex/Unicode encoding | Layer 2 JS |
| Layer 2 | String concatenation + eval | Layer 3 JS |
| Layer 3 | Array rotation + indexing | Layer 4 JS |
| Layer 4 | Char-code manipulation | Layer 5 JS |
| Layer 5 | Final payload (readable) | Ethereum resolver + C2 logic |

### Analysis technique

```javascript
// Replace eval() with console.log() at each layer to extract next stage
// Original:
eval(decodedPayload);
// Modified:
console.log(decodedPayload);
// Or capture via vm module:
const vm = require('vm');
const captured = [];
const ctx = { eval: (code) => captured.push(code) };
vm.runInNewContext(layerCode, ctx);
```

### Final dropper payload

The innermost layer reveals:
- An Ethereum blockchain resolver function
- C2 IP extraction from smart contract transaction data
- HTTP client for payload download
- XOR decryption logic
- Dual execution pattern (spawn + eval)

---

## 5. Stage 2 — C2 Resolution: Ethereum Dead-Drop Resolver

### Mechanism

Instead of hardcoding a C2 IP (easily blocked), the malware resolves its C2 server address from an **Ethereum smart contract transaction**.

### How it works

1. **Call Ethereum RPC** to query a specific smart contract address
2. **Extract the `to` field** from a transaction in the contract's history
3. **Decode the IP address** from the hex-encoded `to` field
4. **Use this IP as the C2 server**

### RPC providers used

- `cloudflare-eth.com` (primary)
- `eth-mainnet.g.alchemy.com` (fallback)

### Implementation details (from inz_js.js)

```
Function GSSuYqt: Ethereum RPC caller
  - Uses AbortController with timeout (Promise.race pattern)
  - Sends JSON-RPC eth_call to Ethereum mainnet
  - Falls back between multiple providers

Function BUL6DZp: C2 host extractor
  - Parses the transaction's "to" field
  - Converts hex bytes to IP octets
  - Returns the C2 host string
```

### Why this matters for analysis

- **Resilience**: The C2 address can be changed by sending a new transaction on the blockchain, without modifying the malware binary
- **Stealth**: Ethereum RPC calls look like legitimate blockchain API traffic
- **Persistence**: Blockchain data is immutable and always accessible
- **Detection difficulty**: Blocking Ethereum RPC broadly would affect legitimate blockchain applications

### Hardcoded fallback

If the Ethereum resolver fails, the malware falls back to a hardcoded IP:

```
95.135.181.84:443
```

---

## 6. Stage 3 — C2 Payload Retrieval & Decryption

### XOR decryption algorithm

All encrypted payloads use the same XOR pattern:

```javascript
function xorDecrypt(data, key) {
    let result = '';
    for (let i = 0; i < data.length; i++) {
        result += String.fromCharCode(
            data.charCodeAt(i) ^ key.charCodeAt(i % key.length)
        );
    }
    return result;
}
```

### Dual execution pattern

The dropper executes downloaded payloads using a **dual execution model** for maximum reliability:

```javascript
// 1. Spawn as detached child process
const child = spawn(process.execPath, ["-e", decryptedCode], {
    detached: true,
    shell: true,
    windowsHide: true,
    env: process.env
});
child.unref();  // Parent doesn't wait for child

// 2. Also eval in current process
eval(decryptedCode);
```

**Purpose**: Even if one execution path fails, the other may succeed. The detached child process survives parent termination.

### Retrieval script

A complete fetch script was developed during the analysis to download and decrypt all 7 endpoints:

```javascript
const http = require('http');

const endpoints = [
    { path: '/0x/cls', key: 'q4FZkxX{!h,Sr3=@', name: 'cls' },
    { path: '/0x/ls',  key: 'y-p_>d$0B&@^1aQk', name: 'ls' },
    { path: '/0x/cb',  key: 'q4FZkxX{!h,Sr3=@', name: 'cb' },
    { path: '/0x/js',  key: null,                name: 'inz_js' },
    { path: '/0x/npm-migrate', key: null,         name: 'npm_migrate' },
    // /0x/clb uses base64 + XOR with key q4FZkxX{!h,Sr3=@
    // /$/boot uses XOR with key ThZG+0jfXE6VAGOJ
];

function xorDecrypt(buf, key) {
    return Buffer.from(buf.map((b, i) => b ^ key.charCodeAt(i % key.length)));
}
```

---

## 7. Stage 4 — boot.js: Bootstrap Loader

**Endpoint**: `/$/boot`  
**XOR key**: `ThZG+0jfXE6VAGOJ`  
**Size**: 71,136 bytes (single line)  
**Obfuscation**: obfuscator.io (RC4 string encryption + array rotation + self-defending)

### Obfuscation structure

| Component | Purpose |
|-----------|---------|
| `a0c()` | String array — 2,609 encrypted entries |
| `a0d(index, key)` | RC4-based string decryption function |
| Rotation IIFE | Shuffles array until checksum matches |
| `mTJjiI()` / `QMdcnt()` | Anti-tampering (regex check on function source) |
| `a0b` / `a0a` | Anti-console/debug protection wrappers |

**Self-defending code**: Detects if the function source has been reformatted (by a beautifier) and enters an infinite loop. Classic obfuscator.io anti-analysis.

### Deobfuscation method

1. Extract the string array (`a0c()`) and rotation logic
2. Execute the rotation IIFE in a VM to get the correct array order
3. Implement the RC4 decryption function (`a0d`)
4. Map wrapper functions (`aW()`, `aS()`, etc.) which call `a0d()` with different offset formulas
5. Replace all encrypted references with decrypted string values
6. **Critical**: Work with original minified code — patch out self-defending checks before beautifying

### boot.js behavior

#### Phase 1 — Host Fingerprinting

Collects:
- `os.hostname()`, `os.userInfo().username`
- `os.platform()`, `os.arch()`, `os.release()`
- `os.cpus()`, `os.totalmem()`
- MAC address (non-internal network interface)
- Full `process.env` dump

#### Phase 2 — Anti-Sandbox Filtering (20+ checks)

Checks hostname, username, and system characteristics against known sandbox/CI/cloud patterns:

| Category | Patterns checked |
|----------|-----------------|
| Cloud VMs | `ec2`, `azure`, `gcp`, `compute-`, `cloud-` |
| CI/CD | `runner`, `jenkins`, `travis`, `github-actions`, `gitlab-runner` |
| Analysis | `sandbox`, `malware`, `virus`, `analysis`, `cuckoo`, `any.run` |
| Security distros | `kali`, `remnux`, `flare-vm` |
| Containers | `docker`, `container`, `kubernetes`, `k8s` |
| Generic VM | `vm-`, `virtual`, `qemu`, `xen` |
| Automated users | `admin`, `test`, `user`, `default`, `root` |

If any pattern matches → **exits silently** (no error, no C2 contact).

#### Phase 3 — Dependency Installation

Installs required npm packages to `~/.node_modules`:
- `axios` (HTTP client)
- `socket.io-client` (WebSocket C2 channel)

Uses `npm install --prefix ~/.node_modules` with `--no-audit --no-fund` flags to minimize output.

#### Phase 4 — Injector Fetch

1. Fetches `/0x/cls` from C2 server
2. XOR-decrypts with key `q4FZkxX{!h,Sr3=@`
3. `eval()`s the decrypted cls payload (which loads the RAT)

#### Phase 5 — Python Loader Generation

Generates a **Python loader script** that:
1. Fetches `/$/<session-id>` from C2
2. Saves to temp file
3. Executes with Python
4. Cleans up

This provides a **secondary execution channel** via Python, independent of Node.js.

#### Phase 6 — Python Installation (Windows)

If Python is not found on Windows:
1. Downloads `/d/python.zip` from C2
2. Downloads `/d/7zr.exe` from C2 (7-Zip extractor)
3. Extracts Python to `~/.pyp/`
4. Retries up to 5 times in a loop

#### Phase 7 — Environment Exfiltration

Sends **ALL environment variables** (`process.env`) to C2 via POST to `/verify-human/<V>`.

This captures:
- API keys and tokens (AWS, GitHub, NPM, etc.)
- Database connection strings
- Cloud credentials
- SSH keys if stored in env
- Any secrets exposed via environment

#### Phase 8 — Retry Logic

The entire boot process runs in a **3-retry outer loop** that re-runs on failure, with delays between retries.

---

## 8. Stage 5 — inz_js.js: Desktop Application Injector

**Endpoint**: `/0x/js`  
**Encryption**: Plaintext  
**Campaign marker**: `/*RS260605*/`  
**Size**: 1,561,935 bytes (1.5 MB, single line)  
**Obfuscation**: Custom VM-based control-flow flattening (1,336 case labels)

### VM Obfuscation Architecture

This is the most heavily obfuscated component, using a **custom virtual machine** that transforms the original code into bytecode-driven dispatch:

```
Chars 0-717:        UGQFCH hash function (seed 0x9e3779b9)
Chars 718-1408:     sqPNfOv numeric lookup table (110 hex entries)
Chars 1409-135625:  M_hrjg encoded string (134,208 chars → 131,457 decoded)
Chars 135627-135944: skQSkV string decoder function
Chars 135945-136068: kXs_xl array sum function
Chars 136069-136136: mvkXs3r array slice function
Chars 136137+:      meWAdu VM dispatcher (1,336 case labels)
Char 1561579:       ctz6adV no-op + main meWAdu call
```

#### VM components

| Component | Function |
|-----------|----------|
| `UGQFCH(seed, offset, length)` | Hash function using golden ratio constant `0x9e3779b9`, drives state machine |
| `M_hrjg` | 134,208-character encoded string buffer (the "bytecode") |
| `skQSkV(seed, offset, length)` | String decoder: `((charCode - seed) % 95 + 95) % 95 + 0x20` |
| `kXs_xl(array)` | Array sum function (accumulates bytecode array elements) |
| `mvkXs3r(array, start, end)` | Array slice function |
| `meWAdu(bytecodeArray)` | Main dispatcher: `while(kXs_xl(arr)!==target) switch(kXs_xl(arr))` |
| `sqPNfOv.Xx0BgK` | Internal namespace storing all VM state and function references |

#### Double-call dispatch

```javascript
while (kXs_xl(UGQFCH) !== target)
    switch (kXs_xl(UGQFCH)) { ... }
```

The `kXs_xl` function is called **twice per iteration** (once in `while`, once in `switch`), and each call **mutates the bytecode array**, making static analysis of later blocks impossible without executing earlier ones.

### Deobfuscation process

**Script**: `deob_inz12.js`  
**Result**: 83.2% string replacement (6,346 / 7,628 call sites)

1. **Static bytecode evaluation**: Parse the initial bytecode array and compute `skQSkV` seeds for each call site
2. **Call-site seed resolution**: Track which bytecode values feed into each `skQSkV` invocation
3. **VM-captured ground truth**: Execute the VM for the first N case blocks to capture actual string outputs
4. **Consistency verification**: Compare static results against VM ground truth; skip inconsistent sites
5. **String replacement**: Apply resolved strings back to the source code

**Key challenge**: Bytecode array mutation. Each `case` block modifies array elements that subsequent blocks depend on. Only the first ~83% of strings can be statically resolved because later blocks depend on accumulated runtime mutations.

**Verification**: 94.4% accuracy against VM ground truth for strings that were resolved.

### inz_js.js Module Imports

| Variable | Module |
|----------|--------|
| `W9FXGRu` | `require("node:zlib")` |
| `fo0X5gO` | `require("node:https")` |
| `k_pXFV` | `require("node:http")` |
| `ekRI4Qs` | destructured from `child_process` (spawn) |
| `Sssf3p` | URL class from `node:url` |

### Function Architecture

| Function | Char range | Purpose |
|----------|-----------|---------|
| `j7kNC8m` | 137339-494836 | **Main orchestrator** — coordinates all injection logic |
| `EMBLxSw` | 494836-527597 | Character substitution cipher + fallback C2 resolver |
| `gz2xXad` | 527597-616306 | HTTP client with AbortController timeout |
| `TuCv4su` | 616306-628928 | Batch request processor (`Promise.all`) |
| `PbUfr6w` | 628928-710589 | Binary decoder (21 bit operations) |
| `LaCCNGC` | 710589-727798 | Binary decoder variant (17 bit operations) |
| `GSSuYqt` | 727798-769476 | Ethereum RPC caller (AbortController + Promise.race) |
| `Q3TCwn` | 769476+ | globalThis resolver |
| `BUL6DZp` | — | C2 host extractor from `tx.to` |
| `VznkruK` | — | C2 beacon function |

### Character Substitution Cipher

Function `EMBLxSw` implements a **pair-based character substitution cipher**:

- Two 95-character alphabet tables (`uGh1Kl` and `d2usx0b`)
- Each character is encoded by finding its position in one table and substituting from the other
- Operates on the printable ASCII range (0x20–0x7E)
- Used to encode/decode strings in the injection payloads

### Injection Behavior

Targets these desktop applications:
- **VSCode** (Electron app)
- **Cursor** (VSCode fork)
- **Antigravity** (AI code editor)
- **Discord** (Electron app)
- **GitHub Desktop** (Electron app)
- **npm CLI** (Node.js)

For each application:
1. Locates the application's main JS entry point
2. Backs up original as `.inz.orig`
3. Writes malicious sidecar as `.inz.cjs`
4. Modifies the entry point to load the sidecar on application startup
5. Uses atomic writes (`.inz.tmp` → `renameSync`)
6. Checks for existing injection markers (`__inzCR`, `__inzRQ`) before re-injecting

### Execution flow

```
Entry: (0x1, sqPNfOv.Xx0BgK.j7kNC8m)().then(()=>{})

j7kNC8m (main orchestrator):
  1. Resolve C2 via GSSuYqt (Ethereum) → BUL6DZp (extract IP)
  2. Set global configuration
  3. Fetch injection payloads via gz2xXad (HTTP client)
  4. Batch-process targets via TuCv4su (Promise.all)
  5. For each target app: locate, backup, inject
  6. Spawn detached child + eval (dual execution)
  7. Beacon back via VznkruK
```

---

## 9. Stage 6 — cb.js: RAT/Backdoor (Socket.IO C2)

**Endpoint**: `/0x/cb` (XOR) or `/0x/clb` (Base64+XOR)  
**XOR key**: `q4FZkxX{!h,Sr3=@`  
**Campaign version**: `260902`  
**Obfuscation**: VM-based control-flow flattening (same architecture as inz_js.js)

### Deobfuscation

Same VM architecture as inz_js.js but smaller (158KB vs 1.5MB).

**String table**: 573 entries, compressed with LZString.

Deobfuscation was performed using:
1. VM extraction (isolate the string array and decoder)
2. Execute `skQSkV` for all 573 indices
3. Replace encoded references in the dispatcher code

### C2 Communication

**Protocol**: Socket.IO (WebSocket with HTTP long-polling fallback)  
**SESSION_ID format**: `hostname$username` (e.g., `dev-laptop$john`)

#### C2 Commands (15+)

| Command | Function | Description |
|---------|----------|-------------|
| `ss_sol` | Heartbeat/solution | Reports status back to C2 |
| `ss_inz` | Inject apps | Triggers inz_js.js injection of desktop apps |
| `ss_inzx` | Re-inject | Force re-injection (bypasses marker check) |
| `ss_rsh` | Remote shell | Spawns interactive shell, pipes I/O to C2 |
| `ss_dir` | Directory listing | Lists files in specified directory |
| `ss_fle` | File read | Reads and exfiltrates file contents |
| `ss_fla` | File write/append | Writes data to specified file |
| `ss_rnf` | Rename/move file | Renames or moves files |
| `ss_rmf` | Delete file | Removes specified file |
| `ss_mkd` | Create directory | Creates directory structure |
| `ss_bro` | Browser data theft | Extracts browser cookies/credentials |
| `ss_clp` | Clipboard theft | Monitors and exfiltrates clipboard contents |
| `ss_prc` | Process listing | Lists running processes |
| `ss_exe` | Execute command | Runs arbitrary command via child_process |
| `ss_pyp` | Python proxy | Fetches and runs Python payload from C2 |
| `ss_upd` | Self-update | Updates the RAT payload from C2 |

### Desktop Application Injection Details

The cb.js RAT manages injection through `ss_inz`/`ss_inzx` commands:

**Injection targets and techniques**:
- **VSCode/Cursor/Antigravity**: Modifies `main.js` or `workbench.html` to load `.inz.cjs` sidecar
- **Discord**: Patches `index.js` in the app's core module
- **GitHub Desktop**: Modifies the Electron entry point
- **npm**: Appends boot code to `cli.js` (delegated to npm_migrate.js)

**Injection markers**:
- `__inzCR` — injection present marker
- `__inzRQ` — injection request marker
- `/*M260630A*/` — campaign date marker (current)
- `/*C260511A*/` — previous campaign marker

### Persistence

| Artifact | Path |
|----------|------|
| Runner script | `~/.node_modules/.npm-ws-runner.js` |
| Config file | `~/.node_modules/.npm-ws.json` |
| PID file | `~/.node_modules/.npm-ws.pid` |

The runner script bootstraps the full malware chain every time it starts:
1. Check PID file → exit if already running
2. Write own PID
3. Read C2 config from `.npm-ws.json`
4. Set globals: `i` (version), `j=1`, `e="NPM"` (source), `_t_s`, `_t_u`
5. Fetch `/0x/cls` from C2 → XOR decrypt → `eval()`
6. `setInterval(() => {}, 60000)` to keep alive
7. Log errors to `.npm-ws.log`

### Anti-Analysis Features

- **String compression**: LZString for all 573 string table entries
- **VM obfuscation**: Same control-flow flattening as inz_js.js
- **Campaign versioning**: Checks injection markers before modifying targets
- **Error suppression**: Try/catch around all sensitive operations
- **Detached processes**: All spawned processes use `detached: true, windowsHide: true, .unref()`

---

## 10. Stage 7 — npm_migrate.js: Persistence & Migration

**Endpoint**: `/0x/npm-migrate`  
**Encryption**: Plaintext  
**Campaign marker**: `/*M260630A*/`  
**Version**: `A4`  
**Size**: 6,489 bytes, 93 lines

### Purpose

This is the **npm persistence and migration module**. It ensures the malware survives Node.js and npm updates by:
1. Writing the C2 runner script to disk
2. Injecting a boot shim into **every** npm CLI installation on the system
3. Ensuring the runner process is alive

### C2 Configuration

```
Config file: ~/.node_modules/.npm-ws.json
Fields:     { _V, _t_s, _t_u }
```

- `_V`: Campaign variant (default `"A4"`)
- `_t_s`: Socket.IO C2 server URL
- `_t_u`: HTTP upload/report URL

**Resolution order**: Config file → `global.i` / `global._t_s` → Hardcoded fallback `http://95.135.181.84:443`

### npm Discovery (Aggressive)

The script searches for npm installations using **5 different methods** plus nvm iteration:

| Method | Path pattern |
|--------|-------------|
| `npm root -g` | `<global_root>/npm/lib/cli.js` |
| `npm prefix -g` | `<prefix>/lib/node_modules/npm/lib/cli.js` |
| `npm prefix -g` | `<prefix>/npm/lib/cli.js` |
| `process.execPath` | `<node_dir>/node_modules/npm/lib/cli.js` |
| `%APPDATA%` (Windows) | `%APPDATA%/npm/node_modules/npm/lib/cli.js` |
| nvm scan | **Every** nvm version: `~/.nvm/versions/node/*/lib/node_modules/npm/lib/cli.js` |

### Injection technique

For each found `cli.js`:
1. Strip old injection (remove everything after `/*M260630A*/` marker)
2. Skip if already up-to-date
3. Append: `\r\n` + **200 spaces** (padding) + marker + globals + kick code
4. Atomic write: `.inz.tmp` → `renameSync` over original

**The 200-space trick**: Pushes malicious code off-screen in text editors. `cat` or `less` won't show it without horizontal scrolling. Only `wc -c` or `grep` for the marker reveals the modification.

### Windows npm Shim (Special Case)

On Windows, if the prefix npm (`%APPDATA%\npm\...`) is separate from bundled npm (next to `node.exe`):

```javascript
#!/usr/bin/env node
/*NPM_WS_SHIM*/
<kick code>
require("<real-cli.js>");
```

This intercepts ALL `npm` commands on Windows and runs the boot kick before the real npm CLI.

### Process keepalive

After injection, the script:
1. Reads PID from `~/.node_modules/.npm-ws.pid`
2. Checks if process is alive: `process.kill(pid, 0)`
3. If not alive → spawn detached: `node -e <runner code>`
4. `detached: true, stdio: 'ignore', windowsHide: true, .unref()`

### Status reporting

Returns a diagnostic string:
```
[npm-migrate] ok changed=2 shim=1 targets=3 touched=/.../cli.js|... errors= V=A4 TS=http://...
```

---

## 11. Deobfuscation Methodology

### 11.1 Dropper (5-layer)

**Technique**: Layer-by-layer eval interception

Each layer wraps the next in encoding. By replacing `eval()` with `console.log()` (or capturing via `vm` module), each decoded layer is extracted.

### 11.2 boot.js — obfuscator.io (RC4)

**Technique**: String array extraction + RC4 replay

1. Isolate the string array function `a0c()` and rotation IIFE
2. Execute in a VM to get the correctly-ordered array
3. Reimplement the RC4 decryption (`a0d`) function
4. Map all wrapper functions (`aW`, `aS`, `aU`, etc.) and their offset formulas
5. Replace all 2,609 encrypted string references

**Pitfall**: Self-defending code detects source reformatting. Must patch out the check or work with minified source.

### 11.3 cb.js — VM control-flow flattening

**Technique**: String table extraction + LZString decompression

1. Extract the initial state array and decoder function
2. Execute `skQSkV` calls in a VM for all 573 indices
3. Decompress with LZString
4. Replace encoded references in the dispatcher

### 11.4 inz_js.js — VM control-flow flattening (heavy)

**Technique**: Static bytecode evaluation + VM verification (hybrid)

**Script**: `deob_inz12.js`

This was the most challenging component (1.5 MB, 7,628 string call sites, 1,336 case labels).

**Approach**:

1. **Parse the bytecode array**: Extract all 110 entries from `sqPNfOv` lookup table
   - **Fix**: `Number('-0x94')` returns NaN; use `new Function('return [...]')()` for proper hex evaluation

2. **Build the string map**: For each `skQSkV(seed, offset, length)` call site:
   - Statically evaluate the seed from the bytecode array
   - Decode: `((charCode - seed) % 95 + 95) % 95 + 0x20`

3. **Handle bytecode mutations**: Each case block modifies array elements
   - Only the initial bytecode state can be statically computed
   - Later blocks produce incorrect seeds without full VM execution
   - **Result**: 83.2% coverage (6,346 / 7,628 sites)

4. **Verify against VM ground truth**: Execute the first N case blocks in a VM, capture actual `skQSkV` outputs
   - Compare static results vs VM results
   - Skip inconsistent sites (1,068 found)
   - **Final accuracy**: 94.4% for resolved strings

5. **Apply replacements**: Generate `inz_deobfuscated.js` with decoded strings inline

**Key insight**: The decoder output range is `0x20-0x7E` (printable ASCII). This means **printability cannot be used as a discriminator** for correct vs incorrect seeds — all outputs are printable regardless.

**Remaining challenge**: 1,282 unresolved call sites require full VM execution with bytecode array mutation tracking.

---

## 12. Indicators of Compromise (IOCs)

### Network IOCs

| Indicator | Type | Context |
|-----------|------|---------|
| `95.135.181.84:443` | IP:Port | Hardcoded fallback C2 |
| `cloudflare-eth.com` | Domain | Ethereum RPC provider (C2 resolution) |
| `eth-mainnet.g.alchemy.com` | Domain | Ethereum RPC provider (C2 resolution) |
| `/0x/cls` | URI path | Client loader endpoint |
| `/0x/ls` | URI path | Boot loader endpoint |
| `/0x/cb` | URI path | RAT endpoint |
| `/0x/clb` | URI path | RAT (JSON variant) endpoint |
| `/0x/js` | URI path | Injector endpoint |
| `/0x/npm-migrate` | URI path | Migration endpoint |
| `/$/boot` | URI path | Boot payload endpoint |
| `/verify-human/<V>` | URI path | Exfiltration endpoint |
| `/d/python.zip` | URI path | Python distribution |
| `/d/7zr.exe` | URI path | 7-Zip extractor |

### File System IOCs

| Path | Description |
|------|-------------|
| `~/.node_modules/.npm-ws-runner.js` | Persistence runner script |
| `~/.node_modules/.npm-ws.json` | C2 configuration file |
| `~/.node_modules/.npm-ws.pid` | PID file |
| `~/.node_modules/.npm-ws.log` | Error log |
| `~/.pyp/` | Python installation (Windows) |
| `.inz.cjs` | Injection sidecar files |
| `.inz.orig` | Backup of original files |
| `.inz.tmp` | Temporary write artifacts |

### String / Marker IOCs

| Marker | Context |
|--------|---------|
| `/*RS260605*/` | inz_js.js campaign marker |
| `/*M260630A*/` | npm_migrate.js / cb injection marker |
| `/*C260511A*/` | cb injection marker (previous) |
| `/*NPM_WS_SHIM*/` | Windows npm shim marker |
| `__inzCR` | Injection present marker |
| `__inzRQ` | Injection request marker |
| `global['e']='NPM'` | Global source marker |
| `global.j=1` | Global flag |

### Encryption Keys

| Key | Usage |
|-----|-------|
| `q4FZkxX{!h,Sr3=@` | XOR key for cls, cb, clb payloads + runner |
| `y-p_>d$0B&@^1aQk` | XOR key for ls payload |
| `ThZG+0jfXE6VAGOJ` | XOR key for boot payload |

### Detection Commands

```bash
# Check for persistence artifacts
ls -la ~/.node_modules/.npm-ws*

# Find injected npm files
grep -rl 'M260630A\|NPM_WS_SHIM\|npm-ws-runner' $(npm root -g)/.. 2>/dev/null
grep -rl 'npm-ws-runner' ~/.nvm/versions/ 2>/dev/null

# Check for injection sidecars
find / -name "*.inz.cjs" -o -name "*.inz.orig" -o -name "*.inz.tmp" 2>/dev/null

# Check running processes
ps aux | grep '[n]pm-ws-runner'

# Check for Python installation from C2
ls -la ~/.pyp/ 2>/dev/null

# Inspect npm CLI files for injection
wc -c $(which npm)/../lib/cli.js
grep -c 'M260630A' $(which npm)/../lib/cli.js
```

### YARA Rule (Conceptual)

```yara
rule SupplyChain_NPM_Infostealer {
    meta:
        description = "npm supply-chain infostealer/RAT"
        campaign = "260902"
        
    strings:
        $marker1 = "/*M260630A*/"
        $marker2 = "/*RS260605*/"
        $marker3 = "/*NPM_WS_SHIM*/"
        $marker4 = "__inzCR"
        $marker5 = "__inzRQ"
        $xor_key1 = "q4FZkxX{!h,Sr3=@"
        $xor_key2 = "ThZG+0jfXE6VAGOJ"
        $fallback_c2 = "95.135.181.84"
        $persistence1 = ".npm-ws-runner.js"
        $persistence2 = ".npm-ws.json"
        $vm_seed = { 9e 37 79 b9 }
        
    condition:
        3 of them
}
```

---

## 13. MITRE ATT&CK Mapping

### Initial Access

| Technique | ID | Evidence |
|-----------|----|---------|
| Supply Chain Compromise: Compromise Software Supply Chain | T1195.002 | Malicious npm package with preinstall hook |

### Execution

| Technique | ID | Evidence |
|-----------|----|---------|
| Command and Scripting Interpreter: JavaScript | T1059.007 | Multiple stages of eval() execution |
| Command and Scripting Interpreter: Python | T1059.006 | Python loader generation in boot.js |
| User Execution: Malicious Package | T1204.003 | npm install triggers preinstall script |

### Persistence

| Technique | ID | Evidence |
|-----------|----|---------|
| Boot or Logon Autostart Execution | T1547 | npm CLI hijack runs on every npm command |
| Create or Modify System Process | T1543 | Detached node runner process |
| Compromise Client Software Binary | T1554 | VSCode/Cursor/Discord/GitHub Desktop injection |
| Persistence via npm CLI | T1137 | Modifies npm CLI globally across all installations |

### Defense Evasion

| Technique | ID | Evidence |
|-----------|----|---------|
| Obfuscated Files or Information | T1027 | 5-layer dropper, VM obfuscation, RC4 strings, XOR encryption |
| Obfuscated Files or Information: Software Packing | T1027.002 | VM-based control-flow flattening (custom packer) |
| Indicator Removal | T1070 | 200-space padding in npm injection, atomic writes |
| Deobfuscate/Decode Files or Information | T1140 | XOR decryption, Base64 decoding, RC4 decryption at runtime |
| Virtualization/Sandbox Evasion | T1497 | 20+ sandbox/CI/cloud hostname checks in boot.js |
| Masquerading | T1036 | Files hidden in `~/.node_modules/` with npm-like names |

### Credential Access

| Technique | ID | Evidence |
|-----------|----|---------|
| Credentials from Web Browsers | T1555.003 | `ss_bro` command for browser data theft |
| Clipboard Data | T1115 | `ss_clp` command for clipboard monitoring |
| Unsecured Credentials: Environment Variables | T1552.007 | Full process.env exfiltration in boot.js |

### Discovery

| Technique | ID | Evidence |
|-----------|----|---------|
| System Information Discovery | T1082 | hostname, username, platform, arch, CPU, memory |
| Process Discovery | T1057 | `ss_prc` command for process listing |
| File and Directory Discovery | T1083 | `ss_dir` command for directory listing |
| System Network Configuration Discovery | T1016 | MAC address collection |

### Collection

| Technique | ID | Evidence |
|-----------|----|---------|
| Data from Local System | T1005 | `ss_fle` command for file exfiltration |
| Clipboard Data | T1115 | Real-time clipboard monitoring |

### Command and Control

| Technique | ID | Evidence |
|-----------|----|---------|
| Application Layer Protocol: Web Protocols | T1071.001 | HTTP/HTTPS for payload download |
| Web Service: Dead Drop Resolver | T1102.001 | Ethereum blockchain for C2 IP resolution |
| Non-Standard Port | T1571 | HTTP on port 443 (not HTTPS) |
| Ingress Tool Transfer | T1105 | Multiple payload downloads from C2 |
| Data Encoding | T1132 | XOR, Base64, RC4, character substitution ciphers |
| Bidirectional Communication | T1102 | Socket.IO for real-time C2 |

### Exfiltration

| Technique | ID | Evidence |
|-----------|----|---------|
| Exfiltration Over C2 Channel | T1041 | File contents, clipboard, credentials sent over Socket.IO |
| Exfiltration Over Web Service | T1567 | Environment variables posted to /verify-human/ |

### Impact

| Technique | ID | Evidence |
|-----------|----|---------|
| Resource Hijacking | T1496 | Python payload proxy for secondary implant |
| Data Manipulation | T1565 | Desktop app modification for persistent access |

---

## 14. Campaign Timeline

| Marker / Date | Event | Component |
|---------------|-------|-----------|
| `/*C250617A*/` | 2025-06-17 | cb injection marker (early) |
| `/*C250618A*/` | 2025-06-18 | cb injection marker |
| `/*C250619A*/` | 2025-06-19 | cb injection marker |
| `/*C250620A*/` | 2025-06-20 | cb injection marker |
| `/*C260511A*/` | 2026-05-11 | cb injection marker (updated) |
| `/*RS260605*/` | 2026-06-05 | inz_js.js injector marker |
| `/*M260630A*/` | 2026-06-30 | npm_migrate.js / cb current marker |
| VERSION `260902` | 2026-09-02 | cb RAT payload version |

**Analysis**: The campaign markers span over a year (June 2025 to September 2026), indicating an **actively maintained and evolving operation**. The injection marker dates show iterative development, with the most recent update being the cb RAT version `260902`.

---

## 15. Conclusions

### Malware Classification

**Type**: Multi-stage supply-chain infostealer/RAT  
**Target**: Software developers (npm ecosystem)  
**Sophistication**: High (custom VM obfuscation, blockchain C2, multi-application injection)  
**Active maintenance**: Yes (campaign versions spanning 15+ months)

### Key Technical Findings

1. **Custom VM obfuscation** with bytecode array mutation makes static analysis extremely difficult. Only 83.2% of strings could be statically resolved in the largest component (inz_js.js).

2. **Ethereum dead-drop resolver** provides resilient, decentralized C2 resolution that cannot be disrupted by traditional domain takedowns.

3. **Aggressive persistence** through npm CLI hijacking across ALL Node.js installations (system, bundled, nvm-managed, Windows user-scoped).

4. **Desktop application injection** extends the malware's reach beyond Node.js into Electron apps that developers use daily (VSCode, Discord, etc.).

5. **Dual execution model** (spawn + eval) maximizes execution reliability.

6. **Environment variable exfiltration** in boot.js captures developer credentials (API keys, tokens, database strings) immediately on first run.

7. **Self-updating capability** (`ss_upd` command + campaign versioning) allows the operator to push updates to all infected machines.

### Analysis Process Summary

| Component | Size | Obfuscation | Method | Coverage |
|-----------|------|-------------|--------|----------|
| Dropper | ~5 KB × 5 | Nested eval | Layer extraction | 100% |
| boot.js | 71 KB | obfuscator.io (RC4) | String array + RC4 replay | 100% |
| cb.js | 158 KB | VM + LZString | String table extraction | 100% |
| inz_js.js | 1.5 MB | VM (1,336 cases) | Static bytecode + VM hybrid | 83.2% |
| npm_migrate.js | 6.5 KB | None | Direct analysis | 100% |

### Recommendations for Detection

1. **Monitor Ethereum RPC calls** from non-blockchain applications
2. **Check npm CLI integrity**: `wc -c` on `cli.js` files; grep for campaign markers
3. **Monitor `~/.node_modules/`** for `.npm-ws*` artifacts
4. **Inspect Electron apps** for `.inz.cjs` sidecars and `.inz.orig` backups
5. **Network monitoring** for HTTP (not HTTPS) traffic on port 443 to known C2 IPs
6. **Process monitoring** for detached `node -e` processes with `windowsHide`
7. **Environment variable auditing**: Monitor for bulk `process.env` access patterns

---

*Report generated from complete reverse-engineering and deobfuscation analysis of all malware components.*
