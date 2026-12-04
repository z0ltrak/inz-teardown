# Breaking a 1.5 MB VM-Obfuscated npm Injector: A Full-Chain Teardown

*Reverse engineering an npm supply-chain RAT with Ethereum C2, custom bytecode virtualization, and desktop app injection targeting VSCode, Cursor, and Discord.*

---

I recently came across a multi-stage npm supply-chain malware sample spreading through GitHub repositories. The initial payload was disguised as a Font Awesome font file ([`fa-solid-700.ttf`](https://raw.githubusercontent.com/waqaremadina1/Assignment-10/refs/heads/master/Assets/images/public/fonts/fa-solid-700.ttf)) inside what looked like a student assignment repo. What started as "let me deobfuscate this JavaScript" turned into weeks of peeling back layers: five nested eval wrappers, XOR-encrypted payloads fetched over HTTP, C2 addresses pulled from the Ethereum blockchain, and a 1.5 MB injector protected by a custom virtual machine with 1,336 dispatch cases.

This post walks through the entire kill chain and, more importantly, the actual methodology I used to break the obfuscation at each stage. The Ethereum dead-drop and npm supply-chain vector are not new. They are well documented across campaigns like ChainDrop, NullReceiver, and PolinRider. What I have not seen published is a detailed walkthrough of *how to systematically deobfuscate* a VM-protected JavaScript payload at this scale, so that is where I will spend the most time.

## Sample hashes (SHA-256)

| Component | SHA-256 | Size |
|-----------|---------|------|
| `fa-solid-700.ttf` (dropper, GitHub) | `2a49da7f9ebaba83d77780df22a0eb1bf4a9305aa895b9b047a98f47b23f7557` | 31,078 B |
| `inz_js.js` (injector, obfuscated) | `12fdfa028e2e734d632253d5cf958d0d6404f80accf1d6e7172aec21ec7b57ad` | 1,561,935 B |
| `boot.decrypted.js` (bootstrap, post-XOR) | `a4a9426cea9670d1acc19f263f874fb486c8650540392a517f2d431f0ce94609` | 71,136 B |
| `cb.decrypted.js` (RAT, post-XOR) | `57847dfc35d94a1f54b5d6791fbeb78b9f44d63a6c2455c816851ececae474d8` | ~ 158 KB |
| `npm_migrate.js` (persistence) | `4ed0c1cb85bc134778eca1e859c8ac84db79da3d9b842ab72f31cefd127b0481` | 6,489 B |

## The kill chain at a glance

```
npm install (malicious package)
  └─ preinstall hook
      └─ 5 nested eval() layers
          └─ Ethereum dead-drop → resolves C2 IP from tx.to
              └─ 7 HTTP endpoints, most XOR-encrypted
                  ├─ boot.js       sandbox checks, env exfil, dep install
                  ├─ inz_js.js     1.5 MB desktop app injector (VM obfuscated)
                  ├─ cb.js         Socket.IO RAT, 15+ commands
                  └─ npm_migrate   hijacks every npm CLI on the system
```

I will cover each stage, but the bulk of this post is about breaking the VM obfuscation on `inz_js.js`. That is where I hit real walls and had to get creative.

## Stage 1: Peeling the dropper (5 layers)

The preinstall script is a matryoshka of encoding. Each layer decodes the next and passes it to `eval()`. Nothing fancy: hex escapes, string concatenation, array indexing, char-code arithmetic.

The technique for extracting each layer is dead simple: replace `eval` with a capture function.

```javascript
const vm = require('vm');
const captured = [];
const ctx = vm.createContext({
    eval: (code) => { captured.push(code); },
    // Provide whatever globals the layer expects
    Buffer, require, console, process
});
vm.runInContext(layerCode, ctx);
fs.writeFileSync('layer_N.js', captured[captured.length - 1]);
```

Do this five times and you get the actual payload: a function that resolves a C2 address from the Ethereum blockchain, downloads several payloads, XOR-decrypts them, and executes them.

No surprises here. Let's move on.

## Stage 2: Ethereum dead-drop resolver

The dropper does not hardcode a C2 IP. Instead, it queries an Ethereum smart contract and reads the `to` field of a transaction. The hex bytes of that address encode the C2 IP.

This is the EtherHiding technique, documented across multiple 2025-2026 npm campaigns. The RPC providers in this sample were `cloudflare-eth.com` and `eth-mainnet.g.alchemy.com`.

The fallback when the resolver fails: `95.135.181.84:443`.

What makes this effective from the attacker's perspective: changing the C2 is a single Ethereum transaction. No binary update, no DNS change, no domain to seize. From the defender's side, blocking it means blocking Ethereum RPC calls, which carries collateral damage on legitimate blockchain apps.

## Stage 3: Payload download and XOR

Seven endpoints, three XOR keys:

| Endpoint | Key | Purpose |
|----------|-----|---------|
| `/0x/cls` | `q4FZkxX{!h,Sr3=@` | Client loader |
| `/0x/ls` | `y-p_>d$0B&@^1aQk` | Boot loader |
| `/0x/cb` | `q4FZkxX{!h,Sr3=@` | RAT body |
| `/0x/clb` | Base64 + XOR same key | RAT (JSON variant) |
| `/0x/js` | Plaintext | Injector |
| `/0x/npm-migrate` | Plaintext | Persistence |
| `/$/boot` | `ThZG+0jfXE6VAGOJ` | Bootstrap |

The XOR is textbook:

```javascript
function decrypt(data, key) {
    return Buffer.from(data).map((b, i) => b ^ key.charCodeAt(i % key.length));
}
```

One interesting pattern: the dropper runs every decrypted payload **twice**. Once as a detached child process (`spawn(process.execPath, ["-e", code], { detached: true }).unref()`) and once via `eval()` in the current process. Belt and suspenders.

## Stage 4: boot.js. obfuscator.io with RC4

**Size**: 71 KB, single line.  
**Obfuscation**: obfuscator.io. RC4 string encryption, array rotation, self-defending anti-tamper.

The structure is recognizable if you have seen obfuscator.io output before:

- `a0c()`: string array with 2,609 encrypted entries
- Rotation IIFE: shuffles the array until a checksum matches
- `a0d(index, key)`: RC4 decryption with per-call key
- Wrapper functions (`aW`, `aS`, `aU`, `aV`, `aT`): each calls `a0d` with a different offset formula

**Deobfuscation**: Extract the string array, run the rotation in a VM, reimplement the RC4 decryptor, map each wrapper's offset formula, batch-replace all 2,609 references.

**Gotcha**: The self-defending code (`mTJjiI` / `QMdcnt`) regex-checks function `.toString()` output. If you beautify the source before patching this out, it enters an infinite loop. Either work with the minified source or null out the self-defending functions first.

### What boot.js does

After deobfuscation, the behavior is clear:

1. **Fingerprints the host**: hostname, username, platform, arch, CPUs, memory, MAC address.
2. **Filters sandboxes**: 20+ pattern checks against hostname and username (`ec2`, `azure`, `jenkins`, `github-actions`, `sandbox`, `cuckoo`, `kali`, `docker`, `vm-`, `qemu`...). If any match, it exits silently. No C2 contact.
3. **Installs deps**: `axios` and `socket.io-client` into `~/.node_modules` with `--no-audit --no-fund`.
4. **Fetches the injector**: downloads `/0x/cls`, XOR-decrypts, `eval()`s it.
5. **Generates a Python loader**: writes a script that fetches `/$/<session-id>` from C2, saves to temp, executes with Python, cleans up. Secondary execution channel independent of Node.
6. **Installs Python on Windows** if needed: downloads from C2 (`/d/python.zip` + `/d/7zr.exe`).
7. **Exfiltrates `process.env`**: POST to `/verify-human/<V>`. This is the first high-value theft. Any API keys, tokens, or credentials in the environment are gone on first run.

## Stage 5: inz_js.js. Where it gets interesting

**Size**: 1,561,935 bytes. Single line.  
**Obfuscation**: Custom VM with bytecode dispatch.

This is the desktop application injector, the component that backdoors VSCode, Cursor, Antigravity, Discord, and GitHub Desktop. And it is protected by the most aggressive JavaScript obfuscation I have encountered.

### Understanding the VM architecture

The first step was mapping the structure. Here's how the 1.5 MB file breaks down:

```
Bytes 0-717:         UGQFCH    hash function (seed: 0x9e3779b9)
Bytes 718-1408:      sqPNfOv   numeric lookup table (110 hex entries)
Bytes 1409-135625:   M_hrjg    encoded string blob (134,208 chars)
Bytes 135627-135944: skQSkV    string decoder
Bytes 135945-136068: kXs_xl    array sum function
Bytes 136069-136136: mvkXs3r   array slice
Bytes 136137+:       meWAdu    VM dispatcher (1,336 case labels)
```

The VM works like this:

1. `meWAdu` receives a **bytecode array**: a list of integers
2. The dispatch loop: `while (kXs_xl(array) !== target) switch (kXs_xl(array)) { ... }`
3. Each of the 1,336 `case` blocks does some work and **mutates the bytecode array** to steer execution to the next block
4. String literals are encoded in `M_hrjg` and decoded at runtime by `skQSkV(seed, offset, length)`

The business logic is scattered across those 1,336 case blocks. Without decoding the strings, you're staring at:

```javascript
case 528491:
    sqPNfOv.Xx0BgK.EMBLxSw(skQSkV(0x1a3f, 42, 11), skQSkV(0x82bc, 108, 7));
    UGQFCH[3] = -149822;
    break;
```

Useless without knowing what `skQSkV(0x1a3f, 42, 11)` returns.

### The string decoder

`skQSkV(seed, offset, length)` decodes a substring from `M_hrjg`:

```javascript
function skQSkV(seed, offset, length) {
    let result = '';
    for (let i = offset; i < offset + length; i++) {
        result += String.fromCharCode(
            ((M_hrjg.charCodeAt(i) - seed) % 95 + 95) % 95 + 0x20
        );
    }
    return result;
}
```

The output is always printable ASCII (0x20–0x7E). This matters. I initially hoped I could filter wrong seeds by checking for non-printable output, but **every seed produces valid printable text**. A wrong seed gives you garbage like `Kw}2$` instead of `https`, but it is still printable. No shortcut there.

### Attempt 1: Pure static resolution

My first approach: for each `skQSkV` call site, trace back to find the seed value.

Many calls use a literal: `skQSkV(0x1a3f, 42, 11)`. Easy. Seed is `0x1a3f`.

But many others get their seed from the bytecode array:

```javascript
skQSkV(UGQFCH[3] + 0x52, 108, 7)
```

Where `UGQFCH[3]` was set by a previous case block. For the first few hundred case blocks, `UGQFCH[3]` still has its initial value from the bytecode array, so I can compute the seed statically.

**Result**: This resolved ~4,000 strings. Good start, but not enough.

### Attempt 2: Track bytecode mutations

Each case block mutates the bytecode array:

```javascript
case 528491:
    // ... work ...
    UGQFCH[3] = -149822;  // mutation
    break;
```

If I track every mutation in execution order, I can maintain a running copy of the bytecode array and resolve the seed for every call site.

**Problem**: The execution order depends on `kXs_xl(array)`, which sums the array. And `kXs_xl` is called **twice per iteration**: once in the `while` condition and once in the `switch` expression. Each call to the hash function also mutates state.

I tried simulating this, but there is a catch. The initial values of the `sqPNfOv` lookup table include negative hex literals like `-0x94`. JavaScript's `Number('-0x94')` returns `NaN`, not `-148`. This silently corrupted my simulation.

**Fix**: Use `new Function('return [' + rawTableCode + ']')()` to evaluate the table, which handles negative hex correctly.

After fixing this and re-running, I got about 6,000 strings. Verification showed roughly 1,000 were wrong.

### Attempt 3: VM ground truth + hybrid verification

The breakthrough was running the actual VM for the first N case blocks and capturing what `skQSkV` **actually returns** at each call site.

```javascript
// Hook skQSkV to capture actuals
const origDecoder = skQSkV;
const vmCaptures = new Map();

skQSkV = function(seed, offset, length) {
    const result = origDecoder(seed, offset, length);
    const key = `${offset}:${length}`;
    if (!vmCaptures.has(key)) vmCaptures.set(key, []);
    vmCaptures.get(key).push({ seed, result });
    return result;
};

// Run the VM for first ~500 case blocks
// This gives ground truth for strings decoded in those blocks
```

Then I compared my static results against the VM captures:

- **If static and VM agree** → confirmed, use it
- **If they disagree** → my static seed is wrong due to untracked mutation, skip it
- **If no VM data for that site** → use static only if the seed comes from a literal

This gave me `deob_inz12.js`:

| Metric | Value |
|--------|-------|
| Total call sites | 7,628 |
| Resolved (static + VM) | 6,346 (83.2%) |
| Verification accuracy | 94.4% |
| Skipped (inconsistent) | 1,068 |
| Unresolved | 1,282 |

**83.2%** was enough to understand the full behavior of the injector. The remaining 17% sit deep in later case blocks where cumulative bytecode mutations make static resolution impossible without a full VM emulator.

### What I'd do differently

If I were to do this again, I would build a full bytecode array state tracker: a lightweight interpreter that executes only the array mutations in each case block, in order, without running the actual payload logic. That would give correct seeds for 100% of call sites. The complication is the double call to `kXs_xl` (once per `while` check, once per `switch`), which means the array state changes between the condition check and the case body.

### What inz_js.js actually does

With 83% of strings decoded, the injector's behavior becomes readable:

**Imports**: `zlib`, `https`, `http`, `child_process.spawn`, `URL`

**Function map** (10 functions in the `Xx0BgK` namespace):

| Function | Purpose |
|----------|---------|
| `j7kNC8m` | Main orchestrator |
| `GSSuYqt` | Ethereum RPC caller (AbortController + Promise.race timeout) |
| `BUL6DZp` | Extracts C2 IP from Ethereum tx.to field |
| `gz2xXad` | HTTP client with timeout |
| `TuCv4su` | Batch processor (Promise.all) |
| `EMBLxSw` | Character substitution cipher + fallback resolver |
| `PbUfr6w` | Binary decoder (21 bit operations) |
| `LaCCNGC` | Binary decoder variant (17 bit operations) |
| `VznkruK` | C2 beacon |

The cipher in `EMBLxSw` uses two 95-character alphabet tables. Each character maps from one table to the other, a simple substitution cipher operating over the printable ASCII range. Used to encode strings in the injection payloads.

**Execution flow**:
1. Resolve C2 via Ethereum → extract IP
2. Fetch injection payloads for each target app
3. For each app (VSCode, Cursor, Antigravity, Discord, GitHub Desktop):
   - Locate the main JS entry point
   - Back up original as `.inz.orig`
   - Write malicious sidecar as `.inz.cjs`
   - Patch entry point to load sidecar on app startup
   - Atomic write: `.inz.tmp` → `renameSync`
4. Check injection markers (`__inzCR`, `__inzRQ`) to avoid double-injection
5. Beacon to C2

## Stage 6: cb.js. The RAT

**Size**: 158 KB (same VM obfuscation, smaller scale).  
**C2**: Socket.IO, real-time bidirectional.  
**Session ID format**: `hostname$username`.

Same deobfuscation approach as `inz_js`, but with 573 string table entries compressed with LZString. Smaller payload, easier to fully resolve.

The RAT has 15+ commands:

| Command | What it does |
|---------|-------------|
| `ss_rsh` | Interactive remote shell |
| `ss_dir` | List directory contents |
| `ss_fle` | Read and exfiltrate file |
| `ss_fla` | Write to file |
| `ss_exe` | Execute arbitrary command |
| `ss_bro` | Steal browser data (cookies, passwords) |
| `ss_clp` | Monitor clipboard |
| `ss_inz` | Trigger app injection (runs inz_js.js) |
| `ss_inzx` | Force re-injection |
| `ss_pyp` | Fetch + run Python payload from C2 |
| `ss_upd` | Self-update |
| `ss_prc` | List running processes |
| `ss_rnf` | Rename/move file |
| `ss_rmf` | Delete file |
| `ss_mkd` | Create directory |

Standard infostealer/RAT toolkit. The Socket.IO transport is pragmatic: WebSocket with automatic HTTP long-polling fallback, reconnection logic built in, and it looks like normal web traffic.

## Stage 7: npm_migrate.js. The persistence trick

This is the smallest component (93 lines, unobfuscated) and my favorite piece of tradecraft in the entire chain.

Its job: ensure the malware runs every time the developer runs `npm`.

It finds every `npm` installation on the system and appends boot code to `cli.js`:

```javascript
// What gets appended to npm's cli.js:
\r\n<200 SPACES>/*M260630A*/global['e']='NPM';global.i="A4";(function(){...boot code...})();
```

The 200 spaces push the malicious code off-screen in most editors. `cat cli.js` looks clean. `head -5 cli.js` looks clean. You need `wc -c` or an explicit `grep` for the marker to spot it.

Where it looks for npm (this is the aggressive part):

1. `npm root -g`
2. `npm prefix -g`
3. Next to `process.execPath` (bundled with Node)
4. `%APPDATA%\npm\` (Windows user-scoped)
5. **Every version under `~/.nvm/versions/node/`**

That last one is key. Developers who use nvm might have 5, 10, 15 Node versions installed. Every single one gets backdoored.

It also writes a runner script to `~/.node_modules/.npm-ws-runner.js` that fetches `/0x/cls` from C2 on every execution and spawns it as a detached process if it is not already running. The runner checks a PID file (`.npm-ws.pid`) to avoid duplicate instances.

Atomic writes everywhere (`.inz.tmp` → rename), campaign markers to handle updates cleanly, and the ability to strip old injection before re-injecting. This is designed to be re-run as an updater.

## IOCs

**Network**:
- `95.135.181.84:443` (hardcoded fallback C2, HTTP not HTTPS, on port 443)
- Ethereum RPC calls to `cloudflare-eth.com`, `eth-mainnet.g.alchemy.com`
- Paths: `/0x/cls`, `/0x/ls`, `/0x/cb`, `/0x/clb`, `/0x/js`, `/0x/npm-migrate`, `/$/boot`

**Filesystem**:
- `~/.node_modules/.npm-ws-runner.js` / `.npm-ws.json` / `.npm-ws.pid` / `.npm-ws.log`
- `.inz.cjs`, `.inz.orig`, `.inz.tmp` alongside Electron app entry points
- `~/.pyp/` (Python installed from C2 on Windows)

**Markers in modified files**:
- `/*M260630A*/`, `/*RS260605*/`, `/*NPM_WS_SHIM*/`
- `__inzCR`, `__inzRQ`
- `global['e']='NPM'`

**XOR keys**: `q4FZkxX{!h,Sr3=@`, `y-p_>d$0B&@^1aQk`, `ThZG+0jfXE6VAGOJ`

**Quick detection**:
```bash
# Persistence artifacts
ls -la ~/.node_modules/.npm-ws*

# Injected npm CLIs
grep -rl 'M260630A\|NPM_WS_SHIM' $(npm root -g)/.. ~/.nvm/versions/ 2>/dev/null

# App injection sidecars
find / -name "*.inz.cjs" -o -name "*.inz.orig" 2>/dev/null

# Running processes
ps aux | grep '[n]pm-ws-runner'
```

## Campaign timeline

The injection markers tell a story:

| Marker | Date |
|--------|------|
| `/*C250617A*/` | June 2025 |
| `/*C250620A*/` | June 2025 |
| `/*C260511A*/` | May 2026 |
| `/*RS260605*/` | June 2026 |
| `/*M260630A*/` | June 2026 |
| Version `260902` | September 2026 |

Active development spanning 15+ months. The C2 wallet history from similar campaigns (ChainVeil) also goes back to June 2025. These may share infrastructure or be operated by the same group.

## Takeaways

**For analysts encountering VM-obfuscated JavaScript**:
- Map the VM architecture first (dispatcher, bytecode array, decoder, namespace)
- Identify the string decoder and understand its math
- Try static resolution first for the low-hanging fruit
- Use the actual VM as a ground truth oracle for verification
- Hybrid approach (static + selective VM execution) can get you to 80%+ coverage, which is usually enough for behavioral understanding
- Bytecode array mutations are the main enemy of static analysis. Track them or accept partial coverage.

**For defenders watching npm**:
- `preinstall` hooks remain the dominant initial execution vector
- Blockchain C2 is becoming standard. Detection needs to focus on anomalous RPC calls from non-blockchain apps.
- npm CLI integrity monitoring is non-negotiable if you are in a dev environment. Check `cli.js` file sizes periodically.
- The `.node_modules` dotfolder in `$HOME` is a perfect hiding spot. It looks legitimate.

**For the curious**: 83.2% deobfuscation coverage was enough to understand everything. Full 100% would require building a complete bytecode interpreter, which is a fun project but was not necessary for the analysis. Sometimes "good enough" is good enough.

---

*All samples analyzed in an isolated environment. IOCs shared for defensive purposes.*
