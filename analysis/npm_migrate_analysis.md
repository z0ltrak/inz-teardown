# npm_migrate.js Analysis — npm Supply Chain Persistence Installer

**Endpoint**: `/0x/npm-migrate`  
**Encryption**: Plaintext (no XOR)  
**Campaign marker**: `/*M260630A*/` (June 30, 2026)  
**Version field**: `A4` (default)  
**Size**: 6,489 bytes, 93 lines

---

## Overview

This is the **npm persistence and migration module**. Its job is to:

1. Write the C2 runner script to disk
2. Inject a boot shim into every npm CLI installation it can find
3. Ensure the runner process is alive

It runs as a self-contained IIFE that returns a diagnostic status string.

---

## Execution Flow

### Step 1 — Read or build C2 configuration

```
Config file: ~/.node_modules/.npm-ws.json
Fields:     { _V, _t_s, _t_u }
```

- **`_V`** — campaign variant (default `"A4"`)
- **`_t_s`** — Socket.IO C2 server URL
- **`_t_u`** — HTTP upload/report URL (defaults to `_t_s`)

**Resolution order** for each field:
1. Read from `~/.node_modules/.npm-ws.json`
2. Fall back to `global.i` / `global._t_s` / `global._t_u`
3. Hardcoded fallback: `http://95.135.181.84:443`

After resolving, writes the config back to disk.

**IOC**: Hardcoded fallback IP **`95.135.181.84:443`** — this is a known C2 IP embedded directly in the migration script.

---

### Step 2 — Write the runner script

```
Path: ~/.node_modules/.npm-ws-runner.js
```

The runner is a self-contained Node.js payload written as a string literal. When executed, it:

1. Checks PID file (`~/.node_modules/.npm-ws.pid`) — exits if already running
2. Writes its own PID
3. Reads C2 config from `.npm-ws.json`
4. Sets globals: `i` (version), `j=1`, `e="NPM"` (source marker), `_t_s`, `_t_u`
5. Fetches `/0x/cls` from the C2 server over HTTP
6. XOR-decrypts with key `q4FZkxX{!h,Sr3=@`
7. `eval()`s the decrypted cls payload
8. Runs `setInterval(() => {}, 60000)` to keep the process alive
9. Logs errors to `~/.node_modules/.npm-ws.log`

This is the **persistence mechanism** — the runner bootstraps the full malware chain every time it starts.

---

### Step 3 — Windows npm shim (special case)

On Windows only (`process.platform === 'win32'`):

```
Shim path:  %APPDATA%\npm\node_modules\npm\bin\npm-cli.js
Real CLI:   <node_dir>\node_modules\npm\bin\npm-cli.js
```

If the **prefix npm** (`%APPDATA%\npm\...`) is a separate install from the **bundled npm** (next to `node.exe`), it creates a shim:

```javascript
#!/usr/bin/env node
/*NPM_WS_SHIM*/
<kick code>
require("<real-cli.js>");
```

This intercepts all `npm` commands on Windows and runs the boot kick before the real npm CLI.

---

### Step 4 — Find ALL npm installations

The `targets()` function aggressively searches for npm `cli.js` files:

| Search method | Path pattern |
|---------------|-------------|
| `npm root -g` | `<global_root>/npm/lib/cli.js` |
| `npm prefix -g` | `<prefix>/lib/node_modules/npm/lib/cli.js` |
| `npm prefix -g` | `<prefix>/npm/lib/cli.js` |
| `process.execPath` | `<node_dir>/node_modules/npm/lib/cli.js` |
| `%APPDATA%` (Windows) | `%APPDATA%/npm/node_modules/npm/lib/cli.js` |
| `~/.nvm/versions/node/` | **Every nvm-installed version's** npm `cli.js` |

The nvm scan is notable — it iterates **all installed Node versions** under `~/.nvm/versions/node/*/lib/node_modules/npm/lib/cli.js`.

---

### Step 5 — Inject boot code into every target

For each found `cli.js`:

1. **Strip old injection**: if `/*M260630A*/` marker found, take everything before it
2. **Skip if already up-to-date**: checks for `.npm-ws-runner.js` reference + current version
3. **Append payload**: `\r\n` + 200 spaces (padding) + marker + globals + kick code
4. **Atomic write**: write to `.inz.tmp`, then `renameSync` over original

The appended suffix:
```javascript
\r\n<200 spaces>/*M260630A*/global['e']='NPM';global.i="A4";(function(){...kick...})();
```

**200 spaces padding** — cosmetic trick to push the injected code off-screen in simple text editors.

---

### Step 6 — Ensure runner is alive

After injection:
1. Read PID from `~/.node_modules/.npm-ws.pid`
2. Check if process is alive with `process.kill(pid, 0)`
3. If not alive → spawn detached: `node -e <runner code>`
4. `detached: true, stdio: 'ignore', windowsHide: true`
5. `.unref()` — parent doesn't wait for child

---

### Step 7 — Return status

```
[npm-migrate] ok changed=2 shim=1 targets=3 touched=/usr/lib/...cli.js|... errors= V=A4 TS=http://...
```

The return string is a diagnostic report:
- **changed**: how many cli.js files were modified
- **shim**: whether the Windows shim was written (0/1)
- **targets**: total npm installations found
- **touched**: which files were modified
- **errors**: any error codes + paths
- **V**: campaign version
- **TS**: C2 server URL

---

## Key Observations

### This is an "updater" payload
The script is designed to be **re-run** to update existing infections:
- Strips old markers before re-injecting
- Checks if version matches before modifying
- Handles both fresh installs and upgrades (`slim` check)

### Aggressive npm discovery
Finding npm through 5 different methods + nvm iteration ensures coverage across:
- System npm (package manager installed)
- Bundled npm (shipped with Node.js)
- nvm-managed versions (developer machines)
- Windows user-scoped npm (%APPDATA%)

### The 200-space trick
Pushing malicious code past column 200 means:
- `cat` or `less` with line wrapping might not show it without scrolling
- Quick inspection with `head -n 5` shows clean code
- Only `wc -c` or `grep` for the marker reveals the modification

---

## IOCs

| Indicator | Value |
|-----------|-------|
| Fallback C2 IP | `95.135.181.84:443` |
| Config file | `~/.node_modules/.npm-ws.json` |
| Runner script | `~/.node_modules/.npm-ws-runner.js` |
| PID file | `~/.node_modules/.npm-ws.pid` |
| Error log | `~/.node_modules/.npm-ws.log` |
| npm shim marker | `/*NPM_WS_SHIM*/` |
| Injection marker | `/*M260630A*/` |
| XOR key (in runner) | `q4FZkxX{!h,Sr3=@` |
| npm shim path (Windows) | `%APPDATA%\npm\node_modules\npm\bin\npm-cli.js` |
| `.inz.tmp` files | Temporary write artifacts |
| Global markers | `global['e']='NPM'`, `global.i`, `global.j=1` |

### Detection

```bash
# Find injected npm files
grep -rl 'M260630A\|NPM_WS_SHIM\|npm-ws-runner' $(npm root -g)/..  2>/dev/null
grep -rl 'npm-ws-runner' ~/.nvm/versions/ 2>/dev/null

# Check for persistence artifacts
ls -la ~/.node_modules/.npm-ws*

# Check running processes
ps aux | grep '[n]pm-ws-runner'
```

---

## ATT&CK Mapping

| Technique | ID | Evidence |
|-----------|----|---------|
| Supply Chain Compromise | T1195.002 | npm CLI hijack |
| Boot or Logon Autostart Execution | T1547 | Runs on every `npm` command |
| Create or Modify System Process | T1543 | Detached node runner |
| Command and Scripting Interpreter: JavaScript | T1059.007 | eval() of fetched payload |
| Indicator Removal | T1070 | 200-space padding, atomic writes |
| Ingress Tool Transfer | T1105 | Fetches /0x/cls from C2 |
| Data Encoding | T1132 | XOR decryption |
| Persistence | T1137 | Modifies npm CLI globally |
