# Indicators of Compromise

## File hashes (SHA-256)

| Component | SHA-256 | Size | Notes |
|-----------|---------|------|-------|
| `fa-solid-700.ttf` | `2a49da7f9ebaba83d77780df22a0eb1bf4a9305aa895b9b047a98f47b23f7557` | 31,078 B | Dropper disguised as Font Awesome font |
| `inz_js.js` | `12fdfa028e2e734d632253d5cf958d0d6404f80accf1d6e7172aec21ec7b57ad` | 1,561,935 B | VM-obfuscated desktop app injector |
| `boot.decrypted.js` | `a4a9426cea9670d1acc19f263f874fb486c8650540392a517f2d431f0ce94609` | 71,136 B | Bootstrap loader (post-XOR) |
| `cb.decrypted.js` | `57847dfc35d94a1f54b5d6791fbeb78b9f44d63a6c2455c816851ececae474d8` | ~158 KB | Socket.IO RAT (post-XOR) |
| `npm_migrate.js` | `4ed0c1cb85bc134778eca1e859c8ac84db79da3d9b842ab72f31cefd127b0481` | 6,489 B | npm CLI persistence hijacker |

## Network indicators

### C2 infrastructure

| Indicator | Type | Context |
|-----------|------|---------|
| `95.135.181.84` | IPv4 | Hardcoded fallback C2 |
| `95.135.181.84:443` | IPv4:port | C2 endpoint (HTTP over port 443, not HTTPS) |

### Ethereum RPC providers (used for C2 resolution)

| Domain | Purpose |
|--------|---------|
| `cloudflare-eth.com` | Primary Ethereum RPC provider |
| `eth-mainnet.g.alchemy.com` | Secondary Ethereum RPC provider |

These are legitimate services abused for EtherHiding. The C2 IP is encoded in the `to` field of a smart contract transaction. Blocking these domains has collateral damage on legitimate blockchain applications.

### HTTP paths

All paths are relative to the C2 IP.

| Path | Encryption | Purpose |
|------|-----------|---------|
| `/0x/cls` | XOR (`q4FZkxX{!h,Sr3=@`) | Client loader |
| `/0x/ls` | XOR (`y-p_>d$0B&@^1aQk`) | Boot loader |
| `/0x/cb` | XOR (`q4FZkxX{!h,Sr3=@`) | RAT body |
| `/0x/clb` | Base64 + XOR (`q4FZkxX{!h,Sr3=@`) | RAT (JSON variant) |
| `/0x/js` | Plaintext | Injector |
| `/0x/npm-migrate` | Plaintext | Persistence module |
| `/$/boot` | XOR (`ThZG+0jfXE6VAGOJ`) | Bootstrap |
| `/verify-human/<V>` | POST | Exfiltration endpoint (receives `process.env`) |
| `/$/< session-id>` | GET | Python payload delivery |
| `/d/python.zip` | GET | Python installer (Windows) |
| `/d/7zr.exe` | GET | 7-Zip extractor (Windows) |

### XOR keys

```
q4FZkxX{!h,Sr3=@
y-p_>d$0B&@^1aQk
ThZG+0jfXE6VAGOJ
```

## Filesystem indicators

### Persistence artifacts

| Path | Description |
|------|-------------|
| `~/.node_modules/.npm-ws-runner.js` | Runner script, fetches and executes `/0x/cls` from C2 |
| `~/.node_modules/.npm-ws.json` | Runner configuration |
| `~/.node_modules/.npm-ws.pid` | PID file to avoid duplicate instances |
| `~/.node_modules/.npm-ws.log` | Runner log file |

### Desktop app injection

| Path pattern | Description |
|-------------|-------------|
| `<app>/*.inz.cjs` | Malicious sidecar loaded on app startup |
| `<app>/*.inz.orig` | Backup of original entry point |
| `<app>/*.inz.tmp` | Temp file used for atomic write |

Targeted applications: VSCode, Cursor, Antigravity, Discord, GitHub Desktop.

### Other filesystem artifacts

| Path | Description |
|------|-------------|
| `~/.pyp/` | Python installation directory (Windows, downloaded from C2) |
| `~/.node_modules/` | Hidden dependency directory (axios, socket.io-client) |

## Code markers

Strings injected into modified files. Useful for `grep`-based detection.

| Marker | Context |
|--------|---------|
| `/*M260630A*/` | Campaign marker in npm CLI injections (June 2026) |
| `/*RS260605*/` | Campaign marker variant (June 2026) |
| `/*NPM_WS_SHIM*/` | Runner shim marker |
| `/*C250617A*/` | Older campaign marker (June 2025) |
| `/*C250620A*/` | Older campaign marker (June 2025) |
| `/*C260511A*/` | Campaign marker (May 2026) |
| `__inzCR` | Injection check variable (Cursor) |
| `__inzRQ` | Injection check variable (generic) |
| `global['e']='NPM'` | npm CLI injection signature |

## Process indicators

| Process | Description |
|---------|-------------|
| `node .npm-ws-runner.js` | Persistent runner spawned on every `npm` invocation |
| Child of `npm` running `-e <base64>` | Eval execution of fetched payload |

## Distribution sources

| URL | Status |
|-----|--------|
| `https://github.com/waqaremadina1/waqaremadina1/blob/master/public/fonts/fa-solid-700.ttf` | Active (as of Dec 2024) |
| `https://github.com/waqaremadina1/Assignment-10/blob/master/Assets/images/public/fonts/fa-solid-700.ttf` | Active (as of Dec 2024) |

Both repositories belong to the same account (`waqaremadina1`) and serve the same file (SHA-256: `2a49da7f...`).

## MITRE ATT&CK mapping

| Technique | ID | Stage |
|-----------|----|-------|
| Supply Chain Compromise | T1195.002 | Initial access via malicious npm package |
| Command and Scripting Interpreter: JavaScript | T1059.007 | All stages |
| Obfuscated Files or Information | T1027 | VM obfuscation, RC4 strings, XOR payloads |
| Web Service: Dead Drop Resolver | T1102.001 | Ethereum blockchain C2 resolution |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTP C2, Socket.IO RAT |
| Boot or Logon Autostart Execution | T1547 | npm CLI hijacking |
| Input Capture: Clipboard Data | T1056.001 | `ss_clp` command |
| Credentials from Password Stores: Browser | T1555.003 | `ss_bro` command |
| System Information Discovery | T1082 | Host fingerprinting in boot.js |
| Process Discovery | T1057 | `ss_prc` command |
| File and Directory Discovery | T1083 | `ss_dir` command |
| Data from Local System | T1005 | `ss_fle` command, `process.env` exfiltration |
| Virtualization/Sandbox Evasion | T1497 | 20+ sandbox hostname/username checks |

## Detection commands

```bash
# Persistence artifacts
ls -la ~/.node_modules/.npm-ws*

# Injected npm CLIs (search all npm installations and nvm versions)
grep -rl 'M260630A\|NPM_WS_SHIM' $(npm root -g)/.. ~/.nvm/versions/ 2>/dev/null

# App injection sidecars
find / -name "*.inz.cjs" -o -name "*.inz.orig" 2>/dev/null

# Running malicious processes
ps aux | grep '[n]pm-ws-runner'

# Check npm cli.js file sizes (injected files are significantly larger)
find ~/.nvm/versions/ -name "cli.js" -path "*/npm/bin/*" -exec wc -c {} \;

# Check for hidden dependency installation
ls -la ~/.node_modules/{axios,socket.io-client} 2>/dev/null
```
