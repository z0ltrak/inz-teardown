# inz-teardown

Full-chain reverse engineering of a live npm supply-chain RAT found on GitHub, disguised as a Font Awesome font file (`fa-solid-700.ttf`) inside a fake student assignment repo.

The malware uses Ethereum blockchain for C2 resolution, a custom JavaScript virtual machine with 1,336 bytecode dispatch cases for obfuscation, desktop app injection (VSCode, Cursor, Discord, GitHub Desktop), and silent npm CLI hijacking across every Node version on the system.

## Kill chain

```
Fake GitHub repo (fa-solid-700.ttf)
  └─ npm preinstall hook
      └─ 5 nested eval() layers
          └─ Ethereum dead-drop resolver (EtherHiding)
              └─ C2 serves 7 endpoints, most XOR-encrypted
                  ├─ boot.js        sandbox checks, env exfil, dep install
                  ├─ inz_js.js      1.5 MB desktop app injector (VM obfuscated)
                  ├─ cb.js          Socket.IO RAT, 15+ commands
                  └─ npm_migrate    hijacks every npm CLI on the system
```

## Sample hashes

| Component | SHA-256 | Size |
|-----------|---------|------|
| `fa-solid-700.ttf` (dropper) | `2a49da7f9ebaba83d77780df22a0eb1bf4a9305aa895b9b047a98f47b23f7557` | 31,078 B |
| `inz_js.js` (injector) | `12fdfa028e2e734d632253d5cf958d0d6404f80accf1d6e7172aec21ec7b57ad` | 1,561,935 B |
| `boot.decrypted.js` (bootstrap) | `a4a9426cea9670d1acc19f263f874fb486c8650540392a517f2d431f0ce94609` | 71,136 B |
| `cb.decrypted.js` (RAT) | `57847dfc35d94a1f54b5d6791fbeb78b9f44d63a6c2455c816851ececae474d8` | ~158 KB |
| `npm_migrate.js` (persistence) | `4ed0c1cb85bc134778eca1e859c8ac84db79da3d9b842ab72f31cefd127b0481` | 6,489 B |

## What is in this repo

```
├── analysis/
│   ├── blog_post.md              Full writeup with deobfuscation methodology
│   ├── full_chain_report.md      Detailed technical report (all stages)
│   ├── boot_analysis.md          boot.js behavioral analysis
│   ├── cb_analysis.md            RAT command analysis
│   ├── inz_js_analysis.md        Injector behavioral analysis
│   └── npm_migrate_analysis.md   Persistence mechanism analysis
│
├── tools/
│   ├── deob_inz12.js             Deobfuscation script (static + VM hybrid)
│   └── inz_string_map.json       6,346 decoded strings with source metadata
│
├── iocs/
│   └── indicators.md             Network, filesystem, and process IOCs
│
└── README.md
```

## Why this matters

The individual techniques (EtherHiding, npm supply chain, Electron app injection) are documented across campaigns like ChainDrop, NullReceiver, PolinRider, and ChainVeil. What is less documented is how to actually break the VM obfuscation that protects the injector.

The writeup in `analysis/blog_post.md` focuses on the deobfuscation methodology: three different approaches I tried, what broke, and what worked. The goal is that anyone facing a similar VM-protected JS payload can apply the same reasoning.

## IOCs at a glance

**Network**
- `95.135.181.84:443` (hardcoded fallback C2, HTTP on port 443)
- Ethereum RPC to `cloudflare-eth.com`, `eth-mainnet.g.alchemy.com`
- Paths: `/0x/cls`, `/0x/ls`, `/0x/cb`, `/0x/clb`, `/0x/js`, `/0x/npm-migrate`, `/$/boot`

**Filesystem**
- `~/.node_modules/.npm-ws-runner.js`, `.npm-ws.json`, `.npm-ws.pid`, `.npm-ws.log`
- `.inz.cjs`, `.inz.orig`, `.inz.tmp` next to Electron app entry points
- `~/.pyp/` (Python installed from C2 on Windows)

**Markers in modified files**
- `/*M260630A*/`, `/*RS260605*/`, `/*NPM_WS_SHIM*/`
- `__inzCR`, `__inzRQ`
- `global['e']='NPM'`

**XOR keys**: `q4FZkxX{!h,Sr3=@`, `y-p_>d$0B&@^1aQk`, `ThZG+0jfXE6VAGOJ`

## Quick detection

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

| Marker | Date |
|--------|------|
| `/*C250617A*/` | June 2025 |
| `/*C250620A*/` | June 2025 |
| `/*C260511A*/` | May 2026 |
| `/*RS260605*/` | June 2026 |
| `/*M260630A*/` | June 2026 |
| Version `260902` | September 2026 |

Active development spanning 15+ months.

## Original source

The dropper was hosted at:
```
https://raw.githubusercontent.com/waqaremadina1/Assignment-10/refs/heads/master/Assets/images/public/fonts/fa-solid-700.ttf
```

## License

This research is published for defensive and educational purposes. IOCs and detection rules may be used freely.
