# Tools

## deob_inz12.js

Hybrid deobfuscation script for `inz_js.js`. Combines static seed resolution with selective VM execution to decode the string table.

### How it works

1. Parses all `skQSkV(seed, offset, length)` call sites from the source
2. Resolves seeds statically where the seed is a literal or computable from initial bytecode array values
3. Runs the actual VM for the first ~500 case blocks, hooking `skQSkV` to capture ground truth
4. Cross-references static results against VM captures
5. Discards any site where static and VM disagree (indicates untracked bytecode mutation)
6. Outputs the deobfuscated source with decoded strings inlined

### Usage

```bash
node deob_inz12.js
```

Expects `inz_raw.js` (the original obfuscated injector) in the parent directory. Outputs `inz_deobfuscated.js`.

### Results

| Metric | Value |
|--------|-------|
| Total call sites | 7,628 |
| Resolved | 6,346 (83.2%) |
| Verification accuracy | 94.4% |
| Skipped (inconsistent) | 1,068 |
| Unresolved | 1,282 |

The unresolved 17% sit in later case blocks where cumulative bytecode array mutations make static resolution impossible without a full VM emulator.

## inz_string_map.json

JSON file containing all 6,346 successfully decoded strings. Each entry has:

- `str`: the decoded plaintext string
- `source`: the original `skQSkV` call expression

Useful for quick lookups without re-running the deobfuscation.

```bash
# Search for a specific string
cat inz_string_map.json | python3 -I -c "
import json, sys
data = json.load(sys.stdin)
for k, v in data.items():
    if 'discord' in v['str'].lower():
        print(f'{k}: {v[\"str\"]}')" 
```
