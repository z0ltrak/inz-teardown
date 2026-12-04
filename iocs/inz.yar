rule INZ_Campaign_Markers
{
    meta:
        description = "Detects campaign markers used by the INZ npm supply-chain malware"
        author = "z0ltrak"
        date = "2026-12"
        reference = "https://github.com/z0ltrak/inz-teardown"

    strings:
        $marker1 = "/*M260630A*/"
        $marker2 = "/*RS260605*/"
        $marker3 = "/*NPM_WS_SHIM*/"
        $marker4 = "/*C250617A*/"
        $marker5 = "/*C250620A*/"
        $marker6 = "/*C260511A*/"
        $inject1 = "__inzCR"
        $inject2 = "__inzRQ"
        $npm_sig = "global['e']='NPM'"

    condition:
        any of them
}

rule INZ_XOR_Keys
{
    meta:
        description = "Detects XOR keys used by the INZ malware for payload decryption"
        author = "z0ltrak"
        date = "2026-12"
        reference = "https://github.com/z0ltrak/inz-teardown"

    strings:
        $key1 = "q4FZkxX{!h,Sr3=@"
        $key2 = "y-p_>d$0B&@^1aQk"
        $key3 = "ThZG+0jfXE6VAGOJ"

    condition:
        any of them
}

rule INZ_VM_Dispatcher
{
    meta:
        description = "Detects the custom VM dispatcher structure used in inz_js.js"
        author = "z0ltrak"
        date = "2026-12"
        reference = "https://github.com/z0ltrak/inz-teardown"
        hash = "12fdfa028e2e734d632253d5cf958d0d6404f80accf1d6e7172aec21ec7b57ad"

    strings:
        $fn_hash = "UGQFCH"
        $fn_table = "sqPNfOv"
        $fn_blob = "M_hrjg"
        $fn_decoder = "skQSkV"
        $fn_sum = "kXs_xl"
        $fn_dispatch = "meWAdu"
        $namespace = "Xx0BgK"

    condition:
        3 of them
}

rule INZ_Persistence_Runner
{
    meta:
        description = "Detects the npm-ws-runner persistence script"
        author = "z0ltrak"
        date = "2026-12"
        reference = "https://github.com/z0ltrak/inz-teardown"

    strings:
        $runner = ".npm-ws-runner"
        $pid = ".npm-ws.pid"
        $config = ".npm-ws.json"
        $path1 = "/0x/cls"
        $path2 = "/0x/npm-migrate"

    condition:
        2 of them
}

rule INZ_Boot_Sandbox_Checks
{
    meta:
        description = "Detects the sandbox evasion patterns used in boot.js"
        author = "z0ltrak"
        date = "2026-12"
        reference = "https://github.com/z0ltrak/inz-teardown"

    strings:
        $s1 = "github-actions" nocase
        $s2 = "cuckoo" nocase
        $s3 = "--no-audit --no-fund"
        $s4 = "/verify-human/"
        $dep1 = "socket.io-client"
        $dep2 = "~/.node_modules"

    condition:
        3 of them and filesize < 200KB
}

rule INZ_Dropper_TTF_Disguise
{
    meta:
        description = "Detects JavaScript dropper disguised as a .ttf font file"
        author = "z0ltrak"
        date = "2026-12"
        reference = "https://github.com/z0ltrak/inz-teardown"
        hash = "2a49da7f9ebaba83d77780df22a0eb1bf4a9305aa895b9b047a98f47b23f7557"

    condition:
        // Real TTF files start with 0x00010000 or "OTTO"
        // This file is JavaScript despite the .ttf extension
        not (uint32(0) == 0x00000100 or uint32(0) == 0x4F54544F) and
        filesize < 50KB and
        filesize > 20KB
}
