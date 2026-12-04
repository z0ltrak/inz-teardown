const fs = require('fs');
const vm = require('vm');

const src = fs.readFileSync(__dirname + '/inz_raw.js', 'utf8');
console.log('Source length:', src.length);

// ================================================================
// STRATEGY v12: Clean deobfuscation — only VERIFIED strings.
// 1. VM-captured strings (ground truth for main VM path)
// 2. Statically resolved strings CONSISTENT across all call sites
// 3. Skip inconsistent sites (they produce different strings per call)
// ================================================================

// Parse sqPNfOv properly (hex values including negative hex)
const sqPNfOvMatch = src.match(/sqPNfOv=\[([^\]]+)\]/);
const sqPNfOv_table = new Function('return [' + sqPNfOvMatch[1] + ']')();
function mvkXs3r(a, b) { return sqPNfOv_table.slice(a, b); }

// Decode function
const mStr = src.match(/M_hrjg="((?:[^"\\]|\\[\s\S])*)"/);
const M_hrjg_global = new Function('return "' + mStr[1] + '"')();

function decode(seed, offset, length) {
    let s = seed | 0, result = '';
    for (let i = 0; i < length; i++) {
        s = (s + 0x9e3779b9) | 0;
        const mask = ((s ^ s >>> 0xd) % 0x5f + 0x5f) % 0x5f;
        const charVal = M_hrjg_global.charCodeAt(offset + i) - 0x20;
        const decoded = ((charVal - mask) % 0x5f + 0x5f) % 0x5f;
        result += String.fromCharCode(decoded + 0x20);
    }
    return result;
}

// Extract all skQSkV call sites
const callRegex = /skQSkV\(([^,]+),(0x[0-9a-f]+),(0x[0-9a-f]+)\)/gi;
const callSites = [];
let m;
while ((m = callRegex.exec(src))) {
    callSites.push({
        full: m[0], seed: m[1].trim(),
        offset: parseInt(m[2]), length: parseInt(m[3]),
        pos: m.index, id: callSites.length
    });
}

// Parse simple seeds
const simpleRe = /^([A-Za-z_$]\w*)\[(0x[0-9a-f]+)\]\+(-?0x[0-9a-f]+)$/i;
for (const site of callSites) {
    const mm = site.seed.match(simpleRe);
    if (mm) {
        site.arrayName = mm[1];
        site.arrayIndex = parseInt(mm[2], 16);
        site.constant = parseInt(mm[3], 16);
        site.isSimple = true;
    }
}

// Extract function definitions with parameter info and body ranges
const funcDefRegex = /function\s+([A-Za-z_$]\w*)\s*\(([^)]*)\)\s*\{/g;
const funcDefs = [];
while ((m = funcDefRegex.exec(src))) {
    funcDefs.push({
        name: m[1], params: m[2], pos: m.index,
        bodyStart: m.index + m[0].length
    });
}
for (const fd of funcDefs) {
    let depth = 1, i = fd.bodyStart;
    while (i < src.length && depth > 0) {
        const ch = src[i];
        if (ch === '{') depth++;
        else if (ch === '}') depth--;
        else if (ch === '"' || ch === "'") {
            const q = ch; i++;
            while (i < src.length && src[i] !== q) { if (src[i] === '\\') i++; i++; }
        }
        i++;
    }
    fd.bodyEnd = i;
    fd.paramNames = fd.params.split(',').map(p => p.trim().replace(/=.*$/, '').trim());
}

// Map call sites to containing function
for (const site of callSites) {
    for (const fd of funcDefs) {
        if (site.pos >= fd.pos && site.pos < fd.bodyEnd) {
            site.containingFunc = fd;
            break;
        }
    }
}

// Extract and evaluate bytecode arrays at function call sites
function extractFirstArrayArg(callPos) {
    let i = src.indexOf('[', callPos);
    if (i < 0 || i > callPos + 200) return null;
    const arrayStart = i;
    let depth = 1;
    i++;
    while (i < src.length && depth > 0) {
        if (src[i] === '[') depth++;
        else if (src[i] === ']') depth--;
        else if (src[i] === '"' || src[i] === "'") {
            const q = src[i]; i++;
            while (i < src.length && src[i] !== q) { if (src[i] === '\\') i++; i++; }
        }
        i++;
    }
    return src.slice(arrayStart, i);
}

function evalArrayExpr(expr) {
    try {
        return new Function('mvkXs3r', 'return ' + expr)(mvkXs3r);
    } catch(e) { return null; }
}

const funcCallRegex = /([A-Za-z_$]\w*)\s*\(\s*\[/g;
const allCallSitesWithArrays = [];
while ((m = funcCallRegex.exec(src))) {
    const funcName = m[1];
    if (funcName === 'mvkXs3r' || funcName === 'function') continue;
    const arrayExpr = extractFirstArrayArg(m.index);
    if (!arrayExpr) continue;
    const array = evalArrayExpr(arrayExpr);
    if (!array || !Array.isArray(array)) continue;
    allCallSitesWithArrays.push({ funcName, callPos: m.index, array, arrayLength: array.length });
}

const callsByFunc = {};
for (const cs of allCallSitesWithArrays) {
    if (!callsByFunc[cs.funcName]) callsByFunc[cs.funcName] = [];
    callsByFunc[cs.funcName].push(cs);
}

// ================================================================
// STEP 1: VM execution for ground truth
// ================================================================
const noop = () => {};
function makeRequire() {
    return function req(name) {
        if (typeof name !== 'string') return {};
        if (name === 'os' || name === 'node:os') return { platform:()=>'linux', hostname:()=>'h', homedir:()=>'/home/u', type:()=>'Linux', release:()=>'5', cpus:()=>[{model:'X',speed:3000}], userInfo:()=>({username:'u',homedir:'/home/u'}), tmpdir:()=>'/tmp', arch:()=>'x64', networkInterfaces:()=>({eth0:[{address:'10.0.0.1',family:'IPv4',internal:false}]}), totalmem:()=>16e9, freemem:()=>8e9 };
        if (name === 'path' || name === 'node:path') return { join:(...a)=>a.join('/'), resolve:(...a)=>'/'+a.join('/'), dirname:p=>(p||'').replace(/[\/\\][^\/\\]*$/,'')||'.', basename:p=>(p||'').split(/[\/\\]/).pop()||'', extname:p=>{const m=(p||'').match(/\.[^.]+$/);return m?m[0]:'';}, sep:'/', delimiter:':' };
        if (name === 'fs' || name === 'node:fs') return { existsSync:()=>false, readFileSync:()=>Buffer.from(''), writeFileSync:noop, mkdirSync:noop, readdirSync:()=>[], unlinkSync:noop, appendFileSync:noop, copyFileSync:noop, statSync:()=>({isFile:()=>false,isDirectory:()=>false,size:0}), promises:{readFile:async()=>Buffer.from(''),writeFile:async()=>{},mkdir:async()=>{},readdir:async()=>[]} };
        if (name === 'child_process' || name === 'node:child_process') return { execSync:()=>Buffer.from('\n'), exec:(c,o,cb)=>{cb=cb||o;if(typeof cb==='function')cb(null,'','');}, spawn:()=>({on:noop,stdout:{on:noop},stderr:{on:noop},kill:noop,pid:1}), execFile:(f,a,o,cb)=>{cb=cb||o;if(typeof cb==='function')cb(null,'','');}, fork:()=>({on:noop,send:noop,kill:noop,pid:1}) };
        if (name === 'http'||name === 'https'||name === 'node:http'||name === 'node:https') return { request:()=>({on:noop,end:noop,write:noop,destroy:noop}), get:()=>({on:noop,end:noop}), Agent:class{constructor(){}} };
        if (name === 'crypto'||name === 'node:crypto') return { createHash:()=>({update:function(){return this;},digest:(e)=>e==='hex'?'a'.repeat(64):Buffer.alloc(32)}), randomBytes:(n)=>Buffer.alloc(n) };
        if (name === 'zlib'||name === 'node:zlib') return { gunzipSync:(b)=>Buffer.from(''), gzipSync:(b)=>Buffer.from(''), inflateSync:(b)=>Buffer.from(''), deflateSync:(b)=>Buffer.from(''), brotliDecompressSync:(b)=>Buffer.from(''), brotliCompressSync:(b)=>Buffer.from(''), createGunzip:()=>({on:noop,write:noop,end:noop,pipe:()=>({})}), createGzip:()=>({on:noop,write:noop,end:noop,pipe:()=>({})}) };
        if (name === 'url'||name === 'node:url') return { URL, URLSearchParams, parse:(u)=>new URL(u||'http://localhost'), format:(o)=>o.href||'' };
        const handler = { get:(t,p)=>{if(p===Symbol.toPrimitive)return()=>'';if(typeof p==='symbol')return undefined;if(p==='toString'||p==='valueOf')return()=>'';if(p==='then')return undefined;return new Proxy(function(){},handler);}, apply:()=>new Proxy(function(){},handler), construct:()=>new Proxy(function(){},handler), set:(t,p,v)=>{t[p]=v;return true;} };
        return new Proxy(function(){}, handler);
    };
}

const allDecoded = new Map(); // siteId → { str, source }

console.log('Running VM for ground truth...');
const meWAduDef = src.indexOf('function meWAdu(');
const partA = src.slice(0, meWAduDef);
const partB = src.slice(meWAduDef);
const sandbox = vm.createContext({
    String, Array, Object, Number, Boolean, Math, parseInt, parseFloat,
    RegExp, Date, Error, TypeError, RangeError, SyntaxError, ReferenceError, URIError,
    JSON, Uint8Array, Uint16Array, Uint32Array, Int8Array, Int16Array, Int32Array,
    Float32Array, Float64Array, ArrayBuffer, DataView,
    Promise, Symbol, Map, Set, WeakMap, WeakSet, Proxy, Reflect,
    Buffer, Function, isNaN, isFinite, undefined, NaN, Infinity,
    encodeURIComponent, decodeURIComponent, encodeURI, decodeURI,
    setTimeout:(fn)=>{try{if(typeof fn==='function')fn();}catch(e){}return 1;},
    clearTimeout:noop, setInterval:()=>1, clearInterval:noop,
    setImmediate:(fn)=>{try{if(typeof fn==='function')fn();}catch(e){}return 1;},
    clearImmediate:noop, queueMicrotask:(fn)=>{try{fn();}catch(e){}},
    TextDecoder:class{decode(b){return Buffer.from(b).toString('utf8');}},
    TextEncoder:class{encode(s){return new Uint8Array(Buffer.from(s));}},
    URL, URLSearchParams,
    console:{log:noop,warn:noop,error:noop,info:noop,debug:noop,trace:noop},
    global:{i:'A4',r:makeRequire(),m:undefined},
    require:makeRequire(), module:{exports:{},id:'.',paths:[]}, exports:{},
    __filename:'/tmp/inz.js', __dirname:'/tmp',
    process:{env:{},argv:['/usr/bin/node','/tmp/inz.js'],cwd:()=>'/tmp',platform:'linux',exit:noop,on:noop,removeListener:noop,off:noop,once:noop,nextTick:(fn)=>{try{fn();}catch(e){}},version:'v18.0.0',versions:{node:'18.0.0'},stdout:{write:noop},stderr:{write:noop},pid:12345,title:'node',execPath:'/usr/bin/node',hrtime:{bigint:()=>BigInt(0)},memoryUsage:()=>({heapUsed:0,heapTotal:0,rss:0}),uptime:()=>100},
});
sandbox.globalThis = sandbox;
sandbox.global.process = sandbox.process;
sandbox.global.Buffer = Buffer;
sandbox.global.console = sandbox.console;
sandbox.global.setTimeout = sandbox.setTimeout;
sandbox.global.TextDecoder = sandbox.TextDecoder;
sandbox.global.TextEncoder = sandbox.TextEncoder;
sandbox.global.URL = sandbox.URL;

const capturedCalls = [];
try {
    vm.runInContext(partA, sandbox, { timeout: 5000 });
    const origSkQSkV = sandbox.skQSkV;
    sandbox.skQSkV = function(seed, offset, length) {
        if (arguments.length === 2) return origSkQSkV.call(this, seed, offset);
        const result = decode(seed, offset, length);
        capturedCalls.push({ seed, offset, length, result });
        return result;
    };
    vm.runInContext(partB, sandbox, { timeout: 60000 });
} catch(e) {}
console.log('VM captured:', capturedCalls.length, 'calls,', new Set(capturedCalls.map(c=>c.result)).size, 'unique strings');

// Map VM results to sites by (offset,length)
const olToSites = new Map();
for (const site of callSites) {
    const key = site.offset + ',' + site.length;
    if (!olToSites.has(key)) olToSites.set(key, []);
    olToSites.get(key).push(site);
}
for (const call of capturedCalls) {
    const key = call.offset + ',' + call.length;
    const sites = olToSites.get(key);
    if (sites) for (const site of sites) {
        if (!allDecoded.has(site.id)) {
            allDecoded.set(site.id, { str: call.result, source: 'vm' });
        }
    }
}
console.log('After VM:', allDecoded.size, 'resolved');

// ================================================================
// STEP 2: Static resolution — ONLY consistent across call sites
// ================================================================
let consistentCount = 0;
let inconsistentCount = 0;

for (const fd of funcDefs) {
    const firstParam = fd.paramNames[0];
    if (!firstParam) continue;

    const innerSites = callSites.filter(s =>
        s.isSimple && s.arrayName === firstParam &&
        s.pos >= fd.pos && s.pos < fd.bodyEnd &&
        !allDecoded.has(s.id)
    );
    if (innerSites.length === 0) continue;

    const funcCalls = callsByFunc[fd.name] || [];
    const externalCalls = funcCalls.filter(c => c.callPos < fd.pos || c.callPos >= fd.bodyEnd);
    if (externalCalls.length === 0) continue;

    for (const site of innerSites) {
        const idx = site.arrayIndex;
        const strings = new Set();
        let lastStr = null;

        for (const call of externalCalls) {
            if (idx < call.array.length) {
                const elementVal = call.array[idx];
                const seed = (elementVal + site.constant) | 0;
                const str = decode(seed, site.offset, site.length);
                strings.add(str);
                lastStr = str;
            }
        }

        if (strings.size === 1 && lastStr !== null) {
            allDecoded.set(site.id, { str: lastStr, source: 'static-consistent' });
            consistentCount++;
        } else if (strings.size > 1) {
            inconsistentCount++;
        }
    }
}
console.log('Consistent static:', consistentCount);
console.log('Inconsistent (skipped):', inconsistentCount);
console.log('Total resolved:', allDecoded.size, '/', callSites.length,
    '(' + (allDecoded.size/callSites.length*100).toFixed(1) + '%)');

// ================================================================
// STEP 3: Verify — do VM results match static resolutions?
// ================================================================
let verified = 0, mismatched = 0;
for (const call of capturedCalls) {
    const key = call.offset + ',' + call.length;
    const sites = olToSites.get(key);
    if (sites) {
        for (const site of sites) {
            if (site.isSimple && site.containingFunc) {
                const fd = site.containingFunc;
                const firstParam = fd.paramNames[0];
                if (site.arrayName === firstParam) {
                    // Also compute via static method
                    const funcCalls = callsByFunc[fd.name] || [];
                    const externalCalls = funcCalls.filter(c => c.callPos < fd.pos || c.callPos >= fd.bodyEnd);
                    for (const ec of externalCalls) {
                        if (site.arrayIndex < ec.array.length) {
                            const seed = (ec.array[site.arrayIndex] + site.constant) | 0;
                            const staticStr = decode(seed, site.offset, site.length);
                            if (staticStr === call.result) verified++;
                            else { mismatched++; if (mismatched <= 5) console.log('MISMATCH:', call.result, '!=', staticStr, 'site:', site.seed); }
                            break;
                        }
                    }
                }
            }
        }
    }
}
console.log('\nVerification: matched:', verified, 'mismatched:', mismatched);

// ================================================================
// STEP 4: Replace in source
// ================================================================
let output = src;
const sortedSites = [...callSites].sort((a, b) => b.pos - a.pos);
let replacedCount = 0;
for (const site of sortedSites) {
    const decoded = allDecoded.get(site.id);
    if (decoded) {
        output = output.slice(0, site.pos) + JSON.stringify(decoded.str) + output.slice(site.pos + site.full.length);
        replacedCount++;
    }
}

fs.writeFileSync(__dirname + '/output/inz_deobfuscated.js', output);

// Save string map with metadata
const siteMap = {};
for (const [id, data] of allDecoded) siteMap[id] = data;
fs.writeFileSync(__dirname + '/inz_string_map.json', JSON.stringify(siteMap, null, 2));

console.log('\nReplaced:', replacedCount);
console.log('Output:', output.length, 'chars');

// ================================================================
// STEP 5: Analyze the internal property namespace
// ================================================================
console.log('\n=== Property name analysis ===');
const propCounts = {};
for (const [id, data] of allDecoded) {
    const s = data.str;
    if (/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(s)) {
        propCounts[s] = (propCounts[s] || 0) + 1;
    }
}
const propSorted = Object.entries(propCounts).sort((a,b) => b[1]-a[1]);
console.log('Top 30 property-like strings:');
propSorted.slice(0, 30).forEach(([s, c]) => console.log('  ' + c + 'x  ' + s));

// All unique decoded strings
const allStrs = new Set();
for (const [id, data] of allDecoded) allStrs.add(data.str);
console.log('\nTotal unique decoded strings:', allStrs.size);

// Known JS/Node identifiers
const knownAPIs = [...allStrs].filter(s => /^(require|exports|module|process|console|Buffer|setTimeout|setInterval|clearTimeout|clearInterval|Promise|Error|TypeError|Array|Object|String|Number|Boolean|Function|Symbol|Proxy|Reflect|RegExp|Map|Set|JSON|Math|Date|parseInt|parseFloat|eval|prototype|constructor|toString|valueOf|length|push|pop|shift|unshift|splice|slice|concat|join|reverse|sort|filter|map|reduce|forEach|indexOf|includes|find|keys|values|entries|assign|create|freeze|defineProperty|apply|call|bind|then|catch|finally|resolve|reject|all|from|of|isArray|startsWith|endsWith|replace|split|trim|match|test|exec|charCodeAt|charAt|substring|toUpperCase|toLowerCase|padStart|padEnd|repeat|readFileSync|writeFileSync|existsSync|mkdirSync|readdirSync|statSync|unlinkSync|readFile|writeFile|mkdir|readdir|on|emit|once|pipe|stdin|stdout|stderr|argv|env|cwd|exit|platform|arch|version|pid|spawn|exec|execSync|execFile|fork|request|get|createServer|listen|connect|end|destroy|setHeader|writeHead|statusCode|url|method|headers|createHash|update|digest|randomBytes|encode|decode|TextEncoder|TextDecoder|URL|URLSearchParams|Uint8Array|ArrayBuffer|DataView|Buffer|fromCodePoint)$/.test(s));
console.log('\nKnown API names:', knownAPIs.sort().join(', '));

// Module imports
const moduleStrs = [...allStrs].filter(s => s.startsWith('node:'));
console.log('\nNode module imports:', moduleStrs.sort().join(', '));

// Source breakdown
const sources = { vm: 0, 'static-consistent': 0 };
for (const [id, data] of allDecoded) {
    sources[data.source] = (sources[data.source] || 0) + 1;
}
console.log('\nResolution sources:', JSON.stringify(sources));

// Coverage by array name
const coverageByArr = {};
for (const site of callSites) {
    if (!site.isSimple) {
        if (!coverageByArr['_complex_']) coverageByArr['_complex_'] = { total: 0, resolved: 0 };
        coverageByArr['_complex_'].total++;
        if (allDecoded.has(site.id)) coverageByArr['_complex_'].resolved++;
        continue;
    }
    const arr = site.arrayName;
    if (!coverageByArr[arr]) coverageByArr[arr] = { total: 0, resolved: 0 };
    coverageByArr[arr].total++;
    if (allDecoded.has(site.id)) coverageByArr[arr].resolved++;
}
console.log('\nCoverage by array name:');
for (const [arr, stat] of Object.entries(coverageByArr).sort((a,b) => b[1].total - a[1].total)) {
    console.log(`  ${arr}: ${stat.resolved}/${stat.total} (${(stat.resolved/stat.total*100).toFixed(0)}%)`);
}
