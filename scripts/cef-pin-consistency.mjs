// SPDX-License-Identifier: MPL-2.0
import { readFileSync } from 'node:fs';
import { pin } from './cef-engine-pin.mjs';

const specs = [
    [
        "scripts/build-cef-smoke.ps1",
        [
            "$name = '@stem@'",
            "$expectedSha256 = '@hash@'"
        ],
        1,
        1
    ],
    [
        "scripts/cef-candidate-evidence.ps1",
        [
            "cefArchiveSha256='@hash@'",
            "$manifest.cefArchiveSha256 -cne '@hash@'"
        ],
        2,
        0
    ],
    [
        "scripts/package-cef-nested-smoke.ps1",
        [
            "$cefName = '@stem@'",
            "cefArchiveSha256 = '@hash@'"
        ],
        1,
        1
    ],
    [
        "scripts/run-cef-nested-bundle.ps1",
        [
            "$manifest.cefArchiveSha256 -cne '@hash@'"
        ],
        1,
        0
    ],
    [
        "scripts/check-cef-nested-evidence.mjs",
        [
            "const archive = '@hash@';"
        ],
        1,
        0
    ],
    [
        "apps/desktop/Engine/CefRuntimeRegistrationLease.cs",
        [
            "private const string ArchiveHash = \"@hash@\";"
        ],
        1,
        0
    ],
    [
        "tests/security/CefRuntimeFileCheck/Program.cs",
        [
            "cefArchiveSha256 = \"@hash@\",",
            "registration.Replace(\"@hash@\","
        ],
        2,
        0
    ],
    [
        "tests/cef/nested-evidence.test.mjs",
        [
            "cefArchiveSha256: '@hash@',"
        ],
        1,
        0
    ],
    [
        "apps/cef-smoke/README.md",
        [
            "Use `@archive@`",
            "Observed SHA-256 `@hash@`"
        ],
        1,
        3
    ]
];
export function verifyPinConsumers(configuredPin,sources,specs) {
    const {cef,chromium,archive,sha256}=configuredPin;
    if (!/^[1-9]\d*\.\d+\.\d+\+g[a-f0-9]{7,40}$/.test(cef) ||
        !/^[1-9]\d*\.\d+\.\d+\.\d+$/.test(chromium) ||
        cef.split('.')[0]!==chromium.split('.')[0] ||
        !/^[a-f0-9]{64}$/.test(sha256) || /^0{64}$/.test(sha256) ||
        archive!==`cef_binary_${cef}+chromium-${chromium}_windows64_minimal.tar.bz2`)
        throw Error('Invalid canonical CEF pin');
    const stem=archive.slice(0,-8);
    const count=(source,fragment)=>source.split(fragment).length-1;
    const failures=[];
    for(const [path,anchors,hashCount,stemCount] of specs) {
        const source=sources[path];
        if(typeof source!=='string') {failures.push(path+': missing source');continue;}
        for(const pattern of anchors) {
            const literal=pattern.replaceAll('@stem@',stem).replaceAll('@archive@',archive).replaceAll('@hash@',sha256);
            if(count(source,literal)!==1) failures.push(path+': expected exactly one '+literal);
        }
        if(count(source,sha256)!==hashCount || count(source,stem)!==stemCount)
            failures.push(path+': unexpected pin occurrence count');
    }
    if(failures.length) throw Error('CEF pin consumer mismatch:\n'+failures.join('\n'));
    return specs.length;
}

export function readPinConsumerSources() {
    return Object.fromEntries(specs.map(([path])=>[path,readFileSync(new URL('../'+path,import.meta.url),'utf8')]));
}
export function checkPinConsumers(sources=readPinConsumerSources(),configuredPin=pin) {
    return verifyPinConsumers(configuredPin,sources,specs);
}
