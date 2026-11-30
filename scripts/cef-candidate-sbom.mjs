// SPDX-License-Identifier: MPL-2.0
// Development evidence only. Never substitute this partial inventory for the product SBOM.
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const pin = Object.freeze({
    "cef": "158.0.6+g23f1736",
    "chromium": "158.0.8127.89",
    "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
    "sha256": "1da0b9fe0e915bd41448939f944003d848f8d9e4d15c7d85d7a17cce656b1a9a"
});

export function makeCandidateSbom(o, license, commit, pin) {
    const require = (condition, message) => { if (!condition) throw new Error(message); };
    const hash = x => typeof x === 'string' && /^[a-fA-F0-9]{64}$/.test(x);
    const size = x => Number.isSafeInteger(x) && x > 0;
    const safePath = x => typeof x === 'string' && x.length <= 240 && x.split('/').every(part =>
        /^[A-Za-z0-9_.-]+$/.test(part) && !part.endsWith('.') &&
        !/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(part));
    require(typeof commit === 'string' && /^[a-f0-9]{40}$/.test(commit), 'Invalid build commit');
    require(o && o.kind === 'cef-unsigned-build-observation' && o.format === 1 && o.architecture === 'win-x64' &&
        o.installable === false && o.startupEnabled === false && o.runtimeStatus === 'NOT RUN' &&
        o.licenseReview === 'NOT RUN' && o.completeSbom === false, 'Invalid observation scope');
    require(o.cefArchiveName === pin.archive && o.cefArchiveSha256 === pin.sha256, 'Unexpected CEF archive pin');
    require(o.license?.path === 'CEF-LICENSE.txt' && size(o.license.bytes) && hash(o.license.sha256) &&
        license?.bytes === o.license.bytes && hash(license.sha256) &&
        license.sha256.toLowerCase() === o.license.sha256.toLowerCase(), 'License evidence mismatch');
    require(Array.isArray(o.files) && o.files.length >= 6 && o.files.length <= 4096 &&
        o.fileCount === o.files.length, 'Invalid file count');
    const paths = new Set(), sources = new Set();
    let total = 0, runtime = 0, own = 0;
    const prop = (name, value) => ({ name: 'veil:' + name, value: String(value) });
    const components = [];
    for (const file of o.files) {
        require(file && safePath(file.path) && size(file.bytes) && hash(file.sha256), 'Invalid file record');
        const key = file.path.toLowerCase();
        require(!paths.has(key), 'Duplicate file path');
        paths.add(key);
        require(/\.(exe|dll|pak|dat|bin|json|txt)$/i.test(file.path) &&
            (!/\.exe$/i.test(file.path) || file.path === 'veil-cef-product.exe') &&
            !/(^|\/)(veil-cef-smoke|veil-cef-wpf|veil\.cef\.wpfsmoke|veil-cef-.*-test)([./-]|$)/i.test(file.path),
            'Unexpected candidate file');
        if (file.path === 'veil-cef-product.dll') {
            require(file.origin === 'veil-build' && file.distributionPath === null, 'Invalid VEIL build origin');
            own++;
        } else {
            require(file.origin === 'cef-distribution' && safePath(file.distributionPath) &&
                (file.path === 'veil-cef-product.exe' ? file.distributionPath === 'Release/bootstrap.exe' :
                    ['Release/' + file.path, 'Resources/' + file.path].includes(file.distributionPath)),
                'Invalid distribution mapping');
            const source = file.distributionPath.toLowerCase();
            require(!sources.has(source), 'Duplicate distribution source');
            sources.add(source);
            runtime += file.bytes;
        }
        total += file.bytes;
        require(Number.isSafeInteger(total) && Number.isSafeInteger(runtime), 'Invalid aggregate bytes');
        components.push({ type: 'file', 'bom-ref': 'file:' + file.path, name: file.path,
            hashes: [{ alg: 'SHA-256', content: file.sha256.toLowerCase() }],
            properties: [prop('bytes', file.bytes), prop('origin', file.origin),
                ...(file.distributionPath ? [prop('distributionPath', file.distributionPath)] : [])] });
    }
    for (const name of ['veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat','resources.pak','locales/en-US.pak'])
        require(o.files.some(file => file.path === name), 'Missing exact required file: ' + name);
    require(own === 1 && total === o.payloadBytes && runtime === o.distributionPayloadBytes, 'Invalid aggregate totals');
    components.sort((a,b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    return {
        bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
        metadata: {
            component: { type: 'application', 'bom-ref': 'veil-cef-candidate', name: 'VEIL CEF unsigned candidate', version: commit },
            properties: [prop('scope','unsigned-candidate-only'), prop('sourceCommit',commit),
                prop('installable',false), prop('startupEnabled',false), prop('runtimeStatus','NOT RUN'),
                prop('completeSbom',false), prop('licenseReview','NOT RUN'), prop('payloadBytes',total),
                prop('distributionPayloadBytes',runtime), prop('fileCount',o.fileCount)]
        },
        components: [
            { type: 'library', 'bom-ref': 'cef-distribution', name: 'Chromium Embedded Framework', version: pin.cef,
                hashes: [{ alg:'SHA-256', content:pin.sha256 }],
                properties: [prop('hashScope','upstream compressed archive'),prop('archiveName',pin.archive),
                    prop('licenseEvidencePath','CEF-LICENSE.txt'),prop('licenseEvidenceSha256',license.sha256.toLowerCase()),
                    prop('licenseEvidenceBytes',license.bytes),prop('licenseReview','NOT RUN')] },
            { type: 'library', 'bom-ref': 'chromium', name: 'Chromium', version: pin.chromium,
                properties: [prop('origin','embedded in pinned CEF distribution'),prop('transitiveInventory','NOT RUN')] },
            ...components
        ],
        compositions: [{ aggregate:'incomplete', assemblies:['veil-cef-candidate','cef-distribution','chromium'] }]
    };
}

function readBounded(path, limit) {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.size <= 0 || stat.size > limit) throw new Error('Invalid evidence file: ' + path);
    const bytes = readFileSync(path);
    if (bytes.length !== stat.size) throw new Error('Evidence changed while reading');
    return bytes;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const [observationPath, licensePath, outputPath, commit, ...extra] = process.argv.slice(2);
    if (!observationPath || !licensePath || !outputPath || !commit || extra.length)
        throw new Error('Usage: node scripts/cef-candidate-sbom.mjs <observation.json> <CEF-LICENSE.txt> <new-output.cdx.json> <build-sha>');
    const observation = JSON.parse(readBounded(observationPath, 4 * 1024 * 1024).toString('utf8'));
    const license = readBounded(licensePath, 16 * 1024 * 1024);
    const bom = makeCandidateSbom(observation, { bytes: license.length,
        sha256: createHash('sha256').update(license).digest('hex') }, commit, pin);
    writeFileSync(outputPath, JSON.stringify(bom, null, 2) + '\n', { flag: 'wx' });
    console.log('PASS: partial CEF candidate SBOM (' + observation.fileCount + ' files); license review and complete SBOM NOT RUN.');
}
