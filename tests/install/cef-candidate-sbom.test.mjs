// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { makeCandidateSbom, pin } from '../../scripts/cef-candidate-sbom.mjs';

const fixture = ()=>{const files=['veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat','resources.pak','locales/en-US.pak'].map(path=>({path,bytes:10,sha256:'a'.repeat(64),origin:path==='veil-cef-product.dll'?'veil-build':'cef-distribution',distributionPath:path==='veil-cef-product.dll'?null:path==='veil-cef-product.exe'?'Release/bootstrap.exe':'Resources/'+path}));return {kind:'cef-unsigned-build-observation',format:1,architecture:'win-x64',installable:false,startupEnabled:false,runtimeStatus:'NOT RUN',licenseReview:'NOT RUN',completeSbom:false,cefArchiveName:pin.archive,cefArchiveSha256:pin.sha256,license:{path:'CEF-LICENSE.txt',bytes:9,sha256:'b'.repeat(64)},fileCount:6,payloadBytes:60,distributionPayloadBytes:50,files}};
const license = {"bytes":9,"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, commit = "cccccccccccccccccccccccccccccccccccccccc";
test('CEF candidate pin remains aligned with build script', () => {
    const build = readFileSync(new URL('../../scripts/build-cef-smoke.ps1', import.meta.url), 'utf8');
    assert.ok(build.includes("$name = '" + pin.archive.replace(/\.tar\.bz2$/, '') + "'"));
    assert.ok(build.includes("$expectedSha256 = '" + pin.sha256 + "'"));
});
test('partial candidate SBOM retains exact file inventory and incomplete scope', () => {
    const bom = makeCandidateSbom(fixture(), license, commit, pin);
    assert.equal(bom.bomFormat, 'CycloneDX');
    assert.equal(bom.components.length, 8);
    assert.equal(bom.compositions[0].aggregate, 'incomplete');
    assert.equal(bom.components.filter(c => c.type === 'file').length, 6);
    assert.equal(bom.components[0].version, pin.cef);
    assert.equal(bom.components[1].version, pin.chromium);
    assert.equal(bom.components[0].properties.find(p => p.name === 'veil:licenseEvidenceSha256').value, license.sha256);
    assert.ok(!bom.components.some(c => c.licenses));
    assert.deepEqual(makeCandidateSbom(fixture(), license, commit, pin), bom);
});
const mutations = [
    o=>o.installable=true,
    o=>o.startupEnabled=true,
    o=>o.completeSbom=true,
    o=>o.licenseReview='PASS',
    o=>o.cefArchiveSha256='0'.repeat(64),
    o=>o.license.sha256='c'.repeat(64),
    o=>o.files[0].path='../bad.exe',
    o=>o.files[1].path=o.files[0].path.toUpperCase(),
    o=>o.files[0].distributionPath='Release/wrong.exe',
    o=>o.files[1].origin='cef-distribution',
    o=>o.files[2].sha256='bad',
    o=>o.files[2].bytes=0,
    o=>o.payloadBytes++,
    o=>o.distributionPayloadBytes++,
    o=>o.files[5].path='locales/en-GB.pak',
    o=>o.fileCount--
];
for (const [index, mutate] of mutations.entries()) test('reject mutated observation ' + index, () => {
    const o = fixture(); mutate(o);
    assert.throws(() => makeCandidateSbom(o, license, commit, pin));
});
test('reject mismatched license bytes and build SHA', () => {
    assert.throws(() => makeCandidateSbom(fixture(), { ...license, bytes: 8 }, commit, pin));
    assert.throws(() => makeCandidateSbom(fixture(), license, 'main', pin));
});
