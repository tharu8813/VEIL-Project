// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { makeCandidateSbom,pin } from '../../scripts/cef-candidate-sbom.mjs';
import { reportCefReadiness } from '../../scripts/cef-release-readiness.mjs';

const commit='b'.repeat(40);
const license={bytes:12,sha256:'c'.repeat(64)};
function fixture() {
    const files=['veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat','resources.pak','locales/en-US.pak'].map(path=>({
        path,bytes:10,sha256:'a'.repeat(64),origin:path==='veil-cef-product.dll'?'veil-build':'cef-distribution',
        distributionPath:path==='veil-cef-product.dll'?null:path==='veil-cef-product.exe'?'Release/bootstrap.exe':'Resources/'+path
    }));
    const observation={kind:'cef-unsigned-build-observation',format:1,architecture:'win-x64',installable:false,startupEnabled:false,
        runtimeStatus:'NOT RUN',licenseReview:'NOT RUN',completeSbom:false,cefArchiveName:pin.archive,cefArchiveSha256:pin.sha256,
        license:{path:'CEF-LICENSE.txt',...license},fileCount:6,payloadBytes:60,distributionPayloadBytes:50,files};
    return {observation,sbom:makeCandidateSbom(observation,license,commit,pin)};
}
test('valid unsigned evidence cannot approve release or any Alpha criterion',()=>{
    const {observation,sbom}=fixture();
    const before=JSON.stringify({observation,sbom});
    const report=reportCefReadiness(commit,observation,license,sbom);
    assert.equal(report.decision,'BLOCKED');
    assert.equal(report.alphaCriteria.length,18);
    assert.equal(new Set(report.alphaCriteria.map(g=>g.id)).size,18);
    assert.ok(report.alphaCriteria.every(g=>g.status==='NOT RUN'));
    assert.ok(report.observations.every(g=>g.status==='CONSISTENT'));
    for(const flag of ['installable','startupEnabled','releaseApproved','actualEvidenceVerified']) assert.equal(report[flag],false);
    assert.equal(JSON.stringify({observation,sbom}),before);
});
const mutations=[
    (o,b)=>b.compositions[0].aggregate='complete',
    (o,b)=>b.components.pop(),
    (o,b)=>b.metadata.properties.find(p=>p.name==='veil:sourceCommit').value='d'.repeat(40),
    (o,b)=>b.components[0].hashes[0].content='d'.repeat(64),
    (o,b)=>b.releaseApproved=true,
    (o,b)=>o.payloadBytes++,
    (o,b)=>o.installable=true,
    (o,b)=>o.license.sha256='d'.repeat(64)
];
for(const [index,mutate] of mutations.entries()) test('reject inconsistent evidence '+index,()=>{
    const {observation,sbom}=fixture(); mutate(observation,sbom);
    assert.throws(()=>reportCefReadiness(commit,observation,license,sbom));
});
test('reject wrong license and build SHA',()=>{
    const {observation,sbom}=fixture();
    assert.throws(()=>reportCefReadiness(commit,observation,{...license,bytes:13},sbom));
    assert.throws(()=>reportCefReadiness('d'.repeat(40),observation,license,sbom));
});
