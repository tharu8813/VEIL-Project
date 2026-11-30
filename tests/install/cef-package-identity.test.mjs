// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { pin } from '../../scripts/cef-engine-pin.mjs';
import { makeCandidateSbom } from '../../scripts/cef-candidate-sbom.mjs';
import { deriveCandidateIdentity,reviewCandidateUpdate,reviewCandidateRemoval } from '../../scripts/cef-package-identity.mjs';

const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const buf=value=>Buffer.from(JSON.stringify(value));
const nextPin={cef:'159.0.0+g1234567',chromium:'159.0.1.1',
    archive:'cef_binary_159.0.0+g1234567+chromium-159.0.1.1_windows64_minimal.tar.bz2',sha256:'b'.repeat(64)};
function fixture(p=pin,commit='c'.repeat(40)) {
    const licenseBytes=Buffer.from('synthetic license');
    const license={bytes:licenseBytes.length,sha256:digest(licenseBytes)};
    const files=['veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat','resources.pak','locales/en-US.pak'].map(path=>({
        path,bytes:10,sha256:'a'.repeat(64),origin:path==='veil-cef-product.dll'?'veil-build':'cef-distribution',
        distributionPath:path==='veil-cef-product.dll'?null:path==='veil-cef-product.exe'?'Release/bootstrap.exe':'Resources/'+path
    }));
    const observation={kind:'cef-unsigned-build-observation',format:1,architecture:'win-x64',installable:false,startupEnabled:false,
        runtimeStatus:'NOT RUN',licenseReview:'NOT RUN',completeSbom:false,sourceCommit:commit,
        cefArchiveName:p.archive,cefArchiveSha256:p.sha256,license:{path:'CEF-LICENSE.txt',...license},
        fileCount:6,payloadBytes:60,distributionPayloadBytes:50,files};
    return {commit,pin:p,observationBytes:buf(observation),licenseBytes,sbomBytes:buf(makeCandidateSbom(observation,license,commit,p))};
}
test('same exact bytes yield stable development identity, no authority',()=>{
    const f=fixture(),id=deriveCandidateIdentity(f);
    assert.deepEqual(id,deriveCandidateIdentity(f));
    assert.match(id.evidenceId,/^[a-f0-9]{64}$/);
    assert.equal(id.observationSha256,digest(f.observationBytes));
    assert.equal(id.sbomSha256,digest(f.sbomBytes));
    assert.equal(id.licenseSha256,digest(f.licenseBytes));
    for(const flag of ['installable','startupEnabled','releaseApproved','actualEvidenceVerified']) assert.equal(id[flag],false);
});
test('exact byte identity changes even with harmless formatting',()=>{
    const f=fixture();
    const changed={...f,sbomBytes:Buffer.concat([f.sbomBytes,Buffer.from('\n')])};
    assert.notEqual(deriveCandidateIdentity(f).evidenceId,deriveCandidateIdentity(changed).evidenceId);
});
const mutations=[
    f=>({...f,commit:'d'.repeat(40)}),
    f=>({...f,pin:nextPin}),
    f=>({...f,licenseBytes:Buffer.from('tampered license')}),
    f=>({...f,sbomBytes:fixture(pin,'d'.repeat(40)).sbomBytes}),
    f=>({...f,observationBytes:fixture(pin,'d'.repeat(40)).observationBytes}),
    f=>({...f,observationBytes:Buffer.from('{}')}),
    f=>({...f,sbomBytes:Buffer.alloc(0)})
];
for(const [i,mutate] of mutations.entries())test('reject mixed evidence '+i,()=>{
    assert.throws(()=>deriveCandidateIdentity(mutate(fixture())));
});
function updateFixture(){
    const current=fixture(),proposed=fixture(nextPin,'d'.repeat(40));
    const oldManifest=deriveCandidateIdentity(current).evidenceId,newManifest=deriveCandidateIdentity(proposed).evidenceId;
    const intent={transactionId:'1'.repeat(64),oldManifest,newManifest,oldRegistration:'2'.repeat(64),newRegistration:'3'.repeat(64),
        currentPin:pin,proposedPin:nextPin};
    const journal=[{phase:'prepared',transactionId:intent.transactionId,oldManifest,newManifest,
        oldRegistration:intent.oldRegistration,newRegistration:intent.newRegistration,oldArchive:pin.archive,newArchive:nextPin.archive,
        oldArchiveHash:pin.sha256,newArchiveHash:nextPin.sha256}];
    const observed={active:oldManifest,staged:newManifest,previous:null,registration:intent.oldRegistration,
        brokerStopped:true,profileDetached:true,exclusiveMaintenance:true,activation:'never-attempted',commitMarker:'absent'};
    return {current,proposed,intent,journal,observed};
}
test('update review requires exact old and new evidence identities',()=>{
    const {current,proposed,intent,journal,observed}=updateFixture();
    const out=reviewCandidateUpdate(current,proposed,intent,journal,observed);
    assert.equal(out.decision,'REVIEW_PREACTIVATION_RESTORE_DISABLED');
    assert.equal(out.startupEnabled,false);
    assert.equal(reviewCandidateUpdate(current,fixture(nextPin,'e'.repeat(40)),intent,journal,observed).reason,'CANDIDATE_IDENTITY_MISMATCH');
    assert.equal(reviewCandidateUpdate(current,proposed,{...intent,currentPin:nextPin},journal,observed).reason,'CANDIDATE_IDENTITY_MISMATCH');
    assert.equal(reviewCandidateUpdate(current,proposed,intent,[],observed).decision,'HOLD');
    assert.equal(reviewCandidateUpdate(current,mutations[2](proposed),intent,journal,observed).reason,'INVALID_UNSIGNED_EVIDENCE');
});
test('removal review binds candidate and preserves recovery identities',()=>{
    const f=fixture(),manifest=deriveCandidateIdentity(f).evidenceId;
    const intent={scope:'isolated-cef-candidate',transactionId:'1'.repeat(64),manifest,serviceIdentity:'2'.repeat(64),
        registration:'3'.repeat(64),profileIdentity:'4'.repeat(64),libraryAnchor:'5'.repeat(64),pin};
    const {pin:unused,...fields}=intent;
    const journal=[{...fields,phase:'prepared',archive:pin.archive,archiveSha256:pin.sha256}];
    const observed={serviceIdentity:intent.serviceIdentity,serviceState:'disabled-stopped',active:manifest,retained:null,
        registration:intent.registration,profileIdentity:intent.profileIdentity,libraryAnchor:intent.libraryAnchor,
        recoveryMaterialRetained:true,exclusiveMaintenance:true,profileDetached:true,noCefProcesses:true,
        candidateOnlyOwnership:true,noOtherTransaction:true,webView2Untouched:true,commitMarker:'absent'};
    const out=reviewCandidateRemoval(f,intent,journal,observed);
    assert.equal(out.decision,'REVIEW_DISABLED_RECOVERY_OR_CONTINUATION');
    assert.equal(out.deleteProfile,false);
    assert.equal(out.preserveLibraryAnchor,true);
    assert.equal(reviewCandidateRemoval(fixture(pin,'d'.repeat(40)),intent,journal,observed).reason,'CANDIDATE_IDENTITY_MISMATCH');
    assert.equal(reviewCandidateRemoval(f,intent,journal,{...observed,profileDetached:false}).decision,'HOLD');
});
