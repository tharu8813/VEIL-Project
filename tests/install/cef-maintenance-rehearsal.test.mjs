// SPDX-License-Identifier: MPL-2.0
// Test-only filesystem rehearsal. All paths are owned by a fresh temp fixture.
// No installed package, service, registry, protected volume or browser is accessed.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtempSync,mkdirSync,writeFileSync,readFileSync,readdirSync,lstatSync,
    existsSync,renameSync,cpSync,rmSync,unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pin } from '../../scripts/cef-engine-pin.mjs';
import { makeCandidateSbom } from '../../scripts/cef-candidate-sbom.mjs';
import { deriveCandidateIdentity,reviewCandidateUpdate,reviewCandidateRemoval } from '../../scripts/cef-package-identity.mjs';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const json=value=>Buffer.from(JSON.stringify(value));
const nextPin={cef:'159.0.0+g1234567',chromium:'159.0.1.1',
    archive:'cef_binary_159.0.0+g1234567+chromium-159.0.1.1_windows64_minimal.tar.bz2',sha256:'b'.repeat(64)};
const files=['veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat','resources.pak','locales/en-US.pak'];

function writeNew(path,bytes) { writeFileSync(path,bytes,{flag:'wx'}); }
function readRegular(path) {
    assert.ok(lstatSync(path).isFile(),'fixture entry must be a regular file');
    return readFileSync(path);
}
function scan(root,prefix='') {
    assert.ok(lstatSync(root).isDirectory(),'fixture directory required');
    const names=[];
    for(const name of readdirSync(root)) {
        const path=join(root,name),relative=prefix+name,stat=lstatSync(path);
        if(stat.isDirectory()) names.push(...scan(path,relative+'/'));
        else { assert.ok(stat.isFile(),'non-regular fixture entry'); names.push(relative); }
    }
    return names.sort();
}
function createCandidate(dir,p,commit) {
    mkdirSync(dir); mkdirSync(join(dir,'payload')); mkdirSync(join(dir,'payload','locales'));
    const licenseBytes=Buffer.from('fixture-only license '+commit);
    const license={bytes:licenseBytes.length,sha256:hash(licenseBytes)};
    const records=files.map(path=>{
        const bytes=Buffer.from('NOT EXECUTABLE: '+commit+' '+path);
        writeNew(join(dir,'payload',path),bytes);
        return {path,bytes:bytes.length,sha256:hash(bytes),
            origin:path==='veil-cef-product.dll'?'veil-build':'cef-distribution',
            distributionPath:path==='veil-cef-product.dll'?null:path==='veil-cef-product.exe'?'Release/bootstrap.exe':'Resources/'+path};
    });
    const observation={kind:'cef-unsigned-build-observation',format:1,architecture:'win-x64',installable:false,startupEnabled:false,
        runtimeStatus:'NOT RUN',licenseReview:'NOT RUN',completeSbom:false,sourceCommit:commit,
        cefArchiveName:p.archive,cefArchiveSha256:p.sha256,license:{path:'CEF-LICENSE.txt',...license},
        fileCount:records.length,payloadBytes:records.reduce((n,f)=>n+f.bytes,0),
        distributionPayloadBytes:records.filter(f=>f.origin==='cef-distribution').reduce((n,f)=>n+f.bytes,0),files:records};
    writeNew(join(dir,'observation.json'),json(observation));
    writeNew(join(dir,'CEF-LICENSE.txt'),licenseBytes);
    writeNew(join(dir,'partial.cdx.json'),json(makeCandidateSbom(observation,license,commit,p)));
}
function loadCandidate(dir,p,commit) {
    const evidence={pin:p,commit,observationBytes:readRegular(join(dir,'observation.json')),
        licenseBytes:readRegular(join(dir,'CEF-LICENSE.txt')),sbomBytes:readRegular(join(dir,'partial.cdx.json'))};
    const id=deriveCandidateIdentity(evidence);
    const observation=JSON.parse(evidence.observationBytes);
    assert.deepEqual(scan(dir),['CEF-LICENSE.txt','observation.json','partial.cdx.json',...files.map(x=>'payload/'+x)].sort());
    for(const f of observation.files) {
        const bytes=readRegular(join(dir,'payload',f.path));
        assert.equal(bytes.length,f.bytes);
        assert.equal(hash(bytes),f.sha256);
    }
    return {evidence,id:id.evidenceId};
}
function fixture(t) {
    const root=mkdtempSync(join(tmpdir(),'veil-cef-rehearsal-'));
    t.after(()=>rmSync(root,{recursive:true,force:true}));
    const p=name=>join(root,name);
    const oldCommit='c'.repeat(40),newCommit='d'.repeat(40);
    createCandidate(p('old-reference'),pin,oldCommit);
    createCandidate(p('new-reference'),nextPin,newCommit);
    const old=loadCandidate(p('old-reference'),pin,oldCommit);
    const next=loadCandidate(p('new-reference'),nextPin,newCommit);
    // Initial installation rehearsal: copy only into the fresh isolated staging root.
    cpSync(p('old-reference'),p('initial-stage'),{recursive:true,errorOnExist:true,force:false});
    assert.equal(loadCandidate(p('initial-stage'),pin,oldCommit).id,old.id);
    renameSync(p('initial-stage'),p('active'));
    cpSync(p('new-reference'),p('staged'),{recursive:true,errorOnExist:true,force:false});
    assert.equal(loadCandidate(p('staged'),nextPin,newCommit).id,next.id);
    const oldRegistration=Buffer.from('fixture registration old'),newRegistration=Buffer.from('fixture registration new');
    const service=Buffer.from('fixture disabled stopped service');
    writeNew(p('registration'),oldRegistration); writeNew(p('service'),service);
    mkdirSync(p('profile')); writeNew(join(p('profile'),'vault.bin'),Buffer.from('synthetic protected data'));
    writeNew(join(p('profile'),'recovery.txt'),Buffer.from('synthetic recovery registration'));
    writeNew(join(p('profile'),'anchor.bin'),Buffer.from('synthetic library anchor'));
    mkdirSync(p('webview2')); writeNew(join(p('webview2'),'untouched.txt'),Buffer.from('synthetic existing engine data'));
    const snapshot=()=>['profile','webview2'].flatMap(dir=>scan(p(dir)).map(name=>[dir+'/'+name,hash(readRegular(join(p(dir),name)))]));
    const preserved=snapshot(); const assertPreserved=()=>assert.deepEqual(snapshot(),preserved);
    mkdirSync(p('journal'));
    const append=(entry,index)=>writeNew(join(p('journal'),String(index)+'.json'),json(entry));
    const journal=()=>readdirSync(p('journal')).sort().map(name=>JSON.parse(readRegular(join(p('journal'),name))));
    const marker=()=>!existsSync(p('commit'))?'absent':readRegular(p('commit')).equals(Buffer.from('1'))?'present':'unknown';
    const identify=name=>{
        if(!existsSync(p(name))) return null;
        for(const [candidate,commit] of [[pin,oldCommit],[nextPin,newCommit]]) {
            try { return loadCandidate(p(name),candidate,commit).id; } catch { /* try other fixture identity */ }
        }
        return 'unknown';
    };
    return {p,old,next,oldRegistration,newRegistration,service,assertPreserved,append,journal,marker,identify};
}
function update(t) {
    const f=fixture(t),{p,old,next}=f;
    const intent={transactionId:'1'.repeat(64),oldManifest:old.id,newManifest:next.id,
        oldRegistration:hash(f.oldRegistration),newRegistration:hash(f.newRegistration),currentPin:pin,proposedPin:nextPin};
    const binding={transactionId:intent.transactionId,oldManifest:old.id,newManifest:next.id,
        oldRegistration:intent.oldRegistration,newRegistration:intent.newRegistration,oldArchive:pin.archive,newArchive:nextPin.archive,
        oldArchiveHash:pin.sha256,newArchiveHash:nextPin.sha256};
    const phases=['prepared','previous-retained','candidate-published','registration-updated','committed'];
    const record=i=>f.append({...binding,phase:phases[i]},i);
    const operations=[()=>renameSync(p('active'),p('previous')),
        ()=>renameSync(p('staged'),p('active')),
        ()=>{writeNew(p('registration.next'),f.newRegistration);renameSync(p('registration.next'),p('registration'));}];
    const observe=()=>({active:f.identify('active'),staged:f.identify('staged'),previous:f.identify('previous'),
        registration:hash(readRegular(p('registration'))),brokerStopped:true,profileDetached:true,
        exclusiveMaintenance:true,activation:'never-attempted',commitMarker:f.marker()});
    const review=()=>reviewCandidateUpdate(old.evidence,next.evidence,intent,f.journal(),observe());
    record(0);
    return {...f,intent,record,operations,observe,review};
}
for(let boundary=0;boundary<4;boundary++) for(const ahead of [false,true]) {
    if(ahead&&boundary===0) continue;
    test('update interruption at filesystem boundary '+boundary+' unrecorded='+ahead,t=>{
        const f=update(t);
        for(let i=1;i<=boundary;i++){f.operations[i-1]();if(i!==boundary||!ahead)f.record(i);}
        const result=f.review();
        assert.equal(result.decision,'REVIEW_PREACTIVATION_RESTORE_DISABLED');
        assert.equal(result.reason,ahead?'ONE_UNRECORDED_OPERATION':'EXACT_BOUNDARY');
        assert.equal(result.automaticRollback,false);
        // Test-owned preactivation restoration rehearsal, not an installer operation.
        if(boundary>=2) renameSync(f.p('active'),f.p('staged'));
        if(boundary>=1) renameSync(f.p('previous'),f.p('active'));
        if(boundary===3){writeNew(f.p('registration.restore'),f.oldRegistration);renameSync(f.p('registration.restore'),f.p('registration'));}
        assert.equal(f.identify('active'),f.old.id);
        assert.equal(f.identify('staged'),f.next.id);
        assert.equal(hash(readRegular(f.p('registration'))),f.intent.oldRegistration);
        f.assertPreserved();
    });
}
test('commit marker ahead of journal blocks restoration, committed permits only forward review',t=>{
    const f=update(t);
    for(let i=1;i<=3;i++){f.operations[i-1]();f.record(i);}
    writeNew(f.p('commit'),Buffer.from('1'));
    assert.equal(f.review().decision,'HOLD');
    f.record(4);
    assert.equal(f.review().decision,'REVIEW_FORWARD_ONLY');
    assert.equal(f.identify('active'),f.next.id);
    assert.equal(f.identify('previous'),f.old.id);
    f.assertPreserved();
});
test('same-length payload tamper and extra file hold update without mutation',t=>{
    const f=update(t),target=join(f.p('staged'),'payload','libcef.dll');
    const original=readRegular(target),changed=Buffer.from(original);changed[0]^=1;
    writeFileSync(target,changed);
    assert.equal(f.review().decision,'HOLD');
    assert.deepEqual(readRegular(target),changed);
    writeFileSync(target,original);
    writeNew(join(f.p('staged'),'foreign.txt'),Buffer.from('foreign'));
    assert.equal(f.review().decision,'HOLD');
    assert.equal(f.identify('active'),f.old.id);f.assertPreserved();
});
function removal(t) {
    const f=fixture(t),{p,old}=f;
    // Remove the unused synthetic update staging tree before beginning this rehearsal.
    rmSync(p('staged'),{recursive:true});
    const intent={scope:'isolated-cef-candidate',transactionId:'2'.repeat(64),manifest:old.id,
        serviceIdentity:hash(f.service),registration:hash(f.oldRegistration),
        profileIdentity:hash(readRegular(join(p('profile'),'vault.bin'))),
        libraryAnchor:hash(readRegular(join(p('profile'),'anchor.bin'))),pin};
    const {pin:unused,...fields}=intent;
    const phases=['prepared','service-removed','runtime-retained','committed'];
    const record=i=>f.append({...fields,phase:phases[i],archive:pin.archive,archiveSha256:pin.sha256},i);
    const observe=()=>({serviceIdentity:existsSync(p('service'))?hash(readRegular(p('service'))):null,
        serviceState:existsSync(p('service'))?'disabled-stopped':'absent',
        active:f.identify('active'),retained:f.identify('retained'),
        registration:hash(readRegular(p('registration'))),profileIdentity:hash(readRegular(join(p('profile'),'vault.bin'))),
        libraryAnchor:hash(readRegular(join(p('profile'),'anchor.bin'))),recoveryMaterialRetained:existsSync(join(p('profile'),'recovery.txt')),
        exclusiveMaintenance:true,profileDetached:true,noCefProcesses:true,candidateOnlyOwnership:true,
        noOtherTransaction:true,webView2Untouched:true,commitMarker:f.marker()});
    const review=()=>reviewCandidateRemoval(old.evidence,intent,f.journal(),observe());
    record(0);
    return {...f,record,review,intent,operations:[()=>unlinkSync(p('service')),()=>renameSync(p('active'),p('retained'))]};
}
for(let boundary=0;boundary<3;boundary++)for(const ahead of [false,true]){
    if(ahead&&boundary===0)continue;
    test('removal interruption at filesystem boundary '+boundary+' unrecorded='+ahead,t=>{
        const f=removal(t);
        for(let i=1;i<=boundary;i++){f.operations[i-1]();if(i!==boundary||!ahead)f.record(i);}
        const result=f.review();
        assert.equal(result.decision,'REVIEW_DISABLED_RECOVERY_OR_CONTINUATION');
        assert.equal(result.reason,ahead?'ONE_UNRECORDED_OPERATION':'EXACT_BOUNDARY');
        assert.equal(result.deleteProfile,false);
        f.assertPreserved();assert.equal(hash(readRegular(f.p('registration'))),f.intent.registration);
    });
}
test('committed removal cleans only retained fixture runtime',t=>{
    const f=removal(t);
    for(let i=1;i<=2;i++){f.operations[i-1]();f.record(i);}
    writeNew(f.p('commit'),Buffer.from('1'));
    assert.equal(f.review().decision,'HOLD');
    f.record(3);
    assert.equal(f.review().decision,'REVIEW_RETAINED_RUNTIME_CLEANUP');
    rmSync(f.p('retained'),{recursive:true});
    const result=f.review();
    assert.equal(result.decision,'REVIEW_REMOVAL_COMPLETE');
    assert.equal(result.automaticRecovery,false);
    f.assertPreserved();assert.equal(hash(readRegular(f.p('registration'))),f.intent.registration);
});
test('premature removal cleanup and anchor tamper hold',t=>{
    const f=removal(t);
    for(let i=1;i<=2;i++){f.operations[i-1]();f.record(i);}
    rmSync(f.p('retained'),{recursive:true});
    assert.equal(f.review().decision,'HOLD');
    f.assertPreserved();
    const anchor=join(f.p('profile'),'anchor.bin'),original=readRegular(anchor);
    writeFileSync(anchor,Buffer.from('foreign anchor'));
    assert.equal(f.review().reason,'RECOVERY_IDENTITY_MISMATCH');
    writeFileSync(anchor,original);f.assertPreserved();
});
