// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { planCefRemoval } from '../../scripts/cef-package-removal-plan.mjs';

const intent = {
    "scope": "isolated-cef-candidate",
    "transactionId": "1111111111111111111111111111111111111111111111111111111111111111",
    "manifest": "2222222222222222222222222222222222222222222222222222222222222222",
    "serviceIdentity": "3333333333333333333333333333333333333333333333333333333333333333",
    "registration": "4444444444444444444444444444444444444444444444444444444444444444",
    "profileIdentity": "5555555555555555555555555555555555555555555555555555555555555555",
    "libraryAnchor": "6666666666666666666666666666666666666666666666666666666666666666",
    "pin": {
        "cef": "158.0.6+g23f1736",
        "chromium": "158.0.8127.89",
        "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
};
const binding = {
    "scope": "isolated-cef-candidate",
    "transactionId": "1111111111111111111111111111111111111111111111111111111111111111",
    "manifest": "2222222222222222222222222222222222222222222222222222222222222222",
    "serviceIdentity": "3333333333333333333333333333333333333333333333333333333333333333",
    "registration": "4444444444444444444444444444444444444444444444444444444444444444",
    "profileIdentity": "5555555555555555555555555555555555555555555555555555555555555555",
    "libraryAnchor": "6666666666666666666666666666666666666666666666666666666666666666",
    "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
    "archiveSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
};
const journal = ['prepared','service-removed','runtime-retained','committed'].map(phase=>({...binding,phase}));
const layout = [["3333333333333333333333333333333333333333333333333333333333333333","disabled-stopped","2222222222222222222222222222222222222222222222222222222222222222",null],[null,"absent","2222222222222222222222222222222222222222222222222222222222222222",null],[null,"absent",null,"2222222222222222222222222222222222222222222222222222222222222222"],[null,"absent",null,null]];
const obs = (i,over={})=>({serviceIdentity:layout[i][0],serviceState:layout[i][1],active:layout[i][2],retained:layout[i][3],registration:intent.registration,profileIdentity:intent.profileIdentity,libraryAnchor:intent.libraryAnchor,recoveryMaterialRetained:true,exclusiveMaintenance:true,profileDetached:true,noCefProcesses:true,candidateOnlyOwnership:true,noOtherTransaction:true,webView2Untouched:true,commitMarker:'absent',...over});
const cases=[];
for(let j=0;j<3;j++)for(let i=0;i<4;i++)cases.push([intent,journal.slice(0,j+1),obs(i),i<3&&(i===j||i===j+1)?'REVIEW_DISABLED_RECOVERY_OR_CONTINUATION':'HOLD']);
for(let i=0;i<4;i++)cases.push([intent,journal,obs(i,{commitMarker:'present'}),i===2?'REVIEW_RETAINED_RUNTIME_CLEANUP':i===3?'REVIEW_REMOVAL_COMPLETE':'HOLD']);
for(const flag of ['exclusiveMaintenance','profileDetached','noCefProcesses','candidateOnlyOwnership','noOtherTransaction','webView2Untouched','recoveryMaterialRetained'])cases.push([intent,journal.slice(0,2),obs(1,{[flag]:false}),'HOLD']);
for(const field of ['registration','profileIdentity','libraryAnchor','serviceIdentity','active','retained'])cases.push([intent,journal.slice(0,2),obs(1,{[field]:'f'.repeat(64)}),'HOLD']);
cases.push([intent,[],obs(0),'HOLD'],[intent,[journal[0],journal[2]],obs(2),'HOLD'],[intent,[{...journal[0],extra:true}],obs(0),'HOLD'],[intent,[{...journal[0],transactionId:'f'.repeat(64)}],obs(0),'HOLD'],[intent,journal.slice(0,3),obs(2,{commitMarker:'present'}),'HOLD'],[intent,journal,obs(3),'HOLD'],[intent,journal,obs(2,{commitMarker:'unknown'}),'HOLD'],[intent,journal.slice(0,1),obs(0,{serviceState:'running'}),'HOLD'],[{...intent,scope:'webview2'},journal,obs(0),'HOLD'],
    [{...intent,pin:{...intent.pin,sha256:'bad'}},journal,obs(0),'HOLD']);
for (const [index,[i,j,o,d]] of cases.entries()) test('CEF removal boundary '+index,()=>{
    const before=JSON.stringify([i,j,o]);
    const result=planCefRemoval(i,j,o);
    assert.equal(result.decision,d);
    for(const flag of ['installable','startupEnabled','automaticRemoval','automaticRecovery','deleteProfile','actualEvidenceVerified'])
        assert.equal(result[flag],false);
    for(const flag of ['preserveProfile','preserveRecoveryRegistration','preserveLibraryAnchor']) assert.equal(result[flag],true);
    assert.equal(JSON.stringify([i,j,o]),before);
});
