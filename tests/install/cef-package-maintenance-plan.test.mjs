// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { planCefMaintenance } from '../../scripts/cef-package-maintenance-plan.mjs';

const intent = {
    "transactionId": "1111111111111111111111111111111111111111111111111111111111111111",
    "oldManifest": "2222222222222222222222222222222222222222222222222222222222222222",
    "newManifest": "3333333333333333333333333333333333333333333333333333333333333333",
    "oldRegistration": "4444444444444444444444444444444444444444444444444444444444444444",
    "newRegistration": "5555555555555555555555555555555555555555555555555555555555555555",
    "currentPin": {
        "cef": "158.0.6+g23f1736",
        "chromium": "158.0.8127.89",
        "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    "proposedPin": {
        "cef": "158.0.7+g1234567",
        "chromium": "158.0.8127.90",
        "archive": "cef_binary_158.0.7+g1234567+chromium-158.0.8127.90_windows64_minimal.tar.bz2",
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
};
const binding = {
    "transactionId": "1111111111111111111111111111111111111111111111111111111111111111",
    "oldManifest": "2222222222222222222222222222222222222222222222222222222222222222",
    "newManifest": "3333333333333333333333333333333333333333333333333333333333333333",
    "oldRegistration": "4444444444444444444444444444444444444444444444444444444444444444",
    "newRegistration": "5555555555555555555555555555555555555555555555555555555555555555",
    "oldArchive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
    "newArchive": "cef_binary_158.0.7+g1234567+chromium-158.0.8127.90_windows64_minimal.tar.bz2",
    "oldArchiveHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "newArchiveHash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
};
const journal = ["prepared","previous-retained","candidate-published","registration-updated","committed"].map(phase=>({...binding,phase}));
const layout = [["2222222222222222222222222222222222222222222222222222222222222222","3333333333333333333333333333333333333333333333333333333333333333",null,"4444444444444444444444444444444444444444444444444444444444444444"],[null,"3333333333333333333333333333333333333333333333333333333333333333","2222222222222222222222222222222222222222222222222222222222222222","4444444444444444444444444444444444444444444444444444444444444444"],["3333333333333333333333333333333333333333333333333333333333333333",null,"2222222222222222222222222222222222222222222222222222222222222222","4444444444444444444444444444444444444444444444444444444444444444"],["3333333333333333333333333333333333333333333333333333333333333333",null,"2222222222222222222222222222222222222222222222222222222222222222","5555555555555555555555555555555555555555555555555555555555555555"]];
const obs = (i,over={})=>({active:layout[i][0],staged:layout[i][1],previous:layout[i][2],registration:layout[i][3],brokerStopped:true,profileDetached:true,exclusiveMaintenance:true,activation:'never-attempted',commitMarker:'absent',...over});
const checks = [];
for(let j=0;j<4;j++) for(let i=0;i<4;i++)
    checks.push([intent,journal.slice(0,j+1),obs(i),(i===j||i===j+1)?'REVIEW_PREACTIVATION_RESTORE_DISABLED':'HOLD']);
checks.push(
    [intent,journal,obs(3,{commitMarker:'present',activation:'possible'}),'REVIEW_FORWARD_ONLY'],
    [intent,journal,obs(3),'HOLD'],
    [intent,journal,obs(2,{commitMarker:'present'}),'HOLD'],
    [intent,journal.slice(0,4),obs(3,{commitMarker:'present'}),'HOLD'],
    [intent,journal.slice(0,4),obs(3,{activation:'unknown'}),'HOLD'],
    [intent,journal.slice(0,2),obs(1,{profileDetached:false}),'HOLD'],
    [intent,journal.slice(0,2),obs(1,{brokerStopped:false}),'HOLD'],
    [intent,journal.slice(0,2),obs(1,{exclusiveMaintenance:false}),'HOLD'],
    [intent,[],obs(0),'HOLD'],
    [intent,[journal[0],journal[2]],obs(2),'HOLD'],
    [intent,[{...journal[0],transactionId:'f'.repeat(64)}],obs(0),'HOLD'],
    [intent,[{...journal[0],extra:true}],obs(0),'HOLD'],
    [intent,journal.slice(0,3),obs(2,{active:'f'.repeat(64)}),'HOLD'],
    [intent,journal.slice(0,3),obs(2,{registration:null}),'HOLD'],
    [{...intent,newManifest:intent.oldManifest},journal,obs(3),'HOLD'],
    [{...intent,proposedPin:intent.currentPin},journal,obs(3),'HOLD'],
    [{...intent,proposedPin:{...intent.proposedPin,sha256:'bad'}},journal,obs(3),'HOLD']
);
for (const [index,[i,j,o,d]] of checks.entries()) test('maintenance boundary '+index,()=>{
    const before=JSON.stringify([i,j,o]);
    const result=planCefMaintenance(i,j,o);
    assert.equal(result.decision,d);
    for(const flag of ['installable','startupEnabled','automaticRollback','automaticUpdate','releaseApproved','actualEvidenceVerified'])
        assert.equal(result[flag],false);
    assert.equal(result.preserveProfile,true);
    assert.equal(JSON.stringify([i,j,o]),before);
});
