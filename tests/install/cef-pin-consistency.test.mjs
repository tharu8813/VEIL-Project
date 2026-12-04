// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pin } from '../../scripts/cef-engine-pin.mjs';
import { pin as sbomPin } from '../../scripts/cef-candidate-sbom.mjs';
import { planCefPinUpdate } from '../../scripts/cef-security-update.mjs';
import { checkPinConsumers,readPinConsumerSources } from '../../scripts/cef-pin-consistency.mjs';

test('canonical CEF pin and all known embedded consumers agree',()=>{
    assert.equal(sbomPin,pin);
    assert.equal(Object.isFrozen(pin),true);
    assert.equal(planCefPinUpdate(pin,pin).decision,'UNCHANGED');
    assert.equal(checkPinConsumers(),9);
});
const sources=readPinConsumerSources();
for(const path of Object.keys(sources)) test('reject stale digest in '+path,()=>{
    assert.throws(()=>checkPinConsumers({...sources,[path]:sources[path].replace(pin.sha256,'f'.repeat(64))}),/CEF pin consumer mismatch/);
});
test('reject missing source, duplicate pin, stale archive and invalid canonical pin',()=>{
    const path='scripts/build-cef-smoke.ps1';
    assert.throws(()=>checkPinConsumers({...sources,[path]:undefined}),/missing source/);
    assert.throws(()=>checkPinConsumers({...sources,[path]:sources[path]+'\n'+pin.sha256}),/unexpected pin occurrence/);
    assert.throws(()=>checkPinConsumers({...sources,[path]:sources[path].replace(pin.archive.slice(0,-8),'old-archive')}),/CEF pin consumer mismatch/);
    assert.throws(()=>checkPinConsumers(sources,{...pin,sha256:'0'.repeat(64)}),/Invalid canonical/);
});
