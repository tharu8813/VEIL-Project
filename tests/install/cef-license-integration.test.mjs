// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash} from 'node:crypto';
import {pin} from '../../scripts/cef-engine-pin.mjs';
import {makeCandidateSbom} from '../../scripts/cef-candidate-sbom.mjs';
import {combineDevelopmentInventory} from '../../scripts/cef-license-integration.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x));
const commit='a'.repeat(40);
function fixture(){
    const licenseBytes=Buffer.from('fixture CEF license');
    const license={bytes:licenseBytes.length,sha256:hash(licenseBytes)};
    const files=['veil-cef-product.exe','veil-cef-product.dll','libcef.dll','icudtl.dat','resources.pak','locales/en-US.pak'].map(path=>({
        path,bytes:10,sha256:'b'.repeat(64),origin:path==='veil-cef-product.dll'?'veil-build':'cef-distribution',
        distributionPath:path==='veil-cef-product.dll'?null:path==='veil-cef-product.exe'?'Release/bootstrap.exe':'Resources/'+path
    }));
    const observation={kind:'cef-unsigned-build-observation',format:1,architecture:'win-x64',installable:false,startupEnabled:false,
        runtimeStatus:'NOT RUN',licenseReview:'NOT RUN',completeSbom:false,sourceCommit:commit,cefArchiveName:pin.archive,
        cefArchiveSha256:pin.sha256,license:{path:'CEF-LICENSE.txt',...license},fileCount:6,payloadBytes:60,distributionPayloadBytes:50,files};
    const evidence={commit,pin,observationBytes:bytes(observation),licenseBytes,sbomBytes:bytes(makeCandidateSbom(observation,license,commit,pin))};
    const base={bomFormat:'CycloneDX',specVersion:'1.5',version:1,metadata:{component:{type:'application',name:'VEIL',version:'cef-development',
        properties:[{name:'veil:sourceCommit',value:commit},{name:'veil:channel',value:'internal'}]}},components:[
        {type:'library',name:'age',version:'1.0',purl:'pkg:cargo/age@1.0',licenses:[{expression:'MIT'}],hashes:[],externalReferences:[]},
        {type:'library',name:'Microsoft.Web.WebView2',version:'1.0',purl:'pkg:nuget/Microsoft.Web.WebView2@1.0',
            licenses:[{expression:'LicenseRef-Microsoft-WebView2-SDK'}],hashes:[],externalReferences:[]} ]};
    return {evidence,base,notices:Buffer.from('VEIL cef-development · 소스 커밋 '+commit),
        projectLicense:Buffer.from('fixture MPL'),projectNotice:Buffer.from('fixture NOTICE')};
}
function combine(f){return combineDevelopmentInventory(f.evidence,bytes(f.base),f.notices,f.projectLicense,f.projectNotice);}
test('combined inventory preserves existing dependencies and explicitly remains incomplete',()=>{
    const f=fixture(),r=combine(f);
    assert.equal(r.combined.components.length,10);
    assert.equal(r.review.counts.baseLockedDependencies,2);
    assert.equal(r.review.counts.cefObservedFiles,6);
    assert.equal(r.combined.compositions[0].aggregate,'incomplete');
    assert.equal(r.combined.components[1].properties[0].value,'existing-webview2-sdk-retained-in-lock');
    assert.equal(r.review.inputs.find(x=>x.name==='CEF-LICENSE.txt').sha256,hash(f.evidence.licenseBytes));
    for(const k of ['installable','startupEnabled','releaseApproved','completeSbom','actualEvidenceVerified'])assert.equal(r.review[k],false);
    assert.equal(r.review.decision,'BLOCKED');
    assert.deepEqual(r,combine(f));
});
const mutations=[
    f=>f.base.metadata.component.properties[0].value='c'.repeat(40),
    f=>f.base.metadata.component.properties.push(f.base.metadata.component.properties[0]),
    f=>f.base.metadata.component.version='1.0',
    f=>f.base.components.push(f.base.components[0]),
    f=>f.base.components.pop(),
    f=>f.base.components[0].licenses=[],
    f=>f.notices=Buffer.from('wrong commit'),
    f=>f.evidence.licenseBytes=Buffer.from('changed'),
    f=>f.evidence.sbomBytes=Buffer.from('{}'),
    f=>f.projectNotice=Buffer.alloc(0)
];
for(const [i,mutate] of mutations.entries())test('reject incomplete or mixed input '+i,()=>{
    const f=fixture();mutate(f);assert.throws(()=>combine(f));
});
