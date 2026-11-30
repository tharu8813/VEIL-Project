// SPDX-License-Identifier: MPL-2.0
// Combined DEVELOPMENT inventory, not a distribution license approval or final SBOM.
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {pin} from './cef-engine-pin.mjs';
import {deriveCandidateIdentity} from './cef-package-identity.mjs';

const digest=b=>createHash('sha256').update(b).digest('hex');
const prop=(name,value)=>({name:'veil:'+name,value:String(value)});
function bounded(b,max) {
    if(!Buffer.isBuffer(b)||b.length===0||b.length>max) throw Error('Invalid evidence bytes');
    return b;
}
function parse(b) { return JSON.parse(b.toString('utf8')); }
export function combineDevelopmentInventory(evidence,baseSbomBytes,baseNoticeBytes,projectLicenseBytes,projectNoticeBytes) {
    const identity=deriveCandidateIdentity(evidence);
    const commit=identity.sourceCommit;
    const base=parse(bounded(baseSbomBytes,8*1024*1024));
    const notices=bounded(baseNoticeBytes,32*1024*1024);
    const projectLicense=bounded(projectLicenseBytes,1024*1024);
    const projectNotice=bounded(projectNoticeBytes,1024*1024);
    const baseApp=base?.metadata?.component;
    if(base?.bomFormat!=='CycloneDX'||base.specVersion!=='1.5'||base.version!==1||
        baseApp?.type!=='application'||baseApp.name!=='VEIL'||baseApp.version!=='cef-development'||
        !Array.isArray(baseApp.properties)||baseApp.properties.filter(x=>x.name==='veil:sourceCommit').length!==1||
        baseApp.properties.find(x=>x.name==='veil:sourceCommit').value!==commit||
        baseApp.properties.filter(x=>x.name==='veil:channel').length!==1||
        baseApp.properties.find(x=>x.name==='veil:channel').value!=='internal'||
        !Array.isArray(base.components)||base.components.length<1||base.components.length>4096)
        throw Error('Unexpected or mismatched base inventory');
    if(!notices.toString('utf8').includes('VEIL cef-development · 소스 커밋 '+commit))
        throw Error('Base notices commit mismatch');
    const seen=new Set();
    const baseComponents=base.components.map(c=>{
        if(c?.type!=='library'||typeof c.name!=='string'||!c.name||typeof c.version!=='string'||!c.version||
            typeof c.purl!=='string'||!/^pkg:(cargo|nuget)\/[^\s]+$/.test(c.purl)||
            seen.has(c.purl.toLowerCase())||!Array.isArray(c.licenses)||c.licenses.length!==1||
            typeof c.licenses[0]?.expression!=='string'||!c.licenses[0].expression||
            !Array.isArray(c.hashes)||!Array.isArray(c.externalReferences))
            throw Error('Invalid or duplicate locked dependency');
        seen.add(c.purl.toLowerCase());
        // Retain package metadata, never infer that it is linked into the CEF binary.
        const webview=c.purl.toLowerCase().startsWith('pkg:nuget/microsoft.web.webview2@');
        return {type:'library','bom-ref':'base:'+c.purl,name:c.name,version:c.version,purl:c.purl,
            licenses:c.licenses,hashes:c.hashes,externalReferences:c.externalReferences,
            properties:[prop('scope',webview?'existing-webview2-sdk-retained-in-lock':'existing-rust-dotnet-lock-inventory')]};
    });
    if(!baseComponents.some(c=>c.properties[0].value==='existing-webview2-sdk-retained-in-lock'))
        throw Error('Expected existing WebView2 SDK dependency missing');
    const cef=parse(evidence.sbomBytes);
    const ids=[...baseComponents,...cef.components].map(c=>c['bom-ref']);
    if(new Set(ids).size!==ids.length) throw Error('Combined component identity collision');
    const inputs=[
        ['base-sbom.cdx.json',baseSbomBytes],['base-third-party-notices.md',notices],
        ['LICENSE',projectLicense],['NOTICE',projectNotice],
        ['cef-candidate-build-observation.json',evidence.observationBytes],['CEF-LICENSE.txt',evidence.licenseBytes],
        ['cef-candidate-partial.cdx.json',evidence.sbomBytes]
    ].map(([name,bytes])=>({name,bytes:bytes.length,sha256:digest(bytes)}));
    const combined={
        bomFormat:'CycloneDX',specVersion:'1.5',version:1,
        metadata:{component:{type:'application','bom-ref':'veil-combined-development',name:'VEIL development inventory (not a release)',version:commit},
            properties:[prop('sourceCommit',commit),prop('scope','locked-base-plus-unsigned-cef'),prop('completeSbom',false),
                prop('installable',false),prop('startupEnabled',false),prop('licenseReview','NOT RUN'),prop('candidateEvidenceId',identity.evidenceId),
                ...inputs.map(x=>prop('evidenceSha256:'+x.name,x.sha256))]},
        components:[...baseComponents,...cef.components],
        compositions:[{aggregate:'incomplete',assemblies:['veil-combined-development','cef-distribution','chromium']}]
    };
    const review={kind:'cef-license-integration-development-only',format:1,sourceCommit:commit,
        candidateEvidenceId:identity.evidenceId,decision:'BLOCKED',installable:false,startupEnabled:false,releaseApproved:false,
        completeSbom:false,licenseReview:'NOT RUN',actualEvidenceVerified:false,
        counts:{baseLockedDependencies:baseComponents.length,cefObservedFiles:cef.components.filter(c=>c.type==='file').length,
            cefNamedLibraries:2},inputs,
        unresolved:['Chromium transitive component versions and licenses','CEF and Chromium redistribution obligations and notices',
            'actual signed package file-to-dependency mapping','MPL source availability for distribution','independent license review']};
    return {combined,review};
}
function read(path,max) {
    const s=lstatSync(path);
    if(!s.isFile()||s.size<=0||s.size>max) throw Error('Invalid evidence file');
    const b=readFileSync(path);
    if(b.length!==s.size) throw Error('Evidence changed while reading');
    return b;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
    const [obs,lic,cef,base,notices,projectLicense,projectNotice,out,report,commit,...extra]=process.argv.slice(2);
    if(![obs,lic,cef,base,notices,projectLicense,projectNotice,out,report,commit].every(Boolean)||extra.length)
        throw Error('Usage: node scripts/cef-license-integration.mjs <observation> <cef-license> <cef-sbom> <base-sbom> <base-notices> <LICENSE> <NOTICE> <new-combined-sbom> <new-review> <commit>');
    const result=combineDevelopmentInventory({commit,pin,observationBytes:read(obs,4*1024*1024),
        licenseBytes:read(lic,16*1024*1024),sbomBytes:read(cef,8*1024*1024)},read(base,8*1024*1024),
        read(notices,32*1024*1024),read(projectLicense,1024*1024),read(projectNotice,1024*1024));
    writeFileSync(out,JSON.stringify(result.combined,null,2)+'\n',{flag:'wx'});
    writeFileSync(report,JSON.stringify(result.review,null,2)+'\n',{flag:'wx'});
    console.log('PASS: combined development inventory; complete SBOM and license approval BLOCKED.');
}
