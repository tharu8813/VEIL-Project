// SPDX-License-Identifier: MPL-2.0
// Unsigned evidence correlation only. Never use these IDs as authenticated
// installed-manifest digests or as authority to mutate Windows state.
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { lstatSync,readFileSync,writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { pin } from './cef-engine-pin.mjs';
import { makeCandidateSbom } from './cef-candidate-sbom.mjs';
import { planCefPinUpdate } from './cef-security-update.mjs';
import { planCefMaintenance } from './cef-package-maintenance-plan.mjs';
import { planCefRemoval } from './cef-package-removal-plan.mjs';

const sha256=bytes=>createHash('sha256').update(bytes).digest('hex');
const samePin=(a,b)=>a&&b&&['cef','chromium','archive','sha256'].every(k=>a[k]===b[k]);
function checkedBytes(bytes,limit) {
    if (!Buffer.isBuffer(bytes)||bytes.length===0||bytes.length>limit) throw Error('Invalid bounded evidence bytes');
    return bytes;
}
export function deriveCandidateIdentity(evidence) {
    if (!evidence || typeof evidence.commit!=='string' || !/^[a-f0-9]{40}$/.test(evidence.commit) ||
        planCefPinUpdate(evidence.pin,evidence.pin).decision!=='UNCHANGED') throw Error('Invalid evidence identity');
    const observationBytes=checkedBytes(evidence.observationBytes,4*1024*1024);
    const licenseBytes=checkedBytes(evidence.licenseBytes,16*1024*1024);
    const sbomBytes=checkedBytes(evidence.sbomBytes,8*1024*1024);
    const observation=JSON.parse(observationBytes.toString('utf8'));
    if (observation.sourceCommit!==evidence.commit) throw Error('Observation build commit mismatch');
    const license={bytes:licenseBytes.length,sha256:sha256(licenseBytes)};
    const expected=makeCandidateSbom(observation,license,evidence.commit,evidence.pin);
    if (!isDeepStrictEqual(JSON.parse(sbomBytes.toString('utf8')),expected))
        throw Error('Partial SBOM mismatch');
    const identity={
        kind:'cef-unsigned-candidate-identity',format:1,sourceCommit:evidence.commit,
        pin:{cef:evidence.pin.cef,chromium:evidence.pin.chromium,archive:evidence.pin.archive,sha256:evidence.pin.sha256},
        observationSha256:sha256(observationBytes),licenseSha256:license.sha256,sbomSha256:sha256(sbomBytes)
    };
    return {...identity,evidenceId:sha256(JSON.stringify(identity)),installable:false,startupEnabled:false,
        releaseApproved:false,actualEvidenceVerified:false};
}
function hold(reason) {
    return {kind:'cef-evidence-bound-maintenance-review-only',decision:'HOLD',reason,
        installable:false,startupEnabled:false,releaseApproved:false,automaticUpdate:false,
        automaticRollback:false,automaticRemoval:false,automaticRecovery:false,deleteProfile:false,
        preserveProfile:true,preserveRecoveryRegistration:true,preserveLibraryAnchor:true,actualEvidenceVerified:false};
}
export function reviewCandidateUpdate(current,proposed,intent,journal,observed) {
    let oldIdentity,newIdentity;
    try { oldIdentity=deriveCandidateIdentity(current);newIdentity=deriveCandidateIdentity(proposed); }
    catch { return hold('INVALID_UNSIGNED_EVIDENCE'); }
    // Manifest fields here are the synthetic model slots, not signed package evidence.
    if (!intent || intent.oldManifest!==oldIdentity.evidenceId || intent.newManifest!==newIdentity.evidenceId ||
        !samePin(intent.currentPin,oldIdentity.pin)||!samePin(intent.proposedPin,newIdentity.pin))
        return hold('CANDIDATE_IDENTITY_MISMATCH');
    return planCefMaintenance(intent,journal,observed);
}
export function reviewCandidateRemoval(evidence,intent,journal,observed) {
    let identity;
    try { identity=deriveCandidateIdentity(evidence); }
    catch { return hold('INVALID_UNSIGNED_EVIDENCE'); }
    if (!intent || intent.manifest!==identity.evidenceId || !samePin(intent.pin,identity.pin))
        return hold('CANDIDATE_IDENTITY_MISMATCH');
    return planCefRemoval(intent,journal,observed);
}
function readBounded(path,limit) {
    const stat=lstatSync(path);
    if (!stat.isFile()||stat.size<=0||stat.size>limit) throw Error('Invalid input file');
    const bytes=readFileSync(path);
    if(bytes.length!==stat.size) throw Error('Input changed while reading');
    return bytes;
}
if (process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
    const [observationPath,licensePath,sbomPath,outputPath,commit,...extra]=process.argv.slice(2);
    if(!observationPath||!licensePath||!sbomPath||!outputPath||!commit||extra.length)
        throw Error('Usage: node scripts/cef-package-identity.mjs <observation.json> <license.txt> <partial.cdx.json> <new-identity.json> <build-sha>');
    const identity=deriveCandidateIdentity({commit,pin,observationBytes:readBounded(observationPath,4*1024*1024),
        licenseBytes:readBounded(licensePath,16*1024*1024),sbomBytes:readBounded(sbomPath,8*1024*1024)});
    writeFileSync(outputPath,JSON.stringify(identity,null,2)+'\n',{flag:'wx'});
    console.log('PASS: correlated unsigned candidate evidence; no installation or activation authority.');
}
