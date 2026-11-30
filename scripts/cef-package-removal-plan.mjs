// SPDX-License-Identifier: MPL-2.0
// Synthetic removal observations, not authenticated service, volume or file custody.
import { planCefPinUpdate } from './cef-security-update.mjs';

function inspectRemoval(intent,journal,observed,classify) {
    const digest = x => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x) && !/^0{64}$/.test(x);
    const result = (decision,reason,phase=null,boundary=null) => ({
        kind:'cef-removal-review-only',decision,reason,phase,boundary,
        installable:false,startupEnabled:false,automaticRemoval:false,automaticRecovery:false,
        deleteProfile:false,preserveProfile:true,preserveRecoveryRegistration:true,
        preserveLibraryAnchor:true,actualEvidenceVerified:false
    });
    if (!intent || intent.scope !== 'isolated-cef-candidate' ||
        !['transactionId','manifest','serviceIdentity','registration','profileIdentity','libraryAnchor'].every(k=>digest(intent[k])))
        return result('HOLD','INVALID_INTENT');
    try { if (classify(intent.pin,intent.pin).decision !== 'UNCHANGED') return result('HOLD','INVALID_PIN'); }
    catch { return result('HOLD','INVALID_PIN'); }
    const binding = {
        scope:intent.scope, transactionId:intent.transactionId, manifest:intent.manifest,
        serviceIdentity:intent.serviceIdentity, registration:intent.registration,
        profileIdentity:intent.profileIdentity, libraryAnchor:intent.libraryAnchor,
        archive:intent.pin.archive, archiveSha256:intent.pin.sha256
    };
    const phases=['prepared','service-removed','runtime-retained','committed'];
    if (!Array.isArray(journal) || journal.length < 1 || journal.length > phases.length)
        return result('HOLD','UNKNOWN_JOURNAL');
    for (let i=0;i<journal.length;i++) {
        const entry=journal[i];
        if (!entry || Object.keys(entry).length !== Object.keys(binding).length+1 ||
            entry.phase !== phases[i] || Object.entries(binding).some(([k,v])=>entry[k]!==v))
            return result('HOLD','JOURNAL_NOT_EXACT_PREFIX');
    }
    const phase=phases[journal.length-1];
    if (!observed || observed.exclusiveMaintenance !== true || observed.profileDetached !== true ||
        observed.noCefProcesses !== true || observed.candidateOnlyOwnership !== true ||
        observed.noOtherTransaction !== true || observed.webView2Untouched !== true)
        return result('HOLD','UNSAFE_MAINTENANCE_STATE',phase);
    if (observed.registration !== intent.registration || observed.profileIdentity !== intent.profileIdentity ||
        observed.libraryAnchor !== intent.libraryAnchor || observed.recoveryMaterialRetained !== true)
        return result('HOLD','RECOVERY_IDENTITY_MISMATCH',phase);
    if (!['absent','present'].includes(observed.commitMarker))
        return result('HOLD','UNKNOWN_COMMIT_MARKER',phase);
    const layouts=[
        [intent.serviceIdentity,'disabled-stopped',intent.manifest,null],
        [null,'absent',intent.manifest,null],
        [null,'absent',null,intent.manifest],
        [null,'absent',null,null]
    ];
    const actual=[observed.serviceIdentity,observed.serviceState,observed.active,observed.retained];
    const boundary=layouts.findIndex(layout=>layout.every((v,i)=>v===actual[i]));
    const labels=['prepared','service-removed','runtime-retained','retained-cleaned'];
    if (boundary<0) return result('HOLD','UNRECOGNIZED_LAYOUT',phase);
    const index=journal.length-1;
    if (index===3) {
        if (observed.commitMarker!=='present' || boundary<2)
            return result('HOLD','COMMITTED_EVIDENCE_MISMATCH',phase,labels[boundary]);
        return result(boundary===2?'REVIEW_RETAINED_RUNTIME_CLEANUP':'REVIEW_REMOVAL_COMPLETE',
            'NO_AUTOMATIC_REINSTALL',phase,labels[boundary]);
    }
    if (observed.commitMarker!=='absent' || boundary===3)
        return result('HOLD','AMBIGUOUS_COMMIT_OR_PREMATURE_CLEANUP',phase,labels[boundary]);
    if (boundary!==index && boundary!==index+1)
        return result('HOLD','JOURNAL_LAYOUT_MISMATCH',phase,labels[boundary]);
    return result('REVIEW_DISABLED_RECOVERY_OR_CONTINUATION',
        boundary===index?'EXACT_BOUNDARY':'ONE_UNRECORDED_OPERATION',phase,labels[boundary]);
}

export function planCefRemoval(intent,journal,observation) {
    return inspectRemoval(intent,journal,observation,planCefPinUpdate);
}
