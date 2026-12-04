// SPDX-License-Identifier: MPL-2.0
// Synthetic maintenance observations only, not authenticated journal custody.
import { planCefPinUpdate } from './cef-security-update.mjs';

function inspectMaintenance(intent, journal, observation, classify) {
    const digest = x => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x) && !/^0{64}$/.test(x);
    const result = (decision, reason, phase = null, observedBoundary = null) => ({
        kind:'cef-maintenance-review-only', decision, reason, phase, observedBoundary,
        installable:false, startupEnabled:false, automaticRollback:false, automaticUpdate:false,
        releaseApproved:false, preserveProfile:true, actualEvidenceVerified:false
    });
    if (!intent || !digest(intent.transactionId) || !digest(intent.oldManifest) || !digest(intent.newManifest) ||
        !digest(intent.oldRegistration) || !digest(intent.newRegistration) ||
        intent.oldManifest === intent.newManifest || intent.oldRegistration === intent.newRegistration)
        return result('HOLD','INVALID_INTENT');
    let pinPlan;
    try { pinPlan = classify(intent.currentPin,intent.proposedPin); }
    catch { return result('HOLD','INVALID_PIN'); }
    if (pinPlan.decision !== 'REVIEW_REQUIRED') return result('HOLD','PIN_NOT_FORWARD');
    const phases = ['prepared','previous-retained','candidate-published','registration-updated','committed'];
    const binding = {
        transactionId:intent.transactionId, oldManifest:intent.oldManifest, newManifest:intent.newManifest,
        oldRegistration:intent.oldRegistration, newRegistration:intent.newRegistration,
        oldArchive:intent.currentPin.archive, newArchive:intent.proposedPin.archive,
        oldArchiveHash:intent.currentPin.sha256, newArchiveHash:intent.proposedPin.sha256
    };
    if (!Array.isArray(journal) || journal.length < 1 || journal.length > phases.length)
        return result('HOLD','UNKNOWN_JOURNAL');
    const keys = [...Object.keys(binding),'phase'];
    for (let i=0;i<journal.length;i++) {
        const entry = journal[i];
        if (!entry || Object.keys(entry).length !== keys.length ||
            entry.phase !== phases[i] || Object.entries(binding).some(([key,value])=>entry[key] !== value))
            return result('HOLD','JOURNAL_NOT_EXACT_PREFIX');
    }
    const phase = phases[journal.length-1];
    if (!observation || observation.brokerStopped !== true || observation.profileDetached !== true ||
        observation.exclusiveMaintenance !== true)
        return result('HOLD','UNSAFE_MAINTENANCE_STATE',phase);
    if (!['never-attempted','possible','unknown'].includes(observation.activation) ||
        !['absent','present','unknown'].includes(observation.commitMarker))
        return result('HOLD','UNKNOWN_ACTIVATION_STATE',phase);
    const {oldManifest:old,newManifest:next,oldRegistration:oldReg,newRegistration:nextReg}=intent;
    // Exact observed layout, including absent entries; unknown identities never match.
    const layouts = [
        [old,next,null,oldReg], [null,next,old,oldReg],
        [next,null,old,oldReg], [next,null,old,nextReg]
    ];
    const actual = [observation.active,observation.staged,observation.previous,observation.registration];
    const boundary = layouts.findIndex(layout=>layout.every((value,i)=>value===actual[i]));
    if (boundary < 0) return result('HOLD','UNRECOGNIZED_LAYOUT',phase);
    const index = journal.length-1;
    if (index === 4) {
        if (boundary !== 3 || observation.commitMarker !== 'present')
            return result('HOLD','COMMITTED_EVIDENCE_MISMATCH',phase);
        return result('REVIEW_FORWARD_ONLY','NO_POST_COMMIT_DOWNGRADE',phase,phases[boundary]);
    }
    // A marker without the matching journal record can mean publication was interrupted.
    // Never infer absence of activation or discard the old tree from such evidence.
    if (observation.commitMarker !== 'absent' || observation.activation !== 'never-attempted')
        return result('HOLD','ACTIVATION_MAY_HAVE_OCCURRED',phase,phases[boundary]);
    // The file operation may complete before its journal record is durable, but only
    // one known boundary may be ahead. No automatic file or registry changes.
    if (boundary !== index && boundary !== index+1)
        return result('HOLD','JOURNAL_LAYOUT_MISMATCH',phase,phases[boundary]);
    return result('REVIEW_PREACTIVATION_RESTORE_DISABLED',
        boundary === index ? 'EXACT_BOUNDARY' : 'ONE_UNRECORDED_OPERATION',phase,phases[boundary]);
}

export function planCefMaintenance(intent,journal,observation) {
    return inspectMaintenance(intent,journal,observation,planCefPinUpdate);
}
