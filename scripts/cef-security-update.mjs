// SPDX-License-Identifier: MPL-2.0
// Detached pin-change classification; never authorizes a download, install or launch.
import { lstatSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { pin } from './cef-candidate-sbom.mjs';

function parsePin(p) {
    if (!p || typeof p.cef !== 'string' || typeof p.chromium !== 'string' ||
        typeof p.archive !== 'string' || typeof p.sha256 !== 'string') throw new Error('Invalid pin fields');
    const cef = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\+g([a-f0-9]{7,40})$/.exec(p.cef);
    const chromium = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/.exec(p.chromium);
    if (!cef || !chromium || cef[1] !== chromium[1] || cef[1] === '0' ||
        !/^[a-f0-9]{64}$/.test(p.sha256) || /^0{64}$/.test(p.sha256) ||
        p.archive !== 'cef_binary_' + p.cef + '+chromium-' + p.chromium + '_windows64_minimal.tar.bz2')
        throw new Error('Invalid version, digest or archive identity');
    return { cef: cef.slice(1,4).map(Number), chromium: chromium.slice(1).map(Number) };
}

function compareVersion(a,b) {
    for (let i=0;i<a.length;i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

export function planCefPinUpdate(current, proposed) {
    const base = parsePin(current), next = parsePin(proposed);
    const cefOrder = compareVersion(next.cef,base.cef), chromiumOrder = compareVersion(next.chromium,base.chromium);
    const result = (decision, reason) => ({
        kind:'cef-pin-update-review-only', decision, reason,
        installable:false, startupEnabled:false, automaticUpdate:false,
        advisoryReview:'NOT RUN', signatureReview:'NOT RUN', releaseApproved:false
    });
    if (current.archive === proposed.archive && current.sha256 !== proposed.sha256)
        return result('REFUSE','SAME_ARCHIVE_DIFFERENT_DIGEST');
    if (current.archive !== proposed.archive && current.sha256 === proposed.sha256)
        return result('REFUSE','DISTINCT_ARCHIVE_SAME_DIGEST');
    if (cefOrder < 0 || chromiumOrder < 0)
        return result('REFUSE','VERSION_DOWNGRADE');
    if (cefOrder === 0 && chromiumOrder === 0) {
        if (current.cef === proposed.cef && current.archive === proposed.archive && current.sha256 === proposed.sha256)
            return result('UNCHANGED','EXACT_PIN');
        return result('HOLD','UNORDERED_CEF_REVISION');
    }
    if (cefOrder === 0 && current.cef !== proposed.cef)
        return result('HOLD','UNORDERED_CEF_REVISION');
    return result('REVIEW_REQUIRED','FORWARD_VERSION');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const [candidatePath,...extra] = process.argv.slice(2);
    if (!candidatePath || extra.length) throw new Error('Usage: node scripts/cef-security-update.mjs <proposed-pin.json>');
    const stat = lstatSync(candidatePath);
    if (!stat.isFile() || stat.size <= 0 || stat.size > 8192) throw new Error('Invalid proposed pin file');
    const bytes = readFileSync(candidatePath);
    if (bytes.length !== stat.size) throw new Error('Proposed pin changed while reading');
    const result = planCefPinUpdate(pin, JSON.parse(bytes.toString('utf8')));
    console.log(JSON.stringify(result, null, 2));
    if (result.decision === 'REFUSE' || result.decision === 'HOLD') process.exitCode = 1;
}
