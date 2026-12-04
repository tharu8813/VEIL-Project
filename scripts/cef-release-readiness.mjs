// SPDX-License-Identifier: MPL-2.0
// Development report only; does not authorize any product action.
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { makeCandidateSbom, pin } from './cef-candidate-sbom.mjs';

function makeReadiness(commit, observation, actualLicense, sbom, regenerate, configuredPin) {
    if (typeof commit !== 'string' || !/^[a-f0-9]{40}$/.test(commit)) throw Error('Invalid build SHA');
    const expected = regenerate(observation,actualLicense,commit,configuredPin);
    // Only compare a regenerated development document. This cannot attest signed
    // installed bytes, independent reviews or a protected Windows execution.
    const canonical = value => {
        if (Array.isArray(value)) return '['+value.map(canonical).join(',')+']';
        if (value !== null && typeof value === 'object')
            return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';
        return JSON.stringify(value);
    };
    if (canonical(expected) !== canonical(sbom)) throw Error('Partial SBOM differs from regenerated observation');
    const gates = [
        ['A1','Protected installed startup and no plaintext fallback'],
        ['A2','Locked volume offline keyless recovery resistance'],
        ['A3','Normal/forced shutdown and session relock'],
        ['A4','Outside-volume write trace'],
        ['B1','Protected persistence and failure recovery'],
        ['B2','Power loss recovery'],
        ['B3','Recovery drill and re-registration'],
        ['C1','Protected download vault supported types and authentication'],
        ['C2','Download disk-full and power-loss trace'],
        ['D1','Standard-mode compatibility and HTTPS'],
        ['D2','Proxy/DNS/IPv6/WebRTC/QUIC leak and outage checks'],
        ['E1','Actual install/update/removal and data preservation'],
        ['E2','Signed package and tamper refusal'],
        ['E3','Integrated protected product regression'],
        ['E4','Manual accessibility, DPI, IME and permission checks'],
        ['E5','Actual signed alpha version package and update'],
        ['E6','Complete product SBOM and license/NOTICE review'],
        ['E7','High-severity issue and advisory disposition']
    ].map(([id,requirement])=>({id,requirement,status:'NOT RUN'}));
    return {
        kind:'cef-release-readiness-development-only',format:1,sourceCommit:commit,
        architecture:'win-x64',cefVersion:configuredPin.cef,chromiumVersion:configuredPin.chromium,
        archiveSha256:configuredPin.sha256,installable:false,startupEnabled:false,releaseApproved:false,
        decision:'BLOCKED',actualEvidenceVerified:false,
        observations:[
            {id:'candidate-observation-and-license',status:'CONSISTENT',scope:'unsigned-build-evidence'},
            {id:'partial-sbom',status:'CONSISTENT',scope:'regenerated-incomplete-inventory'}
        ],
        payload:{files:observation.fileCount,bytes:observation.payloadBytes},
        alphaCriteria:gates,
        additionalBlockers:['independent-review','exact-integrated-main-ci','protected-cef-process-admission-and-custody',
            'actual-webview2-to-cef-migration','complete-license-and-supply-chain-review','explicit-release-decision'],
        note:'NOT RUN means not established by this report for this CEF build; historical evidence is not overwritten.'
    };
}

export function reportCefReadiness(commit, observation, license, sbom) {
    return makeReadiness(commit,observation,license,sbom,makeCandidateSbom,pin);
}

function readBounded(path,limit) {
    const stat=lstatSync(path);
    if (!stat.isFile() || stat.size<=0 || stat.size>limit) throw Error('Invalid input file');
    const bytes=readFileSync(path);
    if (bytes.length!==stat.size) throw Error('Input changed while reading');
    return bytes;
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
    const [observationPath,licensePath,sbomPath,outputPath,commit,...extra]=process.argv.slice(2);
    if (!observationPath||!licensePath||!sbomPath||!outputPath||!commit||extra.length)
        throw Error('Usage: node scripts/cef-release-readiness.mjs <observation.json> <license.txt> <partial.cdx.json> <new-report.json> <build-sha>');
    const observation=JSON.parse(readBounded(observationPath,4*1024*1024).toString('utf8'));
    const license=readBounded(licensePath,16*1024*1024);
    const sbom=JSON.parse(readBounded(sbomPath,8*1024*1024).toString('utf8'));
    const report=reportCefReadiness(commit,observation,{bytes:license.length,sha256:createHash('sha256').update(license).digest('hex')},sbom);
    writeFileSync(outputPath,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
    console.log('CEF release BLOCKED: '+report.alphaCriteria.length+' Alpha criteria not established; development evidence consistent.');
}
