# CEF recovery VM unsigned candidate handoff

Status: artifact bytes checked; installed VM qualification NOT RUN. This is a build-integrity observation, not independent security approval or enrollment authority.

## Exact candidate

- Source: `5b0b31eb1d4eb388f3de1e131728970a79cb24f2`, PR #379 (unmerged).
- [Windows/Rust core CI #894](https://github.com/tharu8813/VEIL-Project/actions/runs/46297958559): PASS.
- [Unsigned candidate CI #1](https://github.com/tharu8813/VEIL-Project/actions/runs/46297958618): PASS.
- Three artifacts were downloaded and inspected without execution or extraction. Archive SHA-256 values matched GitHub artifact metadata; manifest SHA-256 values matched the build log; every declared payload file length and SHA-256 matched. Both manifests bind the exact source commit; the observation contains the corresponding manifest digests and negative execution/approval flags.
- Artifacts expire 2026-12-06 around 18:56 UTC. Retain verified copies; do not treat expired links as successful downloads.

| Artifact | ID | Payload entries (excluding manifest) | ZIP SHA-256 |
|---|---:|---:|---|
| Broker unsigned | 15324702430 | 4 | `15416d1bc19649667a207cdd6cb862faf8e71cd180c615af14d8795d8cfa69d4` |
| Owner unsigned | 15324801565 | 16 | `2e081033f7faf76a8e1da41a8ca12d6dd35e1ab3ce602c87ac369b182a04c97e` |
| Build observation | 15324776725 | 1 record | `b7438cb03faf922e91b7a55348859dd5d667cb1aaed20a5893c21108a0f02b2e` |

Manifest pins observed in CI and downloaded bytes:

- Broker unsigned.json: `eda3a4ad057fda0860b1b0c0f1e498ecd181da3c662fef5644abd77f65bb74cd`
- Owner unsigned.json: `3c06cfd64d15891b37d558532b7a7d884879901dfb4d69be5eadb8d75009c8d6`
- build-observation.json: `4737e2b5b234a3d365c39249695b2f8ddd77a3909fc220671cdb80e289955821`

The downloaded ZIPs contain only the declared file inventory and the matching manifests (or the single build observation). Case-insensitive duplicate entry names, unsafe dot paths, symbolic-link entries, CRC and payload hash mismatches were checked; none were observed. No executable was launched. The observation has signed=false, independentReview=false, installed=false, recoveryTest=NOT RUN and startupEnabled=false. These hashes attest consistency with the downloaded CI outputs, not independent provenance, reproducibility, historical freshness or the security of their contents.

## Operator handoff

1. Obtain and independently review the exact source commit and artifact bytes. Use a matching clean source checkout for the ordinary signed VM base package and all guest scripts. Do not combine binaries from this run with a different commit.
2. Prepare a disposable offline VirtualBox Windows x64 snapshot, distinct elevated administrator and registered standard user, synthetic BitLocker VHDX, the ordinary signed base package, and the disposable VM-trusted signing identity. No production credentials or production data.
3. Verify ZIP hashes before extracting into fresh protected guest directories; the broker payload belongs under `C:\VEIL-Batch\recovery-vm-unsigned`, the owner payload under `C:\VEIL-Batch\recovery-owner-vm-unsigned`. Keep the observation separate. Verify extracted inventories and manifest pins independently. Follow the existing signing scripts; verify the newly signed manifest hashes before publication.
4. Follow the broker publication, owner publication and request-free service trial in [VM validation](cef-recovery-vm-validation.md). Do not manually edit client pins, force dismount, reuse partial output or start production CEF.
5. Run the version-2 owner trial only after the required review and signed publication. The registered standard user enters the synthetic password through the existing UI. Wait for the administrator's authenticated mounted-device observation before normal closure. Require disabled/stopped/detached completion and all four exact records, then independently review the evidence on the review workstation.

## Blocked milestones

The ordinary signed base package, disposable signing identity, actual isolated Windows VM and independent reviewer are not available in the current execution environment. No installed trial was performed and no installed VM-R01–R10 case is marked PASS. The initial enrollment operation remains dormant: neither CI integrity nor the owner trial supplies historical freshness or continuous byte custody. No production activation or main merge.

Do not create synthetic PASS evidence or additional approval solely because the artifact checks passed. The next critical-path step is actual VM execution with these prerequisites, or an explicit scope decision to proceed on other non-activation work.
