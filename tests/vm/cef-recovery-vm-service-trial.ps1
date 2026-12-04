# SPDX-License-Identifier: MPL-2.0
# Pure orchestration; live callbacks must verify exact service identity.
function Invoke-VeilRecoveryVmServiceTrial([scriptblock]$RequireIdle,[scriptblock]$VerifyCandidate,
    [scriptblock]$SetManual,[scriptblock]$Start,[scriptblock]$ObserveRunning,[scriptblock]$Probe,
    [scriptblock]$Disable,[scriptblock]$Stop,[scriptblock]$WriteRecord) {
    & $RequireIdle
    & $VerifyCandidate
    & $WriteRecord '01-intent.json' ([ordered]@{state='intent';startupEnabled=$false;ownerTest='NOT RUN'})
    & $RequireIdle
    & $VerifyCandidate
    try {
        & $SetManual
        & $Start
        $pidBefore = & $ObserveRunning
        if ($pidBefore -isnot [int] -or $pidBefore -le 0) { throw 'Running broker not observed.' }
        & $Probe
        $pidAfter = & $ObserveRunning
        if ($pidBefore -ne $pidAfter) { throw 'Broker changed during identity probe.' }
        & $WriteRecord '02-identity-observed.json' ([ordered]@{state='identity-observed';brokerPid=$pidBefore
            requestSent=$false;ownerTest='NOT RUN';startupEnabled=$false})
    } finally {
        # Even if start reports an error, try both cleanup operations.
        try { & $Disable }
        finally { & $Stop }
        & $RequireIdle
    }
    & $VerifyCandidate
    & $WriteRecord '03-stopped-verified.json' ([ordered]@{state='stopped-verified';ownerTest='NOT RUN';startupEnabled=$false})
}
