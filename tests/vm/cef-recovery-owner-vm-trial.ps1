# SPDX-License-Identifier: MPL-2.0
# Testable ordering only; live callbacks supply protected guest and SCM checks.
function Invoke-VeilRecoveryOwnerVmTrial([scriptblock]$RequireIdle,[scriptblock]$VerifyCandidate,
    [scriptblock]$SetManual,[scriptblock]$Start,[scriptblock]$ObserveBroker,[scriptblock]$ObserveOwner,
    [scriptblock]$Disable,[scriptblock]$Stop,[scriptblock]$WriteRecord) {
    & $RequireIdle
    & $VerifyCandidate
    & $WriteRecord '01-intent.json' ([ordered]@{state='intent';startupEnabled=$false;recoveryTest='NOT RUN'})
    & $RequireIdle
    & $VerifyCandidate
    try {
        & $SetManual
        & $Start
        $brokerId = & $ObserveBroker
        if ($brokerId -isnot [int] -or $brokerId -le 0) { throw 'Running broker not observed.' }
        $observation = & $ObserveOwner $brokerId
        if ($null -eq $observation -or $observation.ownerPid -isnot [int] -or
            $observation.ownerPid -le 0 -or $observation.exitCode -isnot [int] -or
            $observation.exitCode -ne 0 -or $observation.attachedObserved -isnot [bool] -or
            -not $observation.attachedObserved -or $observation.detachedObserved -isnot [bool] -or
            -not $observation.detachedObserved) { throw 'Owner lifecycle observation incomplete.' }
        if ((& $ObserveBroker) -ne $brokerId) { throw 'Broker changed during owner trial.' }
        & $WriteRecord '02-owner-observed.json' ([ordered]@{state='owner-lifecycle-observed';brokerPid=$brokerId
            ownerPid=$observation.ownerPid;exitCode=0;attachedObserved=$true;detachedObserved=$true
            startupEnabled=$false;recoveryTest='NOT RUN';independentAuthorityProof=$false})
    } finally {
        try { & $Disable }
        finally { & $Stop }
        & $RequireIdle
    }
    & $VerifyCandidate
    & $WriteRecord '03-stopped-verified.json' ([ordered]@{state='stopped-verified';startupEnabled=$false;recoveryTest='NOT RUN';independentAuthorityProof=$false})
}
