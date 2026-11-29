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
            -not $observation.detachedObserved -or
            $observation.brokerCreatedFileTime -isnot [long] -or $observation.brokerCreatedFileTime -le 0 -or
            $observation.ownerCreatedFileTime -isnot [long] -or $observation.ownerCreatedFileTime -le $observation.brokerCreatedFileTime -or
            $observation.ownerSessionId -isnot [int] -or $observation.ownerSessionId -le 0 -or
            $observation.diskNumber -isnot [int] -or $observation.diskNumber -lt 0 -or
            $observation.brokerEvidenceSha256 -isnot [string] -or
            $observation.brokerEvidenceSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Owner lifecycle observation incomplete.' }
        if ((& $ObserveBroker) -ne $brokerId) { throw 'Broker changed during owner trial.' }
        & $WriteRecord '02-owner-observed.json' ([ordered]@{state='owner-lifecycle-observed';brokerPid=$brokerId
            ownerPid=$observation.ownerPid;exitCode=0;attachedObserved=$true;detachedObserved=$true
            brokerCreatedFileTime=$observation.brokerCreatedFileTime;ownerCreatedFileTime=$observation.ownerCreatedFileTime
            ownerSessionId=$observation.ownerSessionId;diskNumber=$observation.diskNumber
            brokerEvidenceSha256=$observation.brokerEvidenceSha256;brokerAuthorityCorrelated=$true
            startupEnabled=$false;recoveryTest='NOT RUN';independentAuthorityProof=$false})
    } finally {
        try { & $Disable }
        finally { & $Stop }
        & $RequireIdle
    }
    & $VerifyCandidate
    & $WriteRecord '03-stopped-verified.json' ([ordered]@{state='stopped-verified';startupEnabled=$false;recoveryTest='NOT RUN';independentAuthorityProof=$false})
}


# Pure correlation. Neither a caller-selected PID nor a successful desktop
# exit alone is sufficient. The broker record must belong to this exact trial.
function Assert-VeilRecoveryOwnerVmEvidence($Record,[string]$IntentSha256,[int]$BrokerId,
    [long]$BrokerCreated,[int]$OwnerId,[long]$OwnerCreated,[int]$OwnerSession,[int]$DiskNumber) {
    if ($null -eq $Record -or $IntentSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $BrokerId -le 0 -or $OwnerId -le 0 -or $BrokerId -eq $OwnerId -or
        $BrokerCreated -le 0 -or $OwnerCreated -le $BrokerCreated -or $OwnerSession -le 0 -or $DiskNumber -lt 0) {
        throw 'Invalid expected owner evidence binding.'
    }
    $names = @('kind','intentSha256','brokerPid','brokerCreatedFileTime','ownerPid','ownerCreatedFileTime',
        'ownerSessionId','diskNumber','result','startupEnabled','recoveryTest')
    $actualNames = @($Record.PSObject.Properties.Name)
    if ($actualNames.Count -ne $names.Count -or @($actualNames | Where-Object { $_ -cnotin $names }).Count -ne 0 -or
        $Record.kind -cne 'VEIL-CEF-VM-OWNER-OBSERVATION-2' -or
        $Record.intentSha256 -cne $IntentSha256 -or
        $Record.brokerPid -isnot [int] -or $Record.brokerPid -ne $BrokerId -or
        $Record.brokerCreatedFileTime -isnot [long] -or $Record.brokerCreatedFileTime -ne $BrokerCreated -or
        $Record.ownerPid -isnot [int] -or $Record.ownerPid -ne $OwnerId -or
        $Record.ownerCreatedFileTime -isnot [long] -or $Record.ownerCreatedFileTime -ne $OwnerCreated -or
        $Record.ownerSessionId -isnot [int] -or $Record.ownerSessionId -ne $OwnerSession -or
        $Record.diskNumber -isnot [int] -or $Record.diskNumber -ne $DiskNumber -or
        $Record.result -cne 'authenticated-owner-observed' -or
        $Record.startupEnabled -isnot [bool] -or $Record.startupEnabled -or
        $Record.recoveryTest -cne 'NOT RUN') { throw 'Broker owner evidence mismatch.' }
}


# Independent Windows Storage observation. Reject ambiguous disk/partition
# mappings; this is a sample, not continuous custody of a mounted device.
function Get-VeilOwnerTrialDiskNumber($Image,[object[]]$Disks,[object[]]$Paths,[string]$VolumeGuid) {
    if ($null -eq $Image -or $Image.Attached -isnot [bool] -or -not $Image.Attached -or
        $Disks.Count -ne 1 -or $null -eq $Disks[0].Number -or
        ($Disks[0].Number -isnot [uint32] -and $Disks[0].Number -isnot [int]) -or
        $Disks[0].Number -lt 0 -or $Disks[0].Number -gt [int]::MaxValue -or
        $Image.DevicePath -ine ('\\.\PhysicalDrive'+([int]$Disks[0].Number).ToString([Globalization.CultureInfo]::InvariantCulture)) -or
        [string]::IsNullOrWhiteSpace($VolumeGuid) -or @($Paths | Where-Object { $_ -ieq $VolumeGuid }).Count -ne 1) {
        throw 'Independent mounted disk observation mismatch.'
    }
    return [int]$Disks[0].Number
}
