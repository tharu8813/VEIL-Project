#requires -RunAsAdministrator
# SPDX-License-Identifier: MPL-2.0
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High',DefaultParameterSetName='Approve')]
param(
    [Parameter(Mandatory,ParameterSetName='Approve')][string]$ReviewPath,
    [Parameter(Mandatory,ParameterSetName='Approve')][string]$SignaturePath,
    [Parameter(Mandatory,ParameterSetName='Approve')][string]$HistoricalEvidencePath,
    [Parameter(Mandatory,ParameterSetName='Approve')][ValidatePattern('\A[0-9a-f]{64}\z')][string]$IndependentlyVerifiedEvidenceSha256,
    [Parameter(Mandatory,ParameterSetName='Approve')][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$ReviewerThumbprint,
    [Parameter(Mandatory,ParameterSetName='Inspect')][switch]$InspectReviewInputs
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Use trusted Windows PowerShell x64.'
}
. (Join-Path $PSScriptRoot 'package-common.ps1')
. (Join-Path $PSScriptRoot 'cef-library-preparation.ps1')
. (Join-Path $PSScriptRoot 'cef-library-review.ps1')
Add-Type -Path (Join-Path $PSScriptRoot 'CefLibraryPreparation.cs')

$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$programs = [Environment]::GetFolderPath('ProgramFiles')
$installedImage = Join-Path $programs 'VEIL\Broker\Veil.VolumeBroker.exe'
$target = Join-Path $data 'library-enrollment.approval'
$reviewTarget = Join-Path $data 'library-enrollment.review'
$streams = [Collections.Generic.List[IO.FileStream]]::new()
function Open-VeilReviewInput([string]$Path) {
    Assert-VeilAdminPath $Path
    $file = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $streams.Add($file)
    Assert-VeilAdminPath $Path
    return $file
}
function Assert-VeilApprovalIdle([string]$Image) {
    $service = Get-CimInstance Win32_Service -Filter "Name='Veil.VolumeBroker'"
    if (-not $service -or $service.PathName -cne ('"{0}" --service' -f $installedImage) -or
        $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.StartName -ne 'LocalSystem') {
        throw 'Require the registered LocalSystem broker stopped and disabled by an administrator.'
    }
    if ($service.ServiceType -ne 'Own Process' -or $service.ProcessId -ne 0 -or
        @(Get-Process -Name 'Veil.Desktop','Veil.VolumeBroker','veil-vault' -ErrorAction SilentlyContinue).Count -ne 0) {
        throw 'Require idle exact service and no VEIL processes.'
    }
    if ((Get-DiskImage -ImagePath $Image -ErrorAction Stop).Attached -ne $false) { throw 'Require detached registered image.' }
}
function Assert-VeilUnusedPreparation([string]$Root) {
    Assert-VeilPrivateLibraryDirectory (Split-Path -Parent $Root)
    Assert-VeilPrivateLibraryDirectory $Root
    $children = @(Get-ChildItem -LiteralPath (Split-Path -Parent $Root) -Force)
    if ($children.Count -ne 1 -or $children[0].FullName -cne $Root -or
        @(Get-ChildItem -LiteralPath $Root -Force).Count -ne 0 -or
        @(Get-ChildItem -LiteralPath $data -Force | Where-Object {
            $_.Name -iin @('library-enrollment.approval','library-enrollment.claim','library-enrollment.review')
        }).Count -ne 0) { throw 'Existing or ambiguous enrollment evidence; preserve it.' }
    [Veil.Install.LibraryPreparation]::RequireEmptyAnchorContainer()
    [Veil.Install.LibraryPreparation]::RequireEmptyJournalContainer()
    [Veil.Install.LibraryPreparation]::RequireEmptyClaimContainer()
}
$mutex = [Threading.Mutex]::new($false,'Global\VEIL.PackageMaintenance')
$held = $false
try {
    try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $held = $true
        throw 'Abandoned package maintenance mutex; preserve state.'
    }
    if (-not $held) { throw 'Package maintenance already active.' }
    if ($PSCmdlet.ParameterSetName -eq 'Inspect' -and -not $InspectReviewInputs) { throw 'Explicit inspection required.' }
    Assert-VeilAdminPath $data
    Assert-VeilAdminPath $installedImage
    $registrationPath = Join-Path $data 'library-registration.json'
    $registration = Open-VeilReviewInput $registrationPath
    [Veil.Install.LibraryPreparation]::ValidateDescriptor($registration.GetAccessControl().GetSecurityDescriptorBinaryForm(),$false)
    $registrationBytes = Read-VeilLibraryReviewBytes $registration 16384
    $broker = Open-VeilReviewInput (Join-Path $data 'broker.json')
    $client = Open-VeilReviewInput (Join-Path $data 'client.json')
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $brokerConfig = $utf8.GetString((Read-VeilLibraryReviewBytes $broker 16384)).TrimStart([char]0xfeff) | ConvertFrom-Json
    $clientConfig = $utf8.GetString((Read-VeilLibraryReviewBytes $client 16384)).TrimStart([char]0xfeff) | ConvertFrom-Json
    $registered = $utf8.GetString($registrationBytes) | ConvertFrom-Json
    $store = [guid]::ParseExact([string]$registered.storeId,'N')
    if ($brokerConfig.volumeId -cne $clientConfig.volumeId -or $brokerConfig.pipeName -cne $clientConfig.pipeName -or
        $clientConfig.brokerImage -cne $installedImage -or $clientConfig.requireWindowsService -ne $true -or
        $clientConfig.development -ne $false -or $brokerConfig.development -eq $true -or
        ($brokerConfig.backend -and $brokerConfig.backend -cne 'bitlocker') -or $brokerConfig.allowUnsignedClients -eq $true) {
        throw 'Registered production client and broker do not match.'
    }
    $plan = New-VeilLibraryPreparationPlan $brokerConfig.volumeId $brokerConfig.volumeGuid $clientConfig.profilePath $store
    if ([Convert]::ToBase64String($registrationBytes) -cne
        [Convert]::ToBase64String($utf8.GetBytes(($plan | ConvertTo-Json -Compress)))) {
        throw 'Registration must exactly match canonical installer bytes.'
    }
    $root = Join-Path (Join-Path $data 'library-roots') $plan.storeId
    $image = (Get-Item -LiteralPath $brokerConfig.imagePath -Force).FullName
    $parent = Split-Path -Parent $image
    if ($image -cne $brokerConfig.imagePath -or [IO.Path]::GetExtension($image) -ine '.vhdx' -or
        (Split-Path -Parent $parent) -ine $programs -or $parent -ieq (Join-Path $programs 'VEIL')) {
        throw 'Invalid registered image location.'
    }
    Assert-VeilAdminPath $parent
    Assert-VeilApprovalIdle $image
    Assert-VeilUnusedPreparation $root
    $imageStream = Open-VeilReviewInput $image
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $imageDigest = $sha.ComputeHash($imageStream) }
    finally { $sha.Dispose() }
    Assert-VeilApprovalIdle $image
    Assert-VeilUnusedPreparation $root
    if ($PSCmdlet.ParameterSetName -eq 'Inspect') {
        Get-VeilLibraryReviewInputs $registrationBytes $store $imageDigest
        return
    }
    $review = Open-VeilReviewInput ((Get-Item -LiteralPath $ReviewPath -Force).FullName)
    $signature = Open-VeilReviewInput ((Get-Item -LiteralPath $SignaturePath -Force).FullName)
    $history = Open-VeilReviewInput ((Get-Item -LiteralPath $HistoricalEvidencePath -Force).FullName)
    $reviewBytes = Read-VeilLibraryReviewBytes $review 120
    $signatureBytes = Read-VeilLibraryReviewBytes $signature 65536
    Assert-VeilLibraryHistoricalEvidence $reviewBytes $history $IndependentlyVerifiedEvidenceSha256
    $approval = New-VeilLibraryApprovalBytes $registrationBytes $store $imageDigest $reviewBytes $signatureBytes $ReviewerThumbprint
    if (-not $PSCmdlet.ShouldProcess($target,'Publish one-shot reviewed enrollment approval (not enrollment)')) { return }
    Assert-VeilApprovalIdle $image
    Assert-VeilUnusedPreparation $root
    if ([Convert]::ToBase64String((Read-VeilLibraryReviewBytes $review 120)) -cne [Convert]::ToBase64String($reviewBytes) -or
        [Convert]::ToBase64String((Read-VeilLibraryReviewBytes $signature 65536)) -cne [Convert]::ToBase64String($signatureBytes)) {
        throw 'Review or signature changed before approval.'
    }
    Assert-VeilLibraryHistoricalEvidence $reviewBytes $history $IndependentlyVerifiedEvidenceSha256
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    # Publish the reviewed bytes first. A partial publication is never
    # automatically repaired or retried. Keep the handle until approval ends.
    $retainedReview = [IO.FileStream]::new($reviewTarget,[IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
    $streams.Add($retainedReview)
    $retainedReview.Write($reviewBytes,0,$reviewBytes.Length)
    $retainedReview.Flush($true)
    [Veil.Install.LibraryPreparation]::ValidateDescriptor($retainedReview.GetAccessControl().GetSecurityDescriptorBinaryForm(),$false)
    if ([Convert]::ToBase64String((Read-VeilLibraryReviewBytes $retainedReview 120)) -cne [Convert]::ToBase64String($reviewBytes)) {
        throw 'Retained review readback failed. Preserve evidence.'
    }
    Assert-VeilApprovalIdle $image
    $stream = [IO.FileStream]::new($target,[IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
    try {
        $stream.Write($approval,0,$approval.Length)
        $stream.Flush($true)
        [Veil.Install.LibraryPreparation]::ValidateDescriptor($stream.GetAccessControl().GetSecurityDescriptorBinaryForm(),$false)
        if ([Convert]::ToBase64String((Read-VeilLibraryReviewBytes $stream 88)) -cne [Convert]::ToBase64String($approval)) {
            throw 'Approval readback failed. Preserve evidence.'
        }
    }
    finally { $stream.Dispose() }
    Write-Host 'Review-bound approval issued. No key enrollment, service startup, volume attachment or activation performed.'
}
finally {
    try {
        for ($i=$streams.Count-1; $i -ge 0; $i--) { $streams[$i].Dispose() }
    } finally {
        if ($held) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
