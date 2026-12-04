#requires -RunAsAdministrator
# SPDX-License-Identifier: MPL-2.0
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][string]$ApprovalPath,
    [Parameter(Mandatory)][string]$SignaturePath,
    [Parameter(Mandatory)][string]$PublicKeyPath
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Use trusted Windows PowerShell x64.'
}
. (Join-Path $PSScriptRoot 'package-common.ps1')
. (Join-Path $PSScriptRoot 'cef-library-review.ps1')
Add-Type -Path (Join-Path $PSScriptRoot 'CefLibraryPreparation.cs')
Add-Type -Path (Join-Path $PSScriptRoot 'CefLibraryRecoveryPackageIssuer.cs')
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$image = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'VEIL\Broker\Veil.VolumeBroker.exe'
$streams = [Collections.Generic.List[IO.FileStream]]::new()
function Assert-VeilRecoveryPublicationIdle {
    Assert-VeilAdminPath $data
    Assert-VeilAdminPath $image
    $service = Get-CimInstance Win32_Service -Filter "Name='Veil.VolumeBroker'"
    if (-not $service -or $service.PathName -cne ('"{0}" --service' -f $image) -or
        $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.StartName -ne 'LocalSystem') {
        throw 'Require the registered LocalSystem broker stopped and disabled by an administrator.'
    }
}
function Open-VeilRecoveryInput([string]$Path) {
    $full = (Get-Item -LiteralPath $Path -Force).FullName
    Assert-VeilAdminPath $full
    $file = [IO.File]::Open($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $streams.Add($file)
    Assert-VeilAdminPath $full
    return $file
}
try {
    Assert-VeilRecoveryPublicationIdle
    $registration = Open-VeilRecoveryInput (Join-Path $data 'library-registration.json')
    [Veil.Install.LibraryPreparation]::ValidateDescriptor($registration.GetAccessControl().GetSecurityDescriptorBinaryForm(),$false)
    $registeredBytes = Read-VeilLibraryReviewBytes $registration 16384
    $registered = ([Text.UTF8Encoding]::new($false,$true)).GetString($registeredBytes) | ConvertFrom-Json
    $store = [guid]::ParseExact([string]$registered.storeId,'N')
    $approvalFile = Open-VeilRecoveryInput $ApprovalPath
    $signatureFile = Open-VeilRecoveryInput $SignaturePath
    $publicKeyFile = Open-VeilRecoveryInput $PublicKeyPath
    $approval = Read-VeilLibraryReviewBytes $approvalFile 120
    $signature = Read-VeilLibraryReviewBytes $signatureFile 64
    $spki = Read-VeilLibraryReviewBytes $publicKeyFile 91
    $record = [Veil.Install.RecoveryPackageIssuer]::AssembleInstalled($approval,$signature,$spki,$registeredBytes,$store)
    $fingerprint = [BitConverter]::ToString($approval,56,32).Replace('-','').ToLowerInvariant()
    $target = Join-Path $data ('library-recovery-' + $store.ToString('N') + '-' + $fingerprint + '.approval')
    if (-not $PSCmdlet.ShouldProcess($target,'Publish detached signed recovery approval package once (not recovery)')) { return }
    Assert-VeilRecoveryPublicationIdle
    if ([Convert]::ToBase64String((Read-VeilLibraryReviewBytes $registration 16384)) -cne [Convert]::ToBase64String($registeredBytes) -or
        [Convert]::ToBase64String([Veil.Install.RecoveryPackageIssuer]::AssembleInstalled($approval,$signature,$spki,$registeredBytes,$store)) -cne
        [Convert]::ToBase64String($record)) { throw 'Recovery approval or trust changed.' }
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $stream = [IO.FileStream]::new($target,[IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
    try {
        $stream.Write($record,0,$record.Length)
        $stream.Flush($true)
        [Veil.Install.LibraryPreparation]::ValidateDescriptor($stream.GetAccessControl().GetSecurityDescriptorBinaryForm(),$false)
        if ([Convert]::ToBase64String((Read-VeilLibraryReviewBytes $stream 283)) -cne [Convert]::ToBase64String($record)) {
            throw 'Recovery package readback failed. Preserve evidence.'
        }
    }
    finally { $stream.Dispose() }
    Assert-VeilAdminPath $target
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($target)) -cne [Convert]::ToBase64String($record)) {
        throw 'Recovery package independent readback failed. Preserve evidence.'
    }
    Write-Host 'Signed package published. Live evidence must be revalidated by the broker. No recovery or activation performed.'
}
finally { for ($i=$streams.Count-1; $i -ge 0; $i--) { $streams[$i].Dispose() } }
