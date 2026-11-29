#requires -RunAsAdministrator
# SPDX-License-Identifier: MPL-2.0
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$IndependentlyVerifiedSpkiSha256,
    [Parameter(Mandatory)][switch]$ConfirmIndependentReviewer
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmIndependentReviewer -or $PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Require independently authenticated reviewer fingerprint and Windows PowerShell x64.'
}
. (Join-Path $PSScriptRoot 'package-common.ps1')
Add-Type -Path (Join-Path $PSScriptRoot 'CefLibraryPreparation.cs')
Add-Type -Path (Join-Path $PSScriptRoot 'CefLibraryRecoveryReviewerEnrollment.cs')
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
$image = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'VEIL\Broker\Veil.VolumeBroker.exe'
function Assert-VeilReviewerEnrollmentIdle {
    Assert-VeilAdminPath $data
    Assert-VeilAdminPath $image
    $service = Get-CimInstance Win32_Service -Filter "Name='Veil.VolumeBroker'"
    if (-not $service -or $service.PathName -cne ('"{0}" --service' -f $image) -or
        $service.State -ne 'Stopped' -or $service.StartMode -ne 'Disabled' -or $service.StartName -ne 'LocalSystem') {
        throw 'Require the registered LocalSystem broker stopped and disabled by an administrator.'
    }
    [Veil.Install.LibraryPreparation]::RequireEmptyTrustContainer()
    [Veil.Install.LibraryPreparation]::RequireEmptyClaimContainer()
}
# Pin is supplied explicitly from an independent authenticated channel;
# never calculate trust from an approval package or generate a private key.
$digest = [byte[]]::new(32)
for ($i=0; $i -lt 32; $i++) { $digest[$i] = [Convert]::ToByte($IndependentlyVerifiedSpkiSha256.Substring(2*$i,2),16) }
Assert-VeilReviewerEnrollmentIdle
if (-not $PSCmdlet.ShouldProcess('HKLM64 VEIL recovery reviewer','Enroll independently verified SPKI SHA-256 once; no key rotation')) { return }
Assert-VeilReviewerEnrollmentIdle
[Veil.Install.RecoveryReviewerEnrollment]::EnrollRecoveryReviewer($digest)
Write-Host 'Recovery reviewer pin enrolled. No approval issued, recovery performed, or CEF activation enabled.'
