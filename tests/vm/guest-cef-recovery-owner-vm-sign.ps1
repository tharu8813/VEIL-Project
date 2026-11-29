# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$IndependentlyVerifiedUnsignedSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$DisposableSignerThumbprint,
    [Parameter(Mandatory)][guid]$ExpectedGuest,
    [Parameter(Mandatory)][guid]$ExpectedMachine,
    [Parameter(Mandatory)][switch]$ConfirmDisposableOfflineVm
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableOfflineVm -or $ExpectedGuest -eq [guid]::Empty -or $ExpectedMachine -eq [guid]::Empty -or
    -not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Native disposable VM confirmation required.' }
$src = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $src 'scripts\package-common.ps1')
. (Join-Path $src 'tests\phase3\phase34-guest-identity.ps1')
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-packaging.ps1')
$work = 'C:\VEIL-Batch'
$source = Join-Path $work 'recovery-owner-vm-unsigned'
$destination = Join-Path $work 'recovery-owner-vm-candidate'
$manifest = Join-Path $work 'MANIFEST.JSON'

function Assert-Guest {
    $guest = Get-VeilPhase34Guest
    $machine = [guid](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
    if (-not $guest.virtualBox -or -not $guest.noDefaultRoute -or -not $guest.elevated -or
        [guid]$guest.uuid -ne $ExpectedGuest -or $machine -ne $ExpectedMachine) { throw 'Disposable guest identity mismatch.' }
    $adapters = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
    if (-not $adapters.Count -or @($adapters | Where-Object {
        $_.NetworkInterfaceType -ne 'Loopback' -and $_.OperationalStatus -notin @('Down','NotPresent')
    }).Count) { throw 'Disable every non-loopback adapter.' }
    Assert-VeilAdminPath $work
    Assert-VeilAdminPath $manifest
    if ((Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json).commit -cne $Commit) { throw 'Batch source mismatch.' }
}

# Reuse only the short-lived, explicitly selected disposable lab certificate
# created by guest-package.ps1 Sign. Never import or create trust here.
function Get-DisposableSigner {
    $cert = Get-Item -LiteralPath ("Cert:\LocalMachine\My\" + $DisposableSignerThumbprint)
    $now = Get-Date
    if (-not $cert.HasPrivateKey -or $cert.Subject -cne 'CN=VEIL VM disposable test signing' -or
        $cert.Issuer -cne $cert.Subject -or $cert.NotBefore -gt $now -or $cert.NotAfter -le $now -or
        ($cert.NotAfter - $cert.NotBefore).TotalDays -gt 4) { throw 'Expected short-lived disposable VM signing certificate.' }
    $eku = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($eku.Count -ne 1 -or @($eku[0].EnhancedKeyUsages | Where-Object Value -eq '1.3.6.1.5.5.7.3.3').Count -ne 1) {
        throw 'Disposable code-signing EKU required.'
    }
    foreach ($store in @('Root','TrustedPublisher')) {
        $trusted = Get-Item -LiteralPath ("Cert:\LocalMachine\" + $store + '\' + $DisposableSignerThumbprint)
        if ([Convert]::ToBase64String($trusted.RawData) -cne [Convert]::ToBase64String($cert.RawData)) {
            throw 'Disposable VM trust does not match selected signer.'
        }
    }
    return $cert
}

Assert-Guest
[void](Read-VeilOwnerVmManifest $source $Commit $IndependentlyVerifiedUnsignedSha256 -Unsigned)
if ([Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $source 'Veil.Desktop.dll')).ProductName -cne
    'VEIL CEF Recovery Owner VM Only') { throw 'Wrong unsigned candidate build marker.' }
[void](Get-DisposableSigner)
if (-not $PSCmdlet.ShouldProcess($ExpectedGuest.ToString('D'),'Sign VM-only owner candidate with existing disposable test certificate')) { return }
$digest = New-VeilOwnerVmSignedCandidate $source $destination $Commit $IndependentlyVerifiedUnsignedSha256 { Assert-Guest } {
    param($path)
    $cert = Get-DisposableSigner
    $signed = Set-AuthenticodeSignature -FilePath $path -Certificate $cert -HashAlgorithm SHA256
    if ($signed.Status -ne 'Valid' -or $signed.SignerCertificate.Thumbprint -ine $DisposableSignerThumbprint) {
        throw 'Disposable Authenticode signing failed.'
    }
} {
    param($bytes)
    $cert = Get-DisposableSigner
    New-VeilRecoveryVmCms $bytes $cert
} {
    param($root,$sha)
    Get-VeilOwnerVmCandidate $root $DisposableSignerThumbprint $Commit $sha
} {
    param($path,$bytes)
    Write-VeilRecoveryVmRecord $path $bytes
}
Write-Host "VM-only signed candidate: $destination"
Write-Host "Signed manifest SHA-256: $digest"
Write-Host 'Independently verify this digest and signer before publication. No installation, service start, recovery approval or activation.'
