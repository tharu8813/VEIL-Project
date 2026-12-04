# SPDX-License-Identifier: MPL-2.0
#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$IndependentlyVerifiedFinalSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][guid]$ExpectedGuest,
    [Parameter(Mandatory)][guid]$ExpectedMachine,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$BrokerManifestSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$OwnerManifestSha256
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'cef-recovery-owner-vm-review.ps1')
Test-VeilOwnerReviewBundle $EvidenceDirectory $IndependentlyVerifiedFinalSha256 $Commit $ExpectedGuest $ExpectedMachine $BrokerManifestSha256 $OwnerManifestSha256
