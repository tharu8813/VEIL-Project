# SPDX-License-Identifier: MPL-2.0
# Explicit preparation only. No DPAPI key, anchor leaf, profile write or startup permission.
function New-VeilLibraryPreparationPlan([string]$VolumeId,[string]$VolumeGuid,[string]$ProfilePath,[guid]$StoreId) {
    if ($StoreId -eq [guid]::Empty -or $VolumeId -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
        $VolumeGuid -cnotmatch '\A\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\\z' -or
        [guid]$VolumeGuid.Substring(10,38) -eq [guid]::Empty -or
        $ProfilePath -cnotmatch '\A[A-Za-z]:\\[^\\].*\z' -or
        $ProfilePath.EndsWith('\') -or $ProfilePath.Contains('/') -or $ProfilePath.Substring(2).Contains(':') -or
        $ProfilePath -cne [IO.Path]::GetFullPath($ProfilePath)) {
        throw 'Invalid library preparation registration context.'
    }
    return [ordered]@{version=1;storeId=$StoreId.ToString('N');volumeId=$VolumeId;volumeGuid=$VolumeGuid;profilePath=$ProfilePath}
}

function Assert-VeilPrivateLibraryDirectory([string]$Path) {
    Assert-VeilAdminPath $Path
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid library directory.' }
    [Veil.Install.LibraryPreparation]::ValidateDescriptor((Get-Acl -LiteralPath $Path).GetSecurityDescriptorBinaryForm(),$false)
}

function Initialize-VeilLibraryPreparation([string]$DataRoot,[string]$VolumeId,[string]$VolumeGuid,[string]$ProfilePath) {
    $expected = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'VEIL'
    if ($DataRoot -cne $expected -or -not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
        throw 'Expected fixed installed registration and Windows PowerShell x64.'
    }
    Assert-VeilAdminPath $DataRoot
    $plan = New-VeilLibraryPreparationPlan $VolumeId $VolumeGuid $ProfilePath ([guid]::NewGuid())
    $registration = Join-Path $DataRoot 'library-registration.json'
    $parent = Join-Path $DataRoot 'library-roots'
    $root = Join-Path $parent $plan.storeId
    # Presence is checked using enumerated names, including links, rather
    # than Test-Path (which can hide some inaccessible or broken objects).
    $items = @(Get-ChildItem -LiteralPath $DataRoot -Force)
    if (@($items | Where-Object { $_.Name -iin @('library-registration.json','library-roots','library-enrollment.approval','library-enrollment.claim') -or $_.Name -ilike 'library-*' }).Count -ne 0 -or
        [Veil.Install.LibraryPreparation]::AnchorContainerExists() -or
        [Veil.Install.LibraryPreparation]::JournalContainerExists() -or
        [Veil.Install.LibraryPreparation]::ClaimContainerExists() -or
        [Veil.Install.LibraryPreparation]::TrustContainerExists()) {
        throw 'Existing or partial library preparation requires administrator review.'
    }
    [Veil.Install.LibraryPreparation]::CreatePrivateDirectory($parent)
    Assert-VeilPrivateLibraryDirectory $parent
    [Veil.Install.LibraryPreparation]::CreatePrivateDirectory($root)
    Assert-VeilPrivateLibraryDirectory $root
    [Veil.Install.LibraryPreparation]::CreateAnchorContainer()
    [Veil.Install.LibraryPreparation]::CreateJournalContainer()
    [Veil.Install.LibraryPreparation]::CreateClaimContainer()
    [Veil.Install.LibraryPreparation]::CreateTrustContainer()
    [Veil.Install.LibraryPreparation]::RequireEmptyAnchorContainer()
    [Veil.Install.LibraryPreparation]::RequireEmptyJournalContainer()
    [Veil.Install.LibraryPreparation]::RequireEmptyClaimContainer()
    [Veil.Install.LibraryPreparation]::RequireEmptyTrustContainer()
    Assert-VeilPrivateLibraryDirectory $parent
    Assert-VeilPrivateLibraryDirectory $root
    if (@(Get-ChildItem -LiteralPath $root -Force).Count -ne 0) { throw 'Library root is not empty.' }
    # Last create-only publication. No key bytes in this registration.
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($plan | ConvertTo-Json -Compress))
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $stream = [IO.FileStream]::new($registration,[IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    Assert-VeilAdminPath $registration
    [Veil.Install.LibraryPreparation]::ValidateDescriptor((Get-Acl -LiteralPath $registration).GetSecurityDescriptorBinaryForm(),$false)
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($registration)) -cne [Convert]::ToBase64String($bytes)) {
        throw 'Library registration readback mismatch.'
    }
    # The directories and container are now prepared, NOT enrolled.
    # An existing volume may contain historical data. No freshness claim.
    Write-Host 'CEF library preparation created. Key enrollment and CEF activation remain disabled.'
}
