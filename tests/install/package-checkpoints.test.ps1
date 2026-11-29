# SPDX-License-Identifier: MPL-2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\vm\package-checkpoints.ps1')
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\scripts\package-maintenance.ps1'))
function Check([bool]$Passed, [string]$Name) {
    if (-not $Passed) { throw $Name }
    Write-Host "PASS $Name"
}
function Refused([scriptblock]$Action) {
    try { & $Action | Out-Null; return $false } catch { return $true }
}
$signal = Join-Path ([IO.Path]::GetTempPath()) "veil-test-'quoted'.ready"
foreach ($phase in $script:VeilUpdateCheckpoints.Keys) {
    $instrumented = New-VeilCheckpointSource $source $phase $signal
    Check ($instrumented.Length -gt $source.Length) "checkpoint inserted $phase"
    $tokens = $null; $errors = $null
    $null = [Management.Automation.Language.Parser]::ParseInput($instrumented, [ref]$tokens, [ref]$errors)
    Check ($errors.Count -eq 0) "instrumented PowerShell parses $phase"
    $anchor = $script:VeilUpdateCheckpoints[$phase]
    Check (Refused { New-VeilCheckpointSource ($source.Replace($anchor, '# omitted')) $phase $signal }) "missing anchor refused $phase"
    Check (Refused { New-VeilCheckpointSource ($source + [Environment]::NewLine + $anchor) $phase $signal }) "duplicate anchor refused $phase"
}
Assert-VeilUpdateBoundary 'backup-written' $false $true $true $false 'old' 'old' 'new'
Assert-VeilUpdateBoundary 'old-tree-moved' $true $false $true $false 'old' 'old' 'new'
Assert-VeilUpdateBoundary 'new-tree-published' $true $true $false $false 'old' 'old' 'new'
Assert-VeilUpdateBoundary 'pre-commit' $true $true $false $false 'new' 'old' 'new'
Assert-VeilUpdateBoundary 'post-commit' $true $true $false $true 'new' 'old' 'new'
Check (Refused { Assert-VeilUpdateBoundary 'pre-commit' $true $true $false $true 'new' 'old' 'new' }) 'premature commit refused'
Check (Refused { Assert-VeilUpdateBoundary 'post-commit' $true $true $false $true 'old' 'old' 'new' }) 'stale pin refused'
Check (Refused { Assert-VeilUpdateBoundary 'old-tree-moved' $true $true $true $false 'old' 'old' 'new' }) 'unexpected tree refused'
Check (Refused { New-VeilCheckpointSource $source 'unknown' $signal }) 'unknown checkpoint refused'

# Execute the actual production functions with only the ACL check mocked.
# This is synthetic filesystem evidence, not an installed-service or power-loss test.
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
Check ($errors.Count -eq 0) 'production script parses'
foreach ($name in @('Write-Durable','Assert-CommitMarker','Restore-VeilRegistration')) {
    $nodes = @($ast.FindAll({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true))
    Check ($nodes.Count -eq 1) "unique production function $name"
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
$script:RejectJournalAcl = $false
function Assert-VeilAdminPath([string]$Path) {
    if ($script:RejectJournalAcl) { throw 'Synthetic ACL rejection before publication.' }
}
$lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-journal-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($lab)
try {
    $record = Join-Path $lab 'broker.previous.json'
    $payload = [Text.Encoding]::UTF8.GetBytes('{"synthetic":true}')
    Write-Durable $record $payload
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($record)) -ceq [Convert]::ToBase64String($payload)) 'complete backup published'
    Check (Refused { Write-Durable $record ([byte[]](2)) }) 'existing record cannot be overwritten'
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($record)) -ceq [Convert]::ToBase64String($payload)) 'existing record preserved'
    $config = Join-Path $lab 'broker.json'
    $restore = Join-Path $lab 'broker.restore.json'
    [IO.File]::WriteAllBytes($config,$payload)
    # Allow reads but deny replacement/deletion: identical registration needs no write.
    $locked = [IO.File]::Open($config,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try { Restore-VeilRegistration $record $config $restore }
    finally { $locked.Dispose() }
    Check (-not (Test-Path -LiteralPath $restore)) 'unchanged registration requires no staging write'
    [IO.File]::WriteAllBytes($config,[byte[]](2))
    $locked = [IO.File]::Open($config,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        Check (Refused { Restore-VeilRegistration $record $config $restore }) 'changed locked registration fails closed'
    } finally { $locked.Dispose() }
    Check ([IO.File]::ReadAllBytes($config)[0] -eq 2) 'failed replacement preserves current registration'
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($record)) -ceq [Convert]::ToBase64String($payload)) 'failed replacement preserves backup'
    Restore-VeilRegistration $record $config $restore
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($payload)) 'retry restores exact registration'
    Check (-not (Test-Path -LiteralPath $restore)) 'successful replacement consumes staging file'
    $marker = Join-Path $lab 'committed'
    $script:RejectJournalAcl = $true
    Check (Refused { Write-Durable $marker ([byte[]](1)) }) 'pre-publication failure refused'
    $script:RejectJournalAcl = $false
    Check (-not (Test-Path -LiteralPath $marker)) 'failed write has no final marker'
    Check (@(Get-ChildItem -LiteralPath $lab -Force | Where-Object Name -like '*.pending-*').Count -eq 0) 'temporary records cleaned'
    Write-Durable $marker ([byte[]](1))
    Assert-CommitMarker $marker
    foreach ($bad in @('', 'Ag==', 'AQI=')) {
        [IO.File]::WriteAllBytes($marker,[Convert]::FromBase64String($bad))
        Check (Refused { Assert-CommitMarker $marker }) 'invalid or partial marker refused'
    }
} finally {
    Remove-Item -LiteralPath $lab -Recurse -Force
}

# Exercise the staging-only recovery function with a synthetic filesystem and
# fake service, signature and ACL providers. No real services are mutated.
$nodes = @($ast.FindAll({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Restore-StagingOnly'
}, $true))
Check ($nodes.Count -eq 1) 'unique staging-only recovery function'
. ([scriptblock]::Create($nodes[0].Extent.Text))
$lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-stage-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($lab)
try {
    $bin = Join-Path $lab 'bin'
    $stage = Join-Path $lab 'stage'
    $journal = Join-Path $lab 'journal'
    $previous = Join-Path $lab 'previous'
    $failed = Join-Path $lab 'failed'
    $config = Join-Path $lab 'broker.json'
    $service = 'Veil.TestOnly'
    $serviceCommand = 'synthetic'
    $SignerThumbprint = 'synthetic'
    [void][IO.Directory]::CreateDirectory($bin)
    [void][IO.Directory]::CreateDirectory($stage)
    $client = Join-Path $bin 'client.exe'
    [IO.File]::WriteAllBytes($client,[byte[]](1,2,3))
    $pin = (Get-FileHash -LiteralPath $client -Algorithm SHA256).Hash
    $script:FakeService = [pscustomobject]@{ PathName=$serviceCommand; StartName='LocalSystem'; State='Running'; StartMode='Auto' }
    $script:FakeSignatureValid = $true
    $script:FakeDetached = $true
    function Assert-RegisteredService {}
    function Assert-ClosedAndDetached { if (-not $script:FakeDetached) { throw 'Synthetic attached volume.' } }
    function Get-CimInstance($ClassName,$Filter) { return $script:FakeService }
    function Read-VeilPackage($Root,$Thumbprint) { if (-not $script:FakeSignatureValid) { throw 'Synthetic signature failure.' } }
    function Remove-RestrictedTree($Root) {
        if ($Root -ne $stage) { throw 'Unexpected test deletion.' }
        Remove-Item -LiteralPath $Root -Recurse -Force
    }
    @{ clientImages=@($client); clientSha256=$pin } | ConvertTo-Json | Set-Content -LiteralPath $config
    $configHash = (Get-FileHash -LiteralPath $config).Hash
    [void][IO.Directory]::CreateDirectory($previous)
    Check (Refused { Restore-StagingOnly }) 'ambiguous previous tree refused'
    Remove-Item -LiteralPath $previous
    $script:FakeService.State = 'Stopped'
    Check (Refused { Restore-StagingOnly }) 'inactive service refused'
    $script:FakeService.State = 'Running'
    $script:FakeDetached = $false
    Check (Refused { Restore-StagingOnly }) 'attached volume refused'
    $script:FakeDetached = $true
    $script:FakeSignatureValid = $false
    Check (Refused { Restore-StagingOnly }) 'invalid installed package refused'
    $script:FakeSignatureValid = $true
    [IO.File]::WriteAllBytes($client,[byte[]](4,5,6))
    Check (Refused { Restore-StagingOnly }) 'mismatched client pin refused'
    Check (Test-Path -LiteralPath $stage) 'all refusals preserve staging'
    [IO.File]::WriteAllBytes($client,[byte[]](1,2,3))
    Restore-StagingOnly
    Check (-not (Test-Path -LiteralPath $stage)) 'isolated staging cleaned'
    Check ((Get-FileHash -LiteralPath $client).Hash -eq $pin) 'installed client preserved'
    Check ((Get-FileHash -LiteralPath $config).Hash -eq $configHash) 'registration preserved'
} finally {
    Remove-Item -LiteralPath $lab -Recurse -Force
}


# Run production inventory/cleanup guards on disposable paths. Only ACL
# observations are mocked; no SCM, BitLocker or HKLM changes are made.
$commonSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\scripts\package-common.ps1'))
$tokens = $null; $errors = $null
$commonAst = [Management.Automation.Language.Parser]::ParseInput($commonSource,[ref]$tokens,[ref]$errors)
Check ($errors.Count -eq 0) 'common maintenance script parses'
foreach ($entry in @(@{Ast=$commonAst;Name='Assert-VeilUpdateJournalInventory'},@{Ast=$ast;Name='Remove-RestrictedTree'})) {
    $name = $entry.Name
    $nodes = @($entry.Ast.FindAll({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    },$true))
    Check ($nodes.Count -eq 1) "unique production preservation function $name"
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
function Assert-Tree([string]$Root) { }
$lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-preserve-'+[guid]::NewGuid().ToString('N'))
try {
    $data = Join-Path $lab 'data'
    $journal = Join-Path $data 'update-transaction'
    $bin = Join-Path $lab 'bin'
    $stage = Join-Path $lab 'stage'
    $previous = Join-Path $lab 'previous'
    $failed = Join-Path $lab 'failed'
    [void][IO.Directory]::CreateDirectory($journal)
    $evidence = Join-Path $data 'library-review-partial.evidence'
    [IO.File]::WriteAllBytes($evidence,[byte[]](7,8,9))
    Check (Refused { Remove-RestrictedTree $data }) 'whole registration tree deletion refused'
    Check (Refused { Remove-RestrictedTree $evidence }) 'direct recovery evidence deletion refused'
    [IO.File]::WriteAllBytes((Join-Path $journal 'broker.previous.json'),[byte[]](1))
    [IO.File]::WriteAllBytes((Join-Path $journal ('broker.next.json.pending-'+[guid]::NewGuid().ToString('N'))),[byte[]](2))
    foreach ($name in @('library-recovery-unknown.approval','library-review-incomplete.evidence','root.dpapi','unexpected.bin')) {
        $unexpected = Join-Path $journal $name
        [IO.File]::WriteAllBytes($unexpected,[byte[]](3))
        Check (Refused { Remove-RestrictedTree $journal }) "unknown evidence prevents cleanup: $name"
        Check ((Test-Path -LiteralPath $unexpected) -and (Test-Path -LiteralPath (Join-Path $journal 'broker.previous.json'))) 'unknown and transaction evidence preserved'
        Remove-Item -LiteralPath $unexpected
    }
    $nested = Join-Path $journal 'library-roots'
    [void][IO.Directory]::CreateDirectory($nested)
    Check (Refused { Remove-RestrictedTree $journal }) 'nested recovery namespace prevents cleanup'
    Remove-Item -LiteralPath $nested
    $script:RejectJournalAcl = $true
    Check (Refused { Remove-RestrictedTree $journal }) 'unverified journal ACL prevents cleanup'
    $script:RejectJournalAcl = $false
    Remove-RestrictedTree $journal
    Check (-not (Test-Path -LiteralPath $journal)) 'known update transaction files can be cleaned'
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($evidence)) -ceq 'BwgJ') 'recovery evidence outside journal retained byte-for-byte'
} finally {
    $script:RejectJournalAcl = $false
    if (Test-Path -LiteralPath $lab) { Remove-Item -LiteralPath $lab -Recurse -Force }
}


# Read-only recovery VM snapshot model: synthetic files only, no HKLM read
# or mutation and no service/volume operations on CI runners.
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-evidence.ps1')
Add-Type -Path (Join-Path $PSScriptRoot '..\vm\CefRecoveryRegistrySnapshot.cs')
$guestSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\vm\guest-cef-recovery-preservation.ps1'))
$tokens = $null; $errors = $null
$null = [Management.Automation.Language.Parser]::ParseInput($guestSource,[ref]$tokens,[ref]$errors)
Check ($errors.Count -eq 0) 'recovery VM observation script parses'
$lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-recovery-observe-'+[guid]::NewGuid().ToString('N'))
try {
    [void][IO.Directory]::CreateDirectory($lab)
    $root = Join-Path $lab 'library-roots'
    [void][IO.Directory]::CreateDirectory($root)
    $keyFile = Join-Path $root 'root.dpapi'
    [IO.File]::WriteAllBytes($keyFile,[byte[]](12,34,56))
    [IO.File]::WriteAllBytes((Join-Path $lab 'broker.json'),[byte[]](9))
    [IO.File]::WriteAllBytes((Join-Path $lab 'library-review-partial.evidence'),[byte[]](7,8))
    $rows = @(Get-VeilRecoveryFileRows $lab)
    Check ($rows.Count -eq 3) 'only recovery namespace file and directory rows collected'
    Check (Refused { Assert-VeilRecoveryRowsEqual $rows @($rows[0]) }) 'missing recovery row refused'
    $before = [ordered]@{
        schema='VEIL-RECOVERY-VM-SNAPSHOT-1'; commit=('a'*40); guest=[guid]::NewGuid().ToString('D')
        trial=[guid]::NewGuid().ToString('N'); boot='boot-one'; detached=$true; image=('b'*64)
        files=$rows; registry=@('anchor|absent','journal|absent','claim|absent','trust|absent')
    }
    $after = [ordered]@{}; foreach ($key in $before.Keys) { $after[$key] = $before[$key] }
    Assert-VeilRecoveryPreserved $before $after
    Check (Refused { Assert-VeilRecoveryPreserved $before $after -RequireReboot }) 'same boot refused for reboot check'
    $after.boot='boot-two'
    Assert-VeilRecoveryPreserved $before $after -RequireReboot
    foreach ($field in @('commit','guest','trial','image','schema')) {
        $bad = [ordered]@{}; foreach ($key in $after.Keys) { $bad[$key] = $after[$key] }
        $bad[$field] = 'wrong'
        Check (Refused { Assert-VeilRecoveryPreserved $before $bad }) "mismatched snapshot $field refused"
    }
    $bad = [ordered]@{}; foreach ($key in $after.Keys) { $bad[$key] = $after[$key] }
    $bad.registry = @('anchor|changed','journal|absent','claim|absent','trust|absent')
    Check (Refused { Assert-VeilRecoveryPreserved $before $bad }) 'changed registry digest refused'
    [IO.File]::WriteAllBytes($keyFile,[byte[]](12,34,57))
    $after.files = @(Get-VeilRecoveryFileRows $lab)
    Check (Refused { Assert-VeilRecoveryPreserved $before $after }) 'changed protected root digest refused'
    $output = Join-Path $lab 'observation.json'
    Write-VeilRecoverySnapshot $output $before
    $original = [Convert]::ToBase64String([IO.File]::ReadAllBytes($output))
    Check (Refused { Write-VeilRecoverySnapshot $output $after }) 'observation overwrite refused'
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($output)) -ceq $original) 'original observation preserved'
} finally {
    if (Test-Path -LiteralPath $lab) { Remove-Item -LiteralPath $lab -Recurse -Force }
}


# VM publication transaction tests use only temporary directories and mocked
# verified-state callbacks. Never install a service, sign or write a live marker.
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-vm-publication.ps1')
$guestSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\vm\guest-cef-recovery-vm-publication.ps1'))
$tokens = $null; $errors = $null
$null = [Management.Automation.Language.Parser]::ParseInput($guestSource,[ref]$tokens,[ref]$errors)
Check ($errors.Count -eq 0) 'VM publication entry parses'
$machine = [guid]'01234567-89ab-cdef-0123-456789abcdef'
$binding = New-VeilRecoveryVmBinding $machine ('a'*64) ('b'*64)
Check ($binding.Length -eq 88 -and [Text.Encoding]::ASCII.GetString($binding,0,8) -ceq 'VEILVMR1') 'VM binding exact header'
Check ([Convert]::ToBase64String($binding[8..23]) -ceq [Convert]::ToBase64String($machine.ToByteArray())) 'VM binding exact machine identity'
Check ($binding[24] -eq 170 -and $binding[55] -eq 170 -and $binding[56] -eq 187 -and $binding[87] -eq 187) 'VM binding exact image digests'
Check (Refused { New-VeilRecoveryVmBinding ([guid]::Empty) ('a'*64) ('b'*64) }) 'empty machine refused'
Check (Refused { New-VeilRecoveryVmBinding $machine ('a'*63) ('b'*64) }) 'short digest refused'
function New-VeilRestrictedDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { throw 'Existing test directory.' }
    [void][IO.Directory]::CreateDirectory($Path)
}
foreach ($mode in @('valid','pre-move-failure','post-move-failure','marker-failure','existing-marker')) {
    $lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-vm-publish-'+[guid]::NewGuid().ToString('N'))
    try {
        $stage = Join-Path $lab 'stage'
        $broker = Join-Path $lab 'broker'
        $original = Join-Path $lab 'original'
        $journal = Join-Path $lab 'journal'
        $marker = Join-Path $lab 'marker'
        [void][IO.Directory]::CreateDirectory($stage)
        [void][IO.Directory]::CreateDirectory($broker)
        [IO.File]::WriteAllText((Join-Path $broker 'original.bin'),'original')
        [IO.File]::WriteAllText((Join-Path $stage 'candidate.bin'),'candidate')
        if ($mode -eq 'existing-marker') { [IO.File]::WriteAllText($marker,'existing') }
        $script:vmChecks = 0
        $idle = {
            if ($mode -eq 'pre-move-failure' -and (Test-Path -LiteralPath $journal)) { throw 'Synthetic idle failure.' }
        }
        $verify = {
            param($path)
            $script:vmChecks++
            if ($mode -eq 'post-move-failure' -and $path -eq $broker) { throw 'Synthetic installed verification failure.' }
            if (-not (Test-Path -LiteralPath (Join-Path $path 'candidate.bin'))) { throw 'Missing synthetic candidate.' }
            [ordered]@{'Veil.VolumeBroker.exe'=('a'*64);'Veil.VolumeBroker.dll'=('b'*64)}
        }
        $old = {
            if (-not (Test-Path -LiteralPath (Join-Path $broker 'original.bin'))) { throw 'Missing original.' }
        }
        $write = {
            param($path,$bytes)
            if ($mode -eq 'marker-failure' -and $path -eq $marker) { throw 'Synthetic marker failure.' }
            if (Test-Path -LiteralPath $path) { throw 'Existing synthetic record.' }
            [IO.File]::WriteAllBytes($path,$bytes)
        }
        $invoke = { Publish-VeilRecoveryVmCandidate $stage $broker $original $journal $marker $machine ('a'*40) $machine ('b'*64) $idle $verify $old $write }
        if ($mode -eq 'valid') {
            & $invoke
            Check ((Test-Path -LiteralPath (Join-Path $original 'original.bin')) -and (Test-Path -LiteralPath (Join-Path $broker 'candidate.bin'))) 'original preserved and candidate published'
            Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($marker)) -ceq [Convert]::ToBase64String($binding)) 'published VM binding exact'
            Check (Refused $invoke) 'publication replay refused'
        } else {
            Check (Refused $invoke) "publication failure refused: $mode"
            if ($mode -eq 'existing-marker') {
                Check ([IO.File]::ReadAllText($marker) -ceq 'existing') 'existing marker preserved'
            } else {
                Check (-not (Test-Path -LiteralPath $marker)) 'failed verification never publishes marker'
                Check (Test-Path -LiteralPath (Join-Path $journal '01-intent.json')) 'failed publication preserves intent'
            }
            $oldRoot = if ($mode -in @('post-move-failure','marker-failure')) { $original } else { $broker }
            Check (Test-Path -LiteralPath (Join-Path $oldRoot 'original.bin')) 'failed publication preserves original'
        }
    } finally {
        if (Test-Path -LiteralPath $lab) { Remove-Item -LiteralPath $lab -Recurse -Force }
    }
}


# Exercise unsigned inventory and signed candidate transaction using synthetic
# runtime bytes and a transient CMS certificate, not Authenticode or live trust.
Add-Type -AssemblyName System.Security
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-vm-packaging.ps1')
$lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-vm-sign-'+[guid]::NewGuid().ToString('N'))
$rsa = [Security.Cryptography.RSA]::Create(2048)
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=VEIL synthetic candidate',$rsa,
    [Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$certificate = $request.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-5),[DateTimeOffset]::Now.AddHours(1))
try {
    $source = Join-Path $lab 'unsigned'
    [void][IO.Directory]::CreateDirectory($source)
    foreach ($name in $script:VeilRecoveryVmFiles) {
        [IO.File]::WriteAllText((Join-Path $source $name),$name)
    }
    $commit = 'c'*40
    $manifest = Join-Path $source 'unsigned.json'
    [IO.File]::WriteAllBytes($manifest,(Get-VeilRecoveryVmManifestBytes $source $commit -Unsigned))
    $pin = (Get-FileHash -LiteralPath $manifest).Hash.ToLowerInvariant()
    Check ((Get-VeilRecoveryVmUnsigned $source $commit $pin) -ceq $pin) 'unsigned manifest exact roundtrip'
    Check (Refused { Get-VeilRecoveryVmUnsigned $source ('d'*40) $pin }) 'wrong source commit refused'
    Check (Refused { Get-VeilRecoveryVmUnsigned $source $commit ('d'*64) }) 'wrong manifest pin refused'
    $dll = Join-Path $source 'Veil.VolumeBroker.dll'
    [IO.File]::AppendAllText($dll,'tampered')
    Check (Refused { Get-VeilRecoveryVmUnsigned $source $commit $pin }) 'tampered unsigned file refused'
    [IO.File]::WriteAllText($dll,'Veil.VolumeBroker.dll')
    $extra = Join-Path $source 'extra.dll'
    [IO.File]::WriteAllText($extra,'unexpected')
    Check (Refused { Get-VeilRecoveryVmUnsigned $source $commit $pin }) 'extra unsigned file refused'
    Remove-Item -LiteralPath $extra
    foreach ($mode in @('valid','sign-failure','non-image-change','guest-failure')) {
        $destination = Join-Path $lab $mode
        $script:signCount = 0
        $idle = {
            if ($mode -eq 'guest-failure' -and $script:signCount -eq 1) { throw 'Synthetic guest isolation loss.' }
        }
        $sign = {
            param($path)
            $script:signCount++
            if ($mode -eq 'sign-failure' -and $script:signCount -eq 2) { throw 'Synthetic signing failure.' }
            [IO.File]::AppendAllText($path,'signed-fixture')
            if ($mode -eq 'non-image-change') {
                [IO.File]::AppendAllText((Join-Path $destination 'Veil.VolumeBroker.deps.json'),'changed')
            }
        }
        $cms = { param($bytes) New-VeilRecoveryVmCms $bytes $certificate }
        $verify = {
            param($root,$digest)
            $json = Join-Path $root 'candidate.json'
            $actual = [IO.File]::ReadAllBytes($json)
            $expected = Get-VeilRecoveryVmManifestBytes $root $commit -Restricted
            Check ([Convert]::ToBase64String($actual) -ceq [Convert]::ToBase64String($expected)) 'signed candidate exact inventory'
            $signedCms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($actual),$true)
            $signedCms.Decode([IO.File]::ReadAllBytes((Join-Path $root 'candidate.p7s')))
            $signedCms.CheckSignature($true)
            Check ($signedCms.SignerInfos.Count -eq 1 -and $signedCms.SignerInfos[0].Certificate.Thumbprint -eq $certificate.Thumbprint) 'candidate detached CMS verified'
            Check ((Get-FileHash -LiteralPath $json).Hash -ieq $digest) 'signed manifest digest verified'
        }
        $write = { param($path,$bytes)
            $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew)
            try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
            finally { $stream.Dispose() }
        }
        $invoke = { New-VeilRecoveryVmSignedCandidate $source $destination $commit $pin $idle $sign $cms $verify $write }
        if ($mode -eq 'valid') {
            $result = & $invoke
            # Verify callback writes host output only; return value is digest.
            Check ($result -cmatch '\A[0-9a-f]{64}\z') 'signed candidate digest returned'
            Check (@(Get-ChildItem -LiteralPath $destination -Force).Count -eq 6) 'exact signed candidate inventory'
            Check (Refused $invoke) 'signed candidate replay refused'
        } else {
            Check (Refused $invoke) "partial signing refused: $mode"
            Check (-not (Test-Path -LiteralPath (Join-Path $destination 'candidate.json'))) 'failed signing never publishes manifest'
        }
        Check ((Get-FileHash -LiteralPath ($destination+'.unsigned.json')).Hash -ieq $pin) 'unsigned transfer evidence preserved'
        Check ((Get-VeilRecoveryVmUnsigned $source $commit $pin) -ceq $pin) 'original unsigned candidate unchanged'
    }
} finally {
    $certificate.Dispose(); $rsa.Dispose()
    if (Test-Path -LiteralPath $lab) { Remove-Item -LiteralPath $lab -Recurse -Force }
}


# Service-only trial uses mocked SCM and a request-free probe. No actual
# service or volume mutation takes place on the CI runner.
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-vm-service-trial.ps1')
foreach ($mode in @('valid','start-failure','probe-failure','pid-change','disable-failure','stop-failure','preflight-failure')) {
    $script:trialEvents = [Collections.Generic.List[string]]::new()
    $script:trialObservations = 0
    $invoke = {
        Invoke-VeilRecoveryVmServiceTrial {
            $script:trialEvents.Add('idle')
        } {
            $script:trialEvents.Add('verify')
            if ($mode -eq 'preflight-failure') { throw 'Synthetic preflight failure.' }
        } {
            $script:trialEvents.Add('manual')
        } {
            $script:trialEvents.Add('start')
            if ($mode -eq 'start-failure') { throw 'Synthetic start failure.' }
        } {
            $script:trialEvents.Add('observe')
            $script:trialObservations++
            if ($mode -eq 'pid-change' -and $script:trialObservations -eq 2) { return 124 }
            return 123
        } {
            $script:trialEvents.Add('probe')
            if ($mode -eq 'probe-failure') { throw 'Synthetic probe refusal.' }
        } {
            $script:trialEvents.Add('disable')
            if ($mode -eq 'disable-failure') { throw 'Synthetic disable failure.' }
        } {
            $script:trialEvents.Add('stop')
            if ($mode -eq 'stop-failure') { throw 'Synthetic stop failure.' }
        } {
            param($name,$record)
            $script:trialEvents.Add($name)
            Check ($record.ownerTest -ceq 'NOT RUN' -and $record.startupEnabled -eq $false) 'trial never claims owner or startup qualification'
        }
    }
    if ($mode -eq 'valid') {
        & $invoke
        Check (($script:trialEvents -join ',') -ceq 'idle,verify,01-intent.json,idle,verify,manual,start,observe,probe,observe,02-identity-observed.json,disable,stop,idle,verify,03-stopped-verified.json') 'exact service trial ordering'
    } else {
        Check (Refused $invoke) "service trial failure refused: $mode"
        Check (-not $script:trialEvents.Contains('03-stopped-verified.json')) 'failure cannot claim completed service trial'
        if ($mode -eq 'preflight-failure') {
            Check (-not $script:trialEvents.Contains('manual')) 'preflight failure never starts service'
        } else {
            Check ($script:trialEvents.Contains('disable') -and $script:trialEvents.Contains('stop')) 'failed trial attempts both cleanup operations'
        }
    }
}


# Owner manifest and pin-plan fixtures use only temporary files, not live registration.
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-owner-vm-packaging.ps1')
function Assert-VeilRelativeFile([string]$Name) {
    if ($Name -notmatch '^Desktop/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$') { throw 'Fixture unsafe name.' }
}
function Get-VeilTreeFiles([string]$Root,[switch]$Restricted,[switch]$WithRelativePath) {
    foreach ($item in Get-ChildItem -LiteralPath $Root -Force -Recurse -File) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Fixture link.' }
        [pscustomobject]@{File=$item;Relative=$item.FullName.Substring($Root.Length+1).Replace('\','/')}
    }
}
$lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-owner-pack-'+[guid]::NewGuid().ToString('N'))
try {
    [void][IO.Directory]::CreateDirectory($lab)
    foreach ($name in @('Veil.Desktop.exe','Veil.Desktop.dll','Veil.Desktop.deps.json','Veil.Desktop.runtimeconfig.json','WebView2Loader.dll')) {
        [IO.File]::WriteAllText((Join-Path $lab $name),$name)
    }
    $commit = 'c'*40
    $path = Join-Path $lab 'unsigned.json'
    [IO.File]::WriteAllBytes($path,(Get-VeilOwnerVmManifest $lab $commit -Unsigned))
    $pin = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
    $bytes = Read-VeilOwnerVmManifest $lab $commit $pin -Unsigned
    Check ([Convert]::ToBase64String($bytes) -ceq [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))) 'owner unsigned exact manifest'
    Check (Refused { Read-VeilOwnerVmManifest $lab ('d'*40) $pin -Unsigned }) 'owner wrong commit refused'
    Check (Refused { Read-VeilOwnerVmManifest $lab $commit ('e'*64) -Unsigned }) 'owner wrong pin refused'
    $extra = Join-Path $lab 'extra.exe'
    [IO.File]::WriteAllText($extra,'unexpected')
    Check (Refused { Read-VeilOwnerVmManifest $lab $commit $pin -Unsigned }) 'owner extra executable refused'
    Remove-Item -LiteralPath $extra
    [IO.File]::AppendAllText((Join-Path $lab 'WebView2Loader.dll'),'changed')
    Check (Refused { Read-VeilOwnerVmManifest $lab $commit $pin -Unsigned }) 'owner dependency tampering refused'
    $registered = [pscustomobject]@{backend='bitlocker';development=$false;allowUnsignedClients=$false;
        clientImages=@('C:\Program Files\VEIL\Desktop\Veil.Desktop.exe');clientSha256=('a'*64);userSid='S-1-5-21-test'}
    $candidate = [pscustomobject]@{kind='VEIL-CEF-RECOVERY-OWNER-1';files=@([pscustomobject]@{name='Veil.Desktop.exe';sha256=('b'*64)})}
    $old = $registered | ConvertTo-Json -Compress
    $plan = New-VeilOwnerVmClientPinPlan $registered $registered.clientImages[0] ('a'*64) $candidate
    Check ($plan.previousSha256 -ceq ('a'*64) -and $plan.candidateSha256 -ceq ('b'*64)) 'owner exact pin plan'
    Check (($registered | ConvertTo-Json -Compress) -ceq $old) 'pin plan never mutates registration'
    Check (Refused { New-VeilOwnerVmClientPinPlan $registered 'C:\wrong.exe' ('a'*64) $candidate }) 'owner wrong registered path refused'
    Check (Refused { New-VeilOwnerVmClientPinPlan $registered $registered.clientImages[0] ('c'*64) $candidate }) 'owner stale pin refused'
    $registered.clientImages += 'C:\other.exe'
    Check (Refused { New-VeilOwnerVmClientPinPlan $registered $registered.clientImages[0] ('a'*64) $candidate }) 'owner multiple clients refused'
} finally {
    if (Test-Path -LiteralPath $lab) { Remove-Item -LiteralPath $lab -Recurse -Force }
}


# VM owner publication fixtures: no real service or registry changes.
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-owner-vm-publication.ps1')
foreach ($mode in @('valid','original-refusal','stage-refusal','installed-refusal','stale-config','binding-failure')) {
    $lab = Join-Path ([IO.Path]::GetTempPath()) ('veil-owner-publish-'+[guid]::NewGuid().ToString('N'))
    try {
        $stage = Join-Path $lab 'stage'
        $desktop = Join-Path $lab 'desktop'
        $original = Join-Path $lab 'original'
        $journal = Join-Path $lab 'journal'
        $config = Join-Path $lab 'broker.json'
        [void][IO.Directory]::CreateDirectory($stage)
        [void][IO.Directory]::CreateDirectory($desktop)
        [IO.File]::WriteAllText((Join-Path $desktop 'old.bin'),'original')
        [IO.File]::WriteAllText((Join-Path $stage 'new.bin'),'candidate')
        $client = 'C:\Program Files\VEIL\Desktop\Veil.Desktop.exe'
        $oldPin = 'a'*64
        $newPin = 'b'*64
        $json = [ordered]@{backend='bitlocker';development=$false;allowUnsignedClients=$false;
            clientImages=@($client);clientSha256=$oldPin;userSid='S-1-5-21-test';imagePath='C:\synthetic.vhdx'}
        $old = [Text.UTF8Encoding]::new($false).GetBytes(($json | ConvertTo-Json -Depth 4))
        [IO.File]::WriteAllBytes($config,$old)
        $oldDigest = Get-VeilOwnerVmDigest $old
        $candidate = [pscustomobject]@{kind='VEIL-CEF-RECOVERY-OWNER-1';files=@([pscustomobject]@{name='Veil.Desktop.exe';sha256=$newPin})}
        $plan = New-VeilOwnerVmClientPinPlan ([Text.Encoding]::UTF8.GetString($old) | ConvertFrom-Json) $client $oldPin $candidate
        # Exercise both a populated automatic Matches table and the successful
        # regex path. Neither may replace the retained MatchCollection.
        Check ('fixture' -match '^(fixture)$') 'automatic Matches fixture seeded'
        $next = New-VeilOwnerVmRegistrationBytes $old $plan
        $alternatePlan = [ordered]@{previousSha256=$oldPin;candidateSha256=('d'*64)}
        $alternate = New-VeilOwnerVmRegistrationBytes $old $alternatePlan
        Check ([Text.Encoding]::UTF8.GetString($alternate) -ceq [Text.Encoding]::UTF8.GetString($old).Replace($oldPin,('d'*64))) 'repeated independent pin replacement preserves exact bytes'
        $invalidPlan = [ordered]@{previousSha256=$oldPin;candidateSha256='invalid'}
        Check (Refused { New-VeilOwnerVmRegistrationBytes $old $invalidPlan }) 'malformed new pin refused'
        Check ([Text.Encoding]::UTF8.GetString($next) -ceq [Text.Encoding]::UTF8.GetString($old).Replace($oldPin,$newPin)) 'only client hash bytes replaced'
        $bad = [Text.Encoding]::UTF8.GetBytes(('{"clientSha256":"'+$oldPin+'","clientSha256":"'+$oldPin+'"}'))
        Check (Refused { New-VeilOwnerVmRegistrationBytes $bad $plan }) 'ambiguous client hash refused'
        $verify = {
            param($root)
            if ($mode -eq 'stage-refusal' -or ($mode -eq 'installed-refusal' -and $root -eq $desktop)) { throw 'Synthetic candidate refusal.' }
            if (-not (Test-Path -LiteralPath (Join-Path $root 'new.bin'))) { throw 'Missing candidate.' }
            return $candidate
        }
        $verifyOld = {
            param($root)
            if ($mode -eq 'original-refusal' -or -not (Test-Path -LiteralPath (Join-Path $root 'old.bin'))) { throw 'Synthetic original refusal.' }
        }
        $idle = {
            if ($mode -eq 'stale-config' -and (Test-Path -LiteralPath $original)) { [IO.File]::AppendAllText($config,' ') }
        }
        $write = {
            param($path,$bytes)
            if ($mode -eq 'binding-failure' -and $path.EndsWith('03-binding.bin')) { throw 'Synthetic binding failure.' }
            $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew)
            try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
            finally { $stream.Dispose() }
        }
        $invoke = { Publish-VeilOwnerVmDesktop $stage $desktop $original $journal $config $client $oldDigest $oldPin $idle $verify $verifyOld $write }
        $bindingPath = Join-Path $journal '03-binding.bin'
        if ($mode -eq 'valid') {
            & $invoke
            Check ((Get-VeilOwnerVmDigest ([IO.File]::ReadAllBytes($config))) -ceq (Get-VeilOwnerVmDigest $next)) 'new registration exact'
            $binding = [IO.File]::ReadAllBytes($bindingPath)
            Check ($binding.Length -eq 72 -and [Text.Encoding]::ASCII.GetString($binding,0,8) -ceq 'VEILVMO1') 'owner binding exact format'
            Check (Refused $invoke) 'owner publication replay refused'
        } else {
            Check (Refused $invoke) "owner publication refused: $mode"
            Check (-not (Test-Path -LiteralPath $bindingPath)) 'failed owner publication never records binding'
        }
        $oldRoot = if (Test-Path -LiteralPath $original) { $original } else { $desktop }
        Check ([IO.File]::ReadAllText((Join-Path $oldRoot 'old.bin')) -ceq 'original') 'original desktop preserved'
        if (Test-Path -LiteralPath $journal) {
            Check ((Get-VeilOwnerVmDigest ([IO.File]::ReadAllBytes((Join-Path $journal 'broker.previous.json')))) -ceq $oldDigest) 'original registration preserved'
        }
    } finally {
        if (Test-Path -LiteralPath $lab) { Remove-Item -LiteralPath $lab -Recurse -Force }
    }
}


# Owner lifecycle orchestration tests: no real processes or volume changes.
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-owner-vm-trial.ps1')
foreach ($mode in @('valid','preflight-failure','start-failure','observe-failure','no-attach','no-detach','exit-failure','broker-change','disable-failure','stop-failure','final-idle-failure','missing-evidence','invalid-evidence','missing-disk','negative-disk')) {
    $script:ownerTrialEvents = [Collections.Generic.List[string]]::new()
    $script:ownerTrialBrokerReads = 0
    $invoke = {
        Invoke-VeilRecoveryOwnerVmTrial {
            $script:ownerTrialEvents.Add('idle')
            if ($mode -eq 'final-idle-failure' -and $script:ownerTrialEvents.Contains('stop')) { throw 'Synthetic final idle failure.' }
        } {
            $script:ownerTrialEvents.Add('verify')
            if ($mode -eq 'preflight-failure') { throw 'Synthetic candidate refusal.' }
        } {
            $script:ownerTrialEvents.Add('manual')
        } {
            $script:ownerTrialEvents.Add('start')
            if ($mode -eq 'start-failure') { throw 'Synthetic startup failure.' }
        } {
            $script:ownerTrialBrokerReads++
            if ($mode -eq 'broker-change' -and $script:ownerTrialBrokerReads -eq 2) { return 124 }
            return 123
        } {
            param($brokerId)
            Check ($brokerId -eq 123) 'expected broker identity passed to observer'
            if ($mode -eq 'observe-failure') { throw 'Synthetic observer refusal.' }
            return [pscustomobject]@{ownerPid=321;exitCode=[int]($mode -eq 'exit-failure');
                attachedObserved=($mode -ne 'no-attach');detachedObserved=($mode -ne 'no-detach');
                brokerCreatedFileTime=[long]133900000000000000;ownerCreatedFileTime=[long]133900000010000000;ownerSessionId=2;
                diskNumber=$(if ($mode -eq 'missing-disk') { $null } elseif ($mode -eq 'negative-disk') { -1 } else { 12 });
                brokerEvidenceSha256=$(if ($mode -eq 'missing-evidence') { $null } elseif ($mode -eq 'invalid-evidence') { 'invalid' } else { 'e'*64 })}
        } {
            $script:ownerTrialEvents.Add('disable')
            if ($mode -eq 'disable-failure') { throw 'Synthetic disable failure.' }
        } {
            $script:ownerTrialEvents.Add('stop')
            if ($mode -eq 'stop-failure') { throw 'Synthetic stop failure.' }
        } {
            param($name,$record)
            $script:ownerTrialEvents.Add($name)
            Check ($record.startupEnabled -eq $false -and $record.recoveryTest -ceq 'NOT RUN') 'owner trial never claims recovery'
            if ($name -eq '02-owner-observed.json') {
                Check ($record.brokerAuthorityCorrelated -eq $true -and $record.brokerEvidenceSha256 -ceq ('e'*64)) 'correlated broker evidence retained'
            }
            if ($name -ne '01-intent.json') {
                Check ($record.independentAuthorityProof -is [bool] -and -not $record.independentAuthorityProof) 'owner trial is not independent authority proof'
            }
        }
    }
    if ($mode -eq 'valid') {
        & $invoke
        Check (($script:ownerTrialEvents -join ',') -ceq 'idle,verify,01-intent.json,idle,verify,manual,start,02-owner-observed.json,disable,stop,idle,verify,03-stopped-verified.json') 'owner trial exact ordering'
    } else {
        Check (Refused $invoke) "owner trial failure refused: $mode"
        Check (-not $script:ownerTrialEvents.Contains('03-stopped-verified.json')) 'failed owner trial never completes'
        if ($mode -eq 'preflight-failure') {
            Check (-not $script:ownerTrialEvents.Contains('manual')) 'owner preflight never starts'
        } else {
            Check ($script:ownerTrialEvents.Contains('disable') -and $script:ownerTrialEvents.Contains('stop')) 'owner trial attempts cleanup'
        }
    }
}


# Synthetic storage observations: no mount, unlock or disk modification.
$sampleVolume = '\\?\Volume{11111111-2222-3333-4444-555555555555}\'
$sampleImage = [pscustomobject]@{Attached=$true;DevicePath='\\.\PhysicalDrive12'}
$sampleDisks = @([pscustomobject]@{Number=[uint32]12})
Check ((Get-VeilOwnerTrialDiskNumber $sampleImage $sampleDisks @($sampleVolume) $sampleVolume) -eq 12) 'matching mounted disk accepted'
Check (Refused { Get-VeilOwnerTrialDiskNumber $sampleImage @() @($sampleVolume) $sampleVolume }) 'missing disk refused'
Check (Refused { Get-VeilOwnerTrialDiskNumber $sampleImage @($sampleDisks[0],$sampleDisks[0]) @($sampleVolume) $sampleVolume }) 'ambiguous disk refused'
Check (Refused { Get-VeilOwnerTrialDiskNumber $sampleImage $sampleDisks @($sampleVolume,$sampleVolume) $sampleVolume }) 'ambiguous volume refused'
Check (Refused { Get-VeilOwnerTrialDiskNumber $sampleImage $sampleDisks @('wrong') $sampleVolume }) 'wrong volume refused'
$sampleImage.DevicePath = '\\.\PhysicalDrive13'
Check (Refused { Get-VeilOwnerTrialDiskNumber $sampleImage $sampleDisks @($sampleVolume) $sampleVolume }) 'wrong device path refused'

# Correlate a separate broker observation with retained process identities.
$intentSha = 'a'*64
$brokerTime = [long]133900000000000000
$ownerTime = $brokerTime + [long]10000000
$expectedReceipt = [ordered]@{kind='VEIL-CEF-VM-OWNER-OBSERVATION-2';intentSha256=$intentSha;
    brokerPid=123;brokerCreatedFileTime=$brokerTime;ownerPid=321;ownerCreatedFileTime=$ownerTime;
    ownerSessionId=2;diskNumber=12;result='authenticated-owner-observed';startupEnabled=$false;recoveryTest='NOT RUN'}
$validate = { param($receipt) Assert-VeilRecoveryOwnerVmEvidence $receipt $intentSha 123 $brokerTime 321 $ownerTime 2 12 }
& $validate ([pscustomobject]$expectedReceipt)
Check (Refused { & $validate $null }) 'missing broker receipt refused'
foreach ($field in $expectedReceipt.Keys) {
    $copy = [ordered]@{}
    foreach ($name in $expectedReceipt.Keys) { $copy[$name] = $expectedReceipt[$name] }
    $copy[$field] = switch ($field) {
        'startupEnabled' { $true }
        'brokerPid' { 124 }
        'ownerPid' { 322 }
        'brokerCreatedFileTime' { $brokerTime + [long]1 }
        'ownerCreatedFileTime' { $ownerTime + [long]1 }
        'ownerSessionId' { 3 }
        'diskNumber' { 13 }
        default { 'wrong' }
    }
    Check (Refused { & $validate ([pscustomobject]$copy) }) "wrong receipt field refused: $field"
}
$extraReceipt = [ordered]@{}
foreach ($name in $expectedReceipt.Keys) { $extraReceipt[$name] = $expectedReceipt[$name] }
$extraReceipt['extra'] = $true
Check (Refused { & $validate ([pscustomobject]$extraReceipt) }) 'unexpected receipt field refused'


# Offline owner review uses synthetic copies, never a real VM or service.
. (Join-Path $PSScriptRoot '..\vm\cef-recovery-owner-vm-review.ps1')
$reviewRoot = Join-Path ([IO.Path]::GetTempPath()) ('veil-owner-review-'+[guid]::NewGuid().ToString('N'))
try {
    [void][IO.Directory]::CreateDirectory($reviewRoot)
    $reviewCommit = 'a'*40
    $reviewGuest = [guid]::NewGuid()
    $reviewMachine = [guid]::NewGuid()
    $reviewBroker = 'b'*64
    $reviewOwner = 'c'*64
    function Write-OwnerReviewFixture([string]$Name,$Value) {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Compress -Depth 5))
        [IO.File]::WriteAllBytes((Join-Path $reviewRoot $Name),$bytes)
        return (Get-VeilOwnerReviewDigest $bytes)
    }
    function New-OwnerReviewFixture([string]$State) {
        return [ordered]@{state=$State;startupEnabled=$false;recoveryTest='NOT RUN';commit=$reviewCommit;
            guest=$reviewGuest.ToString('D');machine=$reviewMachine.ToString('D');
            manifestSha256=$reviewBroker;ownerManifestSha256=$reviewOwner}
    }
    $reviewIntent = New-OwnerReviewFixture 'intent'
    $reviewIntentHash = Write-OwnerReviewFixture '01-intent.json' $reviewIntent
    $reviewReceipt = [ordered]@{kind='VEIL-CEF-VM-OWNER-OBSERVATION-2';intentSha256=$reviewIntentHash;
        brokerPid=123;brokerCreatedFileTime=[long]133900000000000000;ownerPid=321;ownerCreatedFileTime=[long]133900000010000000;
        ownerSessionId=2;diskNumber=12;result='authenticated-owner-observed';startupEnabled=$false;recoveryTest='NOT RUN'}
    $reviewReceiptHash = Write-OwnerReviewFixture 'broker-owner-observed.json' $reviewReceipt
    $reviewObserved = New-OwnerReviewFixture 'owner-lifecycle-observed'
    foreach ($field in @('brokerPid','brokerCreatedFileTime','ownerPid','ownerCreatedFileTime','ownerSessionId','diskNumber')) {
        $reviewObserved.Add($field,$reviewReceipt[$field])
    }
    $reviewObserved.Add('exitCode',0)
    $reviewObserved.Add('attachedObserved',$true)
    $reviewObserved.Add('detachedObserved',$true)
    $reviewObserved.Add('brokerEvidenceSha256',$reviewReceiptHash)
    $reviewObserved.Add('brokerAuthorityCorrelated',$true)
    $reviewObserved.Add('independentAuthorityProof',$false)
    $reviewObservedHash = Write-OwnerReviewFixture '02-owner-observed.json' $reviewObserved
    $reviewFinal = New-OwnerReviewFixture 'stopped-verified'
    $reviewFinal.Add('independentAuthorityProof',$false)
    $reviewFinal.Add('ownerObservationSha256',$reviewObservedHash)
    $reviewFinalHash = Write-OwnerReviewFixture '03-stopped-verified.json' $reviewFinal
    $review = { Test-VeilOwnerReviewBundle $reviewRoot $reviewFinalHash $reviewCommit $reviewGuest $reviewMachine $reviewBroker $reviewOwner }
    $result = & $review
    Check ($result.consistent -and -not $result.independentAuthorityProof -and $result.recoveryTest -ceq 'NOT RUN') 'valid offline review remains observational'
    Check (Refused { Test-VeilOwnerReviewBundle $reviewRoot ('f'*64) $reviewCommit $reviewGuest $reviewMachine $reviewBroker $reviewOwner }) 'wrong independent final digest refused'
    Check (Refused { Test-VeilOwnerReviewBundle $reviewRoot $reviewFinalHash $reviewCommit ([guid]::NewGuid()) $reviewMachine $reviewBroker $reviewOwner }) 'wrong review guest refused'
    foreach ($name in @('01-intent.json','broker-owner-observed.json','02-owner-observed.json','03-stopped-verified.json')) {
        $reviewPath = Join-Path $reviewRoot $name
        $originalBytes = [IO.File]::ReadAllBytes($reviewPath)
        [IO.File]::AppendAllText($reviewPath,' ')
        Check (Refused $review) "tampered owner review record refused: $name"
        [IO.File]::WriteAllBytes($reviewPath,$originalBytes)
        Remove-Item -LiteralPath $reviewPath
        Check (Refused $review) "missing owner review record refused: $name"
        [IO.File]::WriteAllBytes($reviewPath,$originalBytes)
    }
    [IO.File]::WriteAllText((Join-Path $reviewRoot 'extra.json'),'{}')
    Check (Refused $review) 'extra review record refused'
    Remove-Item -LiteralPath (Join-Path $reviewRoot 'extra.json')
    # Recompute the outer digests but leave the independent process observations inconsistent.
    $reviewObserved.ownerSessionId = 3
    $reviewFinal.ownerObservationSha256 = Write-OwnerReviewFixture '02-owner-observed.json' $reviewObserved
    $reviewFinalHash = Write-OwnerReviewFixture '03-stopped-verified.json' $reviewFinal
    Check (Refused $review) 'rehashed mismatched process session refused'
    $reviewObserved.ownerSessionId = 2
    $reviewObserved.diskNumber = 13
    $reviewFinal.ownerObservationSha256 = Write-OwnerReviewFixture '02-owner-observed.json' $reviewObserved
    $reviewFinalHash = Write-OwnerReviewFixture '03-stopped-verified.json' $reviewFinal
    Check (Refused $review) 'rehashed mismatched disk number refused'
} finally {
    if (Test-Path -LiteralPath $reviewRoot) { Remove-Item -LiteralPath $reviewRoot -Recurse -Force }
}


# Review input inspection must never manufacture historical freshness or approval.
. (Join-Path $PSScriptRoot '..\..\scripts\cef-library-review.ps1')
$inspectStore = [guid]::NewGuid()
$inspectRegistration = [Text.Encoding]::UTF8.GetBytes('synthetic registration')
$inspectImage = [byte[]](1..32)
$inspect = Get-VeilLibraryReviewInputs $inspectRegistration $inspectStore $inspectImage
Check ($inspect.kind -ceq 'VEIL-CEF-ENROLLMENT-REVIEW-INPUTS-1' -and $inspect.storeId -ceq $inspectStore.ToString('N')) 'review inspection exact store'
Check ($inspect.registrationSha256 -ceq (Get-VeilOwnerReviewDigest $inspectRegistration) -and
    $inspect.imageSha256 -ceq [BitConverter]::ToString($inspectImage).Replace('-','').ToLowerInvariant()) 'review inspection exact digests'
Check ($inspect.historicalFreshnessVerified -is [bool] -and -not $inspect.historicalFreshnessVerified -and
    $inspect.approvalIssued -is [bool] -and -not $inspect.approvalIssued -and
    $inspect.startupEnabled -is [bool] -and -not $inspect.startupEnabled) 'inspection never approves or claims history'
Check (Refused { Get-VeilLibraryReviewInputs $inspectRegistration ([guid]::Empty) $inspectImage }) 'inspection empty store refused'
Check (Refused { Get-VeilLibraryReviewInputs ([byte[]]@()) $inspectStore $inspectImage }) 'inspection empty registration refused'
Check (Refused { Get-VeilLibraryReviewInputs ([byte[]]::new(16385)) $inspectStore $inspectImage }) 'inspection oversized registration refused'
Check (Refused { Get-VeilLibraryReviewInputs $inspectRegistration $inspectStore ([byte[]]::new(31)) }) 'inspection short digest refused'
Check (Refused { Get-VeilLibraryReviewInputs $inspectRegistration $inspectStore ([byte[]]::new(32)) }) 'inspection zero digest refused'
$changedInspect = Get-VeilLibraryReviewInputs ([Text.Encoding]::UTF8.GetBytes('changed registration')) $inspectStore $inspectImage
Check ($changedInspect.registrationSha256 -cne $inspect.registrationSha256 -and
    $changedInspect.imageSha256 -ceq $inspect.imageSha256) 'inspection detects changed registration bytes'


# Reviewer workstation CLI: synthetic historical summary only.
$unsignedRoot = Join-Path ([IO.Path]::GetTempPath()) ('veil-unsigned-review-'+[guid]::NewGuid().ToString('N'))
try {
    [void][IO.Directory]::CreateDirectory($unsignedRoot)
    $historyPath = Join-Path $unsignedRoot 'historical-summary.txt'
    [IO.File]::WriteAllText($historyPath,'synthetic evidence, not an actual freshness finding')
    $historyPin = (Get-FileHash -LiteralPath $historyPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $unsignedScript = Join-Path $PSScriptRoot '..\..\scripts\new-cef-library-enrollment-review.ps1'
    $unsignedPath = Join-Path $unsignedRoot 'enrollment-review.unsigned'
    $reviewArgs = @{
        StoreId=[guid]::NewGuid();RegistrationSha256=('a'*64);ImageSha256=('b'*64)
        HistoricalEvidencePath=$historyPath;IndependentlyVerifiedEvidenceSha256=$historyPin;OutputDirectory=$unsignedRoot
    }
    & $unsignedScript @reviewArgs -WhatIf
    Check (-not (Test-Path -LiteralPath $unsignedPath)) 'unsigned review WhatIf leaves no file'
    $reviewArgs.IndependentlyVerifiedEvidenceSha256 = 'c'*64
    Check (Refused { & $unsignedScript @reviewArgs -Confirm:$false }) 'wrong external evidence pin refused'
    Check (-not (Test-Path -LiteralPath $unsignedPath)) 'wrong pin leaves no file'
    $reviewArgs.IndependentlyVerifiedEvidenceSha256 = $historyPin
    $unsignedResult = & $unsignedScript @reviewArgs -Confirm:$false
    $unsignedBytes = [IO.File]::ReadAllBytes($unsignedPath)
    $expectedUnsigned = New-VeilUnsignedLibraryReview $reviewArgs.StoreId $reviewArgs.RegistrationSha256 $reviewArgs.ImageSha256 $historyPin
    Check ([Convert]::ToBase64String($unsignedBytes) -ceq [Convert]::ToBase64String($expectedUnsigned)) 'unsigned CLI exact wire bytes'
    Check ($unsignedResult.sha256 -ceq (Get-VeilOwnerReviewDigest $unsignedBytes) -and
        -not $unsignedResult.signed -and -not $unsignedResult.historicalFreshnessVerified -and
        -not $unsignedResult.approvalIssued -and -not $unsignedResult.startupEnabled) 'unsigned CLI does not claim approval'
    Check (Refused { & $unsignedScript @reviewArgs -Confirm:$false }) 'unsigned CLI refuses overwrite'
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes($unsignedPath)) -ceq [Convert]::ToBase64String($unsignedBytes)) 'existing unsigned record preserved'
} finally {
    if (Test-Path -LiteralPath $unsignedRoot) { Remove-Item -LiteralPath $unsignedRoot -Recurse -Force }
}


# A signed review's historical digest must bind the actual retained summary.
$historyRoot = Join-Path ([IO.Path]::GetTempPath()) ('veil-history-binding-'+[guid]::NewGuid().ToString('N'))
try {
    [void][IO.Directory]::CreateDirectory($historyRoot)
    $summaryPath = Join-Path $historyRoot 'summary.txt'
    $summaryBytes = [Text.Encoding]::UTF8.GetBytes('synthetic historical summary')
    [IO.File]::WriteAllBytes($summaryPath,$summaryBytes)
    $summaryPin = Get-VeilOwnerReviewDigest $summaryBytes
    $boundReview = New-VeilUnsignedLibraryReview ([guid]::NewGuid()) ('a'*64) ('b'*64) $summaryPin
    $summaryStream = [IO.File]::Open($summaryPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        Assert-VeilLibraryHistoricalEvidence $boundReview $summaryStream $summaryPin
        Assert-VeilLibraryHistoricalEvidence $boundReview $summaryStream $summaryPin
        Check ($summaryStream.CanRead) 'history binding repeat reads retained stream'
        Check (Refused { Assert-VeilLibraryHistoricalEvidence $boundReview $summaryStream ('c'*64) }) 'wrong independent evidence pin refused'
        Check (Refused { Assert-VeilLibraryHistoricalEvidence $boundReview $summaryStream ('0'*64) }) 'zero evidence pin refused'
        $badReview = [byte[]]$boundReview.Clone()
        $badReview[119] = $badReview[119] -bxor 1
        Check (Refused { Assert-VeilLibraryHistoricalEvidence $badReview $summaryStream $summaryPin }) 'mismatched signed historical digest refused'
        $badReview = [byte[]]$boundReview.Clone()
        $badReview[0] = 0
        Check (Refused { Assert-VeilLibraryHistoricalEvidence $badReview $summaryStream $summaryPin }) 'wrong review domain refused'
        Check (Refused { Assert-VeilLibraryHistoricalEvidence ([byte[]]::new(119)) $summaryStream $summaryPin }) 'short review refused'
        Check (Refused {
            $writer = [IO.File]::Open($summaryPath,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
            $writer.Dispose()
        }) 'retained evidence denies competing writer'
    } finally { $summaryStream.Dispose() }
    foreach ($size in @(0,16777217)) {
        $writer = [IO.File]::Open($summaryPath,[IO.FileMode]::Open,[IO.FileAccess]::Write)
        try { $writer.SetLength($size) } finally { $writer.Dispose() }
        $summaryStream = [IO.File]::OpenRead($summaryPath)
        try { Check (Refused { Assert-VeilLibraryHistoricalEvidence $boundReview $summaryStream $summaryPin }) "invalid history size refused: $size" }
        finally { $summaryStream.Dispose() }
    }
    [IO.File]::WriteAllText($summaryPath,'changed summary')
    $summaryStream = [IO.File]::OpenRead($summaryPath)
    try { Check (Refused { Assert-VeilLibraryHistoricalEvidence $boundReview $summaryStream $summaryPin }) 'changed actual summary refused' }
    finally { $summaryStream.Dispose() }
} finally {
    if (Test-Path -LiteralPath $historyRoot) { Remove-Item -LiteralPath $historyRoot -Recurse -Force }
}
