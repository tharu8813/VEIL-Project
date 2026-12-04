# SPDX-License-Identifier: MPL-2.0
# Read-only observations of the installed recovery namespaces. No key bytes,
# credentials, registry binary values or profile payload are emitted.
function Get-VeilRecoveryFileRows([string]$Root) {
    Assert-VeilAdminPath $Root
    $pending = [Collections.Generic.Stack[object]]::new()
    $pending.Push(@{ Path=$Root; Relative='' })
    $rows = [Collections.Generic.List[string]]::new()
    $count = 0
    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        foreach ($item in Get-ChildItem -LiteralPath $current.Path -Force) {
            if (-not $current.Relative -and $item.Name -inotlike 'library-*') { continue }
            if (++$count -gt 4096 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $item.Name -notmatch '\A[A-Za-z0-9_.-]{1,160}\z') { throw 'Unsafe recovery file inventory.' }
            Assert-VeilAdminPath $item.FullName
            $relative = if ($current.Relative) { $current.Relative + '/' + $item.Name } else { $item.Name }
            $acl = (Get-Acl -LiteralPath $item.FullName).GetSecurityDescriptorBinaryForm()
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $aclHash = [BitConverter]::ToString($sha.ComputeHash($acl)).Replace('-','').ToLowerInvariant()
                if ($item.PSIsContainer) {
                    $rows.Add($relative + '|directory|' + $aclHash)
                    $pending.Push(@{Path=$item.FullName;Relative=$relative})
                } else {
                    $stream = [IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                    try {
                        $length = $stream.Length
                        if ($length -gt 16777216) { throw 'Recovery evidence exceeds collection bound.' }
                        $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
                        if ($stream.Length -ne $length) { throw 'Recovery evidence changed.' }
                        $rows.Add($relative + '|file|' + $aclHash + '|' + $length + '|' + $hash)
                    } finally { $stream.Dispose() }
                }
            } finally { $sha.Dispose() }
        }
    }
    $result = $rows.ToArray()
    [Array]::Sort($result,[StringComparer]::Ordinal)
    return $result
}

function Assert-VeilRecoveryRowsEqual([string[]]$Before,[string[]]$After) {
    if ($Before.Count -ne $After.Count) { throw 'Recovery inventory count changed.' }
    for ($i=0; $i -lt $Before.Count; $i++) {
        if ($Before[$i] -cne $After[$i]) { throw 'Recovery inventory, ACL or content digest changed.' }
    }
}

function Assert-VeilRecoveryPreserved($Before,$After,[switch]$RequireReboot) {
    if ($Before.schema -cne 'VEIL-RECOVERY-VM-SNAPSHOT-1' -or $After.schema -cne $Before.schema -or
        $Before.commit -cnotmatch '\A[0-9a-f]{40}\z' -or $After.commit -cne $Before.commit -or
        -not $Before.guest -or $After.guest -cne $Before.guest -or
        -not $Before.trial -or $After.trial -cne $Before.trial -or
        -not $Before.boot -or -not $After.boot -or
        $Before.detached -ne $true -or $After.detached -ne $true -or
        $Before.image -cnotmatch '\A[0-9a-f]{64}\z' -or $After.image -cne $Before.image -or
        @($Before.files).Count -eq 0 -or @($Before.registry).Count -lt 4) {
        throw 'Unbound or incomplete recovery snapshots.'
    }
    if ($RequireReboot -and $Before.boot -ceq $After.boot) { throw 'No distinct boot observed.' }
    Assert-VeilRecoveryRowsEqual @($Before.files) @($After.files)
    Assert-VeilRecoveryRowsEqual @($Before.registry) @($After.registry)
}

function Write-VeilRecoverySnapshot([string]$Path,$Snapshot) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Snapshot | ConvertTo-Json -Depth 6 -Compress))
    if ($bytes.Length -gt 4194304) { throw 'Snapshot exceeds evidence bound.' }
    $stream = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}
