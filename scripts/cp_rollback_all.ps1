# Rollback: restores the Password Credential Provider key (value, type, owner, DACL) and removes every
# artifact of the tool. Run as SYSTEM:
#   powershell -NoProfile -ExecutionPolicy Bypass -File <this file> -Mode Rollback | DryRun
# Default mode DryRun: computes every step and prints the plan; nothing changes except the report file,
# and the script does not delete itself.
# The key goes back to the backups written by cp_mode3c.ps1 (factory default when there is no usable
# backup). The backups count only while the trap is on the host (a cplog*.dll on disk or the key pointing
# at one); without the trap they are leftovers of an older cycle and do not change the key. NLA is restored
# only from C:\Windows\Temp\cp_nla_backup.txt; the CAPI2 log is never touched.
# Steps: 1 read the key | 2-3 value from cp_real.txt, else factory default (written only when the target
# dll exists) | 4 DACL and owner from the backups, else point repair | 5 NLA | 6 legacy keys | 6b tool
# certificate out of LocalMachine\Root and TrustedPublisher | 7 artifact files, the script itself last |
# 8 scheduled task HealthChk | 9 report
# Report C:\Windows\Temp\cp_rb_out.txt: one "key: value" per line, last line "exit: N".
# Exit code = number of problems (0 = complete). DryRun exits 0.
param(
    [ValidateSet('Rollback','DryRun')]
    [string]$Mode = 'DryRun'
)

$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------ constants
$Sub         = 'SOFTWARE\Classes\CLSID\{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}\InprocServer32'
$RbOut       = 'C:\Windows\Temp\cp_rb_out.txt'
$BkReal      = 'C:\Windows\Temp\cp_real.txt'
$BkOwner     = 'C:\Windows\Temp\cp_owner_backup.txt'
$BkAcl       = 'C:\Windows\Temp\cp_acl_backup.txt'
$BkNla       = 'C:\Windows\Temp\cp_nla_backup.txt'
$RdpKey      = 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$ProvBase    = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers'
$ClsidBase   = 'SOFTWARE\Classes\CLSID'
$LegacyGuid  = '{8F4A2C61-3B7E-4D59-9C2F-1E6D8A0B5C73}'
$PassGuid    = '{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}'
$SidSystem   = 'S-1-5-18'
$SidTi       = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$FactoryVal  = '%SystemRoot%\system32\credprovs.dll'
$FactoryKind = 'ExpandString'
$TaskFile       = 'C:\Windows\System32\Tasks\HealthChk'
$CertThumbprint = '3A79F79E328A2E3804FDE8837B31F6F6FC28BCCD'
$CertStores     = @('Root', 'TrustedPublisher')

# Artifact files, the running script last. Every cplog*.dll comes before cp_real.txt: cp_real.txt is
# deleted only once they are all gone AND the key no longer points at a cplog dll (the live shim reads
# the file to load the real provider).
$Files = @(
    'C:\Windows\System32\cplog.dll',
    'C:\Windows\System32\cplog2.dll',
    'C:\Windows\Temp\cplog.dll',
    'C:\Windows\Temp\cplog_signed.dll',
    'C:\Windows\Temp\cplog2_signed.dll',
    'C:\Windows\Temp\cp.log',
    'C:\Windows\Temp\cp_real.txt',
    'C:\Windows\Temp\cp_inproc_backup.txt',
    'C:\Windows\Temp\cp_acl_backup.txt',
    'C:\Windows\Temp\cp_owner_backup.txt',
    'C:\Windows\Temp\cp_nla_backup.txt',
    'C:\Windows\Temp\cp3c_out.txt',
    'C:\Windows\Temp\cp3c_out.txt.tmp',
    'C:\Windows\Temp\cp_rb_out.txt.tmp',
    'C:\Windows\Temp\cp_prov_backup.txt',
    'C:\Windows\Temp\cp_ctl.ps1',
    'C:\Windows\Temp\cp_mode2.ps1',
    'C:\Windows\Temp\cp_mode3.ps1',
    'C:\Windows\Temp\cp_mode3b.ps1',
    'C:\Windows\Temp\cp_mode3c.ps1',
    'C:\Windows\Temp\cp_signed.ps1',
    'C:\Windows\Temp\cp_diag.ps1',
    'C:\Windows\Temp\capi_diag.ps1',
    'C:\Windows\Temp\cp.crt',
    'C:\Windows\Temp\kes_logs.ps1',
    'C:\Windows\Temp\cp_rollback_all.ps1'
)
$CplogPattern = 'cplog*.dll'
$BkRealL      = 'c:\windows\temp\cp_real.txt'

# SDDL two-letter access rights seen on registry keys (generic, standard, key) -> access mask
$SddlRights = @{
    'GA' = [int64]268435456;  'GR' = [int64]2147483648; 'GW' = [int64]1073741824; 'GX' = [int64]536870912
    'RC' = [int64]131072;     'SD' = [int64]65536;      'WD' = [int64]262144;     'WO' = [int64]524288
    'KA' = [int64]983103;     'KR' = [int64]131097;     'KW' = [int64]131078
}
# ------------------------------------------------------------------ state
$S = @{
    Problems = 0
    Notes = (New-Object System.Collections.Generic.List[string])
    Plan = (New-Object System.Collections.Generic.List[string])
    FilesLeft = (New-Object System.Collections.Generic.List[string])
    Holders = (New-Object System.Collections.Generic.List[string])
    KeyOk = $false; ReadErr = ''
    CurVal = $null; CurIsStr = $false; CurText = ''; CurKind = 'None'; CurOwnerSid = ''; CurOwnerName = 'unknown'
    CurSddl = ''
    OriOwnerSid = ''; OriSddl = ''
    BeforeText = ''; BeforeKind = 'None'; BeforeOwner = 'unknown'; BeforeSddl = ''
    TrickUsed = $false; TrickErr = ''; KeyAfter = ''; TrapExists = $false
    ValStatus = 'FAIL'; AclStatus = 'FAIL'; NlaStatus = 'untouched'; LegStatus = 'ok'
    CertStatus = 'absent'; CertRemoved = 0
    FilesRemoved = 0; TaskStatus = 'absent'
    WErr = ''
}
$Sd = @{ Owner = $null; Group = $null; DFlags = ''; Aces = @(); Sig = ''; Ok = $false; Err = '' }
$RepairErr = ''; $NativeRc = -1; $ReadErr = ''

# ------------------------------------------------------------------ pure logic
# Value target, SDDL handling and report lines (no registry / ACL API calls).

# ------------------------------------------------------------------ generic helpers
function Clean-Text([string]$Text) {
    # one line, printable ASCII only (the report must stay one "key: value" per line)
    if ($null -eq $Text) { return '' }
    $t = $Text -replace '[\r\n]+', ' '
    $t = $t -replace '[^\x20-\x7E]', '?'
    return $t.Trim()
}

function Add-Note([string]$Text) { [void]$S.Notes.Add('note: ' + $Text) }
function Add-Problem([string]$Text) {
    $S.Problems++
    [void]$S.Notes.Add('problem: ' + $Text)
}
function Add-Plan([string]$Text) { [void]$S.Plan.Add($Text) }

function Read-Lines([string]$Path) {
    # lines of a text file as an array; empty array when the file is missing, empty or unreadable.
    # $script:ReadErr carries the read error, so the caller can report a file that exists but cannot be read.
    $script:ReadErr = ''
    $res = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try { foreach ($l in @(Get-Content -LiteralPath $Path)) { if ($null -ne $l) { $res.Add([string]$l) } } } catch { $script:ReadErr = Clean-Text $_.Exception.Message }
    }
    return ,$res.ToArray()
}

function Get-SidFromText([string]$Text, [switch]$FromSddl) {
    # SID literal, account name or two-letter SDDL alias -> SID string, or $null.
    # Plain text (owner backup file): account name first, then SDDL alias. Text taken from an SDDL string
    # (-FromSddl): alias first, then account name. Aliases are resolved by Windows (Convert-SddlAliasToSid).
    if (-not $Text) { return $null }
    $t = $Text.Trim()
    if ($t -match '^S-1-\d{1,10}(-\d{1,10}){0,15}$') { return $t }
    if ($FromSddl) {
        $s = Convert-SddlAliasToSid $t
        if ($s) { return $s }
        return (Convert-AccountToSid $t)
    }
    $s = Convert-AccountToSid $t
    if ($s) { return $s }
    return (Convert-SddlAliasToSid $t)
}

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    # stdout lines of a native command (never throws); $script:NativeRc = its exit code
    $ErrorActionPreference = 'Continue'
    $script:NativeRc = -1
    $o = $null
    try {
        $o = & $Exe @Arguments 2>$null
        $script:NativeRc = $LASTEXITCODE
    } catch { }
    $res = New-Object System.Collections.Generic.List[string]
    foreach ($l in @($o)) { if ($null -ne $l) { $res.Add([string]$l) } }
    return ,$res.ToArray()
}

function ConvertTo-DwordText([string]$Text) {
    # decimal ('1') or hex ('0x1') number -> int, or $null
    if ($null -eq $Text) { return $null }
    $t = $Text.Trim()
    if ($t -match '^0[xX][0-9a-fA-F]{1,8}$') { return [Convert]::ToInt32($t.Substring(2), 16) }
    if ($t -match '^[0-9]{1,9}$') { return [int]$t }
    return $null
}

function Expand-KeyValue([string]$Value) {
    $p = $Value.Trim().Trim('"')
    try { $p = [System.Environment]::ExpandEnvironmentVariables($p) } catch { }
    if (-not [System.IO.Path]::IsPathRooted($p)) { $p = Join-Path (Join-Path $env:SystemRoot 'System32') $p }
    return $p
}

function Test-DllPath([string]$Value) {
    # does the dll the value points at exist? (the key must never be left on a missing dll)
    if (-not $Value) { return $false }
    if ($Value.Trim().Length -eq 0) { return $false }
    try { return [bool](Test-Path -LiteralPath (Expand-KeyValue $Value) -PathType Leaf) } catch { return $false }
}

# ------------------------------------------------------------------ target value from the backup
function Get-ValueFromBackup($Lines) {
    # $Lines - lines of cp_real.txt (array, may be empty). Result:
    #   HasFile  - the file has a first line;
    #   Val, Kind - what goes back into the key and with which type ($null when the backup cannot be used);
    #   Note     - why the backup cannot be used;
    #   LoadErr  - problem with line 1, the path the shim loads ('' when there is none).
    # Format: line 1 load path for the shim, line 2 type, line 3 the original value as it was
    # (unexpanded) - line 3 is what goes back into the key. A single-line backup holds the value only,
    # its type follows the presence of %.
    $r = @{ HasFile = $false; Val = $null; Kind = ''; Note = ''; LoadErr = '' }
    $l = @($Lines)
    if ($l.Count -eq 0 -or $null -eq $l[0]) { $r.Note = 'cp_real.txt is missing or empty'; return $r }
    $l1 = ([string]$l[0]).Trim()
    if ($l1.Length -eq 0) { $r.Note = 'cp_real.txt is missing or empty'; return $r }
    $r.HasFile = $true
    $v = ''; $k = ''
    if ($l.Count -ge 3) {
        $v = ([string]$l[2]).Trim()
        $k = ([string]$l[1]).Trim()
    } else {
        $v = $l1
        if ($l.Count -ge 2 -and $null -ne $l[1]) { $k = ([string]$l[1]).Trim() }
    }
    # line 1 goes to LoadLibraryW as it is: with an ExpandString value a %variable% left in it is no load path
    # (a String value may contain % as a literal character - there it is the real name of a directory)
    if ($l1.Contains('%') -and $k -ne 'String') {
        $r.LoadErr = 'cp_real.txt line 1 is not a load path for the shim (variables are not expanded there): ' + (Clean-Text $l1)
    }
    if ($v.Length -eq 0) { $r.Note = 'cp_real.txt holds an empty value'; return $r }
    if ($v -match 'cplog') { $r.Note = 'backup value points at the shim (' + (Clean-Text $v) + ')'; return $r }
    if ($k -eq 'ExpandString') { $r.Kind = 'ExpandString' }
    elseif ($k -eq 'String') { $r.Kind = 'String' }
    elseif ($k.Length -eq 0) {
        # single-line backup: the type follows the presence of %
        if ($v.Contains('%')) { $r.Kind = 'ExpandString' } else { $r.Kind = 'String' }
    } else {
        $r.Note = 'cp_real.txt has an unusable value type (' + $k + ')'
        return $r
    }
    $r.Val = $v
    return $r
}

function Get-ValueClass($Val, [bool]$IsStr) {
    # empty | nonstring | shim | default | third-party
    if (-not $IsStr) {
        if ($null -eq $Val) { return 'empty' }
        return 'nonstring'
    }
    $t = ([string]$Val).Trim()
    if ($t.Length -eq 0) { return 'empty' }
    if ($t -match 'cplog') { return 'shim' }
    if ($t -match 'credprovs\.dll$') { return 'default' }
    return 'third-party'
}

function Test-TrapExists([string]$CurValue, [bool]$CurIsStr) {
    # is the trap on this host? the key points at cplog, or a cplog*.dll of the artifact list is on disk
    if ((Get-ValueClass $CurValue $CurIsStr) -eq 'shim') { return $true }
    foreach ($f in $Files) {
        $name = $f.ToLowerInvariant()
        $name = $name.Substring($name.LastIndexOfAny([char[]]@('\', '/')) + 1)
        if ($name -like $CplogPattern) {
            if (Test-Path -LiteralPath $f -PathType Leaf) { return $true }
        }
    }
    return $false
}

# ------------------------------------------------------------------ SDDL (pure string logic)
function Get-RightsMask([string]$Rights) {
    # SDDL rights text -> numeric access mask, or -1 when it cannot be decoded
    if (-not $Rights) { return [int64]0 }
    [int64]$m = 0
    $s = $Rights
    $hm = [regex]::Match($s, '0x[0-9a-fA-F]+')
    if ($hm.Success) {
        $m = [Convert]::ToInt64($hm.Value.Substring(2), 16)
        $s = $s.Remove($hm.Index, $hm.Length)
    }
    while ($s.Length -gt 0) {
        if ($s.Length -lt 2) { return [int64]-1 }
        $code = $s.Substring(0, 2)
        if (-not $SddlRights.ContainsKey($code)) { return [int64]-1 }
        $m = $m -bor $SddlRights[$code]
        $s = $s.Substring(2)
    }
    return $m
}

function Parse-Sddl([string]$Text) {
    # Splits a full SDDL (O:G:D:...) or a DACL-only string (D:...) into $script:Sd:
    # Owner, Group (alias or SID text), DFlags (control flags such as PAI), Aces (ACE strings in order),
    # Sig (comparable DACL signature), Ok, Err. Only plain ACEs of the form (type;flags;rights;;;sid) are accepted.
    $sd = @{ Owner = $null; Group = $null; DFlags = ''; Aces = @(); Sig = ''; Ok = $false; Err = '' }
    $script:Sd = $sd
    $t = ''
    if ($null -ne $Text) { $t = $Text.Trim() }
    if ($t.Length -eq 0) { $sd.Err = 'empty'; return }
    $sidPat = '^(?:S-\d+(?:-\d+)*|[A-Z]{2})'
    if ($t.StartsWith('O:')) {
        $m = [regex]::Match($t.Substring(2), $sidPat)
        if (-not $m.Success) { $sd.Err = 'bad owner'; return }
        $sd.Owner = $m.Value
        $t = $t.Substring(2 + $m.Length)
    }
    if ($t.StartsWith('G:')) {
        $m = [regex]::Match($t.Substring(2), $sidPat)
        if (-not $m.Success) { $sd.Err = 'bad group'; return }
        $sd.Group = $m.Value
        $t = $t.Substring(2 + $m.Length)
    }
    if (-not $t.StartsWith('D:')) { $sd.Err = 'no DACL'; return }
    $t = $t.Substring(2)
    $i = $t.IndexOf('(')
    if ($i -lt 0) { $sd.DFlags = $t.Trim(); $sd.Sig = 'D:' + $sd.DFlags; $sd.Ok = $true; return }
    $sd.DFlags = $t.Substring(0, $i)
    $rest = $t.Substring($i)
    $aces = New-Object System.Collections.Generic.List[string]
    while ($rest.StartsWith('(')) {
        $j = $rest.IndexOf(')')
        if ($j -lt 0) { $sd.Err = 'bad ACE list'; return }
        $ace = $rest.Substring(0, $j + 1)
        $f = $ace.Substring(1, $ace.Length - 2) -split ';'
        if ($f.Count -ne 6) { $sd.Err = 'unsupported ACE ' + $ace; return }
        foreach ($x in $f) { if ($x -notmatch '^[A-Za-z0-9-]*$') { $sd.Err = 'unsupported ACE ' + $ace; return } }
        $aces.Add($ace)
        $rest = $rest.Substring($j + 1)
    }
    if ($rest.Length -gt 0 -and -not $rest.StartsWith('S:')) { $sd.Err = 'unparsed tail ' + $rest; return }
    $sd.Aces = $aces.ToArray()
    $sd.Sig = Get-DaclSignature $sd.DFlags $sd.Aces
    $sd.Ok = $true
}

function Get-DaclSignature([string]$DFlags, $Aces) {
    # comparable form of a DACL: control flags + one normalized token per ACE
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add('D:' + $DFlags)
    foreach ($ace in @($Aces)) {
        $f = $ace.Substring(1, $ace.Length - 2) -split ';'
        $ty = $f[0]
        if (-not $ty) { $ty = 'A' }
        $mk = Get-RightsMask $f[2]
        $rt = [string]$mk
        if ($mk -lt 0) { $rt = '?' + $f[2] }
        $parts.Add($ty + ',' + $f[1] + ',' + $rt + ',' + $f[3] + ',' + $f[4] + ',' + $f[5])
    }
    return ($parts.ToArray() -join '|')
}

function Test-IsShimSignatureAce([string]$Ace) {
    # the deploy signature: explicit allow ACE "SYSTEM FullControl" without inheritance
    $f = $Ace.Substring(1, $Ace.Length - 2) -split ';'
    if ($f.Count -ne 6) { return $false }
    if ($f[0] -ne 'A' -and $f[0] -ne '') { return $false }
    if ($f[1] -ne '' -or $f[3] -ne '' -or $f[4] -ne '') { return $false }
    if ($f[5] -ne 'SY' -and $f[5] -ne $SidSystem) { return $false }
    return ((Get-RightsMask $f[2]) -eq [int64]983103)
}

function Test-FlagToken([string]$Flags, [string]$Token) {
    # SDDL ACE flags are two-letter tokens written back to back (CI, OI, IO, NP, ID ...): is $Token one of
    # them? (Substring tests would take the "OI" inside "IOID" for an inheritable flag.)
    for ($j = 0; $j + 2 -le $Flags.Length; $j += 2) {
        if ($Flags.Substring($j, 2) -eq $Token) { return $true }
    }
    return $false
}

function Build-RepairDacl([string]$BaseSddl) {
    # Point repair of a DACL for which there is no usable backup:
    # 1. remove the deploy signature ACE (SYSTEM FullControl, no inheritance);
    # 2. an inherit-only SYSTEM entry (flags CIIO / IO) gives no access to the key itself: when no other
    #    SYSTEM entry is left, put the stock read entry (KR) back;
    # 3. when no inheritable SYSTEM entry is left, put the stock (GR, ContainerInherit) back.
    # Result: @{ Sddl = 'D:...'; Sig = ...; Changed = $bool } or $null.
    $script:RepairErr = ''
    Parse-Sddl $BaseSddl
    if (-not $Sd.Ok) { $script:RepairErr = 'cannot parse DACL (' + $Sd.Err + ')'; return $null }
    $flags = $Sd.DFlags
    $aces = @($Sd.Aces)
    $kept = New-Object System.Collections.Generic.List[string]
    $insAt = -1; $removed = 0; $sysNormal = $false; $sysInherit = $false; $firstInheritAt = -1
    for ($i = 0; $i -lt $aces.Count; $i++) {
        $ace = $aces[$i]
        $f = $ace.Substring(1, $ace.Length - 2) -split ';'
        $isSys = ($f[5] -eq 'SY' -or $f[5] -eq $SidSystem)
        if ($isSys -and (Test-IsShimSignatureAce $ace)) {
            if ($insAt -lt 0) { $insAt = $kept.Count }
            $removed++
            continue
        }
        if ($isSys -and ($f[0] -eq 'A' -or $f[0] -eq '')) {
            # IO (inherit only) does not apply to the key itself; CI / OI make the entry inheritable
            if (-not (Test-FlagToken $f[1] 'IO')) { $sysNormal = $true }
            if ((Test-FlagToken $f[1] 'CI') -or (Test-FlagToken $f[1] 'OI')) {
                $sysInherit = $true
                if ($firstInheritAt -lt 0) { $firstInheritAt = $kept.Count }
            }
        }
        $kept.Add($ace)
    }
    if ($removed -gt 0) {
        if (-not $sysInherit) {
            if ($insAt -lt 0) { $insAt = 0 }
            $kept.Insert($insAt, '(A;CIIO;GR;;;SY)')
            $firstInheritAt = $insAt
        }
        if (-not $sysNormal) { $kept.Insert($firstInheritAt + 1, '(A;;KR;;;SY)') }
    }
    $new = 'D:' + $flags + ($kept.ToArray() -join '')
    $old = 'D:' + $flags + ($aces -join '')
    Parse-Sddl $new
    return @{ Sddl = $new; Sig = $Sd.Sig; Changed = ($new -cne $old) }
}

# ------------------------------------------------------------------ report
function Write-ReportFile([string]$Path, $Lines) {
    # The report goes to "<Path>.tmp" first and is then moved onto <Path>: the orchestrator polls for the
    # line "result:" and must never read a half-written file. $true when the report is in place.
    $tmp = $Path + '.tmp'
    $ok = $false
    foreach ($attempt in 1..2) {
        try { $Lines | Out-File -LiteralPath $tmp -Encoding ascii; $ok = $true; break } catch {
            try { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    if ($ok) {
        try {
            try { [System.IO.File]::Delete($Path) } catch { }
            [System.IO.File]::Move($tmp, $Path)
            return $true
        } catch {
            try { [System.IO.File]::Delete($tmp) } catch { }
        }
    }
    # the atomic way did not work: a report written in place is still better than none
    try { $Lines | Out-File -LiteralPath $Path -Encoding ascii; return $true } catch { return $false }
}

function Build-ReportLines([string]$Result, [int]$Code) {
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add('before: val=[' + $S.BeforeText + '] kind=' + $S.BeforeKind + ' owner=' + $S.BeforeOwner + ' sddl=' + $S.BeforeSddl)
    $l.Add('value: ' + $S.ValStatus)
    $l.Add('acl: ' + $S.AclStatus)
    $l.Add('nla: ' + $S.NlaStatus)
    $l.Add('capi2: untouched')
    $l.Add('legacy keys: ' + $S.LegStatus)
    $cert = $S.CertStatus
    if ($cert -eq 'removed' -and $S.CertRemoved -gt 1) { $cert = 'removed ' + $S.CertRemoved }
    $l.Add('cert: ' + $cert)
    $l.Add('files removed: ' + $S.FilesRemoved)
    $fl = 'none'
    if ($S.FilesLeft.Count -gt 0) { $fl = ($S.FilesLeft.ToArray() -join ';') }
    $l.Add('files left: ' + $fl)
    if ($S.Holders.Count -gt 0) { $l.Add('holders: ' + ($S.Holders.ToArray() -join ';')) }
    $l.Add('task: ' + $S.TaskStatus)
    if ($Mode -eq 'DryRun') { foreach ($p in $S.Plan) { $l.Add([string]$p) } }
    $l.Add('result: ' + $Result)
    $l.Add('problems: ' + $S.Problems)
    foreach ($n in $S.Notes) { $l.Add('reason: ' + $n) }
    $l.Add('exit: ' + $Code)
    return ,$l.ToArray()
}

# ------------------------------------------------------------------ steps
function Invoke-ValueStep {
    # 2) target value from cp_real.txt or the factory default; 3) write it (Rollback) and read it back
    $S.ValStatus = 'FAIL'
    $S.KeyAfter = $S.CurText
    $S.TrapExists = Test-TrapExists $S.CurVal $S.CurIsStr
    $class = Get-ValueClass $S.CurVal $S.CurIsStr
    if ($class -eq 'third-party') {
        $S.ValStatus = 'untouched'
        Add-Problem ('current value is a third-party dll, left untouched (' + (Clean-Text $S.CurText) + ')')
        return
    }
    $realLines = Read-Lines $BkReal
    if ($ReadErr) { Add-Note ('cp_real.txt exists but cannot be read (' + $ReadErr + ')') }
    $b = Get-ValueFromBackup $realLines
    if ($b.LoadErr) { Add-Problem $b.LoadErr }
    if ($b.HasFile -and -not $S.TrapExists) {
        # no cplog dll on disk and the key does not point at one: the backup is a leftover of an older
        # cycle. It does not change the key; the files step removes it as an artifact.
        $S.ValStatus = 'untouched'
        Add-Note 'backups are leftovers of an older cycle (no cplog dll on disk and the key does not point at one): the key is not changed, the backups are removed as artifacts'
        Add-Plan 'plan: value not written, the backups are leftovers of an older cycle'
        return
    }
    $useBk = ($null -ne $b.Val)
    $tgtVal = $FactoryVal; $tgtKind = $FactoryKind
    if ($useBk) { $tgtVal = $b.Val; $tgtKind = $b.Kind }
    # the dll the key is going to point at must exist - also when the value is already the right one
    $forced = $false
    if (-not (Test-DllPath $tgtVal)) {
        if ($useBk -and (Test-DllPath $FactoryVal)) {
            Add-Problem ('dll from cp_real.txt not found (' + $tgtVal + '), factory default used instead')
            $tgtVal = $FactoryVal; $tgtKind = $FactoryKind
            $forced = $true
        } else {
            Add-Problem ('target dll not found (' + $tgtVal + '), value not changed')
            Add-Plan ('plan: value NOT written, target dll missing (' + $tgtVal + ')')
            return
        }
    }
    if ($S.CurIsStr -and ([string]$S.CurVal -eq $tgtVal) -and ($S.CurKind -eq $tgtKind)) {
        $S.ValStatus = 'already-default'
        $S.KeyAfter = $S.CurText
        Add-Plan 'plan: value already as target, no write'
        return
    }
    # the report mark for the factory default (written now, or chosen above instead of the backup)
    if (-not $useBk -or $forced) {
        $t = 'factory default used'
        if ($b.Note) { $t = $t + ', ' + $b.Note }
        Add-Note $t
    }
    # what the key points at once this step is done (the files step needs it in DryRun, where nothing is written)
    $S.KeyAfter = $tgtVal
    $st = 'factory-default'
    if ($useBk) { $st = 'backup' }
    if ($forced) { $st = 'FAIL' }
    if ($Mode -ne 'Rollback') {
        $S.ValStatus = $st
        Add-Plan ('plan: write value ' + $tgtVal + ' (' + $tgtKind + ')')
        return
    }
    if (Write-Value $tgtVal $tgtKind) { $S.ValStatus = $st } else { Add-Problem ('cannot write value ' + $tgtVal + ' (' + $tgtKind + '), ' + $S.WErr) }
}

function Invoke-AclStep {
    # 4) DACL and owner: from the backups when they exist and the trap is on the host, otherwise point repair;
    #    verified by read-back
    $S.AclStatus = 'FAIL'
    $fail = $false
    $ownerLines = Read-Lines $BkOwner
    if ($ReadErr) { Add-Note ('cp_owner_backup.txt exists but cannot be read (' + $ReadErr + '), owner taken by the fallback rule') }
    $ownerText = ($ownerLines -join "`n").Trim()
    $aclLines = Read-Lines $BkAcl
    if ($ReadErr) { Add-Note ('cp_acl_backup.txt exists but cannot be read (' + $ReadErr + ')') }
    $aclText = ($aclLines -join "`n").Trim()
    # like the value backup: DACL/owner backups of an older cycle do not change the key
    if (($ownerText -or $aclText) -and -not $S.TrapExists) {
        Add-Note 'cp_acl_backup.txt / cp_owner_backup.txt are leftovers of an older cycle: not applied, removed as artifacts'
        $ownerText = ''; $aclText = ''
    }
    Parse-Sddl $S.CurSddl
    if (-not $Sd.Ok) { Add-Problem ('cannot parse the current DACL (' + $Sd.Err + ')'); return }
    $curSig = $Sd.Sig
    $curOwner = $S.CurOwnerSid
    # owner candidate from cp_owner_backup.txt
    $o = $null
    if ($ownerText) {
        $o = Get-SidFromText $ownerText
        if (-not $o) {
            $fail = $true
            Add-Problem ('cp_owner_backup.txt is not an account or SID (' + (Clean-Text $ownerText) + '), owner taken by the fallback rule')
        }
    }
    # DACL (and owner) from cp_acl_backup.txt; the group is left alone - the deploy never touches it
    $bkOwner = $null; $viaBk = $false
    $tgtDacl = ''; $tgtSig = ''
    if ($aclText) {
        Parse-Sddl $aclText
        if ($Sd.Ok) {
            $viaBk = $true
            if ($Sd.Owner) { $bkOwner = Get-SidFromText $Sd.Owner -FromSddl }
            $tgtDacl = 'D:' + $Sd.DFlags + (@($Sd.Aces) -join '')
            $tgtSig = $Sd.Sig
        } else {
            $fail = $true
            Add-Problem ('cp_acl_backup.txt is not a usable SDDL (' + $Sd.Err + '), point repair used instead')
        }
    }
    if ($viaBk) {
        # owner: cp_owner_backup.txt, else the SDDL backup unless it is SYSTEM, else TrustedInstaller
        if (-not $o) {
            if ($bkOwner -and $bkOwner -ne $SidSystem) { $o = $bkOwner } else { $o = $SidTi }
        }
    } else {
        # no usable DACL backup: point repair on the DACL as it was before this script touched the key
        $base = $S.CurSddl
        if ($S.TrickUsed -or $S.TrickErr) { $base = $S.OriSddl }
        $rp = Build-RepairDacl $base
        if (-not $rp) { Add-Problem ('point repair impossible, ' + $RepairErr); return }
        $tgtDacl = $rp.Sddl
        $tgtSig = $rp.Sig
        # owner: owner backup if there is one; otherwise owner SYSTEM -> TrustedInstaller, any other owner stays
        if (-not $o) { $o = $S.OriOwnerSid }
        if (-not $o -or $o -eq $SidSystem) { $o = $SidTi }
    }
    $tgtOwner = $o
    $needOwner = ($curOwner -ne $tgtOwner)
    $needDacl = ($curSig -ne $tgtSig)
    $st = 'repair'
    if ($viaBk) { $st = 'backup' }
    if ($fail) { $st = 'FAIL' }
    if (-not ($needDacl -or $needOwner)) {
        if ($st -ne 'FAIL') { $st = 'unchanged' }
        Add-Plan 'plan: DACL and owner already as target, no write'
        $S.AclStatus = $st
        return
    }
    if ($Mode -ne 'Rollback') {
        Add-Plan ('plan: write DACL (' + $st + '), owner ' + $tgtOwner + $(if ($needOwner) { ' (changed)' } else { ' (unchanged)' }))
        $S.AclStatus = $st
        return
    }
    $k = Open-AclKey ([bool]$needOwner)
    if (-not $k) { Add-Problem ('cannot open the key for the DACL/owner write, ' + $S.WErr); return }
    if ($S.TrickUsed) { $needOwner = $true }
    try {
        $acl = $k.GetAccessControl()
        $acl.SetSecurityDescriptorSddlForm($tgtDacl, [System.Security.AccessControl.AccessControlSections]::Access)
        if ($needOwner) { $acl.SetOwner((New-SidObject $tgtOwner)) }
        $k.SetAccessControl($acl)
        $k.Close(); $k = $null
    } catch {
        $fail = $true
        Add-Problem ('cannot write DACL/owner, ' + (Clean-Text $_.Exception.Message))
    } finally {
        if ($k) { $k.Close() }
    }
    if ($fail) { return }
    Read-ProviderKey
    Parse-Sddl $S.CurSddl
    $ok = ($Sd.Ok -and $Sd.Sig -eq $tgtSig -and $S.CurOwnerSid -eq $tgtOwner)
    if (-not $ok) { Add-Problem 'DACL/owner read-back differs from what was written'; return }
    $S.AclStatus = $st
}

function Invoke-NlaStep {
    # 5) NLA only from cp_nla_backup.txt (two lines: SecurityLayer, UserAuthentication); otherwise untouched
    if (-not (Test-Path -LiteralPath $BkNla -PathType Leaf)) {
        $S.NlaStatus = 'untouched'
        Add-Plan 'plan: nla untouched, there is no cp_nla_backup.txt'
        return
    }
    $lines = Read-Lines $BkNla
    if ($ReadErr) { Add-Note ('cp_nla_backup.txt exists but cannot be read (' + $ReadErr + ')') }
    $sl = $null; $ua = $null
    if ($lines.Count -ge 2) { $sl = ConvertTo-DwordText $lines[0]; $ua = ConvertTo-DwordText $lines[1] }
    if ($null -eq $sl -or $null -eq $ua -or $sl -gt 2 -or $ua -gt 1) {
        $S.NlaStatus = 'FAIL'
        Add-Problem 'cp_nla_backup.txt is empty or unparsable, NLA not changed'
        return
    }
    if ($Mode -ne 'Rollback') {
        $S.NlaStatus = 'restored'
        Add-Plan ('plan: nla from cp_nla_backup.txt, SecurityLayer=' + $sl + ' UserAuthentication=' + $ua)
        return
    }
    $k = $null
    try {
        $k = $Hklm.OpenSubKey($RdpKey, $true)
        if (-not $k) { throw 'RDP-Tcp key not found' }
        $k.SetValue('SecurityLayer', [int]$sl, [Microsoft.Win32.RegistryValueKind]::DWord)
        $k.SetValue('UserAuthentication', [int]$ua, [Microsoft.Win32.RegistryValueKind]::DWord)
        $k.Close(); $k = $null
        $k = $Hklm.OpenSubKey($RdpKey)
        if (-not $k) { throw 'RDP-Tcp key not found' }
        $v1 = $k.GetValue('SecurityLayer', $null)
        $v2 = $k.GetValue('UserAuthentication', $null)
        $k.Close(); $k = $null
        if ($v1 -ne $sl -or $v2 -ne $ua) { throw ('read back SecurityLayer=' + $v1 + ' UserAuthentication=' + $v2) }
        $S.NlaStatus = 'restored'
    } catch {
        $S.NlaStatus = 'FAIL'
        Add-Problem ('cannot restore NLA from cp_nla_backup.txt, ' + (Clean-Text $_.Exception.Message))
    } finally {
        if ($k) { $k.Close() }
    }
}

function Invoke-LegacyStep {
    # 6) legacy keys of earlier versions: drop {8F4A2C61-...} from both places; create the {60b78e88-...} registration
    #    subkey with its default value when it is missing. .NET only (reg.exe does not understand HKLM:).
    $S.LegStatus = 'ok'
    $delProv = $false; $delClsid = $false; $mkPass = $false
    $bk = $null; $ck = $null; $x = $null; $y = $null; $z = $null
    try {
        $bk = $Hklm.OpenSubKey($ProvBase)
        if (-not $bk) { throw 'Credential Providers key not found' }
        $x = $bk.OpenSubKey($LegacyGuid)
        if ($x) { $delProv = $true }
        $y = $bk.OpenSubKey($PassGuid)
        if (-not $y) { $mkPass = $true }
        $ck = $Hklm.OpenSubKey($ClsidBase)
        if ($ck) {
            $z = $ck.OpenSubKey($LegacyGuid)
            if ($z) { $delClsid = $true }
        }
    } catch {
        $S.LegStatus = 'FAIL'
        Add-Problem ('legacy keys, cannot read, ' + (Clean-Text $_.Exception.Message))
    } finally {
        foreach ($q in @($x, $y, $z, $bk, $ck)) { if ($q) { $q.Close() } }
    }
    if ($S.LegStatus -eq 'FAIL') { return }
    $todo = 'nothing to delete'
    if ($delProv) { $todo = 'delete Credential Providers\' + $LegacyGuid }
    if ($delClsid) { if ($todo -eq 'nothing to delete') { $todo = 'delete CLSID\' + $LegacyGuid } else { $todo = $todo + ', CLSID\' + $LegacyGuid } }
    $pass = 'present'
    if ($mkPass) { $pass = 'missing, will be created' }
    Add-Plan ('plan: legacy keys - ' + $todo + '; registration ' + $PassGuid + ' ' + $pass)
    if (-not ($delProv -or $delClsid -or $mkPass)) { return }
    if ($Mode -ne 'Rollback') { return }
    try {
        if ($delProv) {
            $bk = $Hklm.OpenSubKey($ProvBase, $true)
            if (-not $bk) { throw 'Credential Providers key not found' }
            $bk.DeleteSubKeyTree($LegacyGuid, $false)
            $bk.Close(); $bk = $null
        }
        if ($delClsid) {
            $ck = $Hklm.OpenSubKey($ClsidBase, $true)
            if (-not $ck) { throw 'CLSID key not found' }
            $ck.DeleteSubKeyTree($LegacyGuid, $false)
            $ck.Close(); $ck = $null
        }
        if ($mkPass) {
            $bk = $Hklm.OpenSubKey($ProvBase, $true)
            if (-not $bk) { throw 'Credential Providers key not found' }
            $nk = $bk.CreateSubKey($PassGuid)
            $nk.SetValue('', $PassGuid, [Microsoft.Win32.RegistryValueKind]::String)
            $nk.Close()
            $bk.Close(); $bk = $null
        }
        # verify by reading back
        $bk = $Hklm.OpenSubKey($ProvBase)
        $ck = $Hklm.OpenSubKey($ClsidBase)
        if ($delProv) {
            if (-not $bk) { throw 'Credential Providers key not found' }
            $x = $bk.OpenSubKey($LegacyGuid)
            if ($x) { throw ('still present - ' + $LegacyGuid) }
        }
        if ($mkPass) {
            if (-not $bk) { throw 'Credential Providers key not found' }
            $y = $bk.OpenSubKey($PassGuid)
            if (-not $y) { throw ('not created - ' + $PassGuid) }
            if ([string]$y.GetValue('', $null) -cne $PassGuid) { throw ('default value differs - ' + $PassGuid) }
        }
        if ($delClsid) {
            if (-not $ck) { throw 'CLSID key not found' }
            $z = $ck.OpenSubKey($LegacyGuid)
            if ($z) { throw ('still present - CLSID\' + $LegacyGuid) }
        }
    } catch {
        $S.LegStatus = 'FAIL'
        Add-Problem ('legacy keys, ' + (Clean-Text $_.Exception.Message))
    } finally {
        foreach ($q in @($x, $y, $z, $bk, $ck)) { if ($q) { $q.Close() } }
    }
}

function Invoke-CertStep {
    # 6b) the tool's code signing certificate (CN=CP Code Sign) in LocalMachine\Root and TrustedPublisher:
    #     removed through .NET X509Store when present (certutil is not used). DryRun only reports presence.
    #     "removed" only when a second look finds nothing; a store that cannot be opened is a problem.
    $S.CertStatus = 'absent'
    $S.CertRemoved = 0
    $failed = $false
    $counts = @{}
    $found = 0
    foreach ($storeName in $CertStores) {
        $n = 0
        try {
            $certs = Find-ToolCert $storeName
            if ($certs) { $n = @($certs).Count }
        } catch {
            $failed = $true
            Add-Problem ('cannot look into the certificate store ' + $storeName + ', ' + (Clean-Text $_.Exception.Message))
        }
        $counts[$storeName] = $n
        $found += $n
    }
    if ($Mode -ne 'Rollback') {
        if ($failed) {
            $S.CertStatus = 'FAIL'
            Add-Plan 'plan: certificate stores could not be looked into completely (see problems); a rollback removes nothing blindly'
        } elseif ($found -gt 0) {
            $S.CertStatus = 'present'
            Add-Plan ('plan: remove the tool certificate (' + $CertThumbprint + ') from LocalMachine Root and TrustedPublisher, ' + $found + ' occurrence(s)')
        } else {
            Add-Plan 'plan: tool certificate absent from Root and TrustedPublisher'
        }
        return
    }
    foreach ($storeName in $CertStores) {
        if ($counts[$storeName] -eq 0) { continue }
        try {
            $done = Remove-ToolCert $storeName
            $S.CertRemoved += $done
            if ($done -lt $counts[$storeName]) {
                $failed = $true
                Add-Problem ('the tool certificate was removed only partly from ' + $storeName + ' (' + $done + ' of ' + $counts[$storeName] + ')')
            }
        } catch {
            $failed = $true
            Add-Problem ('cannot remove the tool certificate from ' + $storeName + ', ' + (Clean-Text $_.Exception.Message))
        }
    }
    if ($S.CertRemoved -gt 0) { $S.CertStatus = 'removed' }
    # the second look
    foreach ($storeName in $CertStores) {
        if ($counts[$storeName] -eq 0) { continue }
        try {
            $certs = Find-ToolCert $storeName
            $left = 0
            if ($certs) { $left = @($certs).Count }
            if ($left -gt 0) {
                $failed = $true
                Add-Problem ('the tool certificate is still in ' + $storeName + ' after the removal (' + $left + ')')
            }
        } catch {
            $failed = $true
            Add-Problem ('cannot look into the certificate store ' + $storeName + ', ' + (Clean-Text $_.Exception.Message))
        }
    }
    if ($failed) {
        $S.CertStatus = 'FAIL'
        if ($S.CertRemoved -gt 0) { Add-Note ('tool certificate removed from some stores (' + $S.CertRemoved + ' occurrence(s)), not from all') }
    }
}

function Invoke-FilesStep {
    # 7) every artifact, the running script last. Rules that keep the logon screen intact:
    #    - a file the key points at is never deleted, in any directory;
    #    - when the key cannot be read, every cplog*.dll stays (the key may point at it);
    #    - cp_real.txt goes only after every cplog*.dll is gone and the key no longer points at a cplog
    #      dll (the live shim reads the file to load the real provider).
    $S.FilesRemoved = 0
    $self = ''
    if ($PSCommandPath) { $self = ($PSCommandPath -replace '/', '\') }
    $selfL = $self.ToLowerInvariant()
    $keyText = $S.CurText
    if ($Mode -ne 'Rollback' -and $S.KeyAfter) { $keyText = $S.KeyAfter }
    $keyL = ''
    if ($S.KeyOk -and ($S.CurIsStr -or $Mode -ne 'Rollback')) {
        try { $keyL = (Expand-KeyValue $keyText).ToLowerInvariant() } catch { $keyL = ([string]$keyText).ToLowerInvariant() }
    }
    # does the key (after the value step) point at a cplog dll - in any directory, also one not in the list?
    $keyIsShim = $false
    if ($S.KeyOk -and ($S.CurIsStr -or $Mode -ne 'Rollback')) { $keyIsShim = ((Get-ValueClass $keyText $true) -eq 'shim') }
    $cplogGone = $true
    foreach ($f in $Files) {
        $fL = $f.ToLowerInvariant()
        if ($selfL -and $fL -eq $selfL) { continue }
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
        $nameL = $fL.Substring($fL.LastIndexOfAny([char[]]@('\', '/')) + 1)
        $isCplog = ($nameL -like $CplogPattern)
        $keep = ''
        if (-not $S.KeyOk) {
            if ($isCplog) { $keep = 'the provider key is unreadable, it may point at it' }
        } elseif ($fL -eq $keyL) {
            $keep = 'the key still points at it'
        }
        if (-not $keep -and $fL -eq $BkRealL) {
            if ($keyIsShim) { $keep = 'the key still points at a cplog dll, the shim needs this file' }
            elseif (-not $cplogGone) { $keep = 'a cplog dll is still present, the shim needs this file' }
        }
        if ($keep) {
            # the same in both modes: the file would stay, that is a problem (DryRun adds the plan line)
            $S.FilesLeft.Add($f)
            Add-Problem ('file kept, ' + $f + ' (' + $keep + ')')
            if ($Mode -ne 'Rollback') { Add-Plan ('plan: keep ' + $f + ', ' + $keep) }
            if ($isCplog) { $cplogGone = $false }
            continue
        }
        if ($Mode -ne 'Rollback') { Add-Plan ('plan: remove ' + $f); continue }
        $err = ''
        try { Remove-Item -LiteralPath $f -Force } catch { $err = Clean-Text $_.Exception.Message }
        if (Test-Path -LiteralPath $f) {
            $S.FilesLeft.Add($f)
            Add-Problem ('file not removed, ' + $f + ' (' + $err + ')')
            if ($isCplog) { $cplogGone = $false }
        } else {
            $S.FilesRemoved++
        }
    }
    # holders of cplog2.dll when it is still there
    if ($S.FilesLeft.Count -gt 0) {
        foreach ($f in @($S.FilesLeft.ToArray())) {
            $fL = [string]$f
            $nameL = $fL.ToLowerInvariant()
            $nameL = $nameL.Substring($nameL.LastIndexOfAny([char[]]@('\', '/')) + 1)
            if ($nameL -ne 'cplog2.dll') { continue }
            $tl = Invoke-Native 'tasklist.exe' @('/m', 'cplog2.dll')
            if ($NativeRc -ne 0) { Add-Note ('tasklist /m cplog2.dll rc=' + $NativeRc); continue }
            foreach ($l in $tl) {
                $m = [regex]::Match($l, '^\s*(.+?)\s+(\d+)\s+(\S.*?)\s*$')
                if (-not $m.Success) { continue }
                if ($m.Groups[3].Value -notmatch 'cplog2\.dll') { continue }
                $S.Holders.Add($f + '=' + $m.Groups[1].Value.Trim() + ':' + $m.Groups[2].Value)
            }
        }
    }
    # the script itself, last (DryRun never deletes it)
    if ($Mode -eq 'Rollback' -and $self) {
        if (Test-Path -LiteralPath $self -PathType Leaf) {
            $err = ''
            try { Remove-Item -LiteralPath $self -Force } catch { $err = Clean-Text $_.Exception.Message }
            if (Test-Path -LiteralPath $self -PathType Leaf) {
                $S.FilesLeft.Add($self)
                Add-Problem ('file not removed, ' + $self + ' (' + $err + ')')
            } else {
                $S.FilesRemoved++
            }
        }
    }
}

function Test-TaskFile {
    # is there a task definition file for HealthChk? The scheduler keeps every registered task as a file
    # under System32\Tasks - a second, independent look when schtasks does not answer properly.
    try { return [bool](Test-Path -LiteralPath $TaskFile -PathType Leaf) } catch { return $false }
}

function Invoke-TaskStep {
    # 8) scheduled task HealthChk. "absent" / "removed" only when schtasks says so AND no definition file is
    #    left; an answer that cannot be trusted is a problem, never a silent "absent".
    $S.TaskStatus = 'absent'
    [void](Invoke-Native 'schtasks.exe' @('/query', '/tn', 'HealthChk'))
    $qRc = $NativeRc
    if ($qRc -eq 0) {
        $S.TaskStatus = 'present'
        if ($Mode -ne 'Rollback') {
            Add-Plan 'plan: delete task HealthChk'
            return
        }
        [void](Invoke-Native 'schtasks.exe' @('/delete', '/tn', 'HealthChk', '/f'))
        $delRc = $NativeRc
        [void](Invoke-Native 'schtasks.exe' @('/query', '/tn', 'HealthChk'))
        $q2Rc = $NativeRc
        if ($q2Rc -eq 0) {
            $S.TaskStatus = 'FAIL'
            Add-Problem 'task HealthChk still exists after the delete'
        } elseif ($delRc -ne 0) {
            # both calls failed: schtasks is not answering properly, "removed" cannot be claimed
            $S.TaskStatus = 'FAIL'
            Add-Problem ('task HealthChk not confirmed (schtasks delete rc=' + $delRc + ', query rc=' + $q2Rc + ')')
        } else {
            # the scheduler may need a moment to remove the definition file: look a few times
            $left = $false
            foreach ($tryN in 1..4) {
                if (-not (Test-TaskFile)) { $left = $false; break }
                $left = $true
                Start-Sleep -Milliseconds 500
            }
            if ($left) {
                $S.TaskStatus = 'FAIL'
                Add-Problem ('task HealthChk is gone from the scheduler, but its definition file is left (' + $TaskFile + ')')
            } else {
                $S.TaskStatus = 'removed'
            }
        }
        return
    }
    if (Test-TaskFile) {
        $S.TaskStatus = 'FAIL'
        Add-Problem ('task HealthChk: definition file exists although schtasks does not know the task (query rc=' + $qRc + '), ' + $TaskFile)
        return
    }
    $svc = 'unknown'
    try { $svc = [string](Get-Service -Name Schedule).Status } catch { }
    if ($qRc -lt 0 -or $svc -ne 'Running') {
        # schtasks did not answer properly: its "not found" alone does not prove anything
        $S.TaskStatus = 'FAIL'
        Add-Problem ('task HealthChk not confirmed (schtasks query rc=' + $qRc + ', Task Scheduler service is ' + $svc + '), definition file not found')
        return
    }
    Add-Plan 'plan: task HealthChk absent'
}

# ------------------------------------------------------------------ end of the pure logic

# ------------------------------------------------------------------ Windows side
$Hklm     = [Microsoft.Win32.Registry]::LocalMachine
$NoExpand = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
$RwTree   = [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree
$Rr       = [System.Security.AccessControl.RegistryRights]

# Privilege helper: enables a privilege on the caller's token.
$PrivSrc = @'
using System;
using System.Runtime.InteropServices;
public static class TP {
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool LookupPrivilegeValue(string s, string n, ref LUID l);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TPB n, int l, IntPtr p, IntPtr r);
  [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
  [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint Lo; public int Hi; }
  [StructLayout(LayoutKind.Sequential)] public struct LA { public LUID L; public uint A; }
  [StructLayout(LayoutKind.Sequential)] public struct TPB { public int C; public LA One; }
  public static bool Enable(string priv) {
    IntPtr tok = IntPtr.Zero;
    if (!OpenProcessToken(GetCurrentProcess(), 0x20, out tok)) return false;
    LUID l = new LUID();
    if (!LookupPrivilegeValue(null, priv, ref l)) return false;
    TPB t = new TPB(); t.C = 1; t.One.L = l; t.One.A = 2;
    AdjustTokenPrivileges(tok, false, ref t, 0, IntPtr.Zero, IntPtr.Zero);
    return Marshal.GetLastWin32Error() == 0;
  }
}
'@

function Convert-AccountToSid([string]$Name) {
    # account name ("NT SERVICE\TrustedInstaller") -> SID string, or $null
    try {
        $a = New-Object System.Security.Principal.NTAccount($Name)
        return [string]$a.Translate([type][System.Security.Principal.SecurityIdentifier]).Value
    } catch { return $null }
}

function Convert-SddlAliasToSid([string]$Alias) {
    # Two-letter SDDL account alias (SY, BA, ...) -> SID string. Resolved by the Windows SDDL parser
    # itself (no hand-made table to get wrong); $null for anything that is not an alias.
    if (-not $Alias -or $Alias -notmatch '^[A-Za-z]{2}$') { return $null }
    try {
        $r = New-Object System.Security.AccessControl.RawSecurityDescriptor('O:' + $Alias + 'G:SYD:(A;;KA;;;BA)')
        return [string]$r.Owner.Value
    } catch { return $null }
}

function New-SidObject([string]$SidText) {
    return (New-Object System.Security.Principal.SecurityIdentifier($SidText))
}

function New-FullControlRule($SidObj) {
    return (New-Object System.Security.AccessControl.RegistryAccessRule($SidObj, 'FullControl', 'Allow'))
}

function Find-ToolCert([string]$StoreName) {
    # the tool certificate (by thumbprint) in a LocalMachine store: X509Certificate2 objects, none when absent.
    # Throws when the store cannot be opened.
    $st = $null
    $res = New-Object System.Collections.Generic.List[object]
    try {
        $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        foreach ($c in $st.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $CertThumbprint, $false)) { $res.Add($c) }
    } finally {
        if ($st) { $st.Close() }
    }
    return ,$res.ToArray()
}

function Remove-ToolCert([string]$StoreName) {
    # Removes every copy of the tool certificate from a LocalMachine store: looked up and removed through
    # one open store object (what X509Store.Remove works with). Returns the number removed; throws when the
    # store cannot be opened or a removal fails.
    $st = $null
    $n = 0
    try {
        $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        foreach ($c in @($st.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $CertThumbprint, $false))) { [void]$st.Remove($c); $n++ }
    } finally {
        if ($st) { $st.Close() }
    }
    return $n
}

function Get-OwnerName($Acl) {
    try { return [string]$Acl.GetOwner([type][System.Security.Principal.NTAccount]).Value } catch { }
    try { return [string]$Acl.GetOwner([type][System.Security.Principal.SecurityIdentifier]).Value } catch { return 'unknown' }
}

function Read-ProviderKey {
    # read-only open: value WITHOUT expanding environment variables, its type, owner, group, full SDDL
    $k = $null
    try {
        $k = $Hklm.OpenSubKey($Sub)
        if (-not $k) { throw 'provider key not found' }
        $v = $k.GetValue('', $null, $NoExpand)
        $kind = 'None'
        try { $kind = [string]$k.GetValueKind('') } catch { $kind = 'None' }
        $acl = $k.GetAccessControl()
        $S.CurVal = $v
        $S.CurIsStr = ($v -is [string])
        $S.CurText = ''
        if ($v -is [string]) { $S.CurText = $v } elseif ($null -ne $v) { $S.CurText = '<non-string value>' }
        $S.CurKind = $kind
        $S.CurSddl = [string]$acl.Sddl
        $S.CurOwnerName = Get-OwnerName $acl
        $S.CurOwnerSid = [string]$acl.GetOwner([type][System.Security.Principal.SecurityIdentifier]).Value
    } finally {
        if ($k) { $k.Close() }
    }
}

function Invoke-OwnTrick {
    # Same technique as the deploy: ownership -> SYSTEM, then ACE SYSTEM FullControl. Used only when the key
    # cannot be written directly (non-standard owner / DACL). Step 4 puts DACL and owner back.
    if ($Mode -ne 'Rollback') { throw 'DryRun must not change anything' }
    if ($S.TrickUsed) { return }
    $sidObj = New-SidObject $SidSystem
    $k = $null
    try {
        $k = $Hklm.OpenSubKey($Sub, $RwTree, $Rr::TakeOwnership)
        if (-not $k) { throw 'provider key not found' }
        $acl = $k.GetAccessControl()
        if ([string]$acl.GetOwner([type][System.Security.Principal.SecurityIdentifier]).Value -ne $SidSystem) {
            $acl.SetOwner($sidObj)
            $k.SetAccessControl($acl)
        }
        $k.Close(); $k = $null
        $k = $Hklm.OpenSubKey($Sub, $RwTree, $Rr::ChangePermissions)
        if (-not $k) { throw 'provider key not found' }
        $acl = $k.GetAccessControl()
        $acl.SetAccessRule((New-FullControlRule $sidObj))
        $k.SetAccessControl($acl)
        $k.Close(); $k = $null
        $S.TrickUsed = $true
    } catch {
        $S.TrickErr = Clean-Text $_.Exception.Message
        throw
    } finally {
        if ($k) { $k.Close() }
    }
}

function Write-Value([string]$Value, [string]$KindName) {
    # Writes the default value with the given type and checks it by reading back. $true on success,
    # otherwise $false and $S.WErr. Falls back to the ownership trick when the key cannot be written.
    if ($Mode -ne 'Rollback') { $S.WErr = 'DryRun must not change anything'; return $false }
    $S.WErr = ''
    $kind = [Microsoft.Win32.RegistryValueKind]::String
    if ($KindName -eq 'ExpandString') { $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
    foreach ($attempt in 1..2) {
        $k = $null
        try {
            if ($attempt -eq 2) { Invoke-OwnTrick }
            $k = $Hklm.OpenSubKey($Sub, $true)
            if (-not $k) { $S.WErr = 'provider key not found'; return $false }
            $k.SetValue('', $Value, $kind)
            $k.Close(); $k = $null
            Read-ProviderKey
            if ($S.CurIsStr -and ([string]$S.CurVal -ceq $Value) -and ($S.CurKind -eq $KindName)) { return $true }
            $S.WErr = 'read-back mismatch (' + $S.CurText + ', ' + $S.CurKind + ')'
            return $false
        } catch {
            $S.WErr = Clean-Text $_.Exception.Message
            if ($attempt -eq 2) { return $false }
        } finally {
            if ($k) { $k.Close() }
        }
    }
    return $false
}

function Open-AclKey([bool]$NeedOwner) {
    # Writable key handle for one SetSecurityInfo call: WRITE_DAC, plus WRITE_OWNER when the owner must
    # change ($NeedOwner); $null on failure ($S.WErr). Falls back to the ownership trick when
    # the open is denied. The trick makes SYSTEM the owner of the key, so after it the handle always carries
    # WRITE_OWNER: the owner has to be written back (Invoke-AclStep sets $needOwner).
    if ($Mode -ne 'Rollback') { $S.WErr = 'DryRun must not change anything'; return $null }
    $S.WErr = ''
    $first = ''
    foreach ($attempt in 1..2) {
        try {
            if ($attempt -eq 2) { Invoke-OwnTrick }
            $rights = $Rr::ChangePermissions
            if ($NeedOwner -or $S.TrickUsed) { $rights = ($rights -bor $Rr::TakeOwnership) }
            $k = $Hklm.OpenSubKey($Sub, $RwTree, $rights)
            if (-not $k) { $S.WErr = 'provider key not found'; return $null }
            return $k
        } catch {
            if ($attempt -eq 1) { $first = Clean-Text $_.Exception.Message } else { $S.WErr = $first + ' / ' + (Clean-Text $_.Exception.Message); return $null }
        }
    }
    $S.WErr = $first
    return $null
}

function Finish([string]$Result, [int]$Code) {
    # plain assignment on purpose: @(Build-ReportLines ...) would nest the array (PS 5.1 pitfall)
    $lines = Build-ReportLines $Result $Code
    [void](Write-ReportFile $RbOut $lines)
    exit $Code
}

# ================================================================== main flow
# 1) read the key: value (no expansion), type, owner, SDDL -> the "before" line
try {
    Read-ProviderKey
    $S.KeyOk = $true
} catch {
    $S.KeyOk = $false
    $S.ReadErr = Clean-Text $_.Exception.Message
}
$S.OriOwnerSid = $S.CurOwnerSid
$S.OriSddl = $S.CurSddl
$S.BeforeText = $S.CurText
$S.BeforeKind = $S.CurKind
$S.BeforeOwner = $S.CurOwnerName
$S.BeforeSddl = $S.CurSddl

# Privileges for the writes (SeTakeOwnershipPrivilege, SeRestorePrivilege). Rollback only: DryRun changes
# nothing and Add-Type compiles into %TEMP%.
if ($Mode -ne 'DryRun') {
    try {
        if (-not ('TP' -as [type])) { Add-Type -TypeDefinition $PrivSrc }
        $pTake = [bool][TP]::Enable('SeTakeOwnershipPrivilege')
        $pRestore = [bool][TP]::Enable('SeRestorePrivilege')
    } catch {
        $pTake = $false; $pRestore = $false
    }
    if (-not ($pTake -and $pRestore)) { Add-Note ('privileges not fully enabled, take=' + $pTake + ' restore=' + $pRestore) }
}

# 2) + 3) value: from cp_real.txt (while the trap is on the host), else factory default; written only when
#          the target dll exists
if ($S.KeyOk) {
    try { Invoke-ValueStep } catch { $S.ValStatus = 'FAIL'; Add-Problem ('value step error, ' + (Clean-Text $_.Exception.Message)) }
} else {
    $S.ValStatus = 'FAIL'
    Add-Problem ('cannot read the provider key, ' + $S.ReadErr)
}
# 4) DACL and owner
if ($S.KeyOk) {
    try { Invoke-AclStep } catch { $S.AclStatus = 'FAIL'; Add-Problem ('acl step error, ' + (Clean-Text $_.Exception.Message)) }
} else {
    $S.AclStatus = 'FAIL'
    Add-Problem 'DACL and owner not restored, the provider key is unreadable'
}
# 5) NLA (CAPI2 is never touched)   6) legacy keys   6b) tool certificate
try { Invoke-NlaStep } catch { $S.NlaStatus = 'FAIL'; Add-Problem ('nla step error, ' + (Clean-Text $_.Exception.Message)) }
try { Invoke-LegacyStep } catch { $S.LegStatus = 'FAIL'; Add-Problem ('legacy keys step error, ' + (Clean-Text $_.Exception.Message)) }
try { Invoke-CertStep } catch { $S.CertStatus = 'FAIL'; Add-Problem ('cert step error, ' + (Clean-Text $_.Exception.Message)) }
# 7) files - first look again at what the key points at now
if ($Mode -eq 'Rollback') {
    try { Read-ProviderKey; $S.KeyOk = $true } catch { $S.KeyOk = $false; Add-Note ('cannot re-read the provider key, ' + (Clean-Text $_.Exception.Message)) }
}
try { Invoke-FilesStep } catch { Add-Problem ('files step error, ' + (Clean-Text $_.Exception.Message)) }
# 8) task
try { Invoke-TaskStep } catch { $S.TaskStatus = 'FAIL'; Add-Problem ('task step error, ' + (Clean-Text $_.Exception.Message)) }

# 9) report (written to a temporary file and moved into place after the script deleted itself; the
#    orchestrator reads and removes it)
if ($Mode -eq 'DryRun') { Finish 'DRYRUN-OK' 0 }
$result = 'INCOMPLETE'
if ($S.Problems -eq 0) { $result = 'OK' }
Finish $result $S.Problems
