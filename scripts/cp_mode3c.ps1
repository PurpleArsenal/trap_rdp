# Installs the trap: points the Password Credential Provider (CLSID InprocServer32) at the shim
# C:\Windows\System32\cplog2.dll. Run as SYSTEM:
#   powershell -NoProfile -ExecutionPolicy Bypass -File <this file> -Mode Install | DryRun
# Default mode DryRun: only the report file is written, the plan is reported.
# Order: checks and backups first, state changes last. A backup is written only when its file is
# missing or empty; an existing backup is never overwritten - it is checked against the key.
# Exit codes: 0 OK | 1 key not read | 2 already installed | 3 source dll missing or too small
#             4 empty or non-string value | 5 backup unusable, stale or not written | 6 owner / DACL
#             7 dll copy | 8 value | 9 load path of the real provider missing
# cp_real.txt: line 1 - load path for the shim (the shim reads this line only and hands it to
# LoadLibraryW as it is), line 2 - type of the original value, line 3 - the original value as it was
# (the rollback writes it back).
# Report C:\Windows\Temp\cp3c_out.txt: one "key: value" per line, last line "exit: N".
param(
    [ValidateSet('Install','DryRun')]
    [string]$Mode = 'DryRun'
)

$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------ constants
$Sub       = 'SOFTWARE\Classes\CLSID\{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}\InprocServer32'
$SrcDll    = 'C:\Windows\Temp\cplog2_signed.dll'
$DstDll    = 'C:\Windows\System32\cplog2.dll'
$NewVal    = 'C:\Windows\System32\cplog2.dll'
$MinSize   = 100000
$OutFile   = 'C:\Windows\Temp\cp3c_out.txt'
$BkOwner   = 'C:\Windows\Temp\cp_owner_backup.txt'
$BkAcl     = 'C:\Windows\Temp\cp_acl_backup.txt'
$BkReal    = 'C:\Windows\Temp\cp_real.txt'
$SidSystem = 'S-1-5-18'
$SysDir    = 'C:\Windows\System32\'

$Hklm     = [Microsoft.Win32.Registry]::LocalMachine
$NoExpand = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
$RwTree   = [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree
$Rr       = [System.Security.AccessControl.RegistryRights]
$SidT     = [System.Security.Principal.SecurityIdentifier]
$AcctT    = [System.Security.Principal.NTAccount]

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

# ------------------------------------------------------------------ report fields
$Orig = $null; $OrigIsStr = $false; $OrigText = ''; $Kind = 'None'; $LoadPath = ''
$OwnerBefore = 'unknown'; $Sddl = ''
$BOwner = 'n/a'; $BAcl = 'n/a'; $BReal = 'n/a'; $DllOk = 'n/a'; $NewRead = 'n/a'
$Plan = @(); $PrivNote = ''; $BkErr = ''; $OpErr = ''
$KVal = $null; $KIsStr = $false; $KKind = 'None'; $KSddl = ''; $KOwnerName = ''; $KOwnerSid = ''; $KAcl = $null

# ------------------------------------------------------------------ functions
function Clean-Text([string]$Text) {
    # one line, printable ASCII only (the report must stay one "key: value" per line)
    if ($null -eq $Text) { return '' }
    $t = $Text -replace '[\r\n]+', ' '
    $t = $t -replace '[^\x20-\x7E]', '?'
    return $t.Trim()
}

function Get-OwnerName($Acl) {
    try { return [string]$Acl.GetOwner($AcctT).Value } catch { }
    try { return [string]$Acl.GetOwner($SidT).Value } catch { return 'unknown' }
}

function Read-ProviderKey {
    # read-only open: value WITHOUT expanding environment variables, its type, owner, full SDDL
    $k = $null
    try {
        $k = $Hklm.OpenSubKey($Sub)
        if (-not $k) { throw 'provider key not found' }
        $v = $k.GetValue('', $null, $NoExpand)
        $script:KVal = $v
        $script:KIsStr = ($v -is [string])
        $script:KKind = 'None'
        try { $script:KKind = [string]$k.GetValueKind('') } catch { $script:KKind = 'None' }
        $acl = $k.GetAccessControl()
        $script:KSddl = [string]$acl.Sddl
        $script:KAcl = $acl
        $script:KOwnerName = Get-OwnerName $acl
        $script:KOwnerSid = [string]$acl.GetOwner($SidT).Value
    } finally {
        if ($k) { $k.Close() }
    }
}

function Get-KeyText {
    # the key's value as text for the report
    if ($script:KIsStr) { return [string]$script:KVal }
    if ($null -eq $script:KVal) { return '' }
    return '<non-string value>'
}

function Get-FileSize([string]$Path) {
    # length in bytes, or -1 when the file is missing
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return -1 }
    try { return [int64](Get-Item -LiteralPath $Path -Force).Length } catch { return -1 }
}

function Expand-EnvText([string]$Text) {
    # text with environment variables expanded (%SystemRoot%\system32 -> C:\Windows\system32)
    try { return [System.Environment]::ExpandEnvironmentVariables($Text) } catch { return $Text }
}

function Test-RootedPath([string]$Text) {
    # does the text start with a root: a drive, a leading backslash or a UNC server?
    if (-not $Text) { return $false }
    try { return [bool][System.IO.Path]::IsPathRooted($Text) } catch { return $false }
}

function Get-LoadPath([string]$Value, [string]$KindName) {
    # Line 1 of cp_real.txt - what the shim hands to LoadLibraryW (the shim expands nothing itself).
    # ExpandString: environment variables expanded; every other type: the value as it is.
    # A bare name (no drive and no leading backslash) lives in System32.
    $p = ''
    if ($null -ne $Value) { $p = ([string]$Value).Trim().Trim('"') }
    if (-not $p) { return '' }
    if ($KindName -eq 'ExpandString') { $p = Expand-EnvText $p }
    if (-not (Test-RootedPath $p)) { $p = $SysDir + $p }
    return $p
}

function Test-FileExists([string]$Path) {
    # is there a file at this path? (false for an empty path)
    if (-not $Path) { return $false }
    try { return [bool](Test-Path -LiteralPath $Path -PathType Leaf) } catch { return $false }
}

function ConvertTo-SidText([string]$Text) {
    # account name ("NT SERVICE\TrustedInstaller") or SID string -> SID string, or $null
    if (-not $Text) { return $null }
    $t = $Text.Trim()
    if ($t -match '^S-1-\d{1,10}(-\d{1,10}){0,15}$') { return $t }
    return (Convert-AccountToSid $t)
}

function Convert-AccountToSid([string]$Name) {
    # account name -> SID string, or $null
    try {
        $a = New-Object System.Security.Principal.NTAccount($Name)
        return [string]$a.Translate($SidT).Value
    } catch { return $null }
}

function New-SidObject([string]$SidText) {
    return (New-Object System.Security.Principal.SecurityIdentifier($SidText))
}

function New-FullControlRule($SidObj) {
    return (New-Object System.Security.AccessControl.RegistryAccessRule($SidObj, 'FullControl', 'Allow'))
}

function Test-SddlUsable([string]$Text) {
    # full SDDL of a key must parse and carry a DACL
    try {
        $r = New-Object System.Security.AccessControl.RawSecurityDescriptor($Text)
        return ($null -ne $r.DiscretionaryAcl)
    } catch { return $false }
}

function Test-RealBackup($Lines, [string]$CurValue, [string]$CurKind) {
    # An existing cp_real.txt against the key as it is now: the backup fits only THIS key.
    # Line 3 (line 1 of a single-line backup) must be the current value unexpanded, line 2 (else the
    # type derived from "%") its type, and line 1 must be the load path of the current value.
    # Returns '' when the backup fits, else the reason.
    $l = @($Lines)
    $v = ''; $k = ''
    if ($l.Count -ge 3) {
        $v = ([string]$l[2]).Trim()
        $k = ([string]$l[1]).Trim()
    } else {
        $v = ([string]$l[0]).Trim()
        if ($l.Count -ge 2) { $k = ([string]$l[1]).Trim() }
    }
    if (-not $v -or $v -match 'cplog') { return 'empty value or value points at cplog' }
    if (-not $k) {
        if ($v.Contains('%')) { $k = 'ExpandString' } else { $k = 'String' }
    }
    if ($k -ne 'String' -and $k -ne 'ExpandString') { return 'unusable value type (' + $k + ')' }
    if ($v -ne $CurValue.Trim()) {
        return ('stale backup: it holds [' + (Clean-Text $v) + '] (' + $k + '), the key holds [' + (Clean-Text $CurValue) + '] (' + $CurKind + ')')
    }
    if ($k -ne $CurKind) { return ('stale backup: value type ' + $k + ', the key has ' + $CurKind) }
    $l1 = ([string]$l[0]).Trim()
    $want = Get-LoadPath $CurValue $CurKind
    if ($l1 -ine $want) {
        return ('line 1 is not a load path for the shim: it holds [' + (Clean-Text $l1) + '], the load path of the key value is [' + (Clean-Text $want) + ']')
    }
    return ''
}

function Test-BackupContent([string]$Path, [string[]]$Lines) {
    # reads a backup that was just written back and compares it line by line with what was written
    # ('' when equal, else the reason)
    $back = @()
    try { $back = @(Get-Content -LiteralPath $Path) } catch { return ('cannot read back ' + $Path + ' - ' + (Clean-Text $_.Exception.Message)) }
    $want = @($Lines)
    if ($back.Count -ne $want.Count) { return ('verify failed for ' + $Path + ' (line count ' + $back.Count + ', expected ' + $want.Count + ')') }
    for ($i = 0; $i -lt $want.Count; $i++) {
        if ([string]$back[$i] -cne [string]$want[$i]) { return ('verify failed for ' + $Path + ' (line ' + ($i + 1) + ')') }
    }
    return ''
}

function Remove-FreshBackups($Paths) {
    # backups written a moment ago by this run are taken back, so that an ABORT leaves nothing behind
    foreach ($p in @($Paths)) { if ($p) { try { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } catch { } } }
}

function Set-BackupFile([string]$Path, [string[]]$Lines, [string]$What, [switch]$CheckOnly) {
    # Returns kept | would-write (DryRun / -CheckOnly) | written | FAIL (detail in $script:BkErr).
    # An existing non-empty backup is never overwritten, but it must be usable and it must fit the key.
    # -CheckOnly: only the checks of an existing file, nothing is written (first of the two phases).
    # A backup that does not read back correctly after our own write is removed again before the FAIL.
    $script:BkErr = ''
    $have = @(); $readErr = ''
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        # a file that exists but cannot be read is not "empty": it is never overwritten
        try { $have = @(Get-Content -LiteralPath $Path) } catch { $readErr = Clean-Text $_.Exception.Message }
    }
    if ($readErr) { $script:BkErr = 'cannot read existing ' + $Path + ' - ' + $readErr; return 'FAIL' }
    $joined = (@($have) -join "`n").Trim()
    if ($joined.Length -gt 0) {
        $bad = ''
        if ($What -eq 'owner') {
            if (-not (ConvertTo-SidText $joined)) { $bad = 'not an account or SID' }
        } elseif ($What -eq 'acl') {
            if (-not (Test-SddlUsable $joined)) { $bad = 'not a valid SDDL' }
        } else {
            $bad = Test-RealBackup $have $script:OrigText $script:Kind
        }
        if ($bad) { $script:BkErr = 'existing ' + $Path + ' is unusable (' + $bad + ')'; return 'FAIL' }
        return 'kept'
    }
    if ($Mode -ne 'Install' -or $CheckOnly) { return 'would-write' }
    try { $Lines | Out-File -LiteralPath $Path -Encoding ascii } catch { $script:BkErr = 'cannot write ' + $Path + ' - ' + (Clean-Text $_.Exception.Message); return 'FAIL' }
    $script:BkErr = Test-BackupContent $Path $Lines
    if ($script:BkErr) {
        # our own fresh backup did not read back correctly: it is no backup, remove it before the abort
        try { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue } catch { }
        return 'FAIL'
    }
    return 'written'
}

function Open-KeyWith($Rights) {
    # writable key object opened with exactly $Rights (the handle itself gets only those access bits)
    $script:OpErr = ''
    try {
        $k = $Hklm.OpenSubKey($Sub, $RwTree, $Rights)
        if (-not $k) { $script:OpErr = 'provider key not found'; return $null }
        return $k
    } catch {
        $script:OpErr = Clean-Text $_.Exception.Message
        return $null
    }
}

function Test-SystemFullControl($Acl) {
    # explicit, non-inheritable ACE "SYSTEM FullControl" (what step 9 must leave on the key)
    $rules = @($Acl.GetAccessRules($true, $false, $SidT))
    foreach ($rule in $rules) {
        if ([string]$rule.IdentityReference.Value -ne $SidSystem) { continue }
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }
        if ([int64]$rule.RegistryRights -ne 0xF003F) { continue }
        if ([string]$rule.InheritanceFlags -ne 'None' -or [string]$rule.PropagationFlags -ne 'None') { continue }
        return $true
    }
    return $false
}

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

function Build-ReportLines([string]$Result, [string]$Reason, [int]$Code) {
    $o = ''
    if ($script:OrigIsStr) { $o = [string]$script:Orig } elseif ($null -ne $script:Orig) { $o = '<non-string value>' }
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add('orig: [' + (Clean-Text $o) + ']')
    $l.Add('kind: ' + $script:Kind)
    $l.Add('owner before: ' + $script:OwnerBefore)
    $l.Add('backup owner: ' + $script:BOwner)
    $l.Add('backup acl: ' + $script:BAcl)
    $l.Add('backup value: ' + $script:BReal)
    $l.Add('dll ok: ' + $script:DllOk)
    $l.Add('new: [' + (Clean-Text $script:NewRead) + ']')
    foreach ($p in $script:Plan) { $l.Add([string]$p) }
    $l.Add('result: ' + $Result)
    if ($Reason) { $l.Add('reason: ' + $Reason) }
    $l.Add('exit: ' + $Code)
    return ,$l.ToArray()
}

function Finish([string]$Result, [string]$Reason, [int]$Code) {
    # plain assignment on purpose: @(Build-ReportLines ...) would nest the array (PS 5.1 pitfall)
    $lines = Build-ReportLines $Result $Reason $Code
    [void](Write-ReportFile $OutFile $lines)
    exit $Code
}

# ------------------------------------------------------------------ 1) privileges + read-only look at the key
# Install: SeTakeOwnershipPrivilege and SeRestorePrivilege (needed from step 8 on).
# DryRun: no Add-Type (it compiles into %TEMP%), nothing is changed except the report.
if ($Mode -ne 'DryRun') {
    try {
        if (-not ('TP' -as [type])) { Add-Type -TypeDefinition $PrivSrc }
        $privTake = [bool][TP]::Enable('SeTakeOwnershipPrivilege')
        $privRestore = [bool][TP]::Enable('SeRestorePrivilege')
    } catch {
        $privTake = $false; $privRestore = $false
        $PrivNote = ' ; privilege helper error - ' + (Clean-Text $_.Exception.Message)
    }
    if (-not ($privTake -and $privRestore)) { $PrivNote = ' ; privileges take=' + $privTake + ' restore=' + $privRestore + $PrivNote }
}
try { Read-ProviderKey } catch { Finish 'ABORT' ('cannot read provider key - ' + (Clean-Text $_.Exception.Message)) 1 }
$Orig = $KVal; $OrigIsStr = $KIsStr; $Kind = $KKind; $Sddl = $KSddl; $OwnerBefore = $KOwnerName
if ($OrigIsStr) { $OrigText = [string]$Orig }
# The owner backup has to be usable by the rollback: the account name when it resolves to the key's owner
# SID, otherwise the SID itself (an owner whose name cannot be resolved would otherwise be saved as "unknown").
$OwnerBk = $KOwnerSid
if ((ConvertTo-SidText $KOwnerName) -eq $KOwnerSid) { $OwnerBk = $KOwnerName }

# ------------------------------------------------------------------ 2) already deployed -> ABORT, nothing changes
if ($OrigText -match 'cplog') { Finish 'ABORT' ('already deployed (orig=' + (Clean-Text $OrigText) + ') - run cp-rollback first' + $PrivNote) 2 }

# ------------------------------------------------------------------ 3) empty original value -> ABORT
if (-not $OrigIsStr) { Finish 'ABORT' ('original value is not a string (kind=' + $Kind + ')' + $PrivNote) 4 }
if ($OrigText.Trim().Length -eq 0) { Finish 'ABORT' ('original value is empty' + $PrivNote) 4 }

# ------------------------------------------------------------------ 4) source dll
$srcLen = Get-FileSize $SrcDll
if ($srcLen -lt $MinSize) { Finish 'ABORT' ('source dll missing or too small (size=' + $srcLen + ', need ' + $MinSize + ')' + $PrivNote) 3 }

# ------------------------------------------------------------------ 5) load path of the real provider (line 1 of cp_real.txt)
# The shim hands this line to LoadLibraryW as it is. A path that is not there (or not plain ASCII - the
# file is ASCII, the shim reads it as UTF-8) would leave the shim without the real provider.
$LoadPath = Get-LoadPath $OrigText $Kind
if (-not $LoadPath) { Finish 'ABORT' ('cannot derive the load path for the shim from [' + (Clean-Text $OrigText) + '] (' + $Kind + ')' + $PrivNote) 9 }
if ($LoadPath -match '[^\x20-\x7E]') { Finish 'ABORT' ('load path for the shim is not plain ASCII (' + (Clean-Text $LoadPath) + ')' + $PrivNote) 9 }
if (-not (Test-FileExists $LoadPath)) { Finish 'ABORT' ('load path for the shim not found (' + $LoadPath + '), the shim would not load the real provider' + $PrivNote) 9 }

# ------------------------------------------------------------------ 7) backups (written only if missing or empty, verified by read-back)
# DryRun (step 6) runs the same checks read-only before it exits: "kept" / "would-write" is reported and
# nothing is written.
# Phase 1: every existing backup is checked (unusable or not fitting the key -> ABORT before anything is written).
$fresh = @()
$r = Set-BackupFile $BkOwner @($OwnerBk) 'owner' -CheckOnly
if ($r -eq 'FAIL') { Finish 'ABORT' ('backup owner - ' + $BkErr) 5 }
$r = Set-BackupFile $BkAcl @($Sddl) 'acl' -CheckOnly
if ($r -eq 'FAIL') { Finish 'ABORT' ('backup acl - ' + $BkErr) 5 }
$r = Set-BackupFile $BkReal @($LoadPath, $Kind, $OrigText) 'value' -CheckOnly
if ($r -eq 'FAIL') { Finish 'ABORT' ('backup value - ' + $BkErr) 5 }

# ------------------------------------------------------------------ 6) DryRun: report and exit, nothing changed
if ($Mode -eq 'DryRun') {
    $Plan = @(
        ('plan: load path for the shim (line 1 of cp_real.txt): ' + $LoadPath),
        ('plan: source dll ' + $SrcDll + ' (' + $srcLen + ' bytes) OK'),
        'plan: enable SeTakeOwnershipPrivilege and SeRestorePrivilege (Add-Type helper)',
        ('plan: take ownership of the provider key -> SYSTEM (owner now ' + $OwnerBefore + ')'),
        'plan: DACL - SYSTEM FullControl',
        ('plan: copy ' + $SrcDll + ' -> ' + $DstDll + ', check size'),
        ('plan: set value ' + $NewVal + ' (String), read back and compare')
    )
    Finish 'DRYRUN-OK' '' 0
}

# Phase 2: owner, ACL, value (three lines in cp_real.txt). Backups written by this run are taken back
# when a later one fails.
$r = Set-BackupFile $BkOwner @($OwnerBk) 'owner'
if ($r -eq 'FAIL') { Remove-FreshBackups $fresh; Finish 'ABORT' ('backup owner - ' + $BkErr) 5 }
if ($r -eq 'written') { $fresh += $BkOwner }
$BOwner = $r
$r = Set-BackupFile $BkAcl @($Sddl) 'acl'
if ($r -eq 'FAIL') { Remove-FreshBackups $fresh; Finish 'ABORT' ('backup acl - ' + $BkErr) 5 }
if ($r -eq 'written') { $fresh += $BkAcl }
$BAcl = $r
$r = Set-BackupFile $BkReal @($LoadPath, $Kind, $OrigText) 'value'
if ($r -eq 'FAIL') { Remove-FreshBackups $fresh; Finish 'ABORT' ('backup value - ' + $BkErr) 5 }
$BReal = $r

# ------------------------------------------------------------------ 8) ownership -> SYSTEM, verified by read-back
$sidObj = New-SidObject $SidSystem
$k = $null
try {
    $k = Open-KeyWith ($Rr::TakeOwnership)
    if (-not $k) { throw $OpErr }
    $acl = $k.GetAccessControl()
    if ([string]$acl.GetOwner($SidT).Value -ne $SidSystem) {
        $acl.SetOwner($sidObj)
        $k.SetAccessControl($acl)
    }
    $k.Close(); $k = $null
    Read-ProviderKey
    if ($KOwnerSid -ne $SidSystem) { throw ('owner is ' + $KOwnerName) }
} catch {
    Finish 'FAIL' ('step 8 (ownership -> SYSTEM) failed - ' + (Clean-Text $_.Exception.Message) + $PrivNote) 6
} finally {
    if ($k) { $k.Close() }
}

# ------------------------------------------------------------------ 9) DACL: SYSTEM FullControl, verified by read-back
$rule = New-FullControlRule $sidObj
$k = $null
try {
    $k = Open-KeyWith ($Rr::ChangePermissions)
    if (-not $k) { throw $OpErr }
    $acl = $k.GetAccessControl()
    $acl.SetAccessRule($rule)
    $k.SetAccessControl($acl)
    $k.Close(); $k = $null
    Read-ProviderKey
    if (-not (Test-SystemFullControl $KAcl)) { throw 'SYSTEM FullControl ACE not found after write' }
} catch {
    Finish 'FAIL' ('step 9 (DACL SYSTEM FullControl) failed - ' + (Clean-Text $_.Exception.Message) + $PrivNote) 6
} finally {
    if ($k) { $k.Close() }
}

# ------------------------------------------------------------------ 10) copy the dll into System32, check size
$dstExisted = Test-Path -LiteralPath $DstDll -PathType Leaf
try {
    Copy-Item -LiteralPath $SrcDll -Destination $DstDll -Force
} catch {
    $DllOk = [string](Get-FileSize $DstDll)
    # a file that did not exist before this step is a torn copy of ours - remove it
    if (-not $dstExisted) { try { Remove-Item -LiteralPath $DstDll -Force -ErrorAction SilentlyContinue } catch { } }
    Finish 'FAIL' ('step 10 (dll copy) failed - ' + (Clean-Text $_.Exception.Message)) 7
}
$dstLen = Get-FileSize $DstDll
if ($dstLen -lt $MinSize -or $dstLen -ne $srcLen) {
    $DllOk = [string]$dstLen
    # a file that did not exist before this step is a torn copy of ours - remove it
    if (-not $dstExisted) { try { Remove-Item -LiteralPath $DstDll -Force } catch { } }
    Finish 'FAIL' ('step 10 (dll copy) failed - size ' + $dstLen + ', expected ' + $srcLen) 7
}
$DllOk = [string]$dstLen

# ------------------------------------------------------------------ 11) write the value, read back and compare
# "new:" always carries the value that was actually read from the key (also on FAIL).
$k = $null
try {
    # the key must never point at a missing dll: check the target right before the write
    if (-not (Test-Path -LiteralPath $DstDll -PathType Leaf)) { throw 'target dll missing' }
    $k = $Hklm.OpenSubKey($Sub, $true)
    if (-not $k) { throw 'provider key not found' }
    $k.SetValue('', $NewVal, [Microsoft.Win32.RegistryValueKind]::String)
    $k.Close(); $k = $null
} catch {
    $errMsg = Clean-Text $_.Exception.Message
    $rbErr = ''
    try { Read-ProviderKey } catch { $rbErr = Clean-Text $_.Exception.Message }
    if ($rbErr) { $NewRead = '<unreadable>'; Finish 'FAIL' ('step 11 (value write) failed - ' + $errMsg + '; the key cannot be read back (' + $rbErr + '), before the write it read [' + (Clean-Text $OrigText) + '] kind ' + $Kind) 8 }
    $NewRead = Get-KeyText
    Finish 'FAIL' ('step 11 (value write) failed - ' + $errMsg + ', the key reads [' + (Clean-Text $NewRead) + '] kind ' + $KKind) 8
} finally {
    if ($k) { $k.Close() }
}
try { Read-ProviderKey } catch {
    $NewRead = '<unreadable>'
    Finish 'FAIL' ('step 11 (value verify) failed - the key cannot be read back (' + (Clean-Text $_.Exception.Message) + '), before the write it read [' + (Clean-Text $OrigText) + '] kind ' + $Kind) 8
}
$NewRead = Get-KeyText
if (-not $KIsStr -or $NewRead -cne $NewVal -or $KKind -ne 'String') {
    $show = Clean-Text $NewRead
    if (-not $KIsStr) { $show = '<non-string value>' }
    Finish 'FAIL' ('step 11 (value verify) failed - the key reads [' + $show + '] kind ' + $KKind + ', expected [' + $NewVal + '] kind String') 8
}

# ------------------------------------------------------------------ 12) OK
Finish 'OK' '' 0
