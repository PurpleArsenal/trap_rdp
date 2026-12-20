#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build, sign and check the credential provider shim (only stdlib, runs on Kali).

Compiles scripts/trap_rdp/cp/cplog.c with the recipe of the master, signs the DLL with the
master key cp.pfx, verifies the signature against cp.crt and compares the result with the
master copy scripts/trap_rdp/cp/cplog2_signed.dll byte by byte (headers, sections and everything
before the signature; only TimeDateStamp, CheckSum, the export directory stamp and the
signature itself may differ).

The result goes to --out only (a temporary directory by default). The master directory
scripts/trap_rdp/cp is never written to: the sha256 of the masters is compared before and after.
The source is compiled as a relative path `cplog.c`, otherwise the path would get into the
debug information and the comparison with the master would fail.

Exit codes: 0 built, signed, equivalent to the master | 1 build/sign error, tool missing,
output directory not allowed | 2 bad arguments | 3 built and signed, but differs from the
master.
"""

import argparse
import datetime
import glob
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

KALI_DIR = os.path.dirname(os.path.realpath(__file__))     # .../scripts/trap_rdp
MASTER_DIR = os.path.join(KALI_DIR, 'cp')                    # the masters
SRC_MASTER = os.path.join(MASTER_DIR, 'cplog.c')
DLL_MASTER = os.path.join(MASTER_DIR, 'cplog2_signed.dll')
PFX_MASTER = os.path.join(MASTER_DIR, 'cp.pfx')
CRT_MASTER = os.path.join(MASTER_DIR, 'cp.crt')
MASTERS = (SRC_MASTER, DLL_MASTER, PFX_MASTER, CRT_MASTER)

MINGW_LIB = '/usr/x86_64-w64-mingw32/lib'
LIBGCC_GLOB = '/usr/lib/gcc/x86_64-w64-mingw32/*-win32'
SIGN_DESC = 'cplog'                              # signature parameters - as in the master
SIGN_URL = 'https://internal'
EXPECTED_WARNINGS = 2                            # -Wdll-attribute-on-redeclaration

RC_OK, RC_ERROR, RC_USAGE, RC_DIFFERS = 0, 1, 2, 3
DIR_EXPORT, DIR_SECURITY = 0, 4                  # data directory indexes
EDATA_MASK = (4, 12)                             # TimeDateStamp + versions of the export directory


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


# --- minimal PE parsing: headers, data directories, section table ---------------

class PeError(Exception):
    """Not a PE file, or a structure the comparison does not expect."""


class Pe:
    """Minimal PE32 / PE32+ parsing: only what the comparison needs."""

    def __init__(self, data, label):
        self.data, self.label = data, label
        if len(data) < 0x40 or data[:2] != b'MZ':
            raise PeError(f'{label}: no DOS header (MZ)')
        self.e_lfanew = self._u32(0x3C)
        if self.e_lfanew + 24 > len(data) or data[self.e_lfanew:self.e_lfanew + 4] != b'PE\0\0':
            raise PeError(f'{label}: no PE signature')
        (self.machine, self.nsec, self.timestamp, self.sym_ptr, self.nsym,
         self.opt_size, self.chars) = struct.unpack_from('<HHIIIHH', data, self.e_lfanew + 4)
        self.opt = self.e_lfanew + 24
        if self.opt_size < 96 or self.opt + self.opt_size > len(data):
            raise PeError(f'{label}: optional header truncated')
        magic = self._u16(self.opt)
        if magic not in (0x10B, 0x20B):
            raise PeError(f'{label}: unknown optional header magic {magic:#x}')
        self.pe32plus = magic == 0x20B
        nrva_off = self.opt + (108 if self.pe32plus else 92)
        dd_off = self.opt + (112 if self.pe32plus else 96)
        self.size_headers = self._u32(self.opt + 60)
        self.checksum = self._u32(self.opt + 64)
        self.dirs = [self._pair(dd_off + 8 * i) for i in range(min(self._u32(nrva_off), 16))]
        self.sections = []
        for i in range(self.nsec):
            off = self.opt + self.opt_size + 40 * i
            if off + 40 > len(data):
                raise PeError(f'{label}: section table truncated')
            name, vsize, va, rawsize, rawptr = struct.unpack_from('<8sIIII', data, off)
            self.sections.append({'name': name.rstrip(b'\0').decode('latin-1'), 'va': va,
                                  'vsize': vsize, 'rawptr': rawptr, 'rawsize': rawsize})

    def _u16(self, off):
        return struct.unpack_from('<H', self.data, off)[0]

    def _u32(self, off):
        return struct.unpack_from('<I', self.data, off)[0]

    def _pair(self, off):
        return struct.unpack_from('<II', self.data, off) if off + 8 <= len(self.data) else (0, 0)

    def header_masks(self):
        """TimeDateStamp (e_lfanew+8) and CheckSum (optional header +64)."""
        return [(self.e_lfanew + 8, self.e_lfanew + 12), (self.opt + 64, self.opt + 68)]

    def rva_to_off(self, rva):
        """RVA -> file offset; None when the RVA is outside the sections with data."""
        for sec in self.sections:
            if sec['rawsize'] and sec['va'] <= rva < sec['va'] + max(sec['vsize'], sec['rawsize']):
                return sec['rawptr'] + (rva - sec['va'])
        return None

    def first_raw(self):
        """Start of the data of the first section = end of the header area."""
        ptrs = [s['rawptr'] for s in self.sections if s['rawsize']]
        return min(ptrs) if ptrs else self.size_headers

    def end_of_sections(self):
        ends = [s['rawptr'] + s['rawsize'] for s in self.sections]
        return max(ends) if ends else self.size_headers

    def cert_offset(self):
        """File offset of the certificate table (the security directory holds a file offset)."""
        if len(self.dirs) > DIR_SECURITY and self.dirs[DIR_SECURITY][0]:
            return self.dirs[DIR_SECURITY][0]
        return len(self.data)

    def cert_size(self):
        if len(self.dirs) > DIR_SECURITY:
            return self.dirs[DIR_SECURITY][1]
        return 0

    def export_masks(self, problems):
        """Mask of bytes 4..12 of the export directory - only when it lies inside .edata."""
        rva = self.dirs[DIR_EXPORT][0] if len(self.dirs) > DIR_EXPORT else 0
        off = self.rva_to_off(rva) if rva else None
        edata = next((s for s in self.sections if s['name'] == '.edata'), None)
        if off is None or edata is None or not (
                edata['rawptr'] <= off and off + EDATA_MASK[1] <= edata['rawptr'] + edata['rawsize']):
            problems.append(f'export directory (RVA {rva:#x}) not found inside .edata: {self.label}')
            return []
        return [(off + EDATA_MASK[0], off + EDATA_MASK[1])]


def diff_offsets(a, b, start, end, masks):
    """Offsets of the bytes in [start, end) where a and b differ; the masks are skipped."""
    out = []
    cuts = sorted((max(start, s), min(end, e)) for s, e in masks if s < end and e > start)
    pos = start
    for ms, me in cuts + [(end, end)]:
        if pos < ms and a[pos:ms] != b[pos:ms]:
            out.extend(i for i in range(pos, ms) if a[i] != b[i])
        pos = max(pos, me)
    return out


def fmt_offsets(offs, limit=4):
    text = ', '.join(f'{o:#x}' for o in offs[:limit])
    return text + (f', ... ({len(offs)} in total)' if len(offs) > limit else '')


def ts_utc(value):
    try:
        return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).strftime(
            '%Y-%m-%d %H:%M:%S UTC')
    except (OverflowError, OSError, ValueError):
        return f'{value:#x}'


def compare_pe(new_data, master_data):
    """The rebuild against the master: (equivalent, problems, report lines)."""
    new, master = Pe(new_data, 'rebuild'), Pe(master_data, 'master')
    problems, lines = [], []

    lines.append('    TimeDateStamp: rebuild ' + ts_utc(new.timestamp)
                 + ', master ' + ts_utc(master.timestamp)
                 + f'; CheckSum: {new.checksum:#010x} / {master.checksum:#010x}')

    if (new.e_lfanew, new.opt_size, new.nsec, new.pe32plus) != (
            master.e_lfanew, master.opt_size, master.nsec, master.pe32plus):
        problems.append('PE layout differs (e_lfanew, optional header, number of sections or '
                        'bitness) - no element by element comparison possible')
        return False, problems, lines

    masks = new.header_masks() + master.header_masks()
    masks += new.export_masks(problems) + master.export_masks(problems)
    limit = min(new.cert_offset(), master.cert_offset(), len(new_data), len(master_data))
    diffs = diff_offsets(new_data, master_data, 0, limit, masks)

    def in_ranges(offset, ranges):
        return any(start <= offset < end for start, end in ranges)

    # 1. headers
    hdr_end = new.first_raw()
    hdr_diffs = [o for o in diffs if o < hdr_end]
    if hdr_diffs:
        problems.append(f'PE headers: {len(hdr_diffs)} bytes differ outside the masks '
                        f'({fmt_offsets(hdr_diffs)})')
    else:
        lines.append('    PE headers (imports/exports): equal except TimeDateStamp and CheckSum')

    # 2. sections
    same, other, masked, skipped = 0, [], [], []
    for sec in new.sections:
        name, start, end = sec['name'], sec['rawptr'], sec['rawptr'] + sec['rawsize']
        if not sec['rawsize']:
            skipped.append(name)
            continue
        found = [o for o in diffs if start <= o < end]
        if found:
            other.append(f'{name} ({len(found)} bytes: {fmt_offsets(found)})')
        elif name == '.edata':
            masked.append(name)
        else:
            same += 1
    lines.append(f'    sections equal to the master: {same}, different: {len(other)}')
    if masked:
        lines.append('    .edata: equal with bytes 4..12 of the export directory masked '
                     '(TimeDateStamp and versions)')
    if skipped:
        lines.append('    no data in the file (skipped): ' + ', '.join(skipped))
    for item in other:
        problems.append('section differs from the master: ' + item)

    # 3. the rest before the signature (alignment between the sections, the COFF symbol table)
    sec_ranges = [(s['rawptr'], s['rawptr'] + s['rawsize']) for s in new.sections if s['rawsize']]
    rest = [o for o in diffs if o >= hdr_end and not in_ranges(o, sec_ranges)]
    rest_len = limit - hdr_end - sum(e - s for s, e in sec_ranges)
    if rest:
        problems.append(f'the rest before the signature (alignment, COFF symbol table): '
                        f'{len(rest)} bytes differ ({fmt_offsets(rest)})')
    elif rest_len > 0:
        lines.append(f'    the rest before the signature (alignment, COFF symbol table, {rest_len} bytes): '
                     'equal')

    # 4. section layout and signature boundaries
    for sec_new, sec_master in zip(new.sections, master.sections):
        if (sec_new['name'], sec_new['va'], sec_new['vsize'], sec_new['rawptr'],
                sec_new['rawsize']) != (sec_master['name'], sec_master['va'],
                                        sec_master['vsize'], sec_master['rawptr'],
                                        sec_master['rawsize']):
            problems.append(f"layout of section {sec_new['name']} differs from the master")
    if new.cert_offset() != master.cert_offset():
        problems.append(f'size of the image before the signature differs: {new.cert_offset()} against '
                        f'{master.cert_offset()} bytes (the comparison went up to the smaller one)')
    for image in (new, master):
        declared = image.cert_offset() + image.cert_size()
        if declared > len(image.data):
            problems.append(f'{image.label}: the file is shorter than its own signature '
                            f'({len(image.data)} against {declared} bytes)')
    lines.append(f'    signature (certificate table, {new.cert_size()} bytes after the sections): '
                 'not compared')
    return not problems, problems, lines


# --- build steps ---------------------------------------------------------------

def run(cmd, cwd=None, timeout=600):
    """subprocess.run with the output captured as text."""
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=timeout)


def tool_version(argv, pattern):
    """Version of a tool by the first matching line of its output ('?' when unknown)."""
    try:
        proc = run(argv, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return '?'
    m = re.search(pattern, proc.stdout + proc.stderr)
    return m.group(1) if m else '?'


def find_libgcc():
    """The libgcc directory of mingw: /usr/lib/gcc/x86_64-w64-mingw32/<version>-win32."""
    dirs = glob.glob(LIBGCC_GLOB)
    if not dirs:
        return None

    def version(path):
        m = re.search(r'(\d+)-win32$', path)
        return int(m.group(1)) if m else 0
    return max(dirs, key=version)


def prepare_out(path):
    """The output directory: separate from the master directory, empty."""
    real = os.path.realpath(path)
    master_real = os.path.realpath(MASTER_DIR)
    if real == master_real or real.startswith(master_real + os.sep):
        print(f'[-] the output directory inside {MASTER_DIR} is not allowed (the masters stay untouched)')
        return None
    if os.path.exists(real):
        if not os.path.isdir(real):
            print(f'[-] the output directory is not a directory: {path}')
            return None
        if os.listdir(real):
            print(f'[-] the output directory is not empty: {path}')
            return None
    else:
        try:
            os.makedirs(real)
        except OSError as exc:
            print(f'[-] cannot create the output directory {path}: {exc}')
            return None
    return real


def step(n, total, title):
    print(f'[{n}/{total}] {title}')


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='build_shim.py',
        description='Builds, signs and checks the credential provider shim (cplog.c -> '
                    'cplog2_signed.dll) against the master copy. The result goes to a separate '
                    'directory only.')
    parser.add_argument('--out', metavar='DIR',
                        help='output directory (missing or empty); without it a temporary '
                             'directory /tmp/t1556_build_shim_out_*')
    args = parser.parse_args(argv)

    for path in MASTERS:
        if not os.path.isfile(path):
            print(f'[-] missing master file: {path}')
            return RC_ERROR
    if not shutil.which('clang') or not shutil.which('osslsigncode'):
        print('[-] clang and osslsigncode are required (on Kali: apt install clang osslsigncode)')
        return RC_ERROR
    libgcc = find_libgcc()
    if not libgcc:
        print(f'[-] libgcc directory not found: {LIBGCC_GLOB}')
        return RC_ERROR

    out_arg = args.out
    out = prepare_out(out_arg) if out_arg else tempfile.mkdtemp(prefix='t1556_build_shim_out_')
    if not out:
        return RC_ERROR
    before = {path: sha256_file(path) for path in MASTERS}

    clang_ver = tool_version(['clang', '--version'], r'version\s+(\S+)')
    sign_ver = tool_version(['osslsigncode', '--version'], r'osslsigncode\s+([^,\s]+)')
    print(f'toolchain: clang {clang_ver} | osslsigncode {sign_ver}')

    total = 4
    ok = True
    rc = RC_OK
    new_hash = master_hash = None

    # --- 1. compile
    step(1, total, f'compile (clang {clang_ver}, mingw x64) -> {out}')
    shutil.copy2(SRC_MASTER, os.path.join(out, 'cplog.c'))
    cmd = ['clang', '--target=x86_64-w64-mingw32', '-shared', '-o', 'cplog2.dll', 'cplog.c',
           f'-L{MINGW_LIB}', f'-L{libgcc}', '-lole32', '-luuid']
    try:
        proc = run(cmd, cwd=out)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f'[-] clang did not start or ran out of time: {exc}')
        ok = False
    else:
        text = proc.stderr
        heads = [ln for ln in text.splitlines() if re.search(r': (warning|error): ', ln)]
        for ln in heads:
            print(ln)
        m = re.search(r'^(\d+) warnings? generated\.$', text, re.M)
        if m:
            print(f'{m.group(1)} warnings generated.')
        dll = os.path.join(out, 'cplog2.dll')
        if proc.returncode != 0 or not os.path.isfile(dll) or os.path.getsize(dll) == 0:
            print(f'[-] compile error (rc={proc.returncode}); last lines of clang:')
            for ln in (text or proc.stdout).strip().splitlines()[-15:]:
                print('    ' + ln)
            ok = False
        else:
            kinds = [ln for ln in heads if '-Wdll-attribute-on-redeclaration' in ln]
            if len(kinds) == EXPECTED_WARNINGS and len(heads) == EXPECTED_WARNINGS:
                print(f'    -Wdll-attribute-on-redeclaration warnings (x{EXPECTED_WARNINGS}) are '
                      'normal for this source')
            else:
                print('    [!] the compiler warnings differ from the usual ones '
                      f'(-Wdll-attribute-on-redeclaration x{EXPECTED_WARNINGS}) - check the lines above')
    if not ok:
        rc = RC_ERROR

    # --- 2. sign
    if ok:
        step(2, total, f'sign (osslsigncode {sign_ver}, self-signed CN=CP Code Sign)')
        signed = os.path.join(out, 'cplog2_signed.dll')
        cmd = ['osslsigncode', 'sign', '-pkcs12', PFX_MASTER, '-pass', '', '-n', SIGN_DESC,
               '-i', SIGN_URL, '-in', 'cplog2.dll', '-out', 'cplog2_signed.dll']
        try:
            proc = run(cmd, cwd=out, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f'[-] osslsigncode did not start or ran out of time: {exc}')
            ok = False
        else:
            if proc.returncode != 0 or not os.path.isfile(signed) or 'Succeeded' not in proc.stdout + proc.stderr:
                print(f'[-] signing error (rc={proc.returncode}):')
                for ln in (proc.stdout + proc.stderr).strip().splitlines()[-15:]:
                    print('    ' + ln)
                ok = False

    # --- 3. verify the signature
    if ok:
        step(3, total, 'verify the signature (chain to cp.crt, digest comparison)')
        cmd = ['osslsigncode', 'verify', '-CAfile', CRT_MASTER, 'cplog2_signed.dll']
        try:
            proc = run(cmd, cwd=out, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f'[-] osslsigncode verify did not start or ran out of time: {exc}')
            ok = False
        else:
            if proc.returncode == 0 and 'Signature verification: ok' in proc.stdout + proc.stderr:
                print('    the signature is valid')
            else:
                print(f'[-] the signature is NOT valid (rc={proc.returncode}):')
                for ln in (proc.stdout + proc.stderr).strip().splitlines()[-15:]:
                    print('    ' + ln)
                ok = False

    # --- 4. compare with the master
    if ok:
        step(4, total, f'compare with the master {DLL_MASTER}')
        dll = os.path.join(out, 'cplog2.dll')
        signed = os.path.join(out, 'cplog2_signed.dll')
        for path in (dll, signed):
            print(f'    {path}  {os.path.getsize(path)} bytes')
        new_hash = sha256_file(signed)
        master_hash = sha256_file(DLL_MASTER)
        print(f'    sha256 rebuild: {new_hash}')
        print(f'    sha256 master:  {master_hash}')
        with open(signed, 'rb') as fh:
            new_data = fh.read()
        with open(DLL_MASTER, 'rb') as fh:
            master_data = fh.read()
        try:
            equivalent, problems, lines = compare_pe(new_data, master_data)
        except PeError as exc:
            print(f'[-] {exc}')
            ok = False
        else:
            for ln in lines:
                print(ln)
            if equivalent:
                print(f'[+] done: {signed} is equivalent to the master copy (code, data, imports)')
                print('    (only the PE time stamps, the check sum and the signature differ)')
            else:
                rc = RC_DIFFERS
                print(f'[-] the REBUILD DIFFERS from the master copy ({len(problems)} problem(s)):')
                for item in problems:
                    print('    [-] ' + item)

    if not ok:
        rc = RC_ERROR

    # the masters must not have changed
    after = {path: sha256_file(path) for path in MASTERS}
    changed = [path for path in MASTERS if before[path] != after[path]]
    if changed:
        print('[-] WARNING: the master files changed during the run: ' + ', '.join(changed))
        rc = RC_ERROR

    if rc == RC_OK:
        if new_hash != master_hash:
            print('[i] this is a NEW sample (another sha256). To use it replace the master by hand')
            print('    and run the T0-T3 ladder again: the verdict of the master does not carry over.')
        else:
            print('[i] the sha256 equals the master: the sample is byte for byte the same')
    elif rc == RC_DIFFERS:
        print(f'[i] the sample in {out} differs - do not replace the master with it: find the reason '
              'first (other compiler, flags, source).')
    elif not out_arg:
        shutil.rmtree(out, ignore_errors=True)      # a failed rebuild in a temporary directory
        print(f'[i] temporary directory removed: {out}')

    return rc


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\n[-] interrupted by the operator')
        sys.exit(130)
