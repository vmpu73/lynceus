"""Lynceus version numbers: one place that parses and compares them (Python and, through the command line, shell).

Scheme (from Lynceus 1.0.0.0, VMware style): Major.Minor.Maintenance.Patch
  Major        full overhaul, large data or operation changes      -> new OVA (and a data migration when needed)
  Minor        new features or screens                             -> .lup upgrade
  Maintenance  cumulative fixes and small improvements ("Update")  -> .lup upgrade
  Patch        urgent defect or security fix                       -> .lup patch
The build number (for example 20261206-1200) is separate and shown after the version: "Version 1.0.0.0 (build 20261206-1200)".

Short numbers: a three-part (or shorter) number is padded with zeros for parsing, but a package must carry a four-part version
and an installed version that is not four-part is refused (deploy the Lynceus OVA instead): there is no update path from an
earlier numbering.

Rules for an installed version cur and a package (version new, kind patch|upgrade):
  1. cur is not four-part: refused, deploy the Lynceus OVA.
  2. new < cur: downgrade, refused (the message mentions Roll back to previous version only when a previous version is kept).
     new == cur: already installed, refused with the next version to look for. Only allow_same (keyword) accepts it: the SSH
     upgrade (deploy/upgrade.sh run by hand, not by the Software Update applier) passes --allow-same so that the same version can
     be installed again; the OVA build uses that path to put a release over the previous build of the same number
     (RELEASING.md 3-3). The web pre-check (app/updpkg.py) and the root applier never pass it.
  3. Major differs: refused, a new Major needs the new OVA.
  4. kind patch: only within the same Major.Minor.Maintenance.   kind upgrade: within the same Major.
  5. min_from <= cur <= max_from (when given).

Command line (deploy/upgrade.sh):
  python3 -I verscheme.py check <installed> <new> <release.json> [--allow-same]   exit 0 = allowed, 1 = refused (message on stdout)
  python3 -I verscheme.py parse <version>                                         prints the four parts
"""
import json, re, sys

PARTS = ('Major', 'Minor', 'Maintenance', 'Patch')
_RX = re.compile(r'\d{1,6}(\.\d{1,6}){0,3}')


def parse(v):
    """'1.0.0.0' -> (1, 0, 0, 0). Three-part or shorter numbers are padded with zeros. ValueError if not a version"""
    if not isinstance(v, str) or not _RX.fullmatch(v.strip()): raise ValueError('Invalid version number: %r' % (v,))
    t = tuple(int(x) for x in v.strip().split('.'))
    return t + (0,) * (4 - len(t))


def is_short(v):
    """True for a number with fewer than four parts (not a Lynceus Major.Minor.Maintenance.Patch version)"""
    return isinstance(v, str) and bool(_RX.fullmatch(v.strip())) and v.strip().count('.') < 3


def fmt(v):
    """Normalised four-part text"""
    return '.'.join(str(x) for x in parse(v))


def compare(a, b):
    """-1, 0, 1 (four-part numeric comparison, short numbers padded)"""
    x, y = parse(a), parse(b)
    return (x > y) - (x < y)


def meets_min(cur, min_from):
    """cur >= min_from. A short min_from (for example a GPU driver pack built with '2.0.0' before the four-part numbering) is met
    by every four-part Lynceus version: those numbers predate 1.0.0.0"""
    if not min_from: return True
    if is_short(min_from) and not is_short(cur): return True
    return parse(cur) >= parse(min_from)


def default_kind(v):
    """patch when only the Patch part is set (1.0.0.1), otherwise upgrade"""
    return 'patch' if parse(v)[3] else 'upgrade'


def next_patch(v):
    """The first version after v (fourth part + 1): the smallest package that is newer than an installed v"""
    t = parse(v); return '%d.%d.%d.%d' % (t[0], t[1], t[2], t[3] + 1)


def check(cur, new, kind='upgrade', min_from='', max_from='', *, allow_same=False, has_previous=None):
    """Returns (ok, message). The message says why, for the operator, and what to do next.
    allow_same: accept new == cur (only the SSH upgrade run by hand and the OVA build path pass it, see the module text).
    has_previous: True when a complete previous version is kept on the appliance (previous/complete, kept by the last update), so
    Roll back to previous version is available. False (for example a freshly deployed OVA: deploy/seal.sh removes previous/) or
    None (unknown) do not mention the rollback, because the button is not there"""
    cur, new = (cur or '').strip(), (new or '').strip()
    try: nv = parse(new)
    except ValueError as e: return False, str(e)
    if is_short(new): return False, 'Package version %s is not a Lynceus four-part version (Major.Minor.Maintenance.Patch)' % new
    if kind not in ('patch', 'upgrade'): return False, 'Unknown package type %r' % kind
    try: cv = parse(cur)
    except ValueError as e: return False, 'Installed version: %s' % e
    if is_short(cur):
        return False, ('This appliance runs %s, which is not a Lynceus four-part version (Major.Minor.Maintenance.Patch). '
                       'It cannot be updated with this package: deploy the Lynceus OVA instead' % cur)
    if nv < cv:
        if has_previous: return False, 'Package version %s is older than the installed version %s. Downgrades are not supported; use Roll back to previous version instead' % (new, cur)
        return False, 'Package version %s is older than the installed version %s. Downgrades are not supported, and no previous version is kept on this appliance to roll back to' % (new, cur)
    if nv == cv and not allow_same: return False, 'Version %s is already installed. Nothing to do: upload a newer package (%s or later)' % (new, next_patch(new))
    if nv[0] != cv[0]:
        return False, ('%s → %s changes the Major version. A new Major version is delivered as a new OVA, not as an update package: '
                       'deploy the Lynceus %d OVA and move the data as described in its release notes' % (cur, new, nv[0]))
    if kind == 'patch' and nv[:3] != cv[:3]:
        return False, ('A patch applies only within the same Major.Minor.Maintenance version: this patch is for %s, this appliance runs %s. '
                       'Apply the %s upgrade package first' % ('.'.join(map(str, nv[:3])), cur, '.'.join(map(str, nv[:3])) + '.0'))
    if min_from and not meets_min(cur, min_from):
        return False, 'This package can be applied to version %s or later; this appliance runs %s. Apply %s or a later version first' % (min_from, cur, min_from)
    if max_from and not is_short(max_from) and cv > parse(max_from):
        return False, 'This package can be applied up to version %s; this appliance runs %s. Use a newer package' % (max_from, cur)
    if nv == cv: return True, 'Version %s is already installed; installing it again' % new
    return True, '%s → %s (%s) is a supported path' % (cur, new, kind)


def main(a):
    if len(a) >= 2 and a[0] == 'parse':
        try: print(' '.join(str(x) for x in parse(a[1]))); return 0
        except ValueError as e: print(e); return 2
    if len(a) >= 4 and a[0] == 'check':
        try: rel = json.load(open(a[3], encoding='utf-8'))
        except (OSError, ValueError) as e: print('Cannot read %s: %s' % (a[3], e)); return 2
        import os
        ok, msg = check(a[1], a[2], rel.get('kind') or 'upgrade', rel.get('min_from', ''),
                        rel.get('max_from', ''), allow_same='--allow-same' in a[4:],
                        has_previous=os.path.exists('/opt/nsx-troubleshooter/previous/complete'))
        print(msg); return 0 if ok else 1
    print(__doc__.split('Command line')[1].strip()); return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
