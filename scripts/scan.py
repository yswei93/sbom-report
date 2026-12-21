#!/usr/bin/env python3
"""Scan one state (before or after) of an application with Trivy.

Usage: scan.py <app-id> <before|after> <target> <scan-dir>

  target: a CycloneDX SBOM from the build (target/bom.json), or a built artifact
          (.war / .jar / .ear / .zip) or a folder of jars (WEB-INF/lib, a JBoss module folder)

Writes:
  <scan-dir>/<app-id>-<state>.cdx.json   CycloneDX SBOM (inventory)
  <scan-dir>/<app-id>-<state>.json       Trivy vulnerability results for that SBOM
  <scan-dir>/<app-id>-server.json        Application server detected from the artifact (not for a bom.json
                                         target: run detect_server.py on the project folder instead)

Environment:
  TRIVY_ARGS   extra Trivy flags, space separated; default --skip-db-update so both states use
               the same database. Refresh it first with: trivy image --download-db-only

Works on Windows, macOS and Linux (Python 3.8+, standard library only).
"""
import collections, json, os, shlex, shutil, subprocess, sys, tempfile, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detect_server


def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def trivy(cmd, args, *rest):
    r = subprocess.run(['trivy', cmd, *args, *rest], capture_output=True, text=True)
    if r.returncode:
        err = [l for l in r.stderr.strip().splitlines() if 'FATAL' in l or l.startswith('Error')] or r.stderr.strip().splitlines()[-3:]
        die(f"trivy {cmd} failed: " + ' | '.join(err))


def main():
    if len(sys.argv) != 5:
        die(__doc__, 2)
    pid, state, target, out = sys.argv[1:]
    if state not in ('before', 'after'):
        die('state must be before or after', 2)
    if not shutil.which('trivy'):
        die('trivy not found. Install: https://trivy.dev (macOS: brew install trivy, Windows: winget install AquaSecurity.Trivy or scoop install trivy)')
    if not os.path.exists(target):
        die(f'no such target: {target}')
    args = shlex.split(os.environ.get('TRIVY_ARGS', '--skip-db-update'), posix=os.name != 'nt')
    os.makedirs(out, exist_ok=True)
    cdx = os.path.join(out, f'{pid}-{state}.cdx.json')
    vul = os.path.join(out, f'{pid}-{state}.json')
    low = target.lower()

    if low.endswith('.json'):
        # SBOM made by the build (cyclonedx-maven-plugin)
        with open(target, encoding='utf-8') as f:
            if json.load(f).get('bomFormat') != 'CycloneDX':
                die(f'{target} is not a CycloneDX SBOM')
        shutil.copyfile(target, cdx)
    elif low.endswith(('.war', '.jar', '.ear', '.zip')):
        if low.endswith('.war'):
            with zipfile.ZipFile(target) as z:
                if not any(n.startswith('WEB-INF/lib/') and n.endswith('.jar') for n in z.namelist()):
                    print(f'WARNING: {target} has no jars in WEB-INF/lib (a thin war). Its libraries come from the server\n'
                          '         (JBoss modules, Tomcat lib/, WebLogic shared libraries): scan those folders too, or the report will miss them.', file=sys.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(target, tmp)
            trivy('rootfs', args, '--quiet', '--format', 'cyclonedx', '--output', cdx, tmp)
    else:
        trivy('rootfs', args, '--quiet', '--format', 'cyclonedx', '--output', cdx, target)

    if not low.endswith('.json'):
        r = detect_server.detect([target])
        json.dump(r, open(os.path.join(out, f'{pid}-server.json'), 'w', encoding='utf-8'), indent=1)
        print(detect_server.report(r))
    elif not os.path.exists(os.path.join(out, f'{pid}-server.json')):
        print(f'Server: not detected from a bom.json. Run: detect_server.py {pid} {out} <project folder or war>', file=sys.stderr)

    trivy('sbom', args, '--quiet', '--scanners', 'vuln', '--format', 'json', '--output', vul, cdx)

    with open(cdx, encoding='utf-8') as f:
        libs = sum(1 for x in json.load(f).get('components', []) if x.get('type') == 'library')
    with open(vul, encoding='utf-8') as f:
        V = [x for r in json.load(f).get('Results', []) for x in (r.get('Vulnerabilities') or [])]
    n = collections.Counter(x['Severity'] for x in V)
    print(f"{os.path.basename(cdx)}: {libs} libraries, {len(V)} findings "
          f"(critical {n['CRITICAL']}, high {n['HIGH']}, medium {n['MEDIUM']}, low {n['LOW']})")


if __name__ == '__main__':
    main()
