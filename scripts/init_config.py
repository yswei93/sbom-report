#!/usr/bin/env python3
"""Create (or top up) a project config from its before/after scans.

Usage: init_config.py <app-id> <scan-dir> <config.json>

- A new config gets every field from references/config-format.md, with the scan paths filled in.
- Every finding left in the after scan gets a "vex" entry; new ones start as
  ["in_triage", "TODO: ..."] so nothing is reported as analysed until someone has looked at it.
- Existing entries and text are never overwritten, so it is safe to run again after a rescan.
- The application server comes from <scan-dir>/<app-id>-server.json (scan.py / detect_server.py):
  its type and target server are filled in, the version in production is left as a TODO to confirm.
  A config that already has "server" is not changed.
- Libraries with findings left that the shared library-blockers.json does not know are listed,
  so their "why not upgraded" reason can be added.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    pid, scans, cfg = sys.argv[1:]
    cfgdir = os.path.dirname(os.path.abspath(cfg))
    rel = lambda f: os.path.relpath(os.path.join(scans, f), cfgdir)
    if os.path.exists(cfg):
        P = json.load(open(cfg, encoding='utf-8'))
    else:
        P = {'id': pid, 'title': pid, 'group': '', 'repo': '', 'artifact': '', 'platform': '', 'version': '',
             'before_label': 'Before', 'before_src': 'TODO: branch/commit or deployed artifact scanned as the starting point',
             'after_label': 'After fixes', 'after_src': 'TODO: branch and commit scanned after the fixes',
             'git_state': '', 'steps': [], 'testing': [], 'not_covered': [], 'follow_ups': [], 'secrets': [], 'libs': {}, 'vex': {}}
    srvf = os.path.join(scans, f'{pid}-server.json')
    det = json.load(open(srvf, encoding='utf-8')) if os.path.exists(srvf) else None
    if 'server' not in P:
        if det and det.get('type'):
            P['server'] = {'now': f"TODO: {det['name']} version in production", 'next': det['next']}
            print(f"server: {det['name']} detected ({'; '.join(det['evidence'][:2])}); confirm the version in production")
        elif det or not os.path.exists(cfg):
            P['server'] = {'now': 'TODO: application server and version in production', 'next': 'TODO: server version that runs Java 17 / Jakarta EE 9+'}
            print('server: not detected; ask which server and version the app runs on')
    P['scans'] = {'before_sbom': rel(f'{pid}-before.cdx.json'), 'before_vulns': rel(f'{pid}-before.json'),
                  'after_sbom': rel(f'{pid}-after.cdx.json'), 'after_vulns': rel(f'{pid}-after.json')}
    v = json.load(open(os.path.join(scans, f'{pid}-after.json'), encoding='utf-8'))
    V = [x for r in v.get('Results', []) for x in (r.get('Vulnerabilities') or [])]
    vex = P.setdefault('vex', {})
    added = 0
    for x in V:
        if x['VulnerabilityID'] not in vex:
            vex[x['VulnerabilityID']] = ['in_triage', f"TODO: does {x['PkgName'].split(':')[-1]} {x['InstalledVersion']} expose this in the app? ({x.get('Title', '')[:80]})"]
            added += 1
    known = json.load(open(os.path.join(HERE, '..', 'references', 'library-blockers.json'), encoding='utf-8'))['libraries']
    unknown = sorted({x['PkgName'] for x in V} - set(known) - set(P.get('libs', {})))
    json.dump(P, open(cfg, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
    todo = sum(1 for s in vex.values() if s[1].startswith('TODO'))
    print(f'{cfg}: {len(V)} findings left, {added} new vex entries, {todo} still TODO')
    if unknown:
        print('Libraries without a "why not upgraded" reason (add to library-blockers.json or the config\'s "libs"):')
        for u in unknown:
            print('  ', u)


if __name__ == '__main__':
    main()
