#!/usr/bin/env python3
"""Build the SBOM security report set for one or more applications.

For each project config (see references/config-format.md) it writes, flat into --out:
  <id>-security-report.pdf      the report (summary, what was fixed, what is left and why, secrets, testing)
  <id>-sbom.cdx.json            CycloneDX SBOM of the fixed state with the VEX analysis embedded
  <id>-baseline-sbom.cdx.json   CycloneDX SBOM of the state before the fixes
and, with --summary, one summary PDF across all the given projects.

It never reads or prints secret values: the secrets section shows only what the config lists
(kind, location, length).

Usage:
  build_report.py --config app1.json [--config app2.json ...] --out DIR
                  [--org "Acme"] [--date YYYY-MM-DD] [--summary NAME] [--summary-notes notes.json]
                  [--blockers extra-blockers.json] [--html-dir DIR]
"""
import argparse, collections, datetime, html, json, os, pathlib, re, shutil, subprocess, sys, tempfile, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_BLOCKERS = os.path.join(HERE, '..', 'references', 'library-blockers.json')
SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
SEVL = {'CRITICAL': 'Critical', 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low'}
STATUS = collections.OrderedDict([
    ('affected', ('Affects the app', 'Can be triggered in the app as deployed; no fix available yet', 'exploitable')),
    ('in_triage', ('Under investigation', 'Not yet confirmed either way', 'in_triage')),
    ('fixed', ('Fixed in the app', 'Library unchanged, but the app was changed so the flaw no longer applies', 'resolved')),
    ('mitigated', ('Blocked by other controls', 'Reachable in principle, but another control in place stops it', 'not_affected')),
    ('not_affected', ('Not affected', 'The vulnerable feature is not used by the app', 'not_affected')),
])
NOT_ANALYSED = 'Not analysed yet.'
DEFAULT_SERVER = {'now': 'JBoss EAP 7.4', 'next': 'JBoss EAP 8'}


def fill(text, srv):
    """Put the app's server names into blocker text: {server_now} and {server_next}."""
    return text.replace('{server_now}', srv['now']).replace('{server_next}', srv['next'])


def fill_cats(cats, srv):
    return {k: {f: fill(v, srv) if isinstance(v, str) else v for f, v in c.items()} for k, c in cats.items()}


# ------------------------------------------------------------------ inputs
def trivy_info():
    try:
        tv = json.loads(subprocess.run(['trivy', 'version', '--format', 'json'], capture_output=True, text=True, check=True).stdout)
        return 'Trivy ' + tv['Version'], tv['Version'], tv['VulnerabilityDB']['UpdatedAt'][:16].replace('T', ' ') + ' UTC'
    except Exception:
        return 'Trivy', '', 'unknown'


def load_blockers(paths):
    data = {'categories': {}, 'libraries': {}, 'replaced': {}}
    for p in paths:
        d = json.load(open(p, encoding='utf-8'))
        for k in data:
            data[k].update(d.get(k, {}))
    return data


def load_config(path):
    P = json.load(open(path, encoding='utf-8'))
    base = os.path.dirname(os.path.abspath(path))
    for k in ('before_sbom', 'before_vulns', 'after_sbom', 'after_vulns'):
        P['scans'][k] = os.path.join(base, P['scans'][k])
    P.setdefault('group', '')
    P.setdefault('before_label', 'Before')
    P.setdefault('after_label', 'After fixes')
    for k in ('steps', 'secrets', 'testing', 'not_covered', 'follow_ups'):
        P.setdefault(k, [])
    P.setdefault('vex', {})
    P.setdefault('libs', {})
    P['server_given'] = 'server' in P
    P['server'] = dict(DEFAULT_SERVER, **P.get('server', {}))
    P['version'] = P.get('version', '')
    return P


def load_scan(sbom, vulns):
    v = json.load(open(vulns, encoding='utf-8'))
    c = json.load(open(sbom, encoding='utf-8'))
    V = [x for r in v.get('Results', []) for x in (r.get('Vulnerabilities') or [])]
    comps = [x for x in c.get('components', []) if x.get('type') == 'library']
    return V, c, comps


def cvss(x):
    for src in ('nvd', 'ghsa', 'redhat'):
        d = (x.get('CVSS') or {}).get(src)
        if d and d.get('V3Score'):
            return d['V3Score'], d.get('V3Vector', ''), src
    return None, '', ''


def gname(c):
    return (c.get('group') + ':' if c.get('group') else '') + c['name']


def counts(V):
    c = collections.Counter(x['Severity'] for x in V)
    return {k: c.get(k, 0) for k in SEV}


# ------------------------------------------------------------------ analysis
def analyse(P, B):
    libsdb = dict(B['libraries']); libsdb.update(P['libs'])
    s = P['scans']
    Vb, cb, compb = load_scan(s['before_sbom'], s['before_vulns'])
    Va, ca, compa = load_scan(s['after_sbom'], s['after_vulns'])
    vex = {k: (tuple(v) if isinstance(v, list) else (v['status'], v['why'])) for k, v in P['vex'].items()}
    after_keys = {(x['VulnerabilityID'], x['PkgName']) for x in Va}
    fixed = [x for x in Vb if (x['VulnerabilityID'], x['PkgName']) not in after_keys]

    def blocker(lib, fv):
        L = libsdb.get(lib)
        if L:
            cat, fixin, reason = L['category'], L.get('fixed_in', ''), L.get('reason', '')
        else:
            cat, fixin, reason = 'todo', '', 'Not classified.'
        if not fv and cat != 'eol':
            return 'nofix', fixin or 'none', 'The vendor has not released a fixed version of this library for this CVE (in any version line).'
        return cat, fixin, fill(reason, P['server'])

    rows = []
    for x in Va:
        lib = x['PkgName']; fv = x.get('FixedVersion') or ''
        st, why = vex.get(x['VulnerabilityID'], ('in_triage', NOT_ANALYSED))
        if st not in STATUS:
            sys.exit(f"{P['id']}: unknown VEX status {st!r} for {x['VulnerabilityID']}; use one of {list(STATUS)}")
        cat, _, reason = blocker(lib, fv)
        sc, vec, _ = cvss(x)
        rows.append({'id': x['VulnerabilityID'], 'sev': x['Severity'], 'score': sc, 'vector': vec, 'lib': lib, 'ver': x['InstalledVersion'],
                     'fixed_in': fv or 'none', 'status': st, 'analysis': why, 'blocker': cat, 'blocker_reason': reason,
                     'title': x.get('Title', ''), 'bomref': (x.get('PkgIdentifier') or {}).get('BOMRef'), 'cwes': x.get('CweIDs') or [],
                     'url': x.get('PrimaryURL', '')})
    so = {k: i for i, k in enumerate(SEV)}
    rows.sort(key=lambda r: (list(STATUS).index(r['status']), so[r['sev']], -(r['score'] or 0)))

    libs = collections.OrderedDict()
    for r in sorted(rows, key=lambda r: so[r['sev']]):
        L = libs.setdefault(r['lib'], {'lib': r['lib'], 'ver': r['ver'], 'c': collections.Counter(), 'n': 0, 'fv': set()})
        L['c'][r['sev']] += 1; L['n'] += 1
        if r['fixed_in'] != 'none': L['fv'].add(r['fixed_in'])
    for L in libs.values():
        cat, fixin, reason = blocker(L['lib'], ', '.join(sorted(L['fv'])))
        L.update(cat=cat, fixin=fixin or ', '.join(sorted(L['fv'])) or 'none', reason=reason)

    av = collections.defaultdict(set)
    for c in compa:
        av[gname(c)].add(c.get('version', ''))
    bvul = collections.OrderedDict()
    for x in Vb:
        d = bvul.setdefault(x['PkgName'], {'vers': set(), 'cleared': collections.Counter(), 'left': 0})
        d['vers'].add(x['InstalledVersion'])
        if (x['VulnerabilityID'], x['PkgName']) in after_keys: d['left'] += 1
        else: d['cleared'][x['Severity']] += 1
    changes = []
    for lib, d in bvul.items():
        tgt = B['replaced'].get(lib, lib)
        to = (('' if tgt == lib else tgt.split(':')[-1] + ' ') + ', '.join(sorted(av[tgt]))) if tgt in av else 'Removed'
        changes.append({'lib': lib, 'from': ', '.join(sorted(d['vers'])), 'to': to, 'cleared': d['cleared'], 'n': sum(d['cleared'].values()), 'left': d['left']})
    changes.sort(key=lambda c: (-c['cleared']['CRITICAL'], -c['cleared']['HIGH'], -c['n']))
    fixed_rows = sorted(({'id': x['VulnerabilityID'], 'sev': x['Severity'], 'lib': x['PkgName'], 'ver': x['InstalledVersion'],
                          'to': next((c['to'] for c in changes if c['lib'] == x['PkgName']), ''), 'score': cvss(x)[0]} for x in fixed),
                        key=lambda r: (so[r['sev']], r['lib'], r['id']))
    return {'P': P, 'cats': fill_cats(B['categories'], P['server']), 'before': {'counts': counts(Vb), 'total': len(Vb), 'libs': len({x['PkgName'] for x in Vb}), 'comps': len(compb)},
            'after': {'counts': counts(Va), 'total': len(Va), 'libs': len({x['PkgName'] for x in Va}), 'comps': len(compa)},
            'rows': rows, 'libs': list(libs.values()), 'changes': changes, 'fixed': fixed_rows,
            'status': collections.Counter(r['status'] for r in rows), 'blockers': collections.Counter(r['blocker'] for r in rows),
            'cdx_after': ca, 'cdx_before': cb}


# ------------------------------------------------------------------ CycloneDX SBOM with VEX
def cdx_files(R, outdir, ctx):
    P = R['P']; pid = P['id']
    bom = json.loads(json.dumps(R['cdx_after']))
    bom['serialNumber'] = 'urn:uuid:' + str(uuid.uuid4()); bom['version'] = 1
    md = bom.setdefault('metadata', {})
    md['timestamp'] = ctx['date'] + 'T00:00:00Z'
    md['lifecycles'] = [{'phase': 'build'}]
    md['tools'] = {'components': [{'type': 'application', 'group': 'aquasecurity', 'name': 'trivy', 'version': ctx['trivy_ver']},
                                  {'type': 'application', 'name': 'sbom-report', 'version': '1.0', 'description': 'Adds the applicability analysis (VEX) and project metadata'}]}
    repo = P.get('repo', '')
    comp = {'type': 'application', 'bom-ref': 'app:' + pid, 'name': P['title'], 'version': P['version'], 'description': P.get('artifact', '')}
    if repo:
        comp['externalReferences'] = [{'type': 'vcs', 'url': repo if '://' in repo else 'https://github.com/' + repo}]
    md['component'] = comp
    md['properties'] = [{'name': 'sbom-report:platform', 'value': P.get('platform', '')}, {'name': 'sbom-report:built-from', 'value': P.get('after_src', '')},
                        {'name': 'sbom-report:baseline', 'value': P.get('before_src', '')}, {'name': 'sbom-report:vulnerability-db', 'value': ctx['db']}]
    cats = R['cats']
    vulns = []
    for r in R['rows']:
        a = {'state': STATUS[r['status']][2], 'detail': r['analysis'] + ' | Why the library is not upgraded: ' + cats[r['blocker']]['label'] + '. ' + r['blocker_reason']}
        if r['status'] == 'not_affected': a['justification'] = 'code_not_reachable'
        if r['status'] == 'mitigated': a['justification'] = 'protected_by_mitigating_control'
        if r['status'] == 'fixed': a['response'] = ['workaround_available']
        if r['status'] in ('affected', 'in_triage'): a['response'] = ['can_not_fix' if r['fixed_in'] == 'none' or r['blocker'] == 'eol' else 'will_not_fix']
        v = {'bom-ref': f"vuln:{r['id']}:{r['lib']}", 'id': r['id'],
             'source': {'name': 'NVD' if r['id'].startswith('CVE') else 'GHSA', 'url': f"https://nvd.nist.gov/vuln/detail/{r['id']}" if r['id'].startswith('CVE') else r['url']},
             'ratings': [{'severity': r['sev'].lower(), **({'score': r['score'], 'method': 'CVSSv31' if 'CVSS:3.1' in r['vector'] else 'CVSSv3', 'vector': r['vector']} if r['score'] else {})}],
             'cwes': [int(c.split('-')[1]) for c in r['cwes'] if c.split('-')[-1].isdigit()],
             'description': r['title'],
             'recommendation': f"Fixed in {r['lib'].split(':')[-1]} {r['fixed_in']}." if r['fixed_in'] != 'none' else 'No fixed version released.',
             'analysis': a, 'properties': [{'name': 'sbom-report:blocker', 'value': cats[r['blocker']]['label']}]}
        if r['bomref']:
            v['affects'] = [{'ref': r['bomref']}]
        vulns.append(v)
    bom['vulnerabilities'] = vulns
    json.dump(bom, open(os.path.join(outdir, f'{pid}-sbom.cdx.json'), 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
    bb = json.loads(json.dumps(R['cdx_before']))
    bb.setdefault('metadata', {})['component'] = dict(comp, version='baseline', description=P.get('before_src', ''))
    json.dump(bb, open(os.path.join(outdir, f'{pid}-baseline-sbom.cdx.json'), 'w', encoding='utf-8'), indent=1, ensure_ascii=False)


# ------------------------------------------------------------------ HTML
e = lambda s: html.escape(str(s))
CSS = '''
@page { size: A4; margin: 16mm 14mm 16mm 14mm;
  @bottom-left { content: "%s"; font: 7.5pt Helvetica, Arial, sans-serif; color: #888; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 7.5pt Helvetica, Arial, sans-serif; color: #888; } }
* { box-sizing: border-box; }
body { font: 9pt/1.4 Helvetica, Arial, sans-serif; color: #1d2430; margin: 0; }
h1 { font-size: 18pt; margin: 0 0 2px; color: #0b2545; }
h2 { font-size: 12.5pt; color: #0b2545; border-bottom: 2px solid #0b2545; padding-bottom: 3px; margin: 18px 0 8px; break-after: avoid; }
h3 { font-size: 10pt; margin: 12px 0 5px; color: #0b2545; break-after: avoid; }
.sub { color: #555; font-size: 9.5pt; margin-bottom: 10px; }
table { border-collapse: collapse; width: 100%%; margin: 4px 0 8px; }
th { background: #0b2545; color: #fff; text-align: left; font-weight: 600; padding: 4px 5px; font-size: 8pt; }
td { border-bottom: 1px solid #dde2ea; padding: 3.5px 5px; vertical-align: top; font-size: 8pt; }
tr { break-inside: avoid; }
thead { display: table-header-group; }
tr:nth-child(even) td { background: #f6f8fb; }
.num { text-align: right; white-space: nowrap; }
.id { white-space: nowrap; }
.c { text-align: center; }
.meta td:first-child { width: 22%%; color: #555; font-weight: 600; background: none; }
.meta td { background: none !important; }
.tiles { display: flex; gap: 8px; margin: 10px 0; }
.tile { flex: 1; border: 1px solid #dde2ea; border-radius: 6px; padding: 8px 10px; }
.tile .k { font-size: 7.5pt; color: #666; text-transform: uppercase; letter-spacing: .04em; }
.tile .v { font-size: 17pt; font-weight: 700; color: #0b2545; margin-top: 2px; }
.tile .d { font-size: 7.5pt; color: #555; }
.good .v { color: #1a7f37; } .bad .v { color: #b42318; }
.sev { display: inline-block; min-width: 52px; text-align: center; border-radius: 3px; padding: 1px 4px; font-size: 7.5pt; font-weight: 700; color: #fff; }
.CRITICAL { background: #8e1b1b; } .HIGH { background: #d1491f; } .MEDIUM { background: #d99a00; } .LOW { background: #6b7b8c; }
.st { display: inline-block; border-radius: 3px; padding: 1px 5px; font-size: 7.5pt; font-weight: 600; white-space: nowrap; }
.st-affected { background: #fde2e1; color: #8e1b1b; } .st-in_triage { background: #fff1cc; color: #7a5300; }
.st-fixed { background: #dcf3e2; color: #1a7f37; } .st-mitigated { background: #e3ecfa; color: #1f4f96; } .st-not_affected { background: #eceff3; color: #445; }
.cat { display: inline-block; border-radius: 3px; padding: 1px 5px; font-size: 7.5pt; font-weight: 600; }
.cat-j17 { background: #e8e1f7; color: #4b2a91; } .cat-eol { background: #fde2e1; color: #8e1b1b; } .cat-nofix { background: #fff1cc; color: #7a5300; }
.cat-paid { background: #e3ecfa; color: #1f4f96; } .cat-todo { background: #eceff3; color: #445; }
.note { background: #f6f8fb; border-left: 3px solid #0b2545; padding: 6px 9px; margin: 6px 0; }
.small { font-size: 7.5pt; color: #555; }
ul { margin: 3px 0 6px 16px; padding: 0; } li { margin: 2px 0; }
.pb { break-before: page; }
code { font-family: Menlo, monospace; font-size: 7.5pt; }
'''


def sevbadge(s): return f'<span class="sev {s}">{SEVL[s]}</span>'
def stbadge(s): return f'<span class="st st-{s}">{STATUS[s][0]}</span>'
def pct(b, a): return f'{round(100 * (b - a) / b)}%' if b else '-'
def rem(b, a): d = b - a; return str(d) if d >= 0 else f'+{-d} new'


def catbadge(cats, k):
    c = cats[k]
    return f'<span class="cat {c["css"]}">{e(c["label"])}</span>'


def bars(before, after, labels=('Before', 'After'), w=330, h=150):
    mx = max([before[k] for k in SEV] + [after[k] for k in SEV] + [1])
    gw = (w - 40) / 4; out = [f'<svg width="{w}" height="{h+34}" xmlns="http://www.w3.org/2000/svg" font-family="Helvetica" font-size="9">']
    col = {'CRITICAL': '#8e1b1b', 'HIGH': '#d1491f', 'MEDIUM': '#d99a00', 'LOW': '#6b7b8c'}
    for i, k in enumerate(SEV):
        x0 = 30 + i * gw
        for j, (val, op) in enumerate(((before[k], .35), (after[k], 1))):
            bh = (h - 20) * val / mx; x = x0 + 6 + j * (gw / 2 - 4)
            out.append(f'<rect x="{x:.1f}" y="{h - bh:.1f}" width="{gw/2-10:.1f}" height="{bh:.1f}" fill="{col[k]}" fill-opacity="{op}"/>')
            out.append(f'<text x="{x + (gw/2-10)/2:.1f}" y="{h - bh - 3:.1f}" text-anchor="middle" fill="#333">{val}</text>')
        out.append(f'<text x="{x0 + gw/2:.1f}" y="{h + 13}" text-anchor="middle" fill="#333">{SEVL[k]}</text>')
    out.append(f'<line x1="28" y1="{h}" x2="{w-8}" y2="{h}" stroke="#999"/>')
    out.append(f'<rect x="30" y="{h+22}" width="10" height="8" fill="#555" fill-opacity=".35"/><text x="44" y="{h+29}" fill="#333">{e(labels[0])}</text>'
               f'<rect x="150" y="{h+22}" width="10" height="8" fill="#555"/><text x="164" y="{h+29}" fill="#333">{e(labels[1])}</text></svg>')
    return ''.join(out)


def statusbar(st, total, w=330):
    if not total: return '<div class="small">No findings left.</div>'
    col = {'affected': '#b42318', 'in_triage': '#d99a00', 'fixed': '#1a7f37', 'mitigated': '#3b6fc4', 'not_affected': '#9aa5b1'}
    x = 0; out = [f'<svg width="{w}" height="58" xmlns="http://www.w3.org/2000/svg" font-family="Helvetica" font-size="8.5">']
    for k in STATUS:
        n = st.get(k, 0)
        if not n: continue
        ww = w * n / total
        out.append(f'<rect x="{x:.1f}" y="4" width="{ww:.1f}" height="18" fill="{col[k]}"/>')
        if ww > 14: out.append(f'<text x="{x + ww/2:.1f}" y="17" text-anchor="middle" fill="#fff" font-weight="bold">{n}</text>')
        x += ww
    lx = 0; ly = 36
    for k in STATUS:
        if not st.get(k): continue
        lab = f'{STATUS[k][0]} ({st[k]})'
        if lx + 9 + len(lab) * 4.6 > w: lx = 0; ly += 13
        out.append(f'<rect x="{lx}" y="{ly-7}" width="8" height="8" fill="{col[k]}"/><text x="{lx+11}" y="{ly}" fill="#333">{e(lab)}</text>')
        lx += 24 + len(lab) * 4.6
    out.append('</svg>')
    return ''.join(out).replace('height="58"', f'height="{ly + 6}"')


def project_html(R, ctx):
    P = R['P']; b = R['before']; a = R['after']; st = R['status']; D = ctx['date']
    live = st.get('affected', 0) + st.get('in_triage', 0)
    org = (' &middot; ' + e(ctx['org'])) if ctx['org'] else ''
    grp = (' ' + e(P['group'])) if P['group'] else ''
    o = [f'<html><head><meta charset="utf-8"><title>{e(P["title"])} security report</title><style>{CSS % (e(P["title"]) + " - dependency security report, " + D)}</style></head><body>']
    o.append(f'<h1>{e(P["title"])}: dependency security report</h1><div class="sub">Software bill of materials (SBOM) and vulnerability status, {D}{org}{grp}</div>')
    o.append('<table class="meta">' + ''.join(f'<tr><td>{k}</td><td>{e(v)}</td></tr>' for k, v in [
        ('Application', P.get('artifact', '')), ('Platform', P.get('platform', '')), ('Repository', P.get('repo', '')),
        ('Before', P.get('before_src', '')), ('After', P.get('after_src', '')), ('Code status', P.get('git_state', '')),
        ('Scanner', f'{ctx["trivy"]}, vulnerability database {ctx["db"]}; both states scanned with the same database'),
        ('SBOM standard', 'CycloneDX ' + R['cdx_after'].get('specVersion', '') + ' with VEX analysis embedded')] if v) + '</table>')
    o.append('<h2>1. Summary</h2><div class="tiles">')
    o.append(f'<div class="tile"><div class="k">Findings</div><div class="v">{b["total"]} &rarr; {a["total"]}</div><div class="d">{pct(b["total"], a["total"])} fewer known vulnerabilities</div></div>')
    o.append(f'<div class="tile"><div class="k">Critical + High</div><div class="v">{b["counts"]["CRITICAL"]+b["counts"]["HIGH"]} &rarr; {a["counts"]["CRITICAL"]+a["counts"]["HIGH"]}</div><div class="d">Critical {b["counts"]["CRITICAL"]} &rarr; {a["counts"]["CRITICAL"]}, High {b["counts"]["HIGH"]} &rarr; {a["counts"]["HIGH"]}</div></div>')
    o.append(f'<div class="tile"><div class="k">Vulnerable libraries</div><div class="v">{b["libs"]} &rarr; {a["libs"]}</div><div class="d">of {b["comps"]} &rarr; {a["comps"]} libraries scanned</div></div>')
    o.append(f'<div class="tile {"bad" if live else "good"}"><div class="k">Still affecting the app</div><div class="v">{live}</div><div class="d">{"after analysis of every remaining finding" if a["total"] else "nothing left to analyse"}</div></div></div>')
    o.append('<table><tr><td style="width:52%;border:none;background:none">' + bars(b['counts'], a['counts'], (P['before_label'], P['after_label'])) + '</td><td style="border:none;background:none">')
    o.append('<table><tr><th>Severity</th><th class="num">' + e(P['before_label']) + '</th><th class="num">' + e(P['after_label']) + '</th><th class="num">Removed</th></tr>' +
             ''.join(f'<tr><td>{sevbadge(k)}</td><td class="num">{b["counts"][k]}</td><td class="num">{a["counts"][k]}</td><td class="num">{rem(b["counts"][k], a["counts"][k])}</td></tr>' for k in SEV) +
             f'<tr><td><b>Total</b></td><td class="num"><b>{b["total"]}</b></td><td class="num"><b>{a["total"]}</b></td><td class="num"><b>{rem(b["total"], a["total"])}</b></td></tr></table></td></tr></table>')
    cats = R['cats']
    if a['total']:
        o.append('<h3>What the remaining findings mean for the app</h3>' + statusbar(st, a['total'], 520))
        o.append('<p>Each remaining finding was checked against the application\'s code, configuration and the running app. '
                 + '; '.join(f'<b>{st[k]}</b> {STATUS[k][0].lower()}' for k in STATUS if st.get(k)) + '. '
                 + 'They stay in scans because the library version is unchanged. Why they cannot be removed by upgrading: '
                 + '; '.join(f'<b>{n}</b>: {e(cats[k]["label"])}' for k, n in R['blockers'].most_common()) + ' (section 3).</p>')
    else:
        o.append('<div class="note"><b>No known vulnerabilities are left</b> in the libraries of this application after the fixes.</div>')
    o.append('<h2>2. What was fixed</h2>')
    if P['steps']:
        o.append('<h3>Changes, in order</h3><table><tr><th style="width:20%">Commit</th><th>Change</th><th class="num" style="width:13%">Findings after</th></tr>')
        o.append(f'<tr><td colspan="2"><i>{e(P["before_label"])} (starting point)</i></td><td class="num">{b["total"]}</td></tr>')
        o.append(''.join(f'<tr><td><code>{e(s["ref"])}</code></td><td>{e(s["what"])}</td><td class="num">{e(s.get("after", "-"))}</td></tr>' for s in P['steps']) + '</table>')
        o.append('<div class="small">"-" = not scanned on its own (no separate deployable state).</div>')
    o.append('<h3>Library changes</h3><table><tr><th>Library</th><th>Before</th><th>After</th><th class="c">Critical</th><th class="c">High</th><th class="c">Medium</th><th class="c">Low</th><th class="c">Left</th></tr>')
    for c in R['changes']:
        o.append(f'<tr><td>{e(c["lib"])}</td><td>{e(c["from"])}</td><td>{e(c["to"])}</td>' + ''.join(f'<td class="c">{c["cleared"][k] or ""}</td>' for k in SEV) + f'<td class="c">{c["left"] or ""}</td></tr>')
    o.append('</table><div class="small">Columns Critical to Low: findings removed by the change. "Left": findings still present in the new version (section 3).</div>')
    if a['total']:
        o.append('<h2 class="pb">3. What is left, and why it cannot be fixed now</h2>')
        o.append('<table><tr><th>Library (version in use)</th><th class="c">C</th><th class="c">H</th><th class="c">M</th><th class="c">L</th><th>Fixed in</th><th>Why not upgraded</th></tr>')
        for L in R['libs']:
            o.append(f'<tr><td><b>{e(L["lib"])}</b><br>{e(L["ver"])}</td>' + ''.join(f'<td class="c">{L["c"][k] or ""}</td>' for k in SEV) +
                     f'<td>{e(L["fixin"])}</td><td>{catbadge(cats, L["cat"])}<br>{e(L["reason"])}</td></tr>')
        o.append('</table>')
        used = [k for k in cats if k in R['blockers']]
        o.append('<div class="note"><b>Reason categories.</b> ' + ' '.join(f'{catbadge(cats, k)} {e(cats[k]["explain"])}' for k in used) + '</div>')
        o.append('<h3 class="pb">Every remaining finding</h3><table><tr><th style="width:13%">CVE</th><th style="width:8%">Severity</th><th class="num" style="width:5%">CVSS</th><th style="width:16%">Library</th><th style="width:11%">Status</th><th>Analysis (why it does / does not affect the app)</th></tr>')
        for r in R['rows']:
            o.append(f'<tr><td class="id">{e(r["id"])}<br><span class="small">fixed in: {e(r["fixed_in"])}</span></td><td>{sevbadge(r["sev"])}</td><td class="num">{r["score"] or "-"}</td>'
                     f'<td>{e(r["lib"].split(":")[-1])} {e(r["ver"])}<br>{catbadge(cats, r["blocker"])}</td><td>{stbadge(r["status"])}</td><td>{e(r["analysis"])}<br><span class="small">{e(r["title"])}</span></td></tr>')
        o.append('</table>')
    n = 4 if a['total'] else 3
    o.append(f'<h2>{n}. Secrets found in code or packages (values not shown)</h2>')
    if P['secrets']:
        o.append('<table><tr><th style="width:20%">Secret</th><th style="width:28%">Where</th><th class="c">Length</th><th>Notes</th></tr>' +
                 ''.join(f'<tr><td>{e(s["kind"])}</td><td><code>{e(s["where"])}</code></td><td class="c">{e(s.get("length", "-"))}</td><td>{e(s.get("note", ""))}</td></tr>' for s in P['secrets']) + '</table>')
    else:
        o.append('<p>None found by the secret scan or the manual check.</p>')
    if P['testing']:
        o.append(f'<h2>{n+1}. Testing done</h2><ul>' + ''.join(f'<li>{e(t)}</li>' for t in P['testing']) + '</ul>')
    if P['not_covered']:
        o.append(f'<h2>{n+2}. Not covered by this report</h2><ul>' + ''.join(f'<li>{e(t)}</li>' for t in P['not_covered']) + '</ul>')
    if P['follow_ups']:
        o.append(f'<h2>{n+3}. Next steps</h2><table><tr><th style="width:22%">Item</th><th>What</th></tr>' + ''.join(f'<tr><td>{e(k)}</td><td>{e(v)}</td></tr>' for k, v in P['follow_ups']) + '</table>')
    o.append(f'<h2 class="pb">Appendix A. Vulnerabilities removed ({len(R["fixed"])})</h2><table><tr><th>CVE</th><th>Severity</th><th class="num">CVSS</th><th>Library</th><th>Was</th><th>Now</th></tr>' +
             ''.join(f'<tr><td class="id">{e(r["id"])}</td><td>{sevbadge(r["sev"])}</td><td class="num">{r["score"] or "-"}</td><td>{e(r["lib"])}</td><td>{e(r["ver"])}</td><td>{e(r["to"])}</td></tr>' for r in R['fixed']) + '</table>')
    o.append('<h2>Appendix B. Method and files</h2><ul>'
             f'<li>Inventory: {ctx["trivy"]} read every library of the before and after states (including jars nested inside jars and wars) and wrote a CycloneDX SBOM for each; the vulnerabilities were matched against the same database ({ctx["db"]}).</li>'
             '<li>Severity: as published by the advisory source (GitHub Advisory / NVD); CVSS is the v3 base score where available.</li>'
             '<li>Status (VEX): each remaining finding was checked against the code, configuration and the running application. The states follow CycloneDX VEX: Affects the app = exploitable; Under investigation = in_triage; Fixed in the app = resolved (workaround); Blocked by other controls = not_affected / protected_by_mitigating_control; Not affected = not_affected / code_not_reachable.</li>'
             '<li>Out of scope: application code review, penetration testing, and in-house jars without package metadata.</li></ul>'
             '<table><tr><th>File</th><th>Contents</th></tr>' + ''.join(f'<tr><td><code>{e(P["id"])}{f}</code></td><td>{d}</td></tr>' for f, d in [
                 ('-security-report.pdf', 'This report'),
                 ('-sbom.cdx.json', 'CycloneDX SBOM of the fixed state, with every remaining vulnerability and its analysis (VEX) embedded'),
                 ('-baseline-sbom.cdx.json', 'CycloneDX SBOM of the state before the fixes')]) + '</table>')
    o.append('</body></html>')
    return ''.join(o)


def summary_html(RS, ctx, name, notes):
    tb = collections.Counter(); ta = collections.Counter(); stall = collections.Counter(); blall = collections.Counter()
    for R in RS:
        tb.update(R['before']['counts']); ta.update(R['after']['counts']); stall.update(R['status']); blall.update(R['blockers'])
    TB, TA = sum(tb.values()), sum(ta.values()); D = ctx['date']
    title = (ctx['org'] + ' ' if ctx['org'] else '') + 'dependency security remediation'
    groups = sorted({R['P']['group'] for R in RS if R['P']['group']})
    live = stall.get('affected', 0) + stall.get('in_triage', 0)
    clean = [R['P']['title'] for R in RS if not R['after']['total']]
    srv = {f: ' / '.join(dict.fromkeys(R['P']['server'][f] for R in RS)) for f in ('now', 'next')}
    cats = fill_cats(ctx['B']['categories'], srv)
    o = [f'<html><head><meta charset="utf-8"><title>{e(title)} summary</title><style>{CSS % (e(title) + " summary, " + D)}</style></head><body>']
    o.append(f'<h1>{e(title)}: summary</h1><div class="sub">{len(RS)} applications' + (', ' + e(', '.join(groups)) if groups else '') + f' &middot; {D} &middot; {ctx["trivy"]}, database {ctx["db"]}</div>')
    o.append('<div class="tiles">' + f'<div class="tile"><div class="k">Findings, all apps</div><div class="v">{TB} &rarr; {TA}</div><div class="d">{pct(TB, TA)} fewer</div></div>'
             f'<div class="tile"><div class="k">Critical</div><div class="v">{tb["CRITICAL"]} &rarr; {ta["CRITICAL"]}</div><div class="d">High {tb["HIGH"]} &rarr; {ta["HIGH"]}</div></div>'
             f'<div class="tile good"><div class="k">Apps with 0 findings</div><div class="v">{len(clean)} of {len(RS)}</div><div class="d">{e(", ".join(clean)) or "-"}</div></div>'
             f'<div class="tile {"bad" if live else "good"}"><div class="k">Still affecting an app</div><div class="v">{live}</div><div class="d">after analysis of all {TA} remaining</div></div></div>')
    o.append('<table><tr><td style="width:52%;border:none;background:none">' + bars(dict(tb), dict(ta)) + '</td><td style="border:none;background:none"><h3>Remaining findings, all apps</h3>' + statusbar(stall, TA, 330) + '</td></tr></table>')
    o.append('<h2>Per application</h2><table><tr><th>Application</th><th>Before</th><th class="num">Findings before</th><th class="num">After</th><th class="num">Removed</th><th class="num">Crit + High left</th><th class="num">Affecting the app</th><th>Main blocker for the rest</th></tr>')
    for R in RS:
        P = R['P']; a = R['after']; b = R['before']; lv = R['status'].get('affected', 0) + R['status'].get('in_triage', 0)
        blk = R['blockers'].most_common(1)[0][0] if R['blockers'] else None
        o.append(f'<tr><td><b>{e(P["title"])}</b><br><span class="small">{e(P["group"])}</span></td><td class="small">{e(P["before_label"])}</td><td class="num">{b["total"]}</td><td class="num">{a["total"]}</td><td class="num">{pct(b["total"], a["total"])}</td>'
                 f'<td class="num">{a["counts"]["CRITICAL"] + a["counts"]["HIGH"]}</td><td class="num">{"<b style=color:#b42318>%d</b>" % lv if lv else 0}</td><td>{catbadge(cats, blk) if blk else "-"}</td></tr>')
    o.append(f'<tr><td><b>Total</b></td><td></td><td class="num"><b>{TB}</b></td><td class="num"><b>{TA}</b></td><td class="num"><b>{pct(TB, TA)}</b></td><td class="num"><b>{ta["CRITICAL"] + ta["HIGH"]}</b></td><td class="num"><b>{live}</b></td><td></td></tr></table>')
    aff = [(R['P']['title'], r) for R in RS for r in R['rows'] if r['status'] in ('affected', 'in_triage')]
    o.append('<h2>Findings that still affect an application</h2>')
    if aff:
        o.append('<table><tr><th>Application</th><th>CVE</th><th>Severity</th><th>Library</th><th>Why it applies</th></tr>' +
                 ''.join(f'<tr><td>{e(t)}</td><td class="id">{e(r["id"])}</td><td>{sevbadge(r["sev"])}</td><td>{e(r["lib"])} {e(r["ver"])}</td><td>{e(r["analysis"])}</td></tr>' for t, r in aff) + '</table>')
    else:
        o.append('<p>None.</p>')
    if blall:
        o.append('<h2>Why the remaining findings cannot be fixed by upgrading</h2><table><tr><th>Reason</th><th class="num">Findings</th><th>Where</th><th>What it takes</th></tr>')
        for k, n in blall.most_common():
            where = sorted({R['P']['title'] for R in RS for r in R['rows'] if r['blocker'] == k})
            o.append(f'<tr><td>{catbadge(cats, k)}</td><td class="num">{n}</td><td>{e(", ".join(where))}</td><td>{e(cats[k]["takes"])}</td></tr>')
        o.append('</table>')
    for nt in notes:
        o.append(f'<h2>{e(nt["title"])}</h2><div class="note">{e(nt["text"])}</div>')
    o.append('<h2>Reports</h2><table><tr><th>Application</th><th>Files</th></tr>' +
             ''.join(f'<tr><td>{e(R["P"]["title"])}</td><td><code>{"<br>".join(e(R["P"]["id"]) + x for x in ("-security-report.pdf", "-sbom.cdx.json", "-baseline-sbom.cdx.json"))}</code></td></tr>' for R in RS) + '</table>')
    o.append('<p class="small">Each application has the PDF report, a CycloneDX SBOM of the fixed state with the VEX analysis embedded, and the baseline SBOM.</p></body></html>')
    return ''.join(o)


def theads(h):
    return re.sub(r'<table><tr>(<th.*?)</tr>', r'<table><thead><tr>\1</tr></thead>', h)


def find_chrome():
    win = []
    for base in (os.environ.get('PROGRAMFILES'), os.environ.get('PROGRAMFILES(X86)'), os.environ.get('LOCALAPPDATA')):
        if base:
            win += [os.path.join(base, 'Google', 'Chrome', 'Application', 'chrome.exe'),
                    os.path.join(base, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
                    os.path.join(base, 'Chromium', 'Application', 'chrome.exe')]
    for c in [os.environ.get('CHROME'), *win,
              '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
              '/Applications/Chromium.app/Contents/MacOS/Chromium', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
              *(shutil.which(n) for n in ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'msedge', 'chrome'))]:
        if c and os.path.exists(c):
            return c
    sys.exit('No Chrome, Chromium or Edge found for PDF output; set the CHROME environment variable to the browser executable')


def pdf(chrome, htmlfile, pdffile):
    subprocess.run([chrome, '--headless=new', '--disable-gpu', '--no-pdf-header-footer', '--no-sandbox', f'--print-to-pdf={pdffile}', pathlib.Path(htmlfile).resolve().as_uri()],
                   check=True, capture_output=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--config', action='append', required=True, help='project config JSON (repeat for several apps)')
    ap.add_argument('--out', required=True, help='output folder (files are written flat into it)')
    ap.add_argument('--org', default='', help='organisation name for titles')
    ap.add_argument('--date', default=datetime.date.today().isoformat())
    ap.add_argument('--summary', help='file name (without .pdf) for a summary across all configs, e.g. ACME-security-summary')
    ap.add_argument('--summary-notes', help='JSON list of {"title","text"} paragraphs added to the summary')
    ap.add_argument('--blockers', action='append', default=[], help='extra library-blockers JSON merged over the shared one')
    ap.add_argument('--html-dir', help='keep the intermediate HTML here (default: a temp folder)')
    a = ap.parse_args()

    B = load_blockers([DEFAULT_BLOCKERS] + a.blockers)
    trivy, ver, db = trivy_info()
    ctx = {'B': B, 'trivy': trivy, 'trivy_ver': ver, 'db': db, 'date': a.date, 'org': a.org}
    chrome = find_chrome()
    os.makedirs(a.out, exist_ok=True)
    hd = a.html_dir or os.path.join(tempfile.gettempdir(), 'sbom-report-html')
    os.makedirs(hd, exist_ok=True)

    RS = [analyse(load_config(c), B) for c in a.config]
    problems = 0
    for R in RS:
        pid = R['P']['id']
        cdx_files(R, a.out, ctx)
        hf = os.path.join(hd, pid + '.html')
        open(hf, 'w', encoding='utf-8').write(theads(project_html(R, ctx)))
        pdf(chrome, hf, os.path.join(a.out, pid + '-security-report.pdf'))
        untriaged = sorted({r['id'] for r in R['rows'] if r['analysis'] == NOT_ANALYSED or r['analysis'].startswith('TODO')})
        unclassified = [L['lib'] for L in R['libs'] if L['cat'] == 'todo']
        srv_todo = [k for k, v in R['P']['server'].items() if v.startswith('TODO')]
        problems += len(untriaged) + len(unclassified) + len(srv_todo)
        print(f"{pid}: {R['before']['total']} -> {R['after']['total']} findings; status {dict(R['status'])}; blockers {dict(R['blockers'])}")
        if untriaged: print(f'  NOT ANALYSED (add to "vex"): {untriaged}')
        if srv_todo: print(f'  SERVER NOT CONFIRMED (set "server" {srv_todo} in the config): {R["P"]["server"]}')
        if not R['P']['server_given']: print(f'  No "server" in the config: the report assumes {DEFAULT_SERVER["now"]} -> {DEFAULT_SERVER["next"]}. Run detect_server.py if that is wrong.')
        if unclassified: print(f'  NOT CLASSIFIED (add to library-blockers.json or "libs"): {unclassified}')
    if a.summary:
        notes = json.load(open(a.summary_notes, encoding='utf-8')) if a.summary_notes else []
        hf = os.path.join(hd, 'summary.html')
        open(hf, 'w', encoding='utf-8').write(theads(summary_html(RS, ctx, a.summary, notes)))
        pdf(chrome, hf, os.path.join(a.out, a.summary + '.pdf'))
        print('summary:', os.path.join(a.out, a.summary + '.pdf'))
    print('written to', a.out)
    if problems:
        print(f'{problems} item(s) still need analysis before this report is final.')


if __name__ == '__main__':
    main()
