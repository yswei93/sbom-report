#!/usr/bin/env python3
"""Work out which application server an app is deployed on, from its own files.

Usage: detect_server.py <app-id> <scan-dir> <path> [<path> ...]

  path: the project source folder, a built .war / .ear / .jar, or an exploded deployment.
        Give the source folder when the scan used the build's bom.json (the SBOM has no server files).

Writes <scan-dir>/<app-id>-server.json, which init_config.py reads:
  {"type": "weblogic", "name": "WebLogic", "next": "WebLogic 15.1.1",
   "evidence": ["WEB-INF/weblogic.xml in app.war"], "others": {}}

The server type is reliable (each server has its own deployment descriptors). The version is not:
a war rarely says which version it runs on, so it is left for the user to confirm.

scan.py runs this by itself when it scans a .war / .ear / .jar or a folder.
Works on Windows, macOS and Linux (Python 3.8+, standard library only).
"""
import collections, io, json, os, sys, zipfile

# type: (display name, server that runs Java 17 + Jakarta EE 9+, i.e. the {server_next} default)
SERVERS = {
    'jboss': ('JBoss EAP', 'JBoss EAP 8'),
    'weblogic': ('WebLogic', 'WebLogic 15.1.1'),
    'websphere': ('WebSphere', 'WebSphere Liberty (Jakarta EE 10)'),
    'tomcat': ('Tomcat', 'Tomcat 10.1'),
}
# Deployment descriptors only one server reads. Tomcat's META-INF/context.xml is weak: other servers ignore it.
FILES = {
    'jboss-web.xml': 'jboss', 'jboss-deployment-structure.xml': 'jboss', 'jboss-app.xml': 'jboss',
    'jboss-ejb3.xml': 'jboss', 'jboss-all.xml': 'jboss',
    'weblogic.xml': 'weblogic', 'weblogic-application.xml': 'weblogic', 'weblogic-ejb-jar.xml': 'weblogic',
    'ibm-web-bnd.xml': 'websphere', 'ibm-web-bnd.xmi': 'websphere', 'ibm-web-ext.xml': 'websphere',
    'ibm-web-ext.xmi': 'websphere', 'ibm-application-bnd.xml': 'websphere', 'ibm-ejb-jar-bnd.xml': 'websphere',
}
# Weak hints in pom.xml (provided server APIs and plugins)
POM = [('org.jboss', 'jboss'), ('wildfly', 'jboss'), ('com.oracle.weblogic', 'weblogic'), ('weblogic-maven-plugin', 'weblogic'),
       ('com.ibm.websphere', 'websphere'), ('org.apache.tomcat', 'tomcat'), ('tomcat7-maven-plugin', 'tomcat')]
SKIP = {'.git', '.svn', 'node_modules', '.idea', '.settings'}


def look(name, where, strong, weak):
    base = name.replace('\\', '/').rsplit('/', 1)[-1]
    if base in FILES:
        strong[FILES[base]].append(f'{name} in {where}')
    elif name.replace('\\', '/').endswith('META-INF/context.xml'):
        weak['tomcat'].append(f'{name} in {where}')


def scan_zip(data, where, strong, weak, depth=0):
    with zipfile.ZipFile(data) as z:
        for n in z.namelist():
            look(n, where, strong, weak)
            if depth < 2 and n.lower().endswith(('.war', '.jar')) and not n.startswith(('WEB-INF/lib/', 'lib/', 'APP-INF/lib/')):
                try:
                    scan_zip(io.BytesIO(z.read(n)), f'{n} in {where}', strong, weak, depth + 1)
                except zipfile.BadZipFile:
                    pass


def scan_dir(root, strong, weak):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for f in files:
            p = os.path.join(d, f); rel = os.path.relpath(p, root)
            look(rel, os.path.basename(os.path.abspath(root)), strong, weak)
            if f == 'pom.xml':
                t = open(p, encoding='utf-8', errors='replace').read()
                for key, typ in POM:
                    if key in t:
                        weak[typ].append(f'"{key}" in {rel}')
            elif f.lower().endswith(('.war', '.ear')):
                try:
                    scan_zip(p, rel, strong, weak)
                except zipfile.BadZipFile:
                    pass


def detect(paths):
    strong, weak = collections.defaultdict(list), collections.defaultdict(list)
    for p in paths:
        if os.path.isdir(p):
            scan_dir(p, strong, weak)
        elif zipfile.is_zipfile(p):
            scan_zip(p, os.path.basename(p), strong, weak)
    found = strong or weak
    if not found:
        return {'type': None, 'name': None, 'next': None, 'evidence': [], 'others': {}}
    typ = max(found, key=lambda k: len(found[k]))
    name, nxt = SERVERS[typ]
    others = {k: v for k, v in {**weak, **strong}.items() if k != typ}
    return {'type': typ, 'name': name, 'next': nxt, 'evidence': found[typ], 'certain': bool(strong), 'others': others}


def report(r):
    if not r['type']:
        return 'Server: not detected (no server deployment descriptors found). Ask which server and version it runs on.'
    s = f"Server: {r['name']} ({'from ' if r['certain'] else 'weak hint only: '}{'; '.join(r['evidence'][:3])})"
    if r['others']:
        s += '\n  Also seen: ' + '; '.join(f"{SERVERS[k][0]}: {v[0]}" for k, v in r['others'].items()) + ' - confirm with the user which one runs in production.'
    return s + '\n  Version is not in the app: confirm it with the user.'


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    pid, out, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
    for p in paths:
        if not os.path.exists(p):
            sys.exit(f'no such path: {p}')
    r = detect(paths)
    os.makedirs(out, exist_ok=True)
    json.dump(r, open(os.path.join(out, f'{pid}-server.json'), 'w', encoding='utf-8'), indent=1)
    print(report(r))


if __name__ == '__main__':
    main()
