#!/usr/bin/env bash
# Scan one state (before or after) of an application with Trivy.
#
# Usage: scan.sh <app-id> <before|after> <target> <scan-dir>
#   target: a CycloneDX SBOM from the build (target/bom.json), or a built artifact
#           (.war / .jar / .ear) or folder of jars (WEB-INF/lib, a JBoss module folder)
# Writes:  <scan-dir>/<app-id>-<state>.cdx.json   CycloneDX SBOM (inventory)
#          <scan-dir>/<app-id>-<state>.json       Trivy vulnerability results for that SBOM
#
# Environment:
#   TRIVY_ARGS   extra Trivy flags; defaults to --skip-db-update so both states use the same database.
#                Run `trivy image --download-db-only` once before scanning to refresh it.
set -euo pipefail

if [ $# -ne 4 ]; then
  sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
fi
id=$1; state=$2; target=$3; out=$4
case "$state" in before|after) ;; *) echo "state must be before or after" >&2; exit 2 ;; esac
command -v trivy >/dev/null || { echo "trivy not found: brew install trivy" >&2; exit 1; }
[ -e "$target" ] || { echo "no such target: $target" >&2; exit 1; }
args=${TRIVY_ARGS:---skip-db-update}
mkdir -p "$out"
cdx="$out/$id-$state.cdx.json"; vul="$out/$id-$state.json"

case "$target" in
  *.json)
    # SBOM made by the build (cyclonedx-maven-plugin). Validate it is CycloneDX before using it.
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("bomFormat")=="CycloneDX" else 1)' "$target" \
      || { echo "$target is not a CycloneDX SBOM" >&2; exit 1; }
    cp "$target" "$cdx" ;;
  *.war|*.jar|*.ear|*.zip)
    if [[ "$target" == *.war ]] && ! unzip -l "$target" 2>/dev/null | grep -q 'WEB-INF/lib/.*\.jar'; then
      echo "WARNING: $target has no jars in WEB-INF/lib (a thin war). Its libraries come from the server" >&2
      echo "         (JBoss modules, Tomcat lib/): scan those folders too, or the report will miss them." >&2
    fi
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    cp "$target" "$tmp/"
    # shellcheck disable=SC2086
    trivy rootfs $args --quiet --format cyclonedx --output "$cdx" "$tmp" ;;
  *)
    # shellcheck disable=SC2086
    trivy rootfs $args --quiet --format cyclonedx --output "$cdx" "$target" ;;
esac

# shellcheck disable=SC2086
trivy sbom $args --quiet --scanners vuln --format json --output "$vul" "$cdx"
python3 - "$cdx" "$vul" <<'EOF'
import json, sys, collections
c = json.load(open(sys.argv[1])); v = json.load(open(sys.argv[2]))
libs = sum(1 for x in c.get('components', []) if x.get('type') == 'library')
V = [x for r in v.get('Results', []) for x in (r.get('Vulnerabilities') or [])]
n = collections.Counter(x['Severity'] for x in V)
print(f"{sys.argv[1].rsplit('/',1)[-1]}: {libs} libraries, {len(V)} findings "
      f"(critical {n['CRITICAL']}, high {n['HIGH']}, medium {n['MEDIUM']}, low {n['LOW']})")
EOF
