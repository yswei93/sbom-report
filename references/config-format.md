# Project config format

One JSON file per application. `scripts/init_config.py` creates it; you fill in the text. Paths in
`scans` are relative to the config file. A complete example: `../examples/example-app.json`.

## Contents

- [Fields](#fields)
- [VEX statuses](#vex-statuses)
- [Why-not-upgraded categories](#why-not-upgraded-categories)
- [library-blockers.json](#library-blockersjson)
- [Summary notes](#summary-notes)

## Fields

| Field | Required | Type | Shown in the report as |
|---|---|---|---|
| `id` | yes | string | File name prefix: `<id>-security-report.pdf`. Lowercase, no spaces. |
| `title` | yes | string | Report title, e.g. `"orders-service (orders.war)"` |
| `scans` | yes | object | `before_sbom`, `before_vulns`, `after_sbom`, `after_vulns`: the files `scan.py` wrote |
| `group` | no | string | Sub-title and summary grouping, e.g. a country or business unit |
| `repo` | no | string | `owner/name` (shown as a GitHub link in the SBOM) or a full URL |
| `artifact` | no | string | What was scanned: the war/jar and any server modules it loads |
| `platform` | no | string | e.g. `"Java 8, JBoss EAP 7.4, Spring 5"` |
| `server` | no | object | `{"now": "<server today>", "next": "<server with Java 17 / Jakarta EE 9+>"}`, used in the why-not-upgraded text. Filled in by `init_config.py` from `detect_server.py` (type and `next`; `now` stays TODO until the version is confirmed). Without it the report assumes `JBoss EAP 7.4` / `JBoss EAP 8` and `build_report.py` warns. WebLogic e.g. `WebLogic 12.2.1.4` / `WebLogic 15.1.1` (14.1.2 runs Java 17 but is still javax, so it does not clear the Jakarta blockers). Tomcat e.g. `Tomcat 9` / `Tomcat 10.1`. |
| `version` | no | string | Version of the fixed state, written into the SBOM |
| `before_label` / `after_label` | no | string | Column headings; default `Before` / `After fixes` |
| `before_src` / `after_src` | no | string | Exactly what each state is: branch, commit, tag or deployed artifact |
| `git_state` | no | string | Where the fixes live: branches, pushed or not, PRs |
| `steps` | no | list | `{"ref": "commit", "what": "change", "after": "findings after, or -"}`, in order |
| `vex` | no | object | `"CVE-ID": [status, "why"]` for every remaining finding; see below |
| `libs` | no | object | Per-app why-not-upgraded entries, same shape as in `library-blockers.json`; override the shared ones |
| `secrets` | no | list | `{"kind", "where", "length", "note"}`. Never the value. |
| `testing` | no | list of strings | What was tested and how |
| `not_covered` | no | list of strings | What this report does not cover (untested features, jars without metadata) |
| `follow_ups` | no | list of `[item, what]` | Next steps table |

Empty optional sections are left out of the PDF.

## VEX statuses

Follow CycloneDX VEX (`analysis.state` and `justification` in the output SBOM):

| Status | Report label | CycloneDX | Use when |
|---|---|---|---|
| `affected` | Affects the app | `exploitable` | The flaw can be triggered in the app as deployed |
| `in_triage` | Under investigation | `in_triage` | Not yet checked either way (the default) |
| `fixed` | Fixed in the app | `resolved`, response `workaround_available` | The library is unchanged but the app was changed so the flaw no longer applies |
| `mitigated` | Blocked by other controls | `not_affected`, `protected_by_mitigating_control` | Reachable in principle, but a control in place stops it |
| `not_affected` | Not affected | `not_affected`, `code_not_reachable` | The vulnerable feature is not used |

The "why" should let a reviewer check the claim: name the class, setting or file, e.g.
`"Needs MultipartResolver; the app sets spring.servlet.multipart.enabled=false (application.yml)."`

## Why-not-upgraded categories

Each library with findings left gets one, from the config's `libs` or the shared file:

| Key | Label | Meaning |
|---|---|---|
| `java17` | Needs Java 17 (`{server_next}`) | The fix exists only in a line that needs a newer Java / Jakarta EE |
| `eol` | End-of-life library | The library is abandoned; the code using it must be replaced |
| `nofix` | No fix released by the vendor | No fixed version in any line. Set automatically when Trivy lists no fixed version |
| `paid` | Fix only with paid vendor support | A fix for the current line exists only under commercial support |
| `todo` | Not classified yet | No reason recorded; `build_report.py` flags it |

Labels and explanations are in `library-blockers.json` under `categories`. Category texts and
library reasons may use `{server_now}` and `{server_next}`; each app's `server` config fills them
in, so the same shared file works for JBoss, WebLogic, Tomcat and others. Write new entries with
the placeholders rather than a server name. In the summary across apps, different servers are
joined with ` / `.

## library-blockers.json

Shared knowledge, reused by every report:

```json
{
  "categories": { "java17": {"label": "...", "css": "cat-j17", "explain": "...", "takes": "..."} },
  "libraries": {
    "org.apache.struts:struts2-core": {"category": "java17", "fixed_in": "7.x", "reason": "Struts 6.x is the last line for Java 8 ..."}
  },
  "replaced": { "log4j:log4j": "ch.qos.reload4j:reload4j" }
}
```

- `libraries` keys are Maven `group:artifact`, as Trivy reports them.
- `replaced` maps a library to the one that replaced it, so the "Library changes" table shows
  `log4j 1.2.17 -> reload4j 1.2.27` instead of "Removed".
- Pass more files with `--blockers file.json`; later files override earlier ones.

## Summary notes

`--summary-notes notes.json` adds free-text sections to the summary PDF, e.g. a secret shared
across apps:

```json
[{"title": "Shared secrets (values not shown)", "text": "The same mail password (12 chars) is in app-a and app-b ..."}]
```
