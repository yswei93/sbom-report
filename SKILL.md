---
name: sbom-report
description: Produce a dependency security report set for a Java/Maven application - CycloneDX SBOMs of the state before and after the fixes, a Trivy vulnerability scan of both, VEX analysis of every remaining CVE, and a PDF report per app plus a summary PDF across apps. Use this whenever the user asks for an SBOM, an SBOM report, a CVE / vulnerability / dependency security report, a before-and-after remediation report, a "security report" for a war/jar/module, or wants to document which library CVEs were fixed and why the rest cannot be fixed (for example "needs Java 17"), even if they do not say "SBOM".
---

# SBOM security report

Produces, flat in one output folder, three files per application:

| File | What it is |
|---|---|
| `<id>-security-report.pdf` | The report for people: summary, what was fixed, what is left and why, secrets, testing, next steps |
| `<id>-sbom.cdx.json` | CycloneDX SBOM of the fixed state, with every remaining CVE and its VEX analysis embedded |
| `<id>-baseline-sbom.cdx.json` | CycloneDX SBOM of the starting state |

and, when asked for several apps, one `<NAME>-security-summary.pdf` across them.

The value of the report is the analysis, not the scan: anyone can run Trivy. What makes it useful is that each remaining finding says whether it really affects the app and why the library was not upgraded. Spend the effort there.

## Requirements

`trivy`, Python 3.8+ (standard library only), and Chrome, Chromium or Edge for the PDFs (set the `CHROME` environment variable to the browser executable if it is not in a standard place). For Maven builds, `mvn` and the JDK the project builds with. Works the same on Windows, macOS and Linux.

All scripts are Python. Call them by their absolute path in this skill's folder, with the Python launcher of the platform: `python3` on macOS/Linux, `python` or `py` on Windows. The commands below write `python`; use whichever runs Python 3 on the machine.

If the scripts cannot be run at all (no Python, no shell access, a tool that only reads instructions), follow "Without the scripts" at the end instead of stopping.

## Workflow

### 1. Agree the two states and where files go

Ask, or take from the conversation:
- **Before**: what is in production today (a release tag, the master branch, or the deployed war/modules).
- **After**: the branch with the fixes.
- **Output folder** for the report set, and a **work folder** for the scans and the config (keep the config: the next report reuses its analysis).

The report names the app's server (config `server`: `now` and `next`). Do not assume one: `scan.py` detects the server type from the artifact's deployment descriptors (`jboss-web.xml`, `weblogic.xml`, `ibm-web-bnd.xml`, `META-INF/context.xml`), and `init_config.py` fills it in. The version in production is not in the app, so confirm it with the user. If the app is deployed with server-provided libraries (JBoss modules, Tomcat `lib/`, WebLogic shared libraries, `APP-INF/lib` in an ear or the domain `lib/`), the war alone is not what runs. Scan the war together with those libraries, or say in `not_covered` that they were left out.

### 2. Get an SBOM for each state

Preferred: let the build write it. If the pom has no CycloneDX plugin, add it (in `<build><plugins>`, not just `<pluginManagement>`, or it never runs):

```xml
<plugin>
  <groupId>org.cyclonedx</groupId>
  <artifactId>cyclonedx-maven-plugin</artifactId>
  <version>2.9.1</version>
  <executions><execution><phase>package</phase><goals><goal>makeBom</goal></goals></execution></executions>
  <configuration><outputFormat>json</outputFormat><outputName>bom</outputName></configuration>
</plugin>
```

`mvn -DskipTests package` then writes `target/bom.json` (use `makeAggregateBom` instead for a multi-module build). The plugin resolves metadata online, so do not run it with `-o`. Build each state in its own `git worktree` so the user's checkout is not disturbed. When the before state cannot be built (old Ant project, missing jars), scan its built artifact or its `WEB-INF/lib` instead.

### 3. Scan both states

```
python scripts/scan.py <id> before <bom.json | app.war | lib-folder> <work>/scans
python scripts/scan.py <id> after  <bom.json | app.war | lib-folder> <work>/scans
```

When the scan target is a `bom.json`, the SBOM carries no server files: detect the server from the project folder (or the war) instead:

```
python scripts/detect_server.py <id> <work>/scans <project-folder | app.war>
```

If detection reports nothing, or several servers, ask the user which one runs in production.

Both scans use the same Trivy database (`--skip-db-update` by default), so the difference between them comes only from the code. Refresh the database first with `trivy image --download-db-only` if it is older than a few days.

### 4. Create the config and analyse what is left

```
python scripts/init_config.py <id> <work>/scans <work>/<id>.json
```

This writes the config (format: `references/config-format.md`) with the detected `server` (its `now` is a TODO until the user confirms the version in production; `build_report.py` lists it until then) and one `vex` entry per remaining CVE, all `in_triage` with a TODO. Then, for each one, find out whether the app is exposed and replace the TODO:

- Look up what the CVE needs to be triggered (the advisory, the fix commit).
- Check the app: is the vulnerable class or feature used (grep the code and config), reachable from a request, enabled in the deployed configuration?
- Pick the status: `affected`, `in_triage`, `fixed` (the app was changed so the flaw no longer applies), `mitigated` (another control stops it), `not_affected` (the feature is not used). Write the reason as one or two plain sentences a reviewer can check, naming the class, setting or file.

Never mark a finding `not_affected` without having checked it: a wrong "not affected" is worse than an honest "under investigation".

For every library still listed, the report needs a reason it was not upgraded. `references/library-blockers.json` holds the reasons already worked out (Spring 5.3, Spring Security 5.8, Struts 6, Axis 1, Tiles and more). For a new library, add it there when the reason holds for any project (name servers with `{server_now}` / `{server_next}`, never a fixed server name) (for example "fix only in a Java 17 line"), or to the config's `libs` when it is specific to this app. The categories are: `java17` (fix only in a line that needs a newer Java / Jakarta EE), `eol` (library abandoned, code must be replaced), `nofix` (no fixed version anywhere; set automatically when Trivy shows none), `paid` (fix only with commercial support).

Fill in the rest of the config from the work done: `steps` (commits and what each changed, with the finding count after it if scanned), `testing`, `not_covered`, `follow_ups`, `secrets`.

### 5. Secrets

The report has a secrets section. List hard-coded credentials found in the code and the built artifact (`trivy rootfs --scanners secret`, plus a grep for `password`, `secret`, `key`, `token` in properties and XML) with the **kind, location and length only**. Never write a secret's value into the config, the report, the conversation or a commit. Compute lengths with a script that prints only the length.

### 6. Build the report

```
python scripts/build_report.py --config <work>/<id>.json [--config <work>/<id2>.json ...] --out <output folder> [--org "Company"] [--summary Company-security-summary]
```

It prints, per app, the counts and anything still `NOT ANALYSED` or `NOT CLASSIFIED`. Fix those and rerun until it prints none: a report with TODOs is a draft. Then open the PDF and read it as the reader would (check the summary numbers against the scan and that no reason reads as a placeholder) before telling the user it is done.

### 7. Report back

Give the user the folder and file names, the before and after counts by severity, how many remaining findings affect the app, and the main reason for the rest. Say plainly what was not covered.

## Updating a report later

Rescan the after state (step 3), rerun `init_config.py` (it keeps existing analysis and adds only new CVEs), analyse the new entries, add the new `steps`, and rebuild.

## Without the scripts

When the scripts cannot run, produce the same report set by hand so the output still matches every other report:

1. Get a CycloneDX JSON SBOM of each state (the Maven plugin above, or `trivy rootfs --format cyclonedx` / `trivy sbom` directly) and the vulnerability list for each.
2. Compare them: findings removed (in before, not after) and findings left (in after), counted by severity.
3. For each finding left, do the analysis of step 4 and take the why-not-upgraded reason from `references/library-blockers.json`.
4. Write `<id>-security-report` (PDF, or Markdown if no PDF tool is available) with these sections, in this order: summary (before and after counts by severity, how many still affect the app); what was fixed (changes in order, library changes); what is left and why (per library, then every finding with its status and reason); secrets (kind, location, length only); testing done; not covered; next steps; appendix of removed CVEs and the method.
5. Copy the after SBOM to `<id>-sbom.cdx.json` and add a `vulnerabilities` entry per finding left, with `analysis.state` / `justification` / `detail` as in the VEX table of `references/config-format.md`; copy the before SBOM to `<id>-baseline-sbom.cdx.json`.

Say in the reply that the report was made without the scripts, so the reader knows its layout may differ slightly.
