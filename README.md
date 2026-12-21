# sbom-report

A [Claude Code](https://claude.com/claude-code) skill that produces a dependency security report set
for Java/Maven applications: CycloneDX SBOMs of the state before and after a remediation, a Trivy
scan of both, a VEX analysis of every remaining CVE, and a PDF report per application plus a summary
across applications.

The scripts also work on their own, without Claude.

## Contents

- [What you get](#what-you-get)
- [Requirements](#requirements)
- [Install](#install)
- [Usage with Claude Code](#usage-with-claude-code)
- [Usage without Claude](#usage-without-claude)
- [Repository layout](#repository-layout)
- [Standards](#standards)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)

## What you get

For each application, written flat into the output folder:

| File | Contents |
|---|---|
| `<id>-security-report.pdf` | Summary with before/after counts by severity; changes in order; library changes; every remaining finding with its status and why the library is not upgraded; secrets (location and length only); testing; what is not covered; next steps; appendix of removed CVEs and the method |
| `<id>-sbom.cdx.json` | CycloneDX SBOM of the fixed state, with the remaining vulnerabilities and their VEX analysis embedded |
| `<id>-baseline-sbom.cdx.json` | CycloneDX SBOM of the starting state |

With `--summary NAME`, also `NAME.pdf`: totals across all apps, per-app table, findings that still
affect an app, and the reasons the rest cannot be fixed by upgrading.

Each remaining finding is given:

- a **status** (CycloneDX VEX): affects the app, under investigation, fixed in the app, blocked by
  other controls, or not affected, with a one-line reason;
- a **why-not-upgraded category**: needs a newer Java / Jakarta EE, end-of-life library, no fix
  released, or fix only with paid support, with an explanation.

## Requirements

| Tool | Version | Used for |
|---|---|---|
| [Trivy](https://trivy.dev) | 0.50+ | Inventory and vulnerability matching |
| Python | 3.8+ | All scripts (standard library only) |
| Chrome, Chromium or Edge | any recent | HTML to PDF (headless). Found automatically in the standard install folders; otherwise set the `CHROME` environment variable to the executable |
| Maven + the project's JDK | | Only to build the SBOM from the pom |

Works on **Windows, macOS and Linux**; no bash needed.

| OS | Install Trivy | Python command |
|---|---|---|
| macOS | `brew install trivy` | `python3` |
| Windows | `winget install AquaSecurity.Trivy` or `scoop install trivy` | `python` or `py` |
| Linux | [trivy.dev install guide](https://trivy.dev) | `python3` |

## Install

The skill is a folder. Clone it where your AI tool looks for skills:

| Tool | Folder (all projects) |
|---|---|
| Claude Code | `~/.claude/skills/` (or `<project>/.claude/skills/` for one project) |
| Codex CLI, and other tools that follow the shared convention | `~/.agents/skills/` |
| Gemini CLI | `~/.gemini/skills/` |

`~` is your home folder: `C:\Users\<name>` on Windows.

macOS / Linux:

```bash
git clone https://github.com/yswei93/sbom-report.git ~/.claude/skills/sbom-report
```

Windows (PowerShell):

```powershell
git clone https://github.com/yswei93/sbom-report.git "$HOME\.claude\skills\sbom-report"
```

To use one copy from several tools, clone it once and link it into the other folders
(`ln -s` on macOS/Linux; `New-Item -ItemType Junction` in PowerShell on Windows).

To keep it per project instead, add it as a git submodule under `.claude/skills/sbom-report`.
Start a new session of your AI tool afterwards. In Claude Code, `/skills` lists it.

Update with `git -C ~/.claude/skills/sbom-report pull`.

## Usage with an AI coding tool

Ask in plain words, in the project you want the report for:

> Create the SBOM report for this project: before is the master branch, after is cve-fixes.
> Put the files in ~/reports.

or call it by name (`/sbom-report` in Claude Code). The tool follows [SKILL.md](SKILL.md): builds or scans both
states, writes the project config, analyses each remaining CVE against the code, fills in the
reasons, builds the PDFs, and checks them before reporting back.

For several applications at once, name them all and ask for a summary.

SKILL.md follows the open Agent Skills format, so other tools that read `SKILL.md` can use it too;
it has been tested in Claude Code. Where the scripts cannot run, SKILL.md tells the tool how to
produce the same report sections by hand.

## Usage without an AI tool

The same commands work on every OS; use `python3` on macOS/Linux and `python` on Windows, and
write `S` as `$HOME\.claude\skills\sbom-report\scripts` in PowerShell (`$S\scan.py`).

```bash
S=~/.claude/skills/sbom-report/scripts

# 1. Scan both states (an SBOM from the build, a war/jar, or a folder of jars)
python3 $S/scan.py orders-service before old/orders.war    work/scans
python3 $S/scan.py orders-service after  target/bom.json   work/scans

# 2. Create the config: one entry per remaining CVE, marked TODO
python3 $S/init_config.py orders-service work/scans work/orders-service.json

# 3. Edit work/orders-service.json: replace each TODO with a status and reason,
#    fill in steps, testing, follow_ups (see references/config-format.md)

# 4. Build the report set
python3 $S/build_report.py --config work/orders-service.json --out reports --org "Example Corp"
```

Several apps and a summary:

```bash
python3 $S/build_report.py --config work/app-a.json --config work/app-b.json --out reports --org "Example Corp" --summary Example-security-summary
```

`build_report.py` lists any finding still not analysed and any library without a reason; the
report is final when it lists none.

| Option | Meaning |
|---|---|
| `--config FILE` | Project config; repeat for several apps |
| `--out DIR` | Output folder |
| `--org NAME` | Organisation name for titles |
| `--date YYYY-MM-DD` | Report date (default: today) |
| `--summary NAME` | Also write `NAME.pdf` across all configs |
| `--summary-notes FILE` | Extra sections for the summary, see the config reference |
| `--blockers FILE` | More why-not-upgraded entries, merged over the shared file |
| `--html-dir DIR` | Keep the intermediate HTML |

## Repository layout

```
sbom-report/
├── SKILL.md                         instructions Claude follows
├── README.md                        this file
├── CHANGELOG.md
├── scripts/
│   ├── scan.py                      Trivy scan of one state -> SBOM + vulnerability JSON
│   ├── detect_server.py             application server from the app's descriptors
│   ├── init_config.py               config skeleton from the scans; safe to rerun
│   └── build_report.py              PDFs and CycloneDX files
├── references/
│   ├── config-format.md             every config field, VEX statuses, categories
│   └── library-blockers.json        shared why-not-upgraded reasons per library
└── examples/
    └── example-app.json             a filled-in config (illustrative)
```

`library-blockers.json` grows as you classify libraries; contributions of general reasons
(that hold for any project) are welcome.

## Standards

- **SBOM**: [CycloneDX](https://cyclonedx.org/specification/overview/) JSON (spec version as
  written by Trivy or the CycloneDX Maven plugin, 1.5+).
- **Vulnerability exploitability (VEX)**: CycloneDX `vulnerabilities[].analysis` with `state`,
  `justification` and `response`, following the
  [CycloneDX VEX guidance](https://cyclonedx.org/capabilities/vex/).
- **Severity and scores**: as published by GitHub Advisory / NVD; CVSS v3 base score.
- The SBOM files can be loaded into Dependency-Track or any CycloneDX-aware tool.

## Security

- Secret **values** never go into a config, report or SBOM: only the kind, location and length.
- Scan folders and configs describe your applications' weaknesses. Keep them, and the generated
  reports, out of public repositories; this repository holds only the tool.
- The example config is illustrative; its CVE analysis is not a statement about any real system.

## Contributing

Issues and pull requests welcome. Keep the scripts on the Python standard library and working on Windows, macOS and Linux, and record
changes in [CHANGELOG.md](CHANGELOG.md) following [Keep a Changelog](https://keepachangelog.com/).

## License

[MIT](LICENSE)
