# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.3.0] - 2026-12-21

### Added
- `detect_server.py`: works out the application server (JBoss / WildFly, WebLogic, WebSphere,
  Tomcat) from the app's deployment descriptors and pom.xml, and writes `<id>-server.json`.
  `scan.py` runs it on every war/ear/jar/folder target.
- `init_config.py` fills `server` from the detection; the version in production stays a TODO
  for the user to confirm.
- `build_report.py` lists an unconfirmed server as an open item, and warns when a config has
  no `server` and the JBoss default is used.

## [1.2.0] - 2026-12-21

### Changed
- The application server is no longer fixed to JBoss. A new config field `server`
  (`now` / `next`, default JBoss EAP 7.4 / JBoss EAP 8) fills `{server_now}` and `{server_next}`
  in the why-not-upgraded texts of `library-blockers.json`, so WebLogic, Tomcat and other apps
  get their own server named in the PDF and the VEX.
- Server-provided library hints now mention WebLogic shared libraries.

## [1.1.0] - 2026-12-21

### Changed
- `scan.sh` replaced by `scan.py`: every script is now Python, so the skill runs on Windows,
  macOS and Linux without bash.
- `build_report.py` finds Chrome and Edge in the standard Windows install folders, builds the
  file URL for the PDF step the cross-platform way, and uses the system temp folder.
- All files are read and written as UTF-8 on every platform.

### Added
- SKILL.md: "Without the scripts" fallback for tools that cannot run them, producing the same
  report sections by hand.
- README: Windows install and usage, folders for other AI tools (Codex, Gemini CLI).

## [1.0.0] - 2026-12-21

### Added
- `scan.sh`: scan a before or after state (CycloneDX SBOM, war/jar/ear, or folder of jars) with
  Trivy into a CycloneDX SBOM and vulnerability JSON, both states on the same database.
- `init_config.py`: project config skeleton from the scans, one VEX entry per remaining CVE; keeps
  existing analysis when rerun.
- `build_report.py`: per-app PDF report, CycloneDX SBOM with embedded VEX, baseline SBOM, and an
  optional summary PDF across apps; flags unanalysed findings and unclassified libraries.
- `library-blockers.json`: why-not-upgraded reasons for Spring 5.3, Spring Security 5.8,
  Spring Boot 2.7, Struts 6 / OGNL, Logback 1.2, Apache Axis 1, WSS4J 1.5, Apache Tiles.
- Documentation: README, SKILL.md, config reference, example config.
- MIT license.
