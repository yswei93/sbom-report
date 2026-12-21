# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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
