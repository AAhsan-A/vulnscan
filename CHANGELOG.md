# Changelog

All notable changes to vulnscan are recorded here.

## 1.6.5
- Refreshed the README: punchier header, quick-nav links, a quickstart block and a scanners-at-a-glance table.
- Renamed the dark theme in docs and comments to a neutral SOC-style description.

## 1.6.4
- Single-source package version exposed as `vulnscan.__version__`.
- New `/healthz` endpoint returning status and version, for uptime checks when hosted.
- Version shown in the console banner; `vulnscan version` command and `vulnscan-gui --version` flag added.
- Project metadata, authors and repository URLs completed for publishing.

## 1.6.3
- Credited co-author in README, LICENSE and package metadata.

## 1.6.2
- Repository prepared for GitHub: README with badges and a current screenshot gallery, MIT LICENSE, tidied root.

## 1.6.1
- Added a dev container and .gitignore so the project sets itself up in Codespaces.

## 1.6.0
- Reworked the entire console to a SOC-style dark theme, not only the network view.

## 1.5.1
- Configurable connection timeout (default raised) so slow or high-latency links are not misread as unreachable.

## 1.5.0
- Added the active web scanner (reflected XSS, error-based SQL injection, open redirect) and a radial network graph, bringing the total to 15 scanners.
