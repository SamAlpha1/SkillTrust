# Changelog

All notable changes to SkillTrust are documented in this file.

## [Unreleased]

### Added

- Dedicated tests for ST002-ST007 and a rules reference for ST001-ST007 (`docs/rules-st001-st007.md`); first released version for those seven rules remains explicitly UNVERIFIED.

- ST008 detection for invisible Unicode tag payloads in scanned content.
- ST009 detection for instruction-like text hidden in HTML comments (invisible in rendered markdown, readable by the agent).
- ST308/ST309 detection for MCP servers launched through a shell interpreter (`bash -c`, `powershell -Command`, `cmd /c`) or as a privileged Docker container.

## [0.2.0]

### Added

- Pre-commit hook support.
