# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- The sync now recognizes the rules it added earlier, so ranges Cloudflare no
  longer uses are removed from the firewall. The `status` command counts them.
- A rule is only reported as deleted when `ufw` deleted it.
- An incomplete answer from Cloudflare stops the sync instead of removing rules.

## [0.1.0] - 2023-07-05

### Added
- Initial project structure
- Cloudflare API client for fetching IP ranges
- UFW manager for firewall rule management
- Configuration system with YAML support
- Command-line interface with multiple commands
- Systemd service integration
- Installation and uninstallation scripts
- Comprehensive documentation