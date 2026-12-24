# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- The sync now recognizes the rules it added earlier, so ranges Cloudflare no
  longer uses are removed from the firewall.
- The `status` command counts the rules, using the configured port, protocol and
  comment.
- A rule is only reported as deleted when `ufw` deleted it.
- An incomplete or unusable answer from Cloudflare stops the sync instead of
  removing rules. When a new rule could not be added, the old rules of the same
  IP version stay.
- The protocol `any` works. `both`, which `ufw` rejects, now means `any`.

### Upgrading
- The first sync removes every rule with the configured port, protocol and
  comment whose source is not a current Cloudflare range. That includes rules
  you added by hand with the same comment, and IPv6 rules when `ip_types` lists
  only `v4`. Give your own rules a different comment. A rule of yours for the
  same port and exactly the same range is still taken over, because `ufw` keeps
  only one of them.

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