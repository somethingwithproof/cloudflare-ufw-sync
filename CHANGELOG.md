# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- The sync now recognizes the rules it added earlier, so ranges Cloudflare no
  longer uses are removed from the firewall.
- The `status` command counts the rules, using the configured port, protocol and
  comment. It exits with status 1 when it cannot read them, for example without
  root. Before, it showed 0 rules and reported success.
- A rule is only reported as deleted when `ufw` deleted it.
- An incomplete or unusable answer from Cloudflare stops the sync instead of
  removing rules. When a new rule could not be added, the old rules of the same
  IP version stay.
- `sync` fails with exit status 1 when `ufw` refused a change, and the daemon
  tries again after a minute. Before, both reported success, even when the
  firewall could not be enabled. With IPv6 turned off in `ufw`, IPv6 ranges are
  skipped with a warning.
- An invalid `default_policy` also fails the sync. Upper case is accepted.
- The protocol `any` works. `both`, which `ufw` rejects, now means `any`.

- A sync waits for another one that is still running, such as the daemon's.
  Overlapping syncs could remove each other's rules. It fails after two minutes.
- A request to Cloudflare that gets no answer for 30 seconds fails, so it can be
  tried again. Before, it could stop the daemon for good.

### Upgrading
- The first sync removes every rule that has the configured port, protocol and
  comment, and allows an address range Cloudflare does not use. That includes
  such rules you added by hand, and IPv6 rules when `ip_types` lists only `v4`.
  Give your own rules a different comment.
- If one of your rules allows exactly the same range as Cloudflare on this port,
  the tool takes it over, because `ufw` keeps only one of them.
- A rule that allows every address is not touched, and keeps the port open.
- A `default_policy` in upper case, such as `DENY`, was ignored before and now
  takes effect. Before the first sync, check that a `ufw` rule allows your own
  access, such as SSH.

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