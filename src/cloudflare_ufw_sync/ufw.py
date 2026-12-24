# SPDX-FileCopyrightText: 2025-2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT

"""UFW firewall management."""

import ipaddress
import logging
import os
import re
import subprocess

logger = logging.getLogger(__name__)

# "[ 2] 443/tcp      ALLOW IN    203.0.113.0/24      # Cloudflare IP"
RULE = re.compile(
    r"^\[\s*\d+\]\s+(?P<to>\S+)\s+ALLOW IN\s+(?P<source>\S+)\s+# (?P<comment>.*?)\s*$"
)


class UFWManager:
    """Manages UFW rules for Cloudflare IP ranges."""

    def __init__(
        self, port: int = 443, proto: str = "tcp", comment: str = "Cloudflare IP"
    ):
        self.port = port
        # config/default.yml used to offer "both", which ufw calls "any".
        self.proto = "any" if proto == "both" else proto
        # ufw prints "443" for a rule that covers any protocol.
        self.target = str(port) if self.proto == "any" else f"{port}/{proto}"
        self.comment = comment.strip() or "Cloudflare IP"
        # What went wrong since the caller last emptied this list.
        self.errors: list[str] = []
        self._check_ufw_installed()

    def _check_ufw_installed(self) -> None:
        try:
            subprocess.run(["which", "ufw"], check=True, capture_output=True)
        except subprocess.CalledProcessError as e:
            raise RuntimeError("UFW is not installed") from e

    def _run_ufw(self, args: list[str]) -> tuple[bool, str]:
        cmd = ["ufw", *args]
        logger.debug(f"Running: {' '.join(cmd)}")
        try:
            # ufw translates its output, so ask for the English text we parse.
            result = subprocess.run(
                cmd,
                check=True,
                capture_output=True,
                text=True,
                env={**os.environ, "LC_ALL": "C"},
            )
            return True, result.stdout
        except subprocess.CalledProcessError as e:
            if "IPv6 support not enabled" in e.stderr:
                # With IPV6=no, ufw needs no IPv6 rules.
                logger.warning(f"Skipped, IPv6 is off in ufw: {' '.join(args)}")
            else:
                self._failed(f"ufw {' '.join(args)}: {e.stderr.strip()}")
            return False, e.stderr

    def _failed(self, message: str) -> None:
        logger.error(message)
        self.errors.append(message)

    def get_existing_rules(self) -> dict[str, set[str]]:
        """Get existing Cloudflare rules from UFW."""
        success, output = self._run_ufw(["status", "numbered"])
        if not success:
            return {"v4": set(), "v6": set()}

        ip_ranges: dict[str, set[str]] = {"v4": set(), "v6": set()}

        for line in output.splitlines():
            match = RULE.match(line)
            if (
                not match
                or match["to"] != self.target
                or match["comment"] != self.comment
            ):
                continue

            try:
                network = ipaddress.ip_network(match["source"])
            except ValueError:
                logger.warning(f"Invalid IP in UFW rule: {match['source']}")
                continue
            ip_ranges[f"v{network.version}"].add(str(network))

        return ip_ranges

    def _rule(self, ip_range: str) -> list[str]:
        return [
            "allow",
            "proto",
            self.proto,
            "from",
            ip_range,
            "to",
            "any",
            "port",
            str(self.port),
        ]

    def add_rule(self, ip_range: str) -> bool:
        success, _ = self._run_ufw([*self._rule(ip_range), "comment", self.comment])
        if success:
            logger.info(f"Added rule for {ip_range}")
        return success

    def delete_rule(self, ip_range: str) -> bool:
        # Without --force, ufw waits for a confirmation, reads none, and exits 0
        # with the rule still in place.
        success, output = self._run_ufw(["--force", "delete", *self._rule(ip_range)])
        if not success:
            return False
        if "Rule deleted" not in output:
            self._failed(f"Rule for {ip_range} not deleted: {output.strip()}")
            return False
        logger.info(f"Deleted rule for {ip_range}")
        return True

    def sync_rules(self, ip_ranges: dict[str, set[str]]) -> tuple[int, int]:
        """Sync UFW rules with Cloudflare IPs. Returns (added, removed) counts.

        Outdated rules stay when a new one could not be added, so that a failed
        sync never leaves the port closed to Cloudflare.
        """
        existing = self.get_existing_rules()
        added = removed = 0

        for ip_type, current in existing.items():
            wanted = ip_ranges.get(ip_type, set())
            results = [self.add_rule(ip_range) for ip_range in wanted - current]
            added += sum(results)
            if not all(results):
                logger.warning(f"Kept outdated {ip_type} rules: not all were added")
                continue
            removed += sum(self.delete_rule(r) for r in current - wanted)

        logger.info(f"Sync: {added} added, {removed} removed")
        return added, removed

    def set_policy(self, policy: str) -> bool:
        policy = policy.lower()
        if policy not in ("allow", "deny", "reject"):
            self._failed(f"Invalid policy: {policy}")
            return False
        success, _ = self._run_ufw(["default", policy, "incoming"])
        return success

    def ensure_enabled(self) -> bool:
        success, output = self._run_ufw(["status", "verbose"])
        if "Status: active" in output:
            return True
        success, _ = self._run_ufw(["--force", "enable"])
        return success
