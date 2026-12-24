# SPDX-FileCopyrightText: 2025-2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT

"""Cloudflare API client."""

import ipaddress
import logging

import requests

logger = logging.getLogger(__name__)

CLOUDFLARE_IPS_URL = "https://api.cloudflare.com/client/v4/ips"


def _networks(ranges: list[str], version: int) -> set[str]:
    """Check the ranges and write them the way ufw prints them."""
    networks = {ipaddress.ip_network(r, strict=False) for r in ranges}
    if any(n.version != version or n.prefixlen == 0 for n in networks):
        raise RuntimeError(f"Cloudflare returned unusable IPv{version} ranges")
    return {str(n) for n in networks}


class CloudflareClient:
    """Fetches IP ranges from Cloudflare's API."""

    def __init__(self, api_key: str | None = None):
        self.session = requests.Session()
        if api_key:
            self.session.headers.update({"Authorization": f"Bearer {api_key}"})

    def get_ip_ranges(self, ip_types: list[str] | None = None) -> dict[str, set[str]]:
        """Fetch Cloudflare IP ranges. Returns dict mapping 'v4'/'v6' to IP sets."""
        if ip_types is None:
            ip_types = ["v4", "v6"]

        logger.info(f"Fetching Cloudflare IP ranges for: {ip_types}")

        response = self.session.get(CLOUDFLARE_IPS_URL, timeout=30)
        response.raise_for_status()
        data = response.json()

        if not data.get("success", False):
            errors = data.get("errors", ["Unknown"])
            raise RuntimeError(f"Cloudflare API error: {errors}")

        result = data.get("result", {})
        ip_ranges = {}

        if "v4" in ip_types and "ipv4_cidrs" in result:
            ip_ranges["v4"] = _networks(result["ipv4_cidrs"], 4)
            logger.info(f"Found {len(ip_ranges['v4'])} IPv4 ranges")

        if "v6" in ip_types and "ipv6_cidrs" in result:
            ip_ranges["v6"] = _networks(result["ipv6_cidrs"], 6)
            logger.info(f"Found {len(ip_ranges['v6'])} IPv6 ranges")

        # An incomplete answer must not look like "Cloudflare has no ranges":
        # the sync would then delete every rule it manages.
        for ip_type in ip_types:
            if not ip_ranges.get(ip_type):
                raise RuntimeError(f"Cloudflare returned no {ip_type} ranges")

        return ip_ranges
