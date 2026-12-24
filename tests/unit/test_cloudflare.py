# SPDX-FileCopyrightText: 2025-2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT

"""
Tests for the cloudflare module.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from cloudflare_ufw_sync.cloudflare import CloudflareClient


class TestCloudflareClient:
    """Tests for the CloudflareClient class."""

    def test_init(self):
        """Test initialization."""
        client = CloudflareClient()
        assert "Authorization" not in client.session.headers

        client = CloudflareClient("test-key")
        assert client.session.headers.get("Authorization") == "Bearer test-key"

    @patch("requests.Session.get")
    def test_get_ip_ranges_success(self, mock_get):
        """Test getting IP ranges successfully."""
        # Mock response
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "success": True,
            "result": {
                "ipv4_cidrs": ["192.0.2.0/24", "198.51.100.0/24"],
                "ipv6_cidrs": ["2001:db8::/32", "2001:db8:1::/48"],
            },
        }
        mock_get.return_value = mock_response

        # Test
        client = CloudflareClient()
        result = client.get_ip_ranges()

        # Verify
        assert isinstance(result, dict)
        assert "v4" in result
        assert "v6" in result
        assert result["v4"] == {"192.0.2.0/24", "198.51.100.0/24"}
        assert result["v6"] == {"2001:db8::/32", "2001:db8:1::/48"}

    @patch("requests.Session.get")
    def test_get_ip_ranges_filter_type(self, mock_get):
        """Test getting only specific IP type."""
        # Mock response
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "success": True,
            "result": {
                "ipv4_cidrs": ["192.0.2.0/24", "198.51.100.0/24"],
                "ipv6_cidrs": ["2001:db8::/32", "2001:db8:1::/48"],
            },
        }
        mock_get.return_value = mock_response

        # Test with only v4
        client = CloudflareClient()
        result = client.get_ip_ranges(["v4"])

        # Verify
        assert "v4" in result
        assert "v6" not in result
        assert result["v4"] == {"192.0.2.0/24", "198.51.100.0/24"}

    @pytest.mark.parametrize(
        "result",
        [
            {},
            {"ipv4_cidrs": ["192.0.2.0/24"]},
            {"ipv4_cidrs": [], "ipv6_cidrs": ["2001:db8::/32"]},
        ],
    )
    @patch("requests.Session.get")
    def test_incomplete_answer_is_an_error(self, mock_get, result):
        """A missing or empty list would make the sync delete good rules."""
        mock_get.return_value.json.return_value = {"success": True, "result": result}
        with pytest.raises(RuntimeError, match=r"returned no v[46] ranges"):
            CloudflareClient().get_ip_ranges()

    @patch("requests.Session.get")
    def test_ranges_are_written_like_ufw_prints_them(self, mock_get):
        """Otherwise the sync would add and delete the same rule."""
        mock_get.return_value.json.return_value = {
            "success": True,
            "result": {
                "ipv4_cidrs": ["192.0.2.1/24"],
                "ipv6_cidrs": ["2001:DB8:0::/32"],
            },
        }
        assert CloudflareClient().get_ip_ranges() == {
            "v4": {"192.0.2.0/24"},
            "v6": {"2001:db8::/32"},
        }

    @pytest.mark.parametrize("bad", ["garbage", "0.0.0.0/0", "2001:db8::/32"])
    @patch("requests.Session.get")
    def test_unusable_ranges_are_an_error(self, mock_get, bad):
        mock_get.return_value.json.return_value = {
            "success": True,
            "result": {"ipv4_cidrs": ["192.0.2.0/24", bad]},
        }
        with pytest.raises((RuntimeError, ValueError)):
            CloudflareClient().get_ip_ranges(["v4"])

    @patch("requests.Session.get")
    def test_get_ip_ranges_error(self, mock_get):
        """Test handling API errors."""
        # Mock response with error
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "success": False,
            "errors": ["Rate limit exceeded"],
        }
        mock_get.return_value = mock_response

        # Test
        client = CloudflareClient()
        with pytest.raises(RuntimeError, match="Cloudflare API error"):
            client.get_ip_ranges()

    @patch("requests.Session.get")
    def test_get_ip_ranges_http_error(self, mock_get):
        """Test handling HTTP errors."""
        # Mock HTTP error
        mock_get.side_effect = requests.RequestException("Connection error")

        # Test
        client = CloudflareClient()
        with pytest.raises(requests.RequestException, match="Connection error"):
            client.get_ip_ranges()
