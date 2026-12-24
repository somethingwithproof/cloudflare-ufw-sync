# SPDX-FileCopyrightText: 2025-2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT

"""Unit tests for UFWManager.

No ufw command runs here. STATUS was copied from ufw 0.36.2, so the parser is
tested against what ufw prints. tests/integration covers the real command.
"""

import subprocess
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_ufw_sync.ufw import UFWManager

STATUS = """Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere                  
[ 2] 443/tcp                    ALLOW IN    198.51.100.0/24            # Cloudflare IP
[ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)             
[10] 443/tcp                    ALLOW IN    2001:db8::/32              # Cloudflare IP
"""  # noqa: W291


def rule(to="443/tcp", action="ALLOW IN", source="203.0.113.0/24", comment=None):
    comment = "Cloudflare IP" if comment is None else comment
    return f"[ 1] {to:<26} {action:<11} {source:<26} # {comment}\n"


@pytest.fixture
def run():
    """Replace subprocess.run, and let the check for ufw itself succeed."""
    with patch("cloudflare_ufw_sync.ufw.subprocess.run") as mock:
        mock.return_value = MagicMock(stdout="")
        yield mock


@pytest.fixture
def ufw(run):
    manager = UFWManager()
    run.reset_mock()
    return manager


def answers(run, *outputs):
    """Give each ufw call its output; an exception is raised instead."""
    run.side_effect = [
        o if isinstance(o, Exception) else MagicMock(stdout=o) for o in outputs
    ]


def failure(message="ERROR: You need to be root to run this script"):
    return subprocess.CalledProcessError(1, "ufw", stderr=message)


def commands(run):
    return [" ".join(call.args[0]) for call in run.call_args_list]


def test_missing_ufw_is_reported(run):
    run.side_effect = subprocess.CalledProcessError(1, "which")
    with pytest.raises(RuntimeError, match="not installed"):
        UFWManager()


def test_existing_rules_are_read_from_real_output(run, ufw):
    answers(run, STATUS)
    assert ufw.get_existing_rules() == {
        "v4": {"198.51.100.0/24"},
        "v6": {"2001:db8::/32"},
    }


@pytest.mark.parametrize(
    "line",
    [
        rule(to="80/tcp"),
        rule(to="443/udp"),
        rule(to="8443/tcp"),
        rule(action="DENY IN"),
        rule(action="ALLOW OUT"),
        rule(comment="Cloudflare IP (staging)"),
        rule(comment="not a Cloudflare IP"),
        rule(source="Anywhere"),
        "[ 1] 443/tcp                    ALLOW IN    203.0.113.0/24\n",
        "[ 1] nonsense # Cloudflare IP\n",
    ],
)
def test_rules_we_do_not_manage_are_ignored(run, ufw, line):
    answers(run, line)
    assert ufw.get_existing_rules() == {"v4": set(), "v6": set()}


def test_unreadable_status_gives_no_rules(run, ufw):
    answers(run, failure())
    assert ufw.get_existing_rules() == {"v4": set(), "v6": set()}


def test_ufw_is_asked_for_untranslated_output(run, ufw):
    answers(run, STATUS)
    ufw.get_existing_rules()
    assert run.call_args.kwargs["env"]["LC_ALL"] == "C"


def test_add_rule(run, ufw):
    answers(run, "Rule added\n")
    assert ufw.add_rule("203.0.113.0/24") is True
    assert commands(run) == [
        "ufw allow proto tcp from 203.0.113.0/24 to any port 443 comment Cloudflare IP"
    ]


def test_add_rule_failure(run, ufw):
    answers(run, failure())
    assert ufw.add_rule("203.0.113.0/24") is False


def test_delete_rule_names_the_exact_rule(run, ufw):
    answers(run, "Rule deleted\n")
    assert ufw.delete_rule("203.0.113.0/24") is True
    assert commands(run) == [
        "ufw --force delete allow proto tcp from 203.0.113.0/24 to any port 443"
    ]


@pytest.mark.parametrize(
    "answer",
    [
        "Could not delete non-existent rule\n",
        "Proceed with operation (y|n)? Aborted\n",
        failure(),
    ],
)
def test_delete_rule_reports_a_rule_that_stays(run, ufw, answer):
    answers(run, answer)
    assert ufw.delete_rule("203.0.113.0/24") is False


def test_sync_adds_new_ranges_and_removes_old_ones(run, ufw):
    answers(run, STATUS, "Rule added\n", "Rule deleted\n")
    wanted = {"v4": {"203.0.113.0/24"}, "v6": {"2001:db8::/32"}}
    assert ufw.sync_rules(wanted) == (1, 1)
    status, add, delete = commands(run)
    assert status == "ufw status numbered"
    assert "203.0.113.0/24" in add
    assert "delete" in delete and "198.51.100.0/24" in delete


def test_sync_changes_nothing_when_rules_match(run, ufw):
    answers(run, STATUS)
    assert ufw.sync_rules({"v4": {"198.51.100.0/24"}, "v6": {"2001:db8::/32"}}) == (
        0,
        0,
    )


def test_outdated_rules_stay_when_a_new_one_cannot_be_added(run, ufw):
    answers(run, STATUS, failure())
    wanted = {"v4": {"203.0.113.0/24"}, "v6": {"2001:db8::/32"}}
    assert ufw.sync_rules(wanted) == (0, 0)
    assert not any("delete" in command for command in commands(run))


def test_failed_deletion_is_not_counted(run, ufw):
    answers(run, STATUS, "Could not delete non-existent rule\n")
    assert ufw.sync_rules({"v4": set(), "v6": {"2001:db8::/32"}}) == (0, 0)


def test_blank_comment_falls_back_to_the_default(run):
    assert UFWManager(comment=" ").comment == "Cloudflare IP"


@pytest.mark.parametrize("proto", ["any", "both"])
def test_rules_for_any_protocol_are_recognized(run, proto):
    ufw = UFWManager(proto=proto, comment="Cloudflare IP ")
    answers(run, rule(to="443"))
    assert ufw.get_existing_rules()["v4"] == {"203.0.113.0/24"}
    answers(run, "Rule added\n")
    ufw.add_rule("203.0.113.0/24")
    assert " proto any " in commands(run)[-1]


def test_set_policy(run, ufw):
    answers(run, "ok", failure())
    assert ufw.set_policy("deny") is True
    assert ufw.set_policy("deny") is False
    assert ufw.set_policy("nope") is False
    assert commands(run) == ["ufw default deny incoming"] * 2


def test_ensure_enabled(run, ufw):
    answers(run, "Status: active")
    assert ufw.ensure_enabled() is True
    answers(run, "Status: inactive", "enabled")
    assert ufw.ensure_enabled() is True
    answers(run, "Status: inactive", failure())
    assert ufw.ensure_enabled() is False
    assert len(ufw.errors) == 1


def test_errors_are_collected(run, ufw):
    answers(run, failure("ERROR: Bad port\n"))
    ufw.add_rule("203.0.113.0/24")
    assert len(ufw.errors) == 1
    assert ufw.errors[0].endswith("ERROR: Bad port")


def test_ipv6_turned_off_is_not_an_error(run, ufw):
    answers(run, failure("ERROR: IPv6 support not enabled\n"))
    assert ufw.add_rule("2001:db8::/32") is False
    assert ufw.errors == []


def test_policy_in_upper_case(run, ufw):
    assert ufw.set_policy("DENY") is True
    assert commands(run) == ["ufw default deny incoming"]
