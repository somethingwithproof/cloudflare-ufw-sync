#!/bin/sh
# SPDX-FileCopyrightText: 2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT
#
# Run the integration tests against real ufw in a throwaway container, so the
# firewall of this machine is never touched.
set -eu
cd "$(dirname "$0")/.."
exec docker run --rm --cap-add NET_ADMIN -v "$PWD:/src:ro" python:3.13-slim sh -ec '
  apt-get update -qq
  apt-get install -y -qq ufw >/dev/null
  cp -r /src /work
  cd /work
  pip install -q --root-user-action=ignore -e ".[dev]"
  UFW_INTEGRATION=1 pytest --no-cov tests/integration
'
