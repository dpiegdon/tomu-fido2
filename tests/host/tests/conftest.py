# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
import hashlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from harness import Direct, DirectDevice  # noqa: E402
from util import *  # noqa: E402,F401,F403


@pytest.fixture(autouse=True)
def _protocol_1():
    """Every test starts with PIN protocol 1 for the helpers (PP)."""
    PP.use(1)
    yield
    PP.use(1)


@pytest.fixture(params=[1, 2])
def proto(request):
    """Run the test with each PIN/UV auth protocol for the helpers (PP):
    tokens, pinUvAuthParams, hmac-secret and credential management."""
    PP.use(request.param)
    return request.param


@pytest.fixture
def dev(tmp_path):
    d = Direct(rk_pages=4, tmpdir=str(tmp_path))
    yield d
    d.stop()


@pytest.fixture(params=[2, 4, 8])
def rkdev(request, tmp_path):
    d = Direct(rk_pages=request.param, tmpdir=str(tmp_path))
    yield d
    d.stop()
