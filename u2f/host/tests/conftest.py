import hashlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from harness import Direct, DirectDevice  # noqa: E402
from util import *  # noqa: E402,F401,F403


@pytest.fixture
def dev(tmp_path):
    d = Direct(rk_pages=4, tmpdir=str(tmp_path))
    yield d
    d.stop()


@pytest.fixture(params=[1, 2, 4])
def rkdev(request, tmp_path):
    d = Direct(rk_pages=request.param, tmpdir=str(tmp_path))
    yield d
    d.stop()
