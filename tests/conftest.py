from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--real-scanners", action="store_true", help="run installed offline Docker scanners"
    )
