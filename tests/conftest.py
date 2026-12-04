from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def target() -> Path:
    return FIXTURES / "target"
