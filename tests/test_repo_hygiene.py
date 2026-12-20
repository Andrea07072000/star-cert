"""Repository rules that keep certificates verifiable after a clone on any operating system."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_certified_examples_are_never_converted_on_checkout():
    rules = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert "examples/** -text" in rules, "without it, a Windows clone converts line endings and breaks the certified hashes"
