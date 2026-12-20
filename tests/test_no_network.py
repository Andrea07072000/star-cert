"""The verification code must work offline: no network module is imported by the package."""
import ast
from pathlib import Path

PKG = Path(__file__).resolve().parents[1] / "star_cert"
FORBIDDEN = {"socket", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "ssl"}


def test_package_imports_no_network_module():
    found = []
    for f in PKG.glob("*.py"):
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            found += [(f.name, n) for n in names if n.split(".")[0] in FORBIDDEN]
    assert not found, found
