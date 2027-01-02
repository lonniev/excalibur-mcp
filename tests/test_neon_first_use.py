"""First use of the domain tables: no query may overtake the DDL.

Two requests can arrive while the process is still starting. If the second one
queries before the first has finished creating the tables, it fails on a missing
table and then works on retry.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from types import SimpleNamespace

from excalibur_mcp.db import neon


class _Vault:
    """Yields on every statement, so concurrent callers interleave."""

    _schema_prefix = "op."

    def __init__(self) -> None:
        self.sql: list[str] = []

    def _t(self, table: str) -> str:
        return f"op.{table}"

    async def _execute(self, query: str, params: list | None = None) -> dict:
        self.sql.append(query)
        await asyncio.sleep(0)
        return {"rows": []}


async def test_concurrent_first_queries_wait_for_the_schema(monkeypatch) -> None:
    vault = _Vault()

    async def get_vault() -> _Vault:
        return vault

    monkeypatch.setitem(
        sys.modules, "excalibur_mcp.server", SimpleNamespace(runtime=SimpleNamespace(vault=get_vault))
    )
    # A private copy of the module, so this is a first use whatever ran before.
    spec = importlib.util.spec_from_file_location("_fresh_neon", neon.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)

    await asyncio.gather(
        fresh.execute("SELECT 1 FROM posts WHERE id = $1", "a"),
        fresh.fetch("SELECT 2 FROM posts WHERE id = $1", "b"),
    )

    # Both ran last, on qualified names, and the DDL ran exactly once.
    assert sorted(vault.sql[-2:]) == [
        "SELECT 1 FROM op.posts WHERE id = $1",
        "SELECT 2 FROM op.posts WHERE id = $1",
    ]
    creates = [q for q in vault.sql if q.startswith("CREATE TABLE")]
    assert creates
    assert len(creates) == len(set(creates))
