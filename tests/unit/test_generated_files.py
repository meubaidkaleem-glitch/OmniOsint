"""Generated artefacts must match their sources (ADR-014: OpenAPI is the contract)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from omniosint.api.app import create_app
from omniosint.core.config import load_settings

ROOT = Path(__file__).resolve().parents[2]


def test_frontend_api_contract_is_current() -> None:
    committed = json.loads((ROOT / "frontend/src/api/openapi.json").read_text(encoding="utf-8"))
    current = create_app(load_settings(use_files=False), manage_lifespan=False).openapi()
    assert committed == json.loads(json.dumps(current)), (
        "frontend/src/api/openapi.json is out of date. Run:\n"
        "  omniosint openapi -o frontend/src/api/openapi.json\n"
        "  (cd frontend && npm run gen:api)"
    )


def test_generated_provider_docs_are_current() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/dev/gen_docs.py"), "--check", "providers"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_readme_counts_match_the_catalogue() -> None:
    """The README's provider figures come from the catalogue, not from memory."""
    from omniosint.providers.catalog import load_catalogue

    catalogue = load_catalogue()
    collecting = [
        entry
        for entry in catalogue.providers
        if entry.status == "available" and entry.category != "ai_models"
    ]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    notes = (ROOT / "docs/RELEASE_NOTES.md").read_text(encoding="utf-8")
    assert f"**Providers**: {len(collecting)} integrated" in readme
    assert f"A catalogue of {len(catalogue.providers)} data sources" in readme
    free = [entry for entry in collecting if entry.auth == "none"]
    assert f"**{len(collecting)} integrated providers**, {len(free)} of them" in notes


def test_nothing_shipped_is_strong_copyleft_or_unlicensed() -> None:
    """Licence policy for 1.0.0 (docs/DEPENDENCIES.md, Licence review)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("gen_docs", ROOT / "scripts/dev/gen_docs.py")
    assert spec is not None and spec.loader is not None
    gen_docs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_docs)

    family = gen_docs.licence_family
    assert family("MIT OR Apache-2.0 OR LGPL-2.1-or-later") == "permissive"
    assert family("GPL-3.0-only") == "strong copyleft"
    assert family("LGPL-2.1") == "weak copyleft"
    assert family("(MIT OR Apache-2.0) AND Unicode-3.0") == "permissive"
    assert family("Proprietary") == "unknown"

    flagged = gen_docs.licence_review_rows()
    assert not [row for row in flagged if family(row[3]) in ("strong copyleft", "unknown")]
