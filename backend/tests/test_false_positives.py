"""Regression tests for false positives / misses found by cross-checking a real pnpm + FastAPI monorepo scan."""
from helpers import make_zip, parse_files

from sentinel import provenance as prov
from sentinel.analyzers.heuristics import typosquat_target
from sentinel.analyzers.hygiene import scan_secrets
from sentinel.reposource import ZipSource

PNPM_WS = {
    "pnpm-workspace.yaml": "packages:\n  - 'apps/*'\n  - 'packages/*'\n",
    "package.json": {"name": "mono", "private": True, "devDependencies": {"typescript": "^5.6.0"}},
    "apps/web/package.json": {"name": "@mono/web", "dependencies": {"@mono/core": "workspace:*", "react": "^18.3.1"}},
    "packages/core/package.json": {"name": "@mono/core", "version": "0.1.0", "dependencies": {"maplibre-gl": "^5.24.0"}},
    "pnpm-lock.yaml": """lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      typescript:
        specifier: ^5.6.0
        version: 5.6.3
  apps/web:
    dependencies:
      '@mono/core':
        specifier: workspace:*
        version: link:../../packages/core
      react:
        specifier: ^18.3.1
        version: 18.3.1
  packages/core:
    dependencies:
      maplibre-gl:
        specifier: ^5.24.0
        version: 5.24.0
packages:
  typescript@5.6.3:
    resolution: {integrity: sha512-A}
  react@18.3.1:
    resolution: {integrity: sha512-B}
  maplibre-gl@5.24.0:
    resolution: {integrity: sha512-C}
snapshots:
  typescript@5.6.3: {}
  react@18.3.1: {}
  maplibre-gl@5.24.0: {}
""",
}


def test_pnpm_workspace_members_are_locked_not_floating():
    ctx, _ = parse_files(PNPM_WS)
    pk = ctx.graph.packages
    for pid in ("npm:typescript@5.6.3", "npm:react@18.3.1", "npm:maplibre-gl@5.24.0"):
        assert pid in pk and pk[pid].version_exact
    # the workspace package is a node, linked to its own dependencies
    ws = [p for p in pk.values() if p.name == "@mono/core"]
    assert ws and ws[0].source_type == "workspace"
    assert "npm:maplibre-gl@5.24.0" in ctx.graph.edges[ws[0].id]
    # no 'missing lockfile' / 'not pinned' noise for members covered by the root pnpm-lock.yaml
    assert not ctx.missing_lockfiles
    assert not [u for u in ctx.unpinned if u.get("ecosystem", "npm") == "npm"], ctx.unpinned
    assert not any(p.version is None for p in pk.values() if p.ecosystem == "npm")


def test_scoped_typosquat_only_on_scope_lookalikes():
    assert typosquat_target("npm", "@mono/core") is None
    assert typosquat_target("npm", "@capacitor/core") is None
    assert typosquat_target("npm", "@types/react") is None
    assert typosquat_target("npm", "@bable/core") is not None
    assert typosquat_target("npm", "lodahs") is not None
    assert typosquat_target("PyPI", "reqeusts") is not None


def test_provenance_errors_are_not_called_tampering():
    assert not prov._is_tamper_signal("Bundle verification is only supported for DSSE envelopes of version 0.2")
    assert not prov._is_tamper_signal("unknown media type application/vnd.dev.sigstore.bundle.v0.3.1+json")
    assert not prov._is_tamper_signal("connection reset")
    assert prov._is_tamper_signal("Signature is invalid for input")
    assert prov._is_tamper_signal("artifact digest does not match")


COMPOSE = """services:
  db:
    environment:
      POSTGRES_PASSWORD: postgres
  minio:
    environment:
      MINIO_ROOT_PASSWORD: ecopulse-secret
  api:
    environment:
      DATABASE_URL: postgresql+psycopg://postgres:postgres@db:5432/app
      JWT_SECRET: ${JWT_SECRET:-change-me-in-production-please-0123456789}
      ANTHROPIC_API_KEY: ${ANTHROPIC_API_KEY:-}
"""


def _secrets(files):
    return {(f["file"], f["line"]): f for f in scan_secrets(ZipSource(make_zip(files)))}


def test_secret_scanner_catches_fallbacks_and_downgrades_defaults():
    s = _secrets({
        "docker-compose.yml": COMPOSE,
        "web/AuthForm.tsx": '  autoComplete={mode === "login" ? "current-password" : "new-password"}\n',
        "backend/tests/test_api.py": '    password = "ecopulse-demo-pw"\n',
        "backend/alembic.ini": "sqlalchemy.url = driver://user:pass@localhost/dbname\n",
        ".env.example": "JWT_SECRET=replace-with-a-long-random-value\n",
    })
    jwt = s[("docker-compose.yml", 11)]
    assert jwt["signal"] == "secret_fallback_secret" and jwt["severity"] == "high"
    assert s[("docker-compose.yml", 7)]["severity"] == "medium"           # MINIO_ROOT_PASSWORD literal
    assert s[("docker-compose.yml", 4)]["severity"] == "low"              # POSTGRES_PASSWORD: postgres
    assert s[("docker-compose.yml", 10)]["severity"] == "low"             # postgres:postgres@db URL
    assert ("docker-compose.yml", 12) not in s                            # empty fallback is fine
    assert not any(k[0] == "web/AuthForm.tsx" for k in s)                 # autocomplete tokens
    assert all(f["severity"] == "low" for k, f in s.items() if k[0].startswith("backend/"))
    assert not any(k[0] == ".env.example" for k in s)


def test_code_fallback_secret():
    s = _secrets({"app/config.py": 'import os\nKEY = os.getenv("SIGNING_KEY", "s3cr3t-value-123")\nURL = os.getenv("DB_URL", "sqlite:///x.db")\n'})
    assert [f["signal"] for f in s.values()] == ["secret_fallback_secret"]
