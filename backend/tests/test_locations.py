"""Exact source locations (file, line, excerpt, last-modified) behind the graph hover/click views."""
import io
import json
import zipfile

from sentinel import engine
from sentinel.reposource import ZipSource


def _locs(res, pid):
    return res["packages"][pid]["locations"]


def _line_text(loc):
    return next(e["text"] for e in loc["excerpt"] if e["n"] == loc["line"])


def test_vulnerable_call_declaration_lock_and_imports(demo_result):
    locs = _locs(demo_result, "npm:lodash@4.17.15")
    kinds = [l["kind"] for l in locs]
    assert kinds[0] == "call"                                    # most important first
    call = locs[0]
    assert (call["file"], call["line"], call["symbol"]) == ("src/server.js", 16, "template")
    assert "GHSA-35jh-r3h4-6jhm" in call["findings"]
    assert "_.template(" in _line_text(call)
    decl = next(l for l in locs if l["kind"] == "declared")
    assert decl["file"] == "package.json" and '"lodash": "4.17.15"' in _line_text(decl)
    lock = next(l for l in locs if l["kind"] == "locked")
    assert lock["file"] == "package-lock.json" and '"node_modules/lodash"' in _line_text(lock)
    assert {l["file"] for l in locs if l["kind"] == "import"} == {"src/server.js", "src/routes/orders.js"}
    assert all(l["modified"] for l in locs)                      # DirSource records mtimes
    assert len(call["excerpt"]) == 7                             # 3 lines of context either side


def test_python_and_transitive_and_package_source(demo_result):
    yml = _locs(demo_result, "PyPI:pyyaml@5.3.1")
    assert yml[0]["kind"] == "call" and "yaml.full_load" in _line_text(yml[0])
    assert any(l["kind"] == "declared" and _line_text(l).startswith("PyYAML==5.3.1") for l in yml)
    qs = _locs(demo_result, "npm:qs@6.7.0")                      # transitive: only the lockfile entry
    assert qs and qs[0]["kind"] == "locked" and '"node_modules/qs"' in _line_text(qs[0])
    lodahs = _locs(demo_result, "npm:lodahs@1.0.0")              # suspicious package: its own risky lines
    assert lodahs[0]["kind"] == "signal" and lodahs[0]["file"] == "vendor/lodahs/index.js"
    assert "eval(" in _line_text(lodahs[0])


def test_every_package_is_located(demo_result):
    assert all(p["locations"] for p in demo_result["packages"].values())
    assert demo_result["coverage"]["file_times"]["package-lock.json"]


def test_excerpts_redact_secrets_and_zip_times_recorded():
    token = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("app/index.js", date_time=(2026, 9, 30, 12, 0, 0))
        zf.writestr(info, f"const GH = '{token}'\nconst _ = require('lodash')\n_.template('x')\n")
        zf.writestr(zipfile.ZipInfo("app/package.json", date_time=(2026, 9, 29, 8, 30, 0)),
                    json.dumps({"dependencies": {"lodash": "4.17.15"}}, indent=2))
        zf.writestr("app/package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"lodash": "4.17.15"}},
            "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
                                    "integrity": "sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A=="}}}, indent=2))
    res = engine.run_scan(ZipSource(buf.getvalue(), "t.zip"), offline=True)
    blob = json.dumps(res)
    assert token not in blob                                     # excerpts never carry the raw secret
    locs = res["packages"]["npm:lodash@4.17.15"]["locations"]
    imp = next(l for l in locs if l["kind"] in ("import", "call") and l["file"] == "index.js")
    assert imp["modified"] == "2026-09-30T12:00:00"             # ZIP entry timestamp
    assert any("ghp_" in e["text"] and "*" in e["text"] for e in imp["excerpt"])
    decl = next(l for l in locs if l["kind"] == "declared")
    assert decl["modified"] == "2026-09-29T08:30:00"


def test_graph_nodes_carry_hover_details(monkeypatch):
    import time
    from fastapi.testclient import TestClient
    from sentinel.app import app
    with TestClient(app) as c:
        h = {"X-Sentinel-Client": "test"}
        c.put("/api/settings", json={"offline_mode": True}, headers=h)
        sid = c.post("/api/demo/scan", headers=h).json()["scan_id"]
        for _ in range(300):
            if c.get(f"/api/scans/{sid}").json()["status"] not in ("queued", "running"):
                break
            time.sleep(0.1)
        g = c.get(f"/api/scans/{sid}/graph").json()
        lod = next(n for n in g["nodes"] if n["id"] == "npm:lodash@4.17.15")
        assert (lod["file"], lod["line"], lod["location_kind"]) == ("package.json", 12, "declared")
        assert lod["modified"] and lod["published"]
        assert lod["top_issue"]["id"] == "GHSA-35jh-r3h4-6jhm" and lod["has_call_site"] and lod["reach"] == "symbol_call"
        day = next(n for n in g["nodes"] if n["name"] == "dayjs")
        assert day["top_issue"] is None and day["provenance"] == "verified"
        root = next(n for n in g["nodes"] if n["type"] == "root" and n["name"] == "acme-orders-api")
        assert root["lockfile"] == "package-lock.json" and root["modified"]
