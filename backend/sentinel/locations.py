"""Where does a package live in the repository? Exact file + line + a short, redacted code excerpt.

For every package we record (bounded):
  * declared - the manifest line that asks for it (package.json, requirements.txt, pyproject, pom.xml ...)
  * locked   - the lockfile entry that pins it (package-lock, yarn.lock, poetry.lock, Cargo.lock ...)
  * import   - application source lines that import it
  * call     - lines that call an advisory-named (vulnerable) symbol
Each location carries the file's last-modification time when the input records it, and an excerpt of a
few lines around the target line. Excerpts pass the secret redactor, because the uploaded files are not
kept after the scan - only these small excerpts are.
"""
from __future__ import annotations

import posixpath
import re
from typing import Optional
from urllib.parse import unquote

from .analyzers.hygiene import SECRET_RULES, redact
from .parsers.base import norm_pypi
from .reposource import RepoSource

CONTEXT = 3
MAX_LOCATIONS = 8
MAX_LINE = 240


class Locator:
    def __init__(self, src: RepoSource):
        self.src = src
        self._lines: dict[str, Optional[list[str]]] = {}
        self._index: dict[str, dict[str, int]] = {}
        self._mtime: dict[str, Optional[str]] = {}

    # ------------------------------------------------------------------ files
    def lines(self, path: str) -> Optional[list[str]]:
        if path not in self._lines:
            text = self.src.read_text(path, 8 * 1024 * 1024) if self.src.exists(path) else None
            self._lines[path] = text.splitlines() if text is not None else None
        return self._lines[path]

    def mtime(self, path: str) -> Optional[str]:
        if path not in self._mtime:
            self._mtime[path] = self.src.mtime(path)
        return self._mtime[path]

    def excerpt(self, path: str, line: int, context: int = CONTEXT) -> list[dict]:
        ls = self.lines(path) or []
        lo, hi = max(1, line - context), min(len(ls), line + context)
        return [{"n": n, "text": _redact_line(ls[n - 1])[:MAX_LINE]} for n in range(lo, hi + 1)]

    # ------------------------------------------------------------------ name -> line indexes per format
    def _build(self, path: str) -> dict[str, int]:
        ls = self.lines(path) or []
        base = posixpath.basename(path).lower()
        idx: dict[str, int] = {}

        def put(name: Optional[str], n: int):
            if name and name not in idx:
                idx[name] = n
        for n, raw in enumerate(ls[:400000], 1):
            line = raw.strip()
            if base in ("package-lock.json", "npm-shrinkwrap.json"):
                m = re.match(r'^"(?:.*node_modules/)?((?:@[^/"]+/)?[^/"]+)"\s*:\s*\{', line)
                if m and "node_modules/" in line:
                    put("lock:" + m.group(1), n)
                elif m:
                    put("lock:" + m.group(1), n)          # v1 nested "name": {
            elif base == "package.json":
                m = re.match(r'^"((?:@[^/"]+/)?[^"]+)"\s*:\s*"', line)
                if m:
                    put("decl:" + m.group(1), n)
            elif base == "yarn.lock":
                if raw and not raw.startswith((" ", "#")):
                    m = re.match(r'^"?((?:@[^@/"]+/)?[^@"]+)@', raw)
                    if m:
                        put("lock:" + m.group(1), n)
            elif base == "pnpm-lock.yaml":
                m = re.match(r"^\s*'?/?((?:@[^@/']+/)?[^@/'(]+)@\d", raw)
                if m:
                    put("lock:" + m.group(1), n)
            elif base.endswith(".txt") or base == "pipfile":
                m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
                if m:
                    put("decl:" + norm_pypi(m.group(1)), n)
            elif base in ("poetry.lock", "cargo.lock"):
                m = re.match(r'^name\s*=\s*"([^"]+)"', line)
                if m:
                    put("lock:" + (norm_pypi(m.group(1)) if base == "poetry.lock" else m.group(1)), n)
            elif base == "pipfile.lock":
                m = re.match(r'^"([^"]+)"\s*:\s*\{', line)
                if m:
                    put("lock:" + norm_pypi(m.group(1)), n)
            elif base == "pyproject.toml":
                m = re.match(r'^"?([A-Za-z0-9][A-Za-z0-9._-]*)', line.lstrip("[").strip('"'))
                if m and ("=" in line or line.startswith('"')):
                    put("decl:" + norm_pypi(m.group(1)), n)
            elif base == "go.mod":
                m = re.match(r"^(?:require\s+)?([\w.\-]+(?:/[\w.\-]+)+)\s+v", line)
                if m:
                    put("decl:" + m.group(1), n)
            elif base == "cargo.toml":
                m = re.match(r'^([A-Za-z0-9_-]+)\s*=', line)
                if m:
                    put("decl:" + m.group(1), n)
            elif base == "pom.xml" or base.endswith((".csproj", ".fsproj", ".vbproj")) or base == "packages.config":
                m = re.search(r"<artifactId>([^<]+)</artifactId>", line) or re.search(r'Include="([^"]+)"', line) \
                    or re.search(r'<package id="([^"]+)"', line)
                if m:
                    put("decl:" + m.group(1), n)
            elif base == "packages.lock.json":
                m = re.match(r'^"([^"]+)"\s*:\s*\{', line)
                if m:
                    put("lock:" + m.group(1).lower(), n)
            elif base == "gradle.lockfile":
                m = re.match(r"^([^:=\s]+:[^:=\s]+):", line)
                if m:
                    put("lock:" + m.group(1), n)
            elif base.endswith(".json"):   # CycloneDX: "purl": "pkg:<type>/<namespace>/<name>@<version>"
                m = re.search(r'"purl"\s*:\s*"pkg:([^/]+)/(.+?)@', line)
                if m:
                    name = unquote(m.group(2))
                    put("lock:" + (name.replace("/", ":", 1) if m.group(1) == "maven" else name), n)
        return idx

    def find(self, path: str, key: str) -> Optional[int]:
        if path not in self._index:
            self._index[path] = self._build(path)
        return self._index[path].get(key)

    # ------------------------------------------------------------------ package
    def package_locations(self, pkg, graph, imports: list, calls: list, signals: Optional[list] = None) -> list[dict]:
        out: list[dict] = []
        seen = set()
        files = [f for f in (pkg.source_file or "").split(", ") if f]
        # manifests that declare it directly (package.json next to the lockfile, Cargo.toml, pyproject...)
        for root in graph.roots.values():
            if root.manifest and root.manifest not in files and root.ecosystem == pkg.ecosystem:
                files.append(root.manifest)
        name_keys = {pkg.name, pkg.name.lower(), norm_pypi(pkg.name)}
        if pkg.ecosystem == "Maven" and ":" in pkg.name:
            name_keys.add(pkg.name.split(":", 1)[1])
        for f in files:
            for kind in ("decl", "lock"):
                for k in name_keys:
                    line = self.find(f, f"{kind}:{k}")
                    if line and (f, line) not in seen:
                        seen.add((f, line))
                        out.append(self._loc("declared" if kind == "decl" else "locked", f, line))
                        break
        for site in imports[:4]:
            if (site.file, site.line) not in seen:
                seen.add((site.file, site.line))
                out.append(self._loc("import", site.file, site.line, test=site.is_test))
        for c in calls[:4]:
            if (c["file"], c["line"]) not in seen:
                seen.add((c["file"], c["line"]))
                out.append(self._loc("call", c["file"], c["line"], symbol=c.get("symbol"), findings=c.get("findings"),
                                     test=c.get("is_test", False)))
        danger = ("Dynamic code execution", "Process execution", "References to credential files")
        ranked = sorted(signals or [], key=lambda sg: (not any(d in (sg.get("label") or "") for d in danger), sg["line"]))
        for sg in ranked[:3]:
            if (sg["file"], sg["line"]) not in seen and self.src.exists(sg["file"]):
                seen.add((sg["file"], sg["line"]))
                out.append(self._loc("signal", sg["file"], sg["line"], symbol=sg.get("label"), findings=sg.get("findings")))
        order = {"call": 0, "signal": 1, "declared": 2, "locked": 3, "import": 4}
        out.sort(key=lambda x: order.get(x["kind"], 9))
        return out[:MAX_LOCATIONS]

    def _loc(self, kind: str, path: str, line: int, **extra) -> dict:
        return {"kind": kind, "file": path, "line": line, "modified": self.mtime(path),
                "excerpt": self.excerpt(path, line), **{k: v for k, v in extra.items() if v not in (None, [], False)}}


def _redact_line(text: str) -> str:
    for _rule, _label, rx, _sev in SECRET_RULES:
        text = rx.sub(lambda m: m.group(0).replace(m.group(1), redact(m.group(1))), text)
    return text
