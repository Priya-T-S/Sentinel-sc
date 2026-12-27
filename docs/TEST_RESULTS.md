# Test results

Last updated 2026-10-16 (after fixing false positives found by cross-checking a real monorepo scan).
Recorded on Windows 11, Python 3.12.3, Node 24.21.0, Microsoft Edge (headless) via playwright-core 1.63.0.
All runs below are from a clean data directory.

## Final run

| Suite | Command | Result |
|---|---|---|
| Backend unit, functional, security, API | `cd backend && python -m pytest tests -q` | **201 passed, 1 skipped** (symlink test skipped: creating symlinks on Windows needs admin rights; the control is still active) |
| Frontend type-check + build | `cd frontend && npm run build` | **pass** (290 KB JS / 85 KB gzip) |
| End-to-end judging flow, live intelligence | `npm run e2e` (server on :8000) | **31/31 checks passed** (incl. a real GitHub repo scan, the Agents page, graph hover/click/radial and the command palette) |
| End-to-end judging flow, offline/fixture | `npm run e2e:offline` | **30/30 checks passed** (live GitHub scan skipped offline) |
| Multi-agent refactor regression | full suite immediately after moving the engine into agents | identical: 179/179 passed |
| AI explainer | stand-in client returning SDK-shaped responses (no API key on this machine) | guard, refusal, error, privacy and no-influence tests pass; **not tested against the live Anthropic API** |
| Detector's Python dependencies | `pip-audit -r backend/requirements.txt` | **No known vulnerabilities found** |
| Detector's npm dependencies | `npm audit` | **found 0 vulnerabilities** |
| CLI gate on demo (live) | `python -m sentinel scan ../demo/demo-app` | FAIL verdict, exit **1** (expected: 2 critical vulns + pwn-request workflow) |
| CLI gate on a clean project | lockfile with `dayjs@1.11.13` | PASS, exit **0** |
| CLI gate with no intelligence | `--offline` with an empty cache | FAIL (`fail_on_intelligence_unavailable`), exit **1** — never a false clean |
| CLI missing target | `scan /nonexistent` | exit **2** |
| Own CI workflows self-scan (gate + PR review) | `scan_workflows` on this repo | no findings |
| GitHub URL scan of a real repo | `scan https://github.com/expressjs/express/tree/4.17.1` | resolved to commit `e1b45eb…`, scanned, commit recorded |
| PR review on the demo | `review --base demo/pr-review/base --head demo/pr-review/head` | FAIL, exit 1 (typosquat, downgrade, new axios/lodash vulns); base vs base → PASS, exit 0 |
| Provenance on real packages | scan of `demo/pr-review/base` | 4 verified (express 4.22.3, body-parser 1.20.8, dayjs 1.11.23, proxy-addr 2.0.8), 66 publish none |
| Real monorepo (`Priya-T-S/evs`: pnpm workspace + FastAPI), before → after the fixes | `scan https://github.com/Priya-T-S/evs` | findings **171 → 67**; not-verified packages **58 → 0**; provenance "failed" **51 → 0** (49 verified, 4 unsupported); typosquats **12 → 1** (low); JWT fallback secret **missed → high**; MinIO/S3 literal secrets → medium; local default credentials → low. The one real vulnerability (maplibre-gl GHSA-jrc7-96c5-q579) is still found and fails the gate. |
| Server log during E2E | grep traceback/error | 0 matches |

E2E checks: demo loads → real stages shown → overview shows verified vulnerabilities → selecting `qs` highlights
4 path edges → advisory affected range and applicability → `_.template` call site → "Why this score?" →
fix shown → patch preview → SIMULATED what-if → patch download → JSON/HTML/CycloneDX/gate exports →
typosquat package intel → policy evaluation → keyboard-selectable graph nodes → no horizontal scroll at 390 px →
no browser console errors.

Test inventory: `test_versions.py` (version ordering per ecosystem, npm ranges, OSV range semantics, CVSS reference
vectors), `test_parsers.py` (every supported format, nested npm resolution, drift, malformed and unsupported
inputs), `test_engine_demo.py` (expected findings, clean control, paths, alias merge, reachability, score bounds,
heuristics labelling, verified remediation, what-if, deterministic policy, SBOM export/round-trip, no false clean),
`test_security.py` (archive traversal/symlink/bomb, XXE, YAML tags, deep JSON, injection payloads, no subprocess,
SSRF/egress allow-list, redirect revalidation, oversized/malformed responses, XSS escaping, secret redaction,
workflow risks), `test_github.py` (URL parsing incl. hostile inputs, commit resolution, private/missing repos,
rate limits, redirects to internal hosts, size cap, hostile archive contents, API endpoint), `test_review.py` (what a risky PR
introduces, unchanged PR passes, removing risk passes, old debt doesn't block, custom policy, markdown injection safety, API),
`test_locations.py` (exact call/declaration/lockfile/import lines, Python and transitive packages, package-source signal lines, every package located, secret redaction in excerpts, ZIP timestamps, graph hover fields), `test_agents.py` (orchestration trace, real parallelism of the two step-1 agents, reviewer approval on the demo,
each reviewer downgrade rule, never-upgrade, conflict detection, inconsistent-report rejection, AI off by default, AI guard
and no-influence, code-snippet opt-in, refusal/error handling, credential/offline gating), `test_false_positives.py` (pnpm workspace members locked via the root lockfile, scope-aware typosquats, provenance error classification, fallback/deploy-config secrets and default-credential/autocomplete/test-path downgrades), `test_provenance.py` (real express attestation verifies offline; tampered statement, wrong repository claim, artifact hash
mismatch, registry repo mismatch, missing/malformed attestations; engine integration), `test_api.py` (full flow, upload, dedupe, compare, policy, CSRF, Host/DNS-rebinding, headers,
CORS, upload rejections, size limit, ID injection, SQL injection, SPA traversal, what-if validation, rate limit,
security events).

## Defects found during development (and fixed)

| Found by | Defect | Fix |
|---|---|---|
| Manual inspection of first live scan | `requests` got a false "call-site" level: the advisory text mentions "requests" and the import line matched | package/module names are excluded from advisory symbols; Python sub-path matching only for dotted imports |
| Manual inspection | Transitive fixes checked whether a parent's range admitted *exactly* the target (cookie wrongly reported "no express release admits it") | path resolution through registry ranges (highest satisfying version per hop, across all paths through the direct dependency) |
| Manual inspection | Combined patch kept the *last* express version (4.21.1) instead of the highest required (4.22.3) | per-package maximum across plans |
| Manual inspection | `safer-buffer` flagged as typosquat of `safe-buffer` at medium | name similarity escalates only with corroborating evidence; established packages → info |
| Manual inspection | Aliased advisories with different fixed versions (lodash 4.17.21 vs 4.18.0) could under-fix | group fix = max of each member's first fixed version |
| Offline experiment | Gate only *warned* when intelligence was unavailable → possible false clean in CI | split `intel_unavailable` (fails by default) from `no_exact_version` (warns) |
| `test_security.py` | `safe_name("../../x")` accepted | `.`/`..` segments rejected |
| `test_security.py` | archive normaliser stripped a lone `.github/` top folder, hiding workflows | dot-directories never stripped |
| E2E (390 px) | Overview overflowed 833 px horizontally; Settings tabs overflowed | `min-w-0` on cards, scrollable tab bar |
| Workflow SHA verification against GitHub | upload-artifact SHA had a one-character typo | corrected to the verified SHA |
| Real-browser E2E | Choosing "Show on graph" in the command palette while already on the graph did not select the package (the page only read `?node=` on first load) | the graph now follows `?node=` changes |
| Visual review of screenshots | Radial layout overlapped nodes (ring sizes ignored node count; two app components collided at the centre); hover card too transparent | rings sized to their node count, components stacked at the centre, solid tooltip |
| Real-browser E2E | Overview label showed `expressjs/cors @ master (commit)`, my test looked for a different label; console check failed on the deliberate 400 from the hostile-URL test | test fixed to match the real label; only that one expected 400 is excluded |
| Test run | PR-comment markdown test expected no `<img` at all; the code escapes it as `\<img` (inert text) | test now checks for *unescaped* tags/links |
| Manual review of first PR-review output | verdict was only WARN for a PR adding 14 high vulns and a typosquat; comment listed 25 near-identical axios rows | stricter review default for new risk; comment grouped per package with details collapsed |
| User cross-check of a real monorepo scan | pnpm workspace members reported as "no lockfile" and every range as unpinned (~50 items) | parser reads every pnpm importer and npm/yarn workspace; members are locked by the root lockfile |
| User cross-check | 46 packages reported "provenance failed": the attestation subject is a purl that encodes `@` as `%40` (`pkg:npm/%40babel/core@…`) | subject compared after URL-decoding |
| User cross-check | Verifier errors for unsupported bundle formats were reported as tampering | only signature/identity/log-proof/digest errors count as invalid; the rest are "unsupported" |
| User cross-check | `@ecopulse/core` flagged as a typosquat of `cors` | scoped names are only compared scope-to-scope against popular scopes; workspace packages skipped |
| User cross-check | `${JWT_SECRET:-change-me…}` fallback in docker-compose.yml and literal MinIO/S3 secrets were missed; `postgres:postgres@db`, `user:pass@localhost`, `autoComplete="new-password"` and test fixtures were flagged | new fallback-secret and deployment-config rules; default credentials, local hosts, autocomplete tokens and test paths downgraded to low |
| User cross-check | 23 Python packages declared with ranges were "not verified" | checked at the newest release the range allows, labelled *resolved from range* |
| npm audit / pip-audit | initial pins (vite 5.4.11, react-router 6.28, tailwind 3, starlette 0.41, python-multipart 0.0.20) had advisories | upgraded to patched releases ≥2 weeks old; react-router removed |

## Not tested / known gaps
- Screen-reader testing was not performed (keyboard selection, landmarks, skip link and ARIA labels are present).
- No load testing beyond the configured limits; no fuzzing campaign (adversarial inputs are hand-written cases).
- The symlink test does not run on Windows without admin rights.
- Passing tests do not constitute a security audit.
