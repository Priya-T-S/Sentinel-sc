# Repository activity history

## Implementation

Extend the existing History page with a GitHub repository activity panel. The page keeps the current scan-history and risk-regression workflow, while a repository input can load public GitHub activity through a hardened backend endpoint. The backend reuses strict GitHub URL parsing and the existing outbound HTTP provider guard, then fetches bounded recent commits, contributor totals, and pull requests with commit/merge metadata. The UI presents repository metadata, activity totals, contributors, a commit timeline with additions/deletions/files, and pull requests with author, merged-by, timestamps, and change totals.

No authentication or private-repository support is added. Requests are capped to keep the anonymous GitHub API usage bounded and failures are surfaced as a clear non-blocking panel error.

## Project structure

- `backend/sentinel/github_history.py`: validated GitHub activity fetch and response shaping.
- `backend/sentinel/app.py`: `GET /api/github/history` endpoint.
- `frontend/src/types.ts`: typed activity contracts.
- `frontend/src/pages/History.tsx`: repository selector, summary, contributor, commit, and PR views.
- `frontend/public/manus-routes.json`: route manifest for the existing SPA route set.

## Design

Candidate styles: terminal observatory (<0.10), editorial changelog (<0.10), and evidence ledger (<0.10). Choose evidence ledger: dense dark surfaces, cyan activity signals, restrained green/red change accents, and compact provenance-first tables that make every actor and timestamp scannable.

Core principles: evidence before decoration; strong hierarchy for repository and activity totals; dense but readable tables; explicit uncertainty and API limits.

Color philosophy: preserve SENTINEL-SC's ink palette, use cyan for source links and navigation, green for additions/merges, and red for deletions or blocked states.

Layout paradigm: a wide activity workspace with a compact summary rail above two evidence tables; the existing scan history remains below as the regression workspace.

Signature elements: commit timeline rails, actor initials, and small change-stat bars.

Interaction: selecting a repository is explicit, loading is inline, links open GitHub in a new tab, and the scan comparison controls remain unchanged.

Brand voice: factual and audit-ready. Example lines: “Trace every change back to its actor.” “Merge context, not just commit noise.”
