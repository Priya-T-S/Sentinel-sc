"""Bounded public GitHub activity history for the History page."""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from .github import GitHubImportError, parse_github_url
from .intel.http import ProviderError, RequestBlocked, request_json

_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}


def _api(path: str) -> Any:
    try:
        return request_json("GET", f"https://api.github.com{path}", headers=_HEADERS,
                            max_bytes=4 * 1024 * 1024, retries=1)
    except RequestBlocked as exc:
        raise GitHubImportError("GitHub activity is blocked by the network policy.") from exc
    except ProviderError as exc:
        if exc.status in (403, 429):
            raise GitHubImportError("GitHub's anonymous rate limit was reached. Try again later.") from exc
        raise GitHubImportError("Could not reach GitHub for repository activity.") from exc


def _user(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    return {"login": value.get("login") or value.get("name") or "unknown",
            "name": value.get("name") or value.get("login") or "unknown",
            "avatar_url": value.get("avatar_url"),
            "html_url": value.get("html_url")}


def _commit_detail(ref: str, item: dict[str, Any]) -> dict[str, Any]:
    sha = str(item.get("sha") or "")
    detail = _api(f"/repos/{ref}/commits/{quote(sha, safe='')}") if sha else item
    detail = detail if isinstance(detail, dict) else item
    commit = detail.get("commit") if isinstance(detail.get("commit"), dict) else {}
    author = _user(detail.get("author")) or {"login": commit.get("author", {}).get("name", "unknown"),
                                                "name": commit.get("author", {}).get("name", "unknown"),
                                                "avatar_url": None, "html_url": None}
    stats = detail.get("stats") if isinstance(detail.get("stats"), dict) else {}
    return {
        "sha": sha,
        "short_sha": sha[:7],
        "message": str(commit.get("message") or item.get("commit", {}).get("message") or "").splitlines()[0][:240],
        "author": author,
        "committer": _user(detail.get("committer")),
        "committed_at": commit.get("committer", {}).get("date") or commit.get("author", {}).get("date"),
        "authored_at": commit.get("author", {}).get("date"),
        "additions": int(stats.get("additions") or 0),
        "deletions": int(stats.get("deletions") or 0),
        "total_changes": int(stats.get("total") or 0),
        "files_changed": len(detail.get("files") or []),
        "html_url": detail.get("html_url") or f"https://github.com/{ref}/commit/{sha}",
    }


def _pull(ref: str, item: dict[str, Any]) -> dict[str, Any]:
    number = int(item.get("number") or 0)
    detail = _api(f"/repos/{ref}/pulls/{number}") if number else item
    detail = detail if isinstance(detail, dict) else item
    return {
        "number": number,
        "title": str(detail.get("title") or "Untitled pull request")[:240],
        "state": detail.get("state"),
        "draft": bool(detail.get("draft")),
        "author": _user(detail.get("user")),
        "merged_by": _user(detail.get("merged_by")),
        "created_at": detail.get("created_at"),
        "updated_at": detail.get("updated_at"),
        "closed_at": detail.get("closed_at"),
        "merged_at": detail.get("merged_at"),
        "additions": int(detail.get("additions") or 0),
        "deletions": int(detail.get("deletions") or 0),
        "changed_files": int(detail.get("changed_files") or 0),
        "html_url": detail.get("html_url") or f"https://github.com/{ref}/pull/{number}",
    }


def fetch_history(repository: str) -> dict[str, Any]:
    parsed = parse_github_url(repository)
    ref = f"{quote(parsed.owner)}/{quote(parsed.repo)}"
    meta = _api(f"/repos/{ref}")
    if not isinstance(meta, dict) or meta.get("private"):
        raise GitHubImportError("Repository was not found, is private, or is not accessible anonymously.")

    commits = _api(f"/repos/{ref}/commits?per_page=15")
    contributors = _api(f"/repos/{ref}/contributors?per_page=12&anon=1")
    pulls = _api(f"/repos/{ref}/pulls?state=closed&sort=updated&direction=desc&per_page=15")
    if not isinstance(commits, list):
        commits = []
    if not isinstance(contributors, list):
        contributors = []
    if not isinstance(pulls, list):
        pulls = []

    commit_rows = [_commit_detail(ref, x) for x in commits if isinstance(x, dict)]
    pull_rows = [_pull(ref, x) for x in pulls if isinstance(x, dict)]
    merged = sum(1 for p in pull_rows if p.get("merged_at"))
    return {
        "repository": {"full_name": meta.get("full_name") or parsed.slug, "name": meta.get("name") or parsed.repo,
                       "description": meta.get("description"), "html_url": meta.get("html_url") or f"https://github.com/{parsed.slug}",
                       "default_branch": meta.get("default_branch"), "visibility": "public",
                       "stars": int(meta.get("stargazers_count") or 0), "forks": int(meta.get("forks_count") or 0),
                       "open_issues": int(meta.get("open_issues_count") or 0), "updated_at": meta.get("updated_at")},
        "summary": {"commits_loaded": len(commit_rows), "contributors_loaded": len(contributors),
                    "pull_requests_loaded": len(pull_rows), "merged_pull_requests": merged,
                    "open_pull_requests": None,
                    "activity_window": "15 recent commits and 15 recently updated closed pull requests"},
        "contributors": [{"login": c.get("login") or c.get("name") or "unknown", "name": c.get("name") or c.get("login") or "unknown",
                          "avatar_url": c.get("avatar_url"), "html_url": c.get("html_url"), "contributions": int(c.get("contributions") or 0)}
                         for c in contributors if isinstance(c, dict)],
        "commits": commit_rows,
        "pull_requests": pull_rows,
    }
