"""Repository hygiene: accidental secret exposure and CI/CD workflow risks.

This is a lightweight, clearly-labelled check — not a replacement for a dedicated secret
scanner. Detected values are REDACTED before they leave this module; raw secrets are never
stored, logged, returned by the API, or sent anywhere.
"""
from __future__ import annotations

import math
import re
from collections import Counter

import yaml

from ..config import LIMITS
from ..reposource import RepoSource
from .heuristics import signal

SECRET_RULES = [
    ("aws_access_key", "AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), "high"),
    ("github_token", "GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"), "high"),
    ("github_pat", "GitHub fine-grained token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b"), "high"),
    ("slack_token", "Slack token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,200})\b"), "high"),
    ("stripe_key", "Stripe secret key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,99})\b"), "high"),
    ("google_api_key", "Google API key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "medium"),
    ("npm_token", "npm access token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), "high"),
    ("private_key", "Private key material", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"), "critical"),
    ("jwt", "JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), "medium"),
    ("url_credentials", "Credentials embedded in URL", re.compile(r"\b[a-z][a-z0-9+.-]*://([^\s:/@'\"]{1,64}:[^\s@/'\"]{3,128})@[\w.-]+"), "high"),
    ("generic_secret", "Hard-coded secret assignment",
     re.compile(r"""(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s$]{8,128})["']"""), "medium"),
]
TEXT_EXT = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".java", ".kt", ".cs", ".rb", ".php",
            ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml", ".sh", ".txt",
            ".md", ".tf", ".npmrc", ".pypirc", ".netrc", "Dockerfile")
PLACEHOLDERS = re.compile(r"(?i)(example|changeme|change_me|your[_-]?|xxx+|dummy|placeholder|<[^>]+>|\$\{|\{\{|process\.env|os\.environ|redacted|\*\*\*)")
KNOWN_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE"}


def redact(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "*" * (len(value) - 2)
    return f"{value[:4]}{'*' * min(12, len(value) - 6)}{value[-2:]} ({len(value)} chars)"


def _entropy(s: str) -> float:
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0.0


# Default values / placeholders for local development - not leaked secrets.
DEFAULT_CREDENTIALS = {"postgres", "password", "passwd", "admin", "root", "guest", "test", "user", "pass", "secret",
                       "changeme", "change-me", "example", "minioadmin", "mysql", "redis", "rabbitmq", "sa", "default",
                       "letmein", "dev", "development", "local", "demo"}
LOCAL_HOSTS = re.compile(r"@(localhost|127\.0\.0\.1|0\.0\.0\.0|db|database|postgres|postgresql|mysql|mariadb|redis|mongo|mongodb|"
                         r"minio|rabbitmq|host|hostname|example\.com|\[::1\])\b", re.I)
# HTML autocomplete tokens and other UI strings that look like assignments to "password"
NOT_SECRETS = {"new-password", "current-password", "one-time-code", "username", "password", "email", "off", "on",
               "text", "hidden", "submit"}
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|e2e|examples?|samples?|demo|scripts)(/|$)|(^|/)test_[^/]*$|\.(test|spec)\.[a-z]+$", re.I)
SECRET_NAME = re.compile(r"(SECRET|PASSWORD|PASSWD|PWD\b|TOKEN|API_?KEY|PRIVATE_?KEY|SIGNING_?KEY|CREDENTIALS?|AUTH_?KEY)", re.I)
NOT_SECRET_NAME = re.compile(r"(_FILE|_PATH|_URL|_URI|_HOST|_USER|_USERNAME|_NAME|_ID|_TTL|_EXPIRY|_EXPIRES|_LENGTH|_HEADER|_ALGORITHM|_ALG|_TYPE)$", re.I)
DEPLOY_FILE = re.compile(r"(^|/)(docker-)?compose[^/]*\.ya?ml$|(^|/)Dockerfile[^/]*$|(^|/)\.env(\.[^/]*)?$|(^|/)[^/]*\.env$", re.I)
EXAMPLE_FILE = re.compile(r"\.(example|sample|template|dist|tmpl)$|(^|/)\.env\.(example|sample|template)$", re.I)
FALLBACK_SHELL = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?-([^}]+)\}")
ENV_ASSIGN = re.compile(r"""^\s*(?:-\s*)?(?:ENV\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["']?([^"'#\s][^"'#]*?)["']?\s*(?:#.*)?$""")
FALLBACK_CODE = [
    re.compile(r"""os\.(?:getenv|environ\.get)\(\s*["']([A-Za-z0-9_]+)["']\s*,\s*["']([^"']{6,})["']"""),
    re.compile(r"""process\.env\.([A-Za-z0-9_]+)\s*(?:\|\||\?\?)\s*["'`]([^"'`]{6,})["'`]"""),
    re.compile(r"""\b([a-z_]*(?:secret|password|token|api_key|private_key|signing_key)[a-z_]*)\s*:\s*str\s*=\s*["']([^"']{6,})["']""", re.I),
]
ROTATE = ("Secrets committed to a repository should be considered compromised: revoke/rotate them and load them from a "
          "secret manager or CI secret store. This check is a basic safety net, not a replacement for a dedicated secret scanner.")


def _is_default_cred(value: str) -> bool:
    v = value.lower()
    if v in DEFAULT_CREDENTIALS:
        return True
    if ":" in v:  # user:pass pairs
        u, _, pw = v.partition(":")
        return pw in DEFAULT_CREDENTIALS or pw == u
    return False


def _secret_finding(rule, label, sev, conf, path, lineno, obs, expl, title=None):
    f = signal("secret_" + rule, title or f"{label} in {path.rsplit('/', 1)[-1]}", sev, conf, obs,
               "Pattern-based secret detection (local only, value redacted)", expl, "Secret exposure", finding_kind="secret")
    f["file"], f["line"] = path, lineno
    f["evidence"][0]["file"], f["evidence"][0]["line"] = path, lineno
    return f


def scan_secrets(src: RepoSource) -> list[dict]:
    findings = []
    count = 0
    for path in src.list_files():
        base = path.rsplit("/", 1)[-1]
        if "/node_modules/" in f"/{path}" or path.startswith(("node_modules/", ".git/")):
            continue
        if base in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum"):
            continue
        is_deploy = bool(DEPLOY_FILE.search(path))
        if not (path.endswith(TEXT_EXT) or base.startswith(".env") or base in (".npmrc", ".pypirc", ".netrc") or is_deploy):
            continue
        count += 1
        if count > LIMITS.max_secret_scan_files:
            break
        text = src.read_text(path, 1024 * 1024)
        if not text:
            continue
        in_tests = bool(TEST_PATH.search(path))
        is_example_file = bool(EXAMPLE_FILE.search(path))
        is_doc = path.lower().endswith((".md", ".rst", ".txt"))
        for lineno, line in enumerate(text.splitlines()[:50000], 1):
            if len(line) > 4000:
                continue
            for rule, label, rx, sev in SECRET_RULES:
                for m in rx.finditer(line):
                    val = m.group(1)
                    is_example = val in KNOWN_EXAMPLES or bool(PLACEHOLDERS.search(val))
                    if rule == "generic_secret":
                        if is_example or _entropy(val) < 3.0 or val.lower() in NOT_SECRETS or re.search(r"autocomplete", line, re.I):
                            continue
                    note, f_sev, f_conf = "", sev, ("high" if rule not in ("generic_secret", "jwt") else "medium")
                    if is_example:
                        note, f_sev, f_conf = " (matches a documented example/placeholder value)", "low", "low"
                    elif rule == "url_credentials" and (_is_default_cred(val) or LOCAL_HOSTS.search(line)):
                        note, f_sev, f_conf = (" (well-known default/placeholder credentials for a local service; fine for "
                                               "development, but never reuse them in production)"), "low", "low"
                    elif in_tests:
                        note, f_sev, f_conf = " (in test/demo code: likely a development-only credential)", "low", "low"
                    findings.append(_secret_finding(rule, label, f_sev, f_conf, path, lineno,
                                                    f"{path}:{lineno} contains what looks like a {label.lower()}: {redact(val)}{note}", ROTATE))
            if is_example_file:
                continue
            # fallback secrets: ${NAME:-value} in deployment files; os.getenv("NAME", "value") etc. in code
            fallbacks = [(m.group(1), m.group(2)) for m in FALLBACK_SHELL.finditer(line)] if (is_deploy or path.endswith((".sh", ".yml", ".yaml"))) else []
            for rx in FALLBACK_CODE:
                fallbacks += [(m.group(1), m.group(2)) for m in rx.finditer(line)]
            for name, value in fallbacks:
                value = value.strip()
                if not value or not SECRET_NAME.search(name) or NOT_SECRET_NAME.search(name) or value.startswith("$"):
                    continue
                marked_dev = bool(re.search(r"dev[-_ ]?only|insecure|not[-_ ]for[-_ ]prod|^test|example", value, re.I)) and not is_deploy
                if in_tests or is_doc:
                    sev, conf = "low", "low"
                elif marked_dev:
                    sev, conf = "medium", "medium"
                else:
                    sev, conf = "high", "high"
                findings.append(_secret_finding(
                    "fallback_secret", "Insecure fallback secret", sev, conf, path, lineno,
                    f"{path}:{lineno}: if {name} is not set, the application silently uses a default that is published in "
                    f"the repository ({redact(value)})." + (" (in test/demo code)" if in_tests else "")
                    + (" The value is marked development-only; confirm startup refuses it in production." if marked_dev else ""),
                    "Anyone who can read the repository knows this value. If a deployment forgets to set the variable, tokens "
                    "or data protected by it can be forged or read. Fail fast instead: in Compose use ${NAME:?must be set}; in "
                    "code raise an error when the variable is missing, and make startup checks reject placeholder values "
                    "such as 'change-me'.", title=f"Insecure fallback for {name}"))
            # literal secrets in deployment configuration (compose environment, .env, Dockerfile ENV)
            if is_deploy and not in_tests:
                m = ENV_ASSIGN.match(line)
                if m and SECRET_NAME.search(m.group(1)) and not NOT_SECRET_NAME.search(m.group(1)):
                    name, value = m.group(1), m.group(2).strip()
                    if value and not value.startswith(("$", "{")) and value.lower() not in ("true", "false", "null", "none", "''", '""'):
                        default = _is_default_cred(value)
                        findings.append(_secret_finding(
                            "deploy_config_secret", "Hard-coded secret in deployment configuration",
                            "low" if default else "medium", "medium" if default else "high", path, lineno,
                            f"{path}:{lineno} sets {name} to a literal value ({redact(value)})"
                            + (" - a well-known default for a local service." if default else "."),
                            "Credentials written into Compose/.env/Dockerfile files travel with the repository and are often "
                            "reused unchanged in shared or production environments. Reference a variable instead "
                            "(${NAME:?must be set}) or use Docker/Kubernetes secrets.", title=f"Hard-coded {name}"))
            if len(findings) > 200:
                return findings
    return findings


# --------------------------------------------------------------------------- CI/CD workflows

_UNTRUSTED_CTX = re.compile(r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|"
                            r"comment\.body|review\.body|review_comment\.body|pages\.[^}]*\.page_name|commits\.[^}]*\.message|"
                            r"head_commit\.message|head_commit\.author\.(?:email|name)|pull_request\.head\.ref|"
                            r"pull_request\.head\.label|workflow_run\.head_branch)[^}]*\}\}")


def scan_workflows(src: RepoSource) -> list[dict]:
    out = []
    for path in src.list_files():
        if not path.startswith(".github/workflows/") or not path.endswith((".yml", ".yaml")):
            continue
        text = src.read_text(path, 512 * 1024) or ""
        try:
            wf = yaml.safe_load(text)
        except yaml.YAMLError:
            out.append(_ci(path, "ci_parse_error", "Workflow could not be parsed", "info", "high",
                           f"{path} is not valid YAML.", "Fix the syntax so it can be reviewed."))
            continue
        if not isinstance(wf, dict):
            continue
        triggers = wf.get("on", wf.get(True))  # PyYAML parses bare `on:` as True
        trig_names = set(triggers.keys()) if isinstance(triggers, dict) else ({triggers} if isinstance(triggers, str) else set(triggers or []))
        perms = wf.get("permissions")
        if perms is None:
            out.append(_ci(path, "ci_default_permissions", "No top-level permissions block", "low", "medium",
                           f"{path} does not set `permissions:`; the GITHUB_TOKEN gets the repository default, which may be read/write.",
                           "Declare least-privilege permissions (e.g. `permissions: contents: read`)."))
        elif perms == "write-all" or (isinstance(perms, dict) and any(v == "write" for v in perms.values()) and len(perms) > 3):
            out.append(_ci(path, "ci_excessive_permissions", "Workflow grants broad write permissions", "medium", "high",
                           f"{path} sets permissions: {perms if isinstance(perms, str) else 'write on ' + ', '.join(k for k, v in perms.items() if v == 'write')}.",
                           "Grant write scopes only to the jobs that need them."))
        jobs = wf.get("jobs") or {}
        prt = bool(trig_names & {"pull_request_target", "workflow_run"})
        for jname, job in (jobs.items() if isinstance(jobs, dict) else []):
            if not isinstance(job, dict):
                continue
            for i, step in enumerate(job.get("steps") or []):
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if isinstance(uses, str) and "@" in uses and not uses.startswith(("./", "docker://")):
                    ref = uses.split("@", 1)[1]
                    if not re.fullmatch(r"[0-9a-f]{40}", ref):
                        owner = uses.split("/", 1)[0]
                        sev = "low" if owner in ("actions", "github") else "medium"
                        out.append(_ci(path, "ci_unpinned_action", f"Action not pinned to a commit: {uses}", sev, "high",
                                       f"{path} job '{jname}' uses {uses} (mutable tag/branch '{ref}').",
                                       "Tags can be moved to malicious commits (e.g. the 2025 tj-actions/changed-files compromise). "
                                       "Pin third-party actions to a full commit SHA."))
                if prt and isinstance(uses, str) and uses.startswith("actions/checkout"):
                    w = step.get("with") or {}
                    ref = str(w.get("ref", ""))
                    if "head" in ref or "pull_request" in ref:
                        out.append(_ci(path, "ci_pwn_request", "pull_request_target checks out untrusted PR code", "critical", "high",
                                       f"{path} job '{jname}' runs on {', '.join(sorted(trig_names & {'pull_request_target', 'workflow_run'}))} "
                                       f"and checks out ref '{ref}'.",
                                       "This runs attacker-controlled code with access to secrets and a write token ('pwn request'). "
                                       "Use `pull_request` for untrusted code, or never execute the checked-out code."))
                run = step.get("run")
                if isinstance(run, str):
                    for m in _UNTRUSTED_CTX.finditer(run):
                        out.append(_ci(path, "ci_script_injection", "Untrusted event data interpolated into a shell script",
                                       "high", "high",
                                       f"{path} job '{jname}' step {i + 1} interpolates {m.group(0)[:80]} directly into `run:`.",
                                       "An attacker can craft a title/branch name containing shell commands. Pass the value "
                                       "through an environment variable and quote it."))
                    if re.search(r"\$\{\{\s*secrets\.[A-Za-z_]+\s*\}\}", run) and re.search(r"\b(echo|printf|cat)\b", run):
                        out.append(_ci(path, "ci_secret_echo", "Secret may be printed in a run step", "medium", "medium",
                                       f"{path} job '{jname}' step {i + 1} references a secret in a command that prints output.",
                                       "Avoid echoing secrets; GitHub masking is best-effort and fails for transformed values."))
                    if re.search(r"curl[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh", run):
                        out.append(_ci(path, "ci_curl_pipe_shell", "Remote script piped to shell", "medium", "high",
                                       f"{path} job '{jname}' step {i + 1} pipes a downloaded script into a shell.",
                                       "Download, verify a checksum/signature, then execute."))
    return out


def _ci(path, kind, title, sev, conf, obs, expl) -> dict:
    f = signal(kind, title, sev, conf, obs, "GitHub Actions workflow analysis (static)", expl, "CI/CD", finding_kind="ci")
    f["file"] = path
    return f
