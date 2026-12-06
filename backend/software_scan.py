"""Bounded, local-only heuristic checks for user-selected project files."""
import re


MAX_FILES = 250
MAX_FILE_CHARS = 300_000
MAX_TOTAL_CHARS = 2_000_000

SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|access[_-]?token|password|private[_-]?key)\b\s*[:=]\s*(['\"])([^'\"]{8,})\2"
)
AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")


def _finding(rule, category, severity, path, line, title, detail, fix):
    return {"rule": rule, "category": category, "severity": severity,
            "path": path, "line": line, "title": title, "detail": detail, "fix": fix}


def scan_files(files):
    if not isinstance(files, list):
        raise ValueError("Choose a project folder to scan.")
    if len(files) > MAX_FILES:
        raise ValueError(f"Select no more than {MAX_FILES} files at a time.")
    total = 0
    findings = []
    scanned = 0
    manifests = set()

    for item in files:
        if not isinstance(item, dict):
            continue
        raw_path = str(item.get("path", ""))[:240].replace("\\", "/")
        path = "/".join(part for part in raw_path.split("/") if part not in ("", ".", ".."))
        content = item.get("content", "")
        if not path or not isinstance(content, str):
            continue
        if len(content) > MAX_FILE_CHARS:
            continue
        total += len(content)
        if total > MAX_TOTAL_CHARS:
            raise ValueError("The selected text files exceed the 2 MB scan limit. Select a smaller folder.")
        scanned += 1
        name = path.rsplit("/", 1)[-1].lower()
        lower_path = path.lower()
        lines = content.splitlines()

        if name in {"requirements.txt", "pyproject.toml", "package.json", "pom.xml", "go.mod"}:
            manifests.add(name)

        for number, text in enumerate(lines, 1):
            if PRIVATE_KEY.search(text) or AWS_KEY.search(text):
                findings.append(_finding("SX-SEC-001", "Secrets", "high", path, number,
                    "Credential-like value in source", "A private-key marker or cloud access-key pattern appears in this line. The value is hidden in this report.",
                    "Revoke and replace the credential, remove it from the repository history where appropriate, and load secrets from a protected environment store."))
            elif SECRET_ASSIGNMENT.search(text) and not re.search(r"(?i)(example|sample|placeholder|your[_ -]|changeme|dummy|xxx|redacted)", text):
                findings.append(_finding("SX-SEC-002", "Secrets", "medium", path, number,
                    "Possible hard-coded secret", "A quoted value is assigned to a name such as token, password, or API key. This heuristic can flag harmless examples; the value is not shown.",
                    "Check whether the value is real. If exposed, rotate it. Read credentials from environment variables or a secret manager instead."))

            if re.search(r"(?i)(debug\s*[:=]\s*(true|1)|DEBUG\s*=\s*['\"]?(true|1))", text):
                findings.append(_finding("SX-CFG-001", "Configuration", "medium", path, number,
                    "Debug mode appears enabled", "This setting may expose diagnostic details or development behavior if used outside a local development environment.",
                    "Disable debug mode in deployed environments and set it through an environment-specific configuration."))
            if re.search(r"(?i)(allow[_-]?origin|cors).{0,40}(\*|['\"]\*['\"])", text):
                findings.append(_finding("SX-CFG-002", "Configuration", "medium", path, number,
                    "Wildcard cross-origin access", "A permissive CORS setting appears on this line. Whether it is risky depends on the endpoints and credential policy.",
                    "Allow only the specific trusted web origins that need access; avoid combining wildcard origins with credentials."))
            if re.search(r"(?i)(jwt\.decode|verify_signature)\s*.{0,100}(verify_signature\s*[:=]\s*False|verify\s*[:=]\s*False)", text):
                findings.append(_finding("SX-AUTH-001", "Authentication", "high", path, number,
                    "Token signature verification may be disabled", "A token decoding call appears to disable signature verification.",
                    "Require signature verification and validate issuer, audience, expiry, and the expected signing algorithm."))
            if re.search(r"(?i)(shell\s*=\s*True|exec\s*\(|eval\s*\()", text):
                findings.append(_finding("SX-AI-001", "Code execution", "medium", path, number,
                    "Dynamic command or code execution", "This line uses a dynamic execution feature. It is especially risky when values can come from a user, issue, ticket, or AI-generated response.",
                    "Avoid evaluating constructed commands or code. Use a fixed executable with an argument list and validate each input."))
            if re.search(r"(?i)(traceback\.format_exc|print_exc\s*\(|stack\s*:\s*err\.stack)", text):
                findings.append(_finding("SX-ERR-001", "Error handling", "low", path, number,
                    "Detailed exception output", "A stack-trace output pattern appears. Detailed errors can reveal internal paths or implementation details if sent to users.",
                    "Keep detailed errors in access-controlled server logs and return a short, generic error to users."))
            if re.search(r"(?i)(requests\.(get|post|put)|urllib\.request\.urlopen)\s*\(\s*(request\.|user_|url\b|target\b)", text):
                findings.append(_finding("SX-NET-001", "Server-side requests", "medium", path, number,
                    "Possible user-controlled server request", "A request destination may come directly from an input variable. Review this for SSRF and validate destinations against an allowlist.",
                    "Use an allowlist of required hosts and block private, loopback, link-local, and metadata addresses after resolving DNS."))
            if re.search(r"(?i)(get|find|select).{0,80}(id|pk)\s*=\s*(request\.|params?\[)", text) and not re.search(r"(?i)(owner|user_id|tenant_id|authorize|permission)", text):
                findings.append(_finding("SX-AUTH-002", "Authorization", "medium", path, number,
                    "Review object ownership check", "This line appears to look up an object by a request-provided identifier. The scanner cannot determine whether an ownership check occurs elsewhere.",
                    "For every object lookup, verify the current user is authorized for that specific object; add a test using another user's identifier."))

        if name == "requirements.txt":
            for number, text in enumerate(lines, 1):
                value = text.strip()
                if value and not value.startswith(("#", "-")) and not re.search(r"(==|===|~=|@\s*https?://)", value):
                    findings.append(_finding("SX-SC-001", "Supply chain", "low", path, number,
                        "Python dependency is not pinned", "This dependency line does not specify an exact version.",
                        "Pin reviewed dependency versions and update them through a controlled, repeatable dependency review."))
        elif name == "package.json":
            try:
                import json
                manifest = json.loads(content)
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    for dep, version in manifest.get(section, {}).items():
                        if version in ("*", "latest") or (isinstance(version, str) and version.startswith("^")):
                            findings.append(_finding("SX-SC-002", "Supply chain", "low", path, 1,
                                "Dependency range allows version drift", f"{dep} uses {version}; newly resolved versions can change between installations.",
                                "Use a lockfile committed to version control and review dependency updates before merging."))
            except (ValueError, AttributeError):
                findings.append(_finding("SX-SC-003", "Supply chain", "low", path, 1,
                    "Dependency manifest is not valid JSON", "The package manifest could not be parsed, so dependency checks were skipped.",
                    "Fix the JSON syntax, then rerun the scan."))

        if ".github/workflows/" in lower_path or lower_path.startswith(".github/workflows/"):
            if re.search(r"(?im)^\s*permissions\s*:\s*write-all\b", content):
                findings.append(_finding("SX-CI-001", "Build pipeline", "high", path, 1,
                    "Workflow grants broad write permissions", "The workflow appears to grant write-all permissions.",
                    "Set the minimum required permission for each workflow or job, and keep deployment credentials out of untrusted pull-request jobs."))
            for number, text in enumerate(lines, 1):
                match = re.search(r"(?i)\buses\s*:\s*[^\s#]+@([^\s#]+)", text)
                if match and not re.fullmatch(r"[0-9a-fA-F]{40}", match.group(1)):
                    findings.append(_finding("SX-CI-002", "Build pipeline", "medium", path, number,
                        "Workflow action is not pinned to a commit", f"The action reference uses @{match.group(1)} rather than a full commit hash.",
                        "Pin the action to a verified full commit SHA and update it through reviewed changes."))

        all_text = content.lower()
        prompt_line = next((i for i, text in enumerate(lines, 1) if re.search(r"(?i)(prompt|system_message|agent_instruction)", text) and re.search(r"(?i)(user_input|user input|ticket|issue|comment|untrusted)", text)), None)
        has_tool_path = bool(re.search(r"(?i)(tool_call|tools\.|subprocess|shell\s*=\s*True|\.execute\s*\(|\.run\s*\()", all_text))
        if prompt_line and has_tool_path:
            findings.append(_finding("SX-AI-002", "AI workflow", "medium", path, prompt_line,
                "Review untrusted text used near an AI tool workflow", "This file contains a prompt or agent instruction associated with user-controlled text, and also a tool or command execution pattern. The scanner cannot tell whether a prompt injection is exploitable.",
                "Treat retrieved text as data, keep tool permissions narrow, require explicit policy checks before tool calls, and test with hostile instructions in tickets or pull requests."))

    findings.sort(key=lambda item: ({"high": 0, "medium": 1, "low": 2}.get(item["severity"], 3), item["path"], item["line"]))
    return {"files_scanned": scanned, "finding_count": len(findings), "findings": findings,
            "limitations": "Static heuristics only. No dependencies were downloaded, no code was executed, and findings require human review. A clean scan does not prove a project is secure."}

