"""Deterministic, opt-in source edits for narrowly matched security findings.

Only scanner-reported locations are considered. The caller must provide a disposable
copy; this module never executes source code or follows symlinks.
"""
import re
from pathlib import Path


# Keep replacements narrow and tied to patterns the source scanner reports. Each
# regex is line-local so a finding cannot cause an edit to a different statement.
SAFE_REPLACEMENTS = {
    "TLS_VERIFICATION_DISABLED": (
        (".py", re.compile(r"(\b(?:requests|httpx)(?:\.[A-Za-z_]\w*)*\([^\r\n#]*?\bverify\s*=\s*)False\b"), r"\g<1>True"),
        (".js", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b", re.I), r"\g<1>true"),
        (".jsx", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b", re.I), r"\g<1>true"),
        (".ts", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b", re.I), r"\g<1>true"),
        (".tsx", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b", re.I), r"\g<1>true"),
        (".mjs", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b", re.I), r"\g<1>true"),
        (".cjs", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b", re.I), r"\g<1>true"),
        (".env", re.compile(r"(\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*[\"']?)0\b"), r"\g<1>1"),
        (".cfg", re.compile(r"(\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*[\"']?)0\b"), r"\g<1>1"),
        (".ini", re.compile(r"(\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*[\"']?)0\b"), r"\g<1>1"),
        (".properties", re.compile(r"(\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*[\"']?)0\b"), r"\g<1>1"),
    ),
    "DEBUG_SERVER_REVIEW": (
        (".py", re.compile(r"(\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\.run\s*\([^\r\n#]*?\bdebug\s*=\s*)True\b"), r"\g<1>False"),
    ),
}
SUPPORTED = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".vue",
             ".svelte", ".astro", ".json", ".yaml", ".yml", ".toml", ".ini", ".env",
             ".cfg", ".properties"}
EXCLUDED = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"}
MAX_FIX_FILE_BYTES = 1024 * 1024


def apply_safe_fixes(root, findings):
    """Apply exact single-line replacements at scanner-reported locations.

    Returns metadata without source snippets, which avoids leaking credentials from
    the surrounding line. Callers should run this only against a temporary copy.
    """
    root = Path(root).resolve()
    targets = {}
    for finding in findings:
        rule = finding.get("rule")
        line = finding.get("line", 0)
        if rule not in SAFE_REPLACEMENTS or type(line) is not int or line < 1:
            continue
        location = finding.get("location", "")
        if not isinstance(location, str) or not location or "\x00" in location:
            continue
        candidate = Path(location)
        candidate = candidate if candidate.is_absolute() else root / candidate
        try:
            relative = candidate.relative_to(root)
            if ".." in relative.parts:
                continue
            # Do not resolve away intermediate symlinks, even when pointing inside root.
            if any(root.joinpath(*relative.parts[:n]).is_symlink()
                   for n in range(1, len(relative.parts) + 1)):
                continue
            if candidate.resolve(strict=True) != root / relative:
                continue
        except (ValueError, OSError, RuntimeError):
            continue
        extension = ".env" if relative.name == ".env" or relative.name.startswith(".env.") else relative.suffix.lower()
        if any(part in EXCLUDED for part in relative.parts) or extension not in SUPPORTED:
            continue
        patterns = [(pattern, replacement) for expected, pattern, replacement in SAFE_REPLACEMENTS[rule]
                    if extension == expected]
        if patterns:
            targets.setdefault((relative, line, rule), patterns)

    changes = []
    ordered = sorted(targets.items(), key=lambda item: (item[0][0].as_posix(), item[0][1], item[0][2]))
    for (relative, number, rule), patterns in ordered:
        path = root / relative
        try:
            if any(root.joinpath(*relative.parts[:n]).is_symlink() for n in range(1, len(relative.parts) + 1)) or not path.is_file() or path.stat().st_size > MAX_FIX_FILE_BYTES:
                continue
            with path.open("r", encoding="utf-8", newline="") as stream:
                lines = stream.readlines()
        except (UnicodeDecodeError, OSError):
            continue
        if number > len(lines):
            continue
        updated = lines[number - 1]
        replacements = 0
        for pattern, replacement in patterns:
            updated, count = pattern.subn(replacement, updated)
            replacements += count
        if not replacements:
            continue
        lines[number - 1] = updated
        try:
            with path.open("w", encoding="utf-8", newline="") as stream:
                stream.writelines(lines)
        except OSError:
            continue
        changes.append({
            "file": relative.as_posix(),
            "line": number,
            "rule": rule,
            "replacements": replacements,
            "change": ("Enabled certificate verification." if rule == "TLS_VERIFICATION_DISABLED"
                       else "Disabled application debug mode."),
        })
    return changes
