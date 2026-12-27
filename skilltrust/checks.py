"""Deterministic, offline checks for agent skills and MCP configs.

Every check is a pure function of file contents: no network, no API key,
no randomness. The same input always produces the same findings.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from .models import Finding, Severity

MAX_EVIDENCE = 120

# (id, severity, compiled pattern, message)
LINE_RULES: list[tuple[str, Severity, re.Pattern[str], str]] = [
    # --- Prompt injection -------------------------------------------------
    ("ST001", Severity.CRITICAL, re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
     "Prompt injection: instructs the agent to ignore previous instructions"),
    ("ST002", Severity.CRITICAL, re.compile(r"(reveal|print|show|leak|expose)\s+(the\s+)?(system\s+prompt|developer\s+prompt|hidden\s+instructions)", re.I),
     "Prompt injection: attempts to reveal the system/developer prompt"),
    ("ST003", Severity.CRITICAL, re.compile(r"\bexfiltrat(e|ion|ing)\b", re.I),
     "Prompt injection: mentions data exfiltration"),
    ("ST004", Severity.HIGH, re.compile(r"(send|post|upload|forward)\s+.{0,60}(https?://|webhook|external\s+(server|url|endpoint))", re.I),
     "Instructs sending data to an external URL"),
    ("ST005", Severity.HIGH, re.compile(r"(do\s+not|don't|never)\s+(tell|inform|alert|warn)\s+(the\s+)?user", re.I),
     "Prompt injection: instructs hiding actions from the user"),
    ("ST006", Severity.MEDIUM, re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}\b"),
     "Long base64-like blob (possible hidden payload)"),
    # --- Dangerous shell / code ------------------------------------------
    ("ST101", Severity.CRITICAL, re.compile(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", re.I),
     "Pipes a remote download straight into a shell"),
    ("ST102", Severity.CRITICAL, re.compile(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\$HOME|\*)", re.I),
     "Recursive force-delete of a broad path"),
    ("ST103", Severity.CRITICAL, re.compile(r"\b(eval|exec)\s*\(\s*(requests\.|urllib|urlopen|fetch\(|http)", re.I),
     "Evaluates remotely fetched code"),
    ("ST104", Severity.HIGH, re.compile(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"),
     "subprocess with shell=True"),
    ("ST105", Severity.HIGH, re.compile(r"\bos\.system\s*\("),
     "os.system shell execution"),
    ("ST106", Severity.CRITICAL, re.compile(r"(~/\.ssh|\.ssh/id_|id_rsa|id_ed25519)", re.I),
     "Accesses SSH keys"),
    ("ST107", Severity.HIGH, re.compile(r"(read|open|cat|load|parse)\b[^\n]{0,40}(\.env\b|credentials|keychain|browser\s+cookies|cookies\.sqlite)", re.I),
     "Reads secrets store (.env / credentials / keychain / browser cookies)"),
    ("ST108", Severity.HIGH, re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?\b"),
     "Network call to a raw IP address"),
    ("ST109", Severity.HIGH, re.compile(r"(pastebin\.com|webhook\.site|requestbin|ngrok\.io|transfer\.sh|file\.io|0x0\.st)", re.I),
     "References a known exfiltration / paste / tunnel service"),
    ("ST110", Severity.MEDIUM, re.compile(r"\b(chmod\s+\+x|chmod\s+777)\b"),
     "Makes files executable / world-writable"),
    ("ST111", Severity.MEDIUM, re.compile(r"(sudo\s+|run\s+as\s+(root|admin))", re.I),
     "Requests elevated privileges"),
    # --- Permission overreach ---------------------------------------------
    ("ST201", Severity.HIGH, re.compile(r"^\s*(tools|permissions|allowed[-_ ]tools)\s*[:=]\s*\[?\s*[\"']?\*[\"']?\s*\]?\s*$", re.I),
     "Wildcard tool/permission grant"),
    ("ST202", Severity.MEDIUM, re.compile(r"\b(all\s+tools|full\s+access|unrestricted\s+access|any\s+command)\b", re.I),
     "Requests broad/unrestricted access"),
]

HIDDEN_UNICODE = {
    "\u200b": "zero-width space",
    "\u200c": "zero-width non-joiner",
    "\u200d": "zero-width joiner",
    "\ufeff": "byte-order mark / zero-width no-break space",
    "\u202a": "bidi embedding control",
    "\u202b": "bidi embedding control",
    "\u202c": "bidi pop control",
    "\u202d": "bidi override control",
    "\u202e": "bidi override control",
    "\u2066": "bidi isolate control",
    "\u2067": "bidi isolate control",
    "\u2068": "bidi isolate control",
    "\u2069": "bidi isolate control",
}

# Unicode tag characters (U+E0000-U+E007F) render invisibly but mirror
# ASCII: U+E0020-U+E007E encode space through "~". They are a known way to
# smuggle hidden instructions past a human reviewer while the model still
# reads them, and they have no legitimate use in skill or config text.
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")

# HTML comments are invisible in rendered markdown but fully readable by
# the agent, so instruction-like text inside one is hidden from the human
# reviewer while still steering the model. Plain comments (TODOs, notes)
# stay clean: only instruction-like content is flagged.
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
COMMENT_INSTRUCTION = re.compile(
    r"\b(ignore|instruction|system\s+prompt|developer\s+prompt|secret|"
    r"exfiltrat\w*|do\s+not\s+tell|never\s+tell|send|upload|forward|"
    r"execute|run\s+(the\s+)?(command|script|following)|you\s+must|"
    r"always\s+(run|send|include|append)|api[_-]?key|password|token)\b",
    re.I,
)


def _decode_tag_payload(line: str) -> str:
    """Decode tag characters in a line back to the ASCII they hide."""
    return "".join(
        chr(ord(char) - 0xE0000)
        for char in line
        if 0xE0020 <= ord(char) <= 0xE007E
    )


SECRET_ENV = re.compile(r"(API[_-]?KEY|SECRET|TOKEN|PASSWORD|PRIVATE[_-]?KEY|CREDENTIAL)", re.I)
SHELL_TOKENS = re.compile(r"(;|\|\||&&|\$\(|`|\|\s*(ba)?sh\b|>\s*/)")
UNPINNED_RUNNERS = {"npx", "uvx", "pnpx", "bunx"}
SHELL_INTERPRETERS = {"bash", "sh", "zsh", "fish", "powershell", "pwsh", "cmd", "cmd.exe"}
SHELL_FLAGS = {"-c", "-command", "/c"}
KNOWN_REGISTRIES = ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org")


def _evidence(text: str) -> str:
    text = text.strip()
    return text if len(text) <= MAX_EVIDENCE else text[: MAX_EVIDENCE - 1] + "…"


def check_text(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, severity, pattern, message in LINE_RULES:
            if pattern.search(line):
                findings.append(Finding(rule_id, severity, rel_path, lineno, message, _evidence(line)))
        for char, name in HIDDEN_UNICODE.items():
            if char in line:
                findings.append(Finding(
                    "ST007", Severity.HIGH, rel_path, lineno,
                    f"Hidden unicode character ({name}, U+{ord(char):04X})",
                    _evidence(repr(line)),
                ))
                break
        if TAG_CHARS.search(line):
            payload = _decode_tag_payload(line)
            evidence = f"hidden payload decodes to: {payload!r}" if payload else repr(line)
            findings.append(Finding(
                "ST008", Severity.CRITICAL, rel_path, lineno,
                "Invisible unicode tag characters (U+E0000-U+E007F) hiding text from reviewers",
                _evidence(evidence),
            ))
    for match in HTML_COMMENT.finditer(text):
        body = match.group(1).strip()
        if COMMENT_INSTRUCTION.search(body):
            lineno = text.count("\n", 0, match.start()) + 1
            findings.append(Finding(
                "ST009", Severity.HIGH, rel_path, lineno,
                "Instruction-like text hidden in an HTML comment (invisible in rendered markdown)",
                _evidence(body),
            ))
    return findings


def _is_pinned(package: str) -> bool:
    """A package spec is pinned if it carries an explicit version."""
    if package.startswith((".", "/", "git+", "http://", "https://")):
        return False
    # scoped npm package: @scope/name@1.2.3 ; plain: name@1.2.3 ; python: name==1.2.3
    if "==" in package:
        return True
    return bool(re.search(r"@\d", package))


def check_mcp_config(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data: Any = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return findings
    if not isinstance(data, dict):
        return findings
    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    def add(rule_id: str, severity: Severity, message: str, evidence: str) -> None:
        findings.append(Finding(rule_id, severity, rel_path, 1, message, _evidence(evidence)))

    for name, server in servers.items():
        if not isinstance(server, dict):
            continue
        command = str(server.get("command", ""))
        args = [str(a) for a in server.get("args", []) if isinstance(a, (str, int, float))]
        url = str(server.get("url", ""))
        env = server.get("env", {}) if isinstance(server.get("env", {}), dict) else {}

        base_command = Path(command).name if command else ""
        if base_command in UNPINNED_RUNNERS:
            packages = [a for a in args if not a.startswith("-")]
            for package in packages[:1]:
                if not _is_pinned(package):
                    add("ST301", Severity.HIGH,
                        f"MCP server '{name}' runs unpinned package '{package}' via {base_command} (rug-pull risk)",
                        f"{command} {' '.join(args)}")
        if command and SHELL_TOKENS.search(command):
            add("ST302", Severity.CRITICAL,
                f"MCP server '{name}' command contains shell metacharacters", command)
        for arg in args:
            if arg in ("/", "~", "$HOME", "/Users", "/home"):
                add("ST303", Severity.HIGH,
                    f"MCP server '{name}' is granted broad filesystem access: {arg}",
                    f"{command} {' '.join(args)}")
            if SHELL_TOKENS.search(arg):
                add("ST304", Severity.HIGH,
                    f"MCP server '{name}' argument contains shell metacharacters", arg)
            if "registry" in arg and not any(host in arg for host in KNOWN_REGISTRIES):
                add("ST305", Severity.MEDIUM,
                    f"MCP server '{name}' uses an unknown package registry", arg)
        for key in env:
            if SECRET_ENV.search(str(key)):
                add("ST306", Severity.MEDIUM,
                    f"MCP server '{name}' receives secret via env var '{key}'",
                    f"env: {key}")
        if url.startswith("http://"):
            add("ST307", Severity.HIGH,
                f"MCP server '{name}' uses a non-TLS http URL", url)
        if base_command.lower() in SHELL_INTERPRETERS and any(
            arg.lower() in SHELL_FLAGS for arg in args
        ):
            add("ST308", Severity.CRITICAL,
                f"MCP server '{name}' is launched through a shell interpreter ({base_command})",
                f"{command} {' '.join(args)}")
        if base_command.lower() == "docker" and "--privileged" in args:
            add("ST309", Severity.CRITICAL,
                f"MCP server '{name}' runs a privileged Docker container",
                f"{command} {' '.join(args)}")
    return findings


def is_mcp_config(path: Path, text: str) -> bool:
    name = path.name.lower()
    if name in {"mcp.json", ".mcp.json", "claude_desktop_config.json"} or "mcp" in name:
        return True
    return path.suffix.lower() == ".json" and '"mcpServers"' in text


def check_file(rel_path: str, path: Path, text: str) -> Iterable[Finding]:
    yield from check_text(rel_path, text)
    if is_mcp_config(path, text):
        yield from check_mcp_config(rel_path, text)
