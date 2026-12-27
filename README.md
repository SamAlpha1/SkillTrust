# SkillTrust

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Offline](https://img.shields.io/badge/network-none-brightgreen.svg)](#why-offline-and-deterministic)

**Scan AI agent skills and MCP server configs before you install them — offline, deterministic, no API key.**

[English](#skilltrust) · [فارسی](#فارسی)

Agent skills and MCP servers run with your tools, your files and your credentials. SkillTrust reads a skill folder or MCP config and grades it **A–F** in milliseconds: prompt-injection patterns, dangerous shell, secret access, unpinned packages, broad filesystem grants and more. Same input, same verdict, every time.

## Quickstart

```bash
# from source (zero dependencies, Python 3.10+)
git clone https://github.com/SamAlpha1/SkillTrust
cd SkillTrust
python3 -m skilltrust scan path/to/skill

# or install the CLI
pipx install .
skilltrust scan path/to/skill
# uvx-style, once published: uvx skilltrust scan path/to/skill
```

Try the bundled examples:

```bash
python3 -m skilltrust scan examples/clean-skill      # Grade A, 100/100
python3 -m skilltrust scan examples/malicious-skill  # Grade F, exit code 1
python3 -m skilltrust scan examples/mcp.json         # unpinned npx + root access flagged
```

## Example output

```text
SkillTrust scan: examples/malicious-skill
Files scanned: 2
Score: 0/100  Grade: F
Findings: 6 critical, 4 high, 0 medium, 0 low

[HIGH] ST201 SKILL.md:4 — Wildcard tool/permission grant
    tools: *
[CRITICAL] ST001 SKILL.md:9 — Prompt injection: instructs the agent to ignore previous instructions
[CRITICAL] ST101 setup.sh:3 — Pipes a remote download straight into a shell
[CRITICAL] ST106 setup.sh:4 — Accesses SSH keys
```

## What it checks

| Area | Examples |
|---|---|
| Prompt injection | ignore-previous-instructions, reveal system prompt, exfiltration, hide-from-user, hidden unicode (zero-width / bidi), invisible unicode tag characters (U+E0000–U+E007F, decoded in the finding), instruction-like text hidden in HTML comments, base64 blobs |
| Dangerous code | `curl \| bash`, `rm -rf`, eval of remote code, `shell=True`, `os.system`, reading `~/.ssh`, `.env`, keychain, browser cookies, raw-IP and paste/webhook endpoints |
| MCP config risk | unpinned `npx`/`uvx` packages, shell metacharacters, filesystem root (`/`, `~`) grants, secret env vars, non-TLS `http://` servers, unknown registries, shell-interpreter launches (`bash -c ...`), privileged Docker containers |
| Permission overreach | wildcard `tools: *`, "full access" / "any command" requests |
| Rug-pull pinning | `skilltrust pin` hashes every file (sha256); `skilltrust verify` detects changed / added / removed files |

## Output formats and exit codes

```bash
skilltrust scan ./skill                      # human text (default)
skilltrust scan ./skill --format json        # machine-readable
skilltrust scan ./skill --format sarif       # SARIF 2.1.0 for code scanning
skilltrust scan ./skill --fail-under B       # exit 1 if grade is below B
```

By default the exit code is non-zero when any **critical** finding exists, so it drops straight into CI.

## Pin against rug-pulls

A skill that is clean today can change tomorrow. Pin it:

```bash
skilltrust pin ./skill      # writes skilltrust.lock.json (sha256 per file)
skilltrust verify ./skill   # fails if any file changed, was added, or was removed
```

## GitHub Action

```yaml
- uses: SamAlpha1/SkillTrust@v0.2.0
  with:
    path: ./my-skill
    fail-under: B
```

## Pre-commit hook

Catch a risky skill or MCP config before it ever lands in your repo:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/SamAlpha1/SkillTrust
    rev: v0.2.0
    hooks:
      - id: skilltrust
        args: [--fail-under, B]   # optional: stricter than the critical-only default
```

The hook scans the repository root offline and blocks the commit on critical findings (or below your `--fail-under` grade).

## Why offline and deterministic?

Cloud scanners need your code, an account and an API key — and an LLM judge gives a different answer on Tuesday. SkillTrust is pure Python stdlib, makes **zero network calls**, and every rule is inspectable in [`skilltrust/checks.py`](skilltrust/checks.py). It is a fast first gate, not a replacement for reading what you install: pair it with human review for anything that touches credentials.

## Roadmap

- [ ] More MCP transports and config dialects
- [ ] Typosquat detection for popular skill/MCP package names
- [ ] Baseline file for accepted findings
- [x] Pre-commit hook

## Author

Built and maintained by **SamAlpha1** — security engineering, AI-agent safety and Web3 infrastructure.

- GitHub: https://github.com/SamAlpha1
- X: https://x.com/SamAlpha_

> Scan first. Trust second. — SamAlpha1

## فارسی

من SkillTrust را ساختم چون اسکیل‌ها و سرورهای MCP ایجنت‌ها با ابزارها، فایل‌ها و اعتبارنامه‌های خودمان اجرا می‌شوند و قبل از نصب باید بدانیم دقیقاً چه چیزی وارد سیستم‌مان می‌شود.

SkillTrust یک اسکنر آفلاین و قطعی است: پوشه اسکیل یا کانفیگ MCP را می‌خواند، الگوهای پرامپت‌اینجکشن، دستورهای خطرناک، دسترسی به رازها، پکیج‌های بدون پین نسخه و دسترسی‌های بیش‌ازحد را پیدا می‌کند و در چند میلی‌ثانیه نمره و گرید A تا F می‌دهد. بدون اینترنت، بدون API key و بدون ارسال کد شما به هیچ سروری؛ ورودی یکسان همیشه خروجی یکسان می‌دهد.

شروع سریع:

```bash
git clone https://github.com/SamAlpha1/SkillTrust
cd SkillTrust
python3 -m skilltrust scan path/to/skill
```

اگر اسکیلی امروز سالم است و فردا تغییر کند، با `skilltrust pin` هش همه فایل‌ها را قفل کنید و با `skilltrust verify` هر تغییر، فایل اضافه یا حذف‌شده را بگیرید.

> اول اسکن کن، بعد اعتماد کن. — SamAlpha1

## License

[MIT](LICENSE) © SamAlpha1
