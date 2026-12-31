#!/usr/bin/env python3
"""Validate Kairem Docker Compose files and .env.example invariants (stdlib only)."""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

REQUIRED_ENV_VARS = (
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
    "DATABASE_URL",
    "REDIS_PASSWORD",
    "REDIS_URL",
    "KAIREM_MASTER_ENCRYPTION_KEY",
    "KAIREM_API_KEY_HMAC_SECRET",
    "KAIREM_AUDIT_HMAC_SECRET",
    "CLOUDFLARE_TUNNEL_TOKEN",
)
STRICT_REQUIRED_VARS = frozenset({"POSTGRES_PASSWORD", "REDIS_PASSWORD", "CLOUDFLARE_TUNNEL_TOKEN"})
SECRET_TOKEN_PATTERNS = (
    re.compile(r"\bsk-live-[A-Za-z0-9_-]+\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)
ENV_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^}]*))?\}")
UNBRACED_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
SENSITIVE_ASSIGN_RE = re.compile(
    r"^([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|ENCRYPTION_KEY)|REDISCLI_AUTH)\s*[:=]\s*(.+?)\s*$"
)
REQUIREPASS_VALID_RE = re.compile(
    r"""--requirepass(?:=|\s+|["']\s*,\s*["']|\s*\n\s*-\s*["']?)\$\{REDIS_PASSWORD:\?[^}]+\}"""
)


def parse_env_keys(env_text: str) -> set[str]:
    """Return all variable names defined in an env template."""
    return {
        line.split("=", 1)[0].strip()
        for raw in env_text.splitlines()
        if (line := raw.strip()) and not line.startswith("#") and "=" in line
    }


def _strip_inline_comment(line: str) -> str:
    in_s = in_d = esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
        elif ch == "\\" and in_d:
            esc = True
        elif ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def _unquote(text: str) -> str:
    s = text.strip()
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in {"'", '"'} else s


def _parse_services(active_lines: list[str]) -> dict[str, list[tuple[int, str]]]:
    services: dict[str, list[tuple[int, str]]] = {}
    in_services, svc_indent, current = False, None, None
    for line in active_lines:
        if not line.strip():
            continue
        indent, stripped = len(line) - len(line.lstrip(" ")), line.strip()
        if indent == 0:
            in_services = stripped == "services:"
            svc_indent = current = None
            continue
        if not in_services:
            continue
        if svc_indent is None and not stripped.startswith("-"):
            svc_indent = indent
        if indent == svc_indent and re.match(r"^[A-Za-z0-9_-]+:\s*$", stripped):
            current = stripped[:-1]
            services.setdefault(current, [])
        elif current and indent > svc_indent:
            services[current].append((indent, stripped))
    return services


def _check_secret_tokens(label: str, text: str, errors: list[str]) -> None:
    for pat in SECRET_TOKEN_PATTERNS:
        if pat.search(text):
            errors.append(f"{label}: hardcoded secret pattern detected ({pat.pattern})")


def _validate_compose(label: str, content: str, env_keys: set[str], is_prod: bool, errors: list[str]) -> None:
    _check_secret_tokens(label, content, errors)
    active = [c for raw in content.splitlines() if (c := _strip_inline_comment(raw)).strip()]
    no_dd = "\n".join(active).replace("$$", "")

    for var_name, op, _arg in ENV_VAR_REF_RE.findall(no_dd):
        if var_name not in env_keys:
            errors.append(f"{label}: ${{{var_name}}} missing from .env.example")
        if var_name in STRICT_REQUIRED_VARS and op != ":?":
            errors.append(f"{label}: {var_name} must use :? (got {op or 'bare'})")
    for var_name in UNBRACED_VAR_RE.findall(no_dd):
        errors.append(f"{label}: unbraced env var ${var_name} is forbidden; use ${{{var_name}}}")

    for line in active:
        s = line.strip()
        if img_m := re.match(r"^(?:-\s*)?image:\s*['\"]?([^'\"\s]+)['\"]?\s*$", s):
            if ":latest" in img_m.group(1):
                errors.append(f"{label}: :latest image tag is forbidden ({img_m.group(1)})")
        item = _unquote(s[1:].lstrip() if s.startswith("-") else s)
        if m := SENSITIVE_ASSIGN_RE.match(item):
            val = _unquote(m.group(2))
            if not re.fullmatch(r"\$\{[^}]+\}", val):
                errors.append(f"{label}: {m.group(1)} uses literal value instead of full ${{...}}")

    services = _parse_services(active)
    for svc, svc_lines in services.items():
        in_ports, p_indent, entries = False, -1, []
        for indent, stripped in svc_lines:
            if in_ports and (indent < p_indent or (indent == p_indent and not stripped.startswith("-"))):
                in_ports = False
            if pm := re.match(r"^ports:\s*(.*)$", stripped):
                if is_prod and svc in {"postgres", "redis"}:
                    errors.append(f"{label}: service '{svc}' must not declare ports")
                rest = pm.group(1).strip()
                if rest.startswith("["):
                    entries.extend(_unquote(p) for p in rest.strip("[]").split(",") if _unquote(p))
                else:
                    in_ports, p_indent = True, indent
            elif in_ports and stripped.startswith("-"):
                if entry := _unquote(stripped[1:]):
                    entries.append(entry)
        for entry in entries:
            if is_prod and re.search(r"(?:^|:)(5432|6379)(?:/(?:tcp|udp))?$", entry):
                errors.append(f"{label}: prod service '{svc}' exposes DB/cache port ({entry})")
            if not is_prod and svc in {"postgres", "redis"} and not entry.startswith("127.0.0.1:"):
                errors.append(f"{label}: dev service '{svc}' port must start with 127.0.0.1: ({entry})")

    if is_prod:
        redis_text = "\n".join(s for _, s in services.get("redis", []))
        if not REQUIREPASS_VALID_RE.search(redis_text):
            errors.append(f"{label}: redis service must configure --requirepass ${{REDIS_PASSWORD:?...}}")


def validate_repo(root: Path) -> list[str]:
    """Validate compose.yml, compose.prod.yml, and .env.example under root."""
    errors: list[str] = []
    paths = {n: root / n for n in (".env.example", "compose.yml", "compose.prod.yml")}
    for name, path in paths.items():
        if not path.is_file():
            errors.append(f"Missing required file: {name}")
    if errors:
        return errors

    env_text = paths[".env.example"].read_text(encoding="utf-8")
    _check_secret_tokens(".env.example", env_text, errors)
    env_keys = parse_env_keys(env_text)
    for req in REQUIRED_ENV_VARS:
        if req not in env_keys:
            errors.append(f".env.example: missing required variable {req}")

    _validate_compose("compose.yml", paths["compose.yml"].read_text(encoding="utf-8"), env_keys, False, errors)
    _validate_compose("compose.prod.yml", paths["compose.prod.yml"].read_text(encoding="utf-8"), env_keys, True, errors)
    return errors


def run_self_tests() -> int:
    """Run isolated tempdir tests asserting pass/fail and expected error substrings."""
    env = "# comment=ignored\n\nNO_EQUALS_LINE\n" + "\n".join(
        f"{k}=placeholder-{k.lower()}" for k in REQUIRED_ENV_VARS
    ) + "\n"
    dev = (
        "services:\n  postgres:\n    image: postgres:16.6-alpine # pinned\n    environment:\n"
        "      POSTGRES_USER: ${POSTGRES_USER:-kairem}\n"
        "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}\n"
        "      POSTGRES_DB: ${POSTGRES_DB:-kairem}\n    ports:\n      - \"127.0.0.1:5432:5432\"\n"
        "    volumes:\n      - pg_data:/var/lib/postgresql/data\n"
        "  redis:\n    image: redis:7.4-alpine\n    command: redis-server --appendonly yes\n"
        "    ports:\n      - \"127.0.0.1:6379:6379\"\n    volumes:\n      - redis_data:/data\n"
    )
    prod = (
        "services:\n  postgres:\n    image: postgres:16.6-alpine\n    environment:\n"
        "      POSTGRES_USER: ${POSTGRES_USER:-kairem}\n"
        "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}\n"
        "      POSTGRES_DB: ${POSTGRES_DB:-kairem}\n"
        "  redis:\n    image: redis:7.4-alpine\n"
        "    command: redis-server --appendonly yes --requirepass ${REDIS_PASSWORD:?set REDIS_PASSWORD}\n"
        "  cloudflared:\n    image: cloudflare/cloudflared:2025.4.0\n    environment:\n"
        "      TUNNEL_TOKEN: ${CLOUDFLARE_TUNNEL_TOKEN:?set CLOUDFLARE_TUNNEL_TOKEN}\n"
        "  edge:\n    image: ghcr.io/duyendojhs/kairem-gateway:abc1234\n    ports:\n      - \"443:443\"\n"
    )

    def check(e: str, d: str, p: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text(e, encoding="utf-8")
            (root / "compose.yml").write_text(d, encoding="utf-8")
            (root / "compose.prod.yml").write_text(p, encoding="utf-8")
            return validate_repo(root)

    unit_checks = [
        ("unit_parse_env_keys", parse_env_keys("# A=1\n\nNO_EQ\nB=2\n") == {"B"}),
        ("unit_comment_full", _strip_inline_comment("# full") == ""),
        ("unit_comment_indented", _strip_inline_comment("  # indented") == ""),
        ("unit_comment_inline", _strip_inline_comment("a: 1 # inline") == "a: 1"),
        ("unit_comment_hash_no_space", _strip_inline_comment("url: http://x#frag") == "url: http://x#frag"),
        ("unit_comment_single_quote", _strip_inline_comment("k: 'a#b' # c") == "k: 'a#b'"),
        ("unit_comment_single_backslash", _strip_inline_comment("k: 'a\\' # c") == "k: 'a\\'"),
        ("unit_comment_double_quote_esc", _strip_inline_comment('k: "a\\" # b" # c') == 'k: "a\\" # b"'),
        ("unit_comment_nested_quotes", _strip_inline_comment('k: "a\'b" # c') == 'k: "a\'b"' and _strip_inline_comment("k: 'a\"b' # c") == "k: 'a\"b'"),
        ("unit_unquote_empty", _unquote('""') == "" and _unquote("''") == ""),
        ("unit_parse_services_boundaries", _parse_services(["services:", "  - stray", "  app:", "    image: x:1", "  ignored: {}"]) == {"app": [(4, "image: x:1")]}),
    ]

    cases = [
        ("positive_valid_bundle", check(env, dev, prod), None),
        ("neg_missing_env", check(env.replace("DATABASE_URL=placeholder-database_url\n", ""), dev, prod), "missing required variable DATABASE_URL"),
        ("neg_undoc_var", check(env, dev + "    x-extra: ${UNTRACKED_VAR}\n", prod), "missing from .env.example"),
        ("neg_bare_pw", check(env, dev.replace("${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}", "${POSTGRES_PASSWORD}"), prod), "must use :? (got bare)"),
        ("neg_fallback_pw", check(env, dev.replace("${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}", "${POSTGRES_PASSWORD:-dev}"), prod), "must use :? (got :-)"),
        ("neg_missing_requirepass", check(env, dev, prod.replace(" --requirepass ${REDIS_PASSWORD:?set REDIS_PASSWORD}", "")), "must configure --requirepass"),
        ("neg_prod_flow_port", check(env, dev, prod.replace("postgres:16.6-alpine\n", 'postgres:16.6-alpine\n    ports: ["15432:5432"]\n')), "exposes DB/cache port (15432:5432)"),
        ("neg_prod_db_non_db_port", check(env, dev, prod.replace("postgres:16.6-alpine\n", 'postgres:16.6-alpine\n    ports: ["8080:8080"]\n')), "must not declare ports"),
        ("neg_dev_bare_port", check(env, dev.replace("127.0.0.1:5432:5432", "5432:5432"), prod), "must start with 127.0.0.1:"),
        ("neg_dev_same_indent_port", check(env, dev.replace('      - "127.0.0.1:5432:5432"', '    - "5432:5432"'), prod), "must start with 127.0.0.1:"),
        ("neg_dev_0000_port", check(env, dev.replace("127.0.0.1:5432:5432", "0.0.0.0:5432:5432"), prod), "must start with 127.0.0.1:"),
        ("neg_env_secret", check(env + "LEAK=sk-live-1234567890abcdef\n", dev, prod), "hardcoded secret pattern"),
        ("neg_quoted_list_pw", check(env, dev.replace("POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}", '- "POSTGRES_PASSWORD=changeme123"'), prod), "uses literal value"),
        ("neg_unbraced_var", check(env, dev.replace("${POSTGRES_USER:-kairem}", "$POSTGRES_USER"), prod), "unbraced env var $POSTGRES_USER"),
        ("neg_latest_tag", check(env, dev.replace("postgres:16.6-alpine", "postgres:latest"), prod), ":latest image tag is forbidden"),
    ]
    failures = 0
    for name, ok in unit_checks:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name}")
        if not ok:
            failures += 1
    for name, errs, expected_sub in cases:
        ok = (len(errs) == 0) if expected_sub is None else any(expected_sub in e for e in errs)
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name} (errors={len(errs)})")
        if not ok:
            failures += 1
            print(f"  expected={expected_sub!r}, got={errs}")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Kairem compose and env config.")
    parser.add_argument("--self-test", action="store_true", help="Run internal unit tests.")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_tests()
    errs = validate_repo(Path(__file__).resolve().parents[2])
    if errs:
        for err in errs:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: compose.yml, compose.prod.yml, and .env.example passed all checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
