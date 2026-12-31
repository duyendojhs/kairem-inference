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
    "REDIS_URL",
    "KAIREM_MASTER_ENCRYPTION_KEY",
    "KAIREM_API_KEY_HMAC_SECRET",
    "KAIREM_AUDIT_HMAC_SECRET",
    "CLOUDFLARE_TUNNEL_TOKEN",
)
SECRET_TOKEN_PATTERNS = (
    re.compile(r"\bsk-live-[A-Za-z0-9_-]+\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)
ENV_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^}]*))?\}")
DOC_VARS_RE = re.compile(
    r"^#\s*Documented(?:\s+[A-Za-z0-9_-]+)*\s+env(?:\s+vars)?:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
SENSITIVE_ASSIGN_RE = re.compile(
    r"""^\s*(?:-\s*)?([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|ENCRYPTION_KEY)|REDISCLI_AUTH)\s*[:=]\s*(.+?)\s*$"""
)
REQUIREPASS_RE = re.compile(r"""--requirepass(?:=|\s+|["']\s*,\s*["'])([^\s"']+)""")
PROD_RAW_PORT_RE = re.compile(r"""(?:^|[\s"'-])(?:[0-9.]+:)?(5432|6379):""")
DEV_UNSAFE_PORT_RE = re.compile(
    r"""^\s*-\s*["']?(?:0\.0\.0\.0:[^:]+:(?:5432|6379)|(?:5432|6379):)"""
)


def parse_env_keys(env_text: str) -> set[str]:
    """Return all variable names defined in an env template."""
    return {
        line.split("=", 1)[0].strip()
        for raw in env_text.splitlines()
        if (line := raw.strip()) and not line.startswith("#") and "=" in line
    }


def _check_secret_tokens(label: str, text: str, errors: list[str]) -> None:
    for pattern in SECRET_TOKEN_PATTERNS:
        if pattern.search(text):
            errors.append(f"{label}: hardcoded secret pattern detected ({pattern.pattern})")


def _validate_compose(
    label: str, content: str, env_keys: set[str], is_prod: bool, errors: list[str]
) -> None:
    _check_secret_tokens(label, content, errors)
    doc_vars = {
        tok
        for m in DOC_VARS_RE.findall(content)
        for tok in re.split(r"[,\s]+", m.strip())
        if tok
    }
    for var_name, op, _arg in ENV_VAR_REF_RE.findall(content.replace("$$", "")):
        if var_name not in env_keys and var_name not in doc_vars:
            errors.append(f"{label}: ${{{var_name}}} missing from .env.example and undocumented")
        if var_name in {"POSTGRES_PASSWORD", "REDIS_PASSWORD"} and op in {"-", ":-"}:
            errors.append(f"{label}: {var_name} must not use fallback default ({op}); require :?")

    active = [ln for ln in content.splitlines() if not ln.lstrip().startswith("#")]
    for line in active:
        if m := SENSITIVE_ASSIGN_RE.match(line):
            key, val = m.group(1), m.group(2).strip().strip("\"'")
            if not (val.startswith("${") and val.endswith("}")):
                errors.append(f"{label}: {key} uses literal value instead of ${{...}}")
        if is_prod and PROD_RAW_PORT_RE.search(line):
            errors.append(f"{label}: prod compose must not expose DB/cache port ({line.strip()})")
        if not is_prod and DEV_UNSAFE_PORT_RE.search(line):
            errors.append(f"{label}: dev compose must bind DB/cache ports to 127.0.0.1 ({line.strip()})")

    for arg in REQUIREPASS_RE.findall("\n".join(active)):
        if "${" not in arg:
            errors.append(f"{label}: --requirepass must reference ${{REDIS_PASSWORD...}}, not literal")

    if is_prod:
        svc: str | None = None
        for line in active:
            if m := re.match(r"^  ([a-zA-Z0-9_-]+):\s*$", line):
                svc = m.group(1)
            elif svc in {"postgres", "redis"} and re.match(r"^    ports:\s*$", line):
                errors.append(f"{label}: service '{svc}' must not declare ports")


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
    """Run isolated tempdir tests covering positive and negative validation cases."""
    env = "\n".join(f"{k}=placeholder-{k.lower()}" for k in REQUIRED_ENV_VARS) + "\n"
    dev = (
        "services:\n  postgres:\n    image: postgres:16-alpine\n    environment:\n"
        "      POSTGRES_USER: ${POSTGRES_USER:-kairem}\n"
        "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}\n"
        "      POSTGRES_DB: ${POSTGRES_DB:-kairem}\n    ports:\n      - \"127.0.0.1:5432:5432\"\n"
        "  redis:\n    image: redis:7-alpine\n    command: redis-server --appendonly yes\n"
        "    ports:\n      - \"127.0.0.1:6379:6379\"\n"
    )
    prod = (
        "# Documented production-only env vars: REDIS_PASSWORD\n"
        "services:\n  postgres:\n    image: postgres:16-alpine\n    environment:\n"
        "      POSTGRES_USER: ${POSTGRES_USER:-kairem}\n"
        "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}\n"
        "      POSTGRES_DB: ${POSTGRES_DB:-kairem}\n"
        "  redis:\n    image: redis:7-alpine\n"
        "    command: redis-server --appendonly yes --requirepass ${REDIS_PASSWORD:?set REDIS_PASSWORD}\n"
        "  cloudflared:\n    image: cloudflare/cloudflared:2025.4.0\n    environment:\n"
        "      TUNNEL_TOKEN: ${CLOUDFLARE_TUNNEL_TOKEN:?set CLOUDFLARE_TUNNEL_TOKEN}\n"
    )

    def check(e: str, d: str, p: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text(e, encoding="utf-8")
            (root / "compose.yml").write_text(d, encoding="utf-8")
            (root / "compose.prod.yml").write_text(p, encoding="utf-8")
            return validate_repo(root)

    cases = [
        ("positive_valid_bundle", check(env, dev, prod), True),
        ("negative_missing_required_env", check(env.replace("DATABASE_URL=placeholder-database_url\n", ""), dev, prod), False),
        ("negative_prod_exposed_db_port", check(env, dev, prod.replace("postgres:16-alpine\n", 'postgres:16-alpine\n    ports:\n      - "5432:5432"\n')), False),
        ("negative_hardcoded_secret_prefix", check(env, dev + "    x-leaked: sk-live-1234567890abcdef\n", prod), False),
        ("negative_literal_password", check(env, dev.replace("${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}", "changeme123"), prod), False),
    ]
    failures = 0
    for name, errs, expect_ok in cases:
        ok = (len(errs) == 0) == expect_ok
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name} (errors={len(errs)})")
        if not ok:
            failures += 1
            for err in errs:
                print(f"  -> {err}")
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
