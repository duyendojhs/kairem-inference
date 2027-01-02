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
    "KAIREM_IMAGE_TAG",
    "KAIREM_GATEWAY_BIND_ADDR",
    "KAIREM_TUNNEL_BIND_ADDR",
    "KAIREM_WEB_PORT",
    "KAIREM_PUBLIC_API_BASE_URL",
    "KAIREM_DEMO_MODE",
    "NEXT_PUBLIC_API_BASE_URL",
)
STRICT_REQUIRED_VARS = frozenset(
    {
        "POSTGRES_PASSWORD",
        "REDIS_PASSWORD",
        "DATABASE_URL",
        "REDIS_URL",
        "CLOUDFLARE_TUNNEL_TOKEN",
        "KAIREM_MASTER_ENCRYPTION_KEY",
        "KAIREM_API_KEY_HMAC_SECRET",
        "KAIREM_AUDIT_HMAC_SECRET",
    }
)
HARDENED_PROD_SERVICES = ("kairem-gateway", "kairem-web")
CONTAINER_TMP_MOUNT = "/tmp"  # nosec B108
REQUIRED_TMPFS = {
    "kairem-gateway": (CONTAINER_TMP_MOUNT,),
    "kairem-web": (CONTAINER_TMP_MOUNT, "/app/.next/cache"),
}
NO_PORTS_PROD_SERVICES = frozenset({"postgres", "redis", "cloudflared", *HARDENED_PROD_SERVICES})
ROOT_USER_RE = re.compile(r"^(?:0|root)(?::|$)|:(?:0|root)$", re.IGNORECASE)
DEMO_MODE_KEY_RE = re.compile(r"^KAIREM_DEMO_MODE\s*[:=]\s*(.+?)\s*$")
FLOW_ITEM_RE = re.compile(r"""'[^']*'|"[^"]*"|[^,\s][^,]*""")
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


def _parse_top_block(active_lines: list[str], header: str) -> dict[str, list[tuple[int, str]]]:
    entries: dict[str, list[tuple[int, str]]] = {}
    in_block, item_indent, current = False, None, None
    for line in active_lines:
        if not line.strip():
            continue
        indent, stripped = len(line) - len(line.lstrip(" ")), line.strip()
        if indent == 0:
            in_block = stripped == header
            item_indent = current = None
            continue
        if not in_block:
            continue
        if item_indent is None and not stripped.startswith("-"):
            item_indent = indent
        if indent == item_indent and re.match(r"^[A-Za-z0-9_-]+:\s*$", stripped):
            current = stripped[:-1]
            entries.setdefault(current, [])
        elif current and indent > item_indent:
            entries[current].append((indent, stripped))
    return entries


def _parse_services(active_lines: list[str]) -> dict[str, list[tuple[int, str]]]:
    return _parse_top_block(active_lines, "services:")


def _list_section(svc_lines: list[tuple[int, str]], key: str) -> tuple[bool, list[str]]:
    found, in_sec, sec_indent, entries = False, False, -1, []
    pattern = re.compile(rf"^{re.escape(key)}:\s*(.*)$")
    for indent, stripped in svc_lines:
        if in_sec and (indent < sec_indent or (indent == sec_indent and not stripped.startswith("-"))):
            in_sec = False
        if m := pattern.match(stripped):
            found = True
            rest = m.group(1).strip()
            if rest.startswith("["):
                entries.extend(_unquote(p) for p in FLOW_ITEM_RE.findall(rest.strip("[]")) if _unquote(p))
            else:
                in_sec, sec_indent = True, indent
        elif in_sec and stripped.startswith("-"):
            if entry := _unquote(stripped[1:]):
                entries.append(entry)
    return found, entries


def _service_scalars(svc_lines: list[tuple[int, str]]) -> dict[str, str]:
    base = min((i for i, _ in svc_lines), default=-1)
    scalars: dict[str, str] = {}
    for indent, stripped in svc_lines:
        if indent != base:
            continue
        key, _, raw = stripped.partition(":")
        if val := _unquote(raw):
            scalars[key.strip()] = val
    return scalars


def _section_lines(svc_lines: list[tuple[int, str]], key: str) -> tuple[bool, list[str]]:
    base = min((i for i, _ in svc_lines), default=-1)
    found, in_sec, lines = False, False, []
    prefix = f"{key}:"
    for indent, stripped in svc_lines:
        if indent == base:
            in_sec = stripped == prefix or stripped.startswith(prefix + " ")
            if in_sec:
                found = True
                if rest := stripped[len(prefix):].strip():
                    lines.append(rest)
        elif in_sec:
            lines.append(stripped)
    return found, lines


def _validate_hardened_prod_services(
    label: str, services: dict[str, list[tuple[int, str]]], errors: list[str]
) -> None:
    for svc in HARDENED_PROD_SERVICES:
        if svc not in services:
            errors.append(f"{label}: missing required hardened service '{svc}'")
            continue
        svc_lines = services[svc]
        scalars = _service_scalars(svc_lines)
        if scalars.get("read_only", "").lower() != "true":
            errors.append(f"{label}: service '{svc}' must set read_only: true")
        _, cap_drop = _list_section(svc_lines, "cap_drop")
        if "ALL" not in cap_drop:
            errors.append(f"{label}: service '{svc}' must drop ALL capabilities (cap_drop: [ALL])")
        _, sec_opt = _list_section(svc_lines, "security_opt")
        if "no-new-privileges:true" not in sec_opt:
            errors.append(f"{label}: service '{svc}' must set security_opt no-new-privileges:true")
        user = scalars.get("user", "")
        if not user or ROOT_USER_RE.search(user):
            errors.append(f"{label}: service '{svc}' must declare non-root user (got {user or 'missing'})")
        if not scalars.get("mem_limit"):
            errors.append(f"{label}: service '{svc}' must declare mem_limit")
        if not scalars.get("cpus"):
            errors.append(f"{label}: service '{svc}' must declare cpus")
        _, tmpfs_entries = _list_section(svc_lines, "tmpfs")
        tmpfs_targets = {entry.split(":", 1)[0] for entry in tmpfs_entries}
        for req_mount in REQUIRED_TMPFS[svc]:
            if req_mount not in tmpfs_targets:
                errors.append(f"{label}: service '{svc}' must mount tmpfs at {req_mount}")
        if svc == "kairem-gateway":
            has_hc, hc_lines = _section_lines(svc_lines, "healthcheck")
            hc_text = "\n".join(hc_lines)
            if not has_hc or "/readyz" not in hc_text or "/healthz" in hc_text:
                errors.append(f"{label}: service 'kairem-gateway' must define healthcheck referencing /readyz (never /healthz)")
        if svc == "kairem-web":
            _, env_lines = _section_lines(svc_lines, "environment")
            demo_vals = [
                _unquote(m.group(1)).lower()
                for raw_env in env_lines
                if (m := DEMO_MODE_KEY_RE.match(_unquote(raw_env[1:].lstrip() if raw_env.startswith("-") else raw_env)))
            ]
            if not demo_vals or any(v != "false" for v in demo_vals):
                errors.append(f"{label}: service 'kairem-web' must explicitly pin KAIREM_DEMO_MODE to literal false")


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
        has_ports, entries = _list_section(svc_lines, "ports")
        if has_ports and is_prod and svc in NO_PORTS_PROD_SERVICES:
            errors.append(f"{label}: service '{svc}' must not declare ports")
        for entry in entries:
            if is_prod and re.search(r"(?:^|:)(5432|6379)(?:/(?:tcp|udp))?$", entry):
                errors.append(f"{label}: prod service '{svc}' exposes DB/cache port ({entry})")
            if not is_prod and svc in {"postgres", "redis"} and not entry.startswith("127.0.0.1:"):
                errors.append(f"{label}: dev service '{svc}' port must start with 127.0.0.1: ({entry})")

    if is_prod:
        redis_text = "\n".join(s for _, s in services.get("redis", []))
        if not REQUIREPASS_VALID_RE.search(redis_text):
            errors.append(f"{label}: redis service must configure --requirepass ${{REDIS_PASSWORD:?...}}")
        networks = _parse_top_block(active, "networks:")
        internal_net = _service_scalars(networks.get("kairem_internal", []))
        if internal_net.get("internal", "").lower() != "true":
            errors.append(f"{label}: network 'kairem_internal' must declare internal: true")
        _validate_hardened_prod_services(label, services, errors)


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
        "  kairem-gateway:\n    image: ghcr.io/duyendojhs/kairem-gateway:${KAIREM_IMAGE_TAG:-0.1.0}\n"
        "    user: \"10001:10001\"\n    read_only: true\n    mem_limit: 512m\n    cpus: 2.0\n"
        "    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n"
        "    tmpfs:\n      - /tmp:rw,noexec,nosuid,size=64m\n"
        "    environment:\n"
        "      KAIREM_MODE: production\n"
        "      KAIREM_TUNNEL_BIND_ADDR: ${KAIREM_TUNNEL_BIND_ADDR:-}\n"
        "      DATABASE_URL: ${DATABASE_URL:?set db}\n"
        "      REDIS_URL: ${REDIS_URL:?set redis}\n"
        "      KAIREM_MASTER_ENCRYPTION_KEY: ${KAIREM_MASTER_ENCRYPTION_KEY:?set key}\n"
        "      KAIREM_API_KEY_HMAC_SECRET: ${KAIREM_API_KEY_HMAC_SECRET:?set api}\n"
        "      KAIREM_AUDIT_HMAC_SECRET: ${KAIREM_AUDIT_HMAC_SECRET:?set audit}\n"
        "    healthcheck:\n"
        "      test: [\"CMD\", \"curl\", \"-fsS\", \"http://127.0.0.1:8080/readyz\"]\n"
        "  kairem-web:\n    image: ghcr.io/duyendojhs/kairem-web:${KAIREM_IMAGE_TAG:-0.1.0}\n"
        "    user: \"10001:10001\"\n    read_only: true\n    mem_limit: 512m\n    cpus: 1.0\n"
        "    cap_drop: [\"ALL\"]\n    security_opt: [\"no-new-privileges:true\"]\n"
        "    tmpfs: [\"/tmp:rw,noexec,nosuid,size=64m\", \"/app/.next/cache:rw,noexec,nosuid,size=64m\"]\n"
        "    environment:\n"
        "      KAIREM_PUBLIC_API_BASE_URL: ${KAIREM_PUBLIC_API_BASE_URL:-https://api.kairem.com}\n"
        "      KAIREM_DEMO_MODE: \"false\"\n"
        "      NEXT_PUBLIC_API_BASE_URL: ${NEXT_PUBLIC_API_BASE_URL:-https://api.kairem.com}\n"
        "  cloudflared:\n    image: cloudflare/cloudflared:2025.11.1\n    environment:\n"
        "      TUNNEL_TOKEN: ${CLOUDFLARE_TUNNEL_TOKEN:?set CLOUDFLARE_TUNNEL_TOKEN}\n"
        "  edge:\n    image: ghcr.io/duyendojhs/kairem-gateway:abc1234\n    ports:\n      - \"443:443\"\n"
        "networks:\n  kairem_internal:\n    internal: true\n  kairem_edge:\n"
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
        ("unit_section_lines_inline_and_block", _section_lines([(4, "healthcheck: {test: /readyz}"), (4, "image: x:1")], "healthcheck") == (True, ["{test: /readyz}"]) and _section_lines([(4, "healthcheck:"), (6, "test: /readyz"), (4, "image: x:1")], "healthcheck") == (True, ["test: /readyz"])),
    ]

    cases = [
        ("positive_valid_bundle", check(env, dev, prod), None),
        ("neg_missing_env", check(env.replace("DATABASE_URL=placeholder-database_url\n", ""), dev, prod), "missing required variable DATABASE_URL"),
        ("neg_undoc_var", check(env, dev + "    x-extra: ${UNTRACKED_VAR}\n", prod), "missing from .env.example"),
        ("neg_bare_pw", check(env, dev.replace("${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}", "${POSTGRES_PASSWORD}"), prod), "must use :? (got bare)"),
        ("neg_fallback_pw", check(env, dev.replace("${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}", "${POSTGRES_PASSWORD:-dev}"), prod), "must use :? (got :-)"),
        ("neg_bare_master_key", check(env, dev, prod.replace("${KAIREM_MASTER_ENCRYPTION_KEY:?set key}", "${KAIREM_MASTER_ENCRYPTION_KEY}")), "KAIREM_MASTER_ENCRYPTION_KEY must use :?"),
        ("neg_bare_database_url", check(env, dev, prod.replace("${DATABASE_URL:?set db}", "${DATABASE_URL}")), "DATABASE_URL must use :?"),
        ("neg_fallback_redis_url", check(env, dev, prod.replace("${REDIS_URL:?set redis}", "${REDIS_URL:-redis://redis:6379/0}")), "REDIS_URL must use :?"),
        ("neg_fallback_api_hmac", check(env, dev, prod.replace("${KAIREM_API_KEY_HMAC_SECRET:?set api}", "${KAIREM_API_KEY_HMAC_SECRET:-x}")), "KAIREM_API_KEY_HMAC_SECRET must use :?"),
        ("neg_bare_audit_hmac", check(env, dev, prod.replace("${KAIREM_AUDIT_HMAC_SECRET:?set audit}", "${KAIREM_AUDIT_HMAC_SECRET}")), "KAIREM_AUDIT_HMAC_SECRET must use :?"),
        ("neg_missing_requirepass", check(env, dev, prod.replace(" --requirepass ${REDIS_PASSWORD:?set REDIS_PASSWORD}", "")), "must configure --requirepass"),
        ("neg_prod_flow_port", check(env, dev, prod.replace("postgres:16.6-alpine\n", 'postgres:16.6-alpine\n    ports: ["15432:5432"]\n')), "exposes DB/cache port (15432:5432)"),
        ("neg_prod_db_non_db_port", check(env, dev, prod.replace("postgres:16.6-alpine\n", 'postgres:16.6-alpine\n    ports: ["8080:8080"]\n')), "must not declare ports"),
        ("neg_prod_gateway_ports", check(env, dev, prod.replace("kairem-gateway:\n", 'kairem-gateway:\n    ports: ["8080:8080"]\n')), "service 'kairem-gateway' must not declare ports"),
        ("neg_prod_web_ports", check(env, dev, prod.replace("kairem-web:\n", 'kairem-web:\n    ports:\n      - "3000:3000"\n')), "service 'kairem-web' must not declare ports"),
        ("neg_prod_cloudflared_ports", check(env, dev, prod.replace("cloudflared:\n", 'cloudflared:\n    ports: ["8080:8080"]\n')), "service 'cloudflared' must not declare ports"),
        ("neg_prod_gateway_missing_healthcheck", check(env, dev, prod.replace('    healthcheck:\n      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8080/readyz"]\n', "")), "must define healthcheck referencing /readyz"),
        ("neg_prod_gateway_healthz_only", check(env, dev, prod.replace("http://127.0.0.1:8080/readyz", "http://127.0.0.1:8080/healthz")), "must define healthcheck referencing /readyz"),
        ("neg_prod_gateway_healthz_and_readyz", check(env, dev, prod.replace("http://127.0.0.1:8080/readyz", "http://127.0.0.1:8080/readyz || http://127.0.0.1:8080/healthz")), "must define healthcheck referencing /readyz"),
        ("neg_prod_web_demo_mode_missing", check(env, dev, prod.replace('      KAIREM_DEMO_MODE: "false"\n', "")), "must explicitly pin KAIREM_DEMO_MODE to literal false"),
        ("neg_prod_web_demo_mode_map_true", check(env, dev, prod.replace('KAIREM_DEMO_MODE: "false"', 'KAIREM_DEMO_MODE: "true"')), "must explicitly pin KAIREM_DEMO_MODE to literal false"),
        ("neg_prod_web_demo_mode_one", check(env, dev, prod.replace('KAIREM_DEMO_MODE: "false"', 'KAIREM_DEMO_MODE: "1"')), "must explicitly pin KAIREM_DEMO_MODE to literal false"),
        ("neg_prod_web_demo_mode_yes", check(env, dev, prod.replace('KAIREM_DEMO_MODE: "false"', 'KAIREM_DEMO_MODE: "yes"')), "must explicitly pin KAIREM_DEMO_MODE to literal false"),
        ("neg_prod_web_demo_mode_list_true", check(env, dev, prod.replace('      KAIREM_DEMO_MODE: "false"', '      - "KAIREM_DEMO_MODE=true"')), "must explicitly pin KAIREM_DEMO_MODE to literal false"),
        ("neg_prod_web_demo_mode_unpinned_var", check(env, dev, prod.replace('KAIREM_DEMO_MODE: "false"', "KAIREM_DEMO_MODE: ${KAIREM_DEMO_MODE}")), "must explicitly pin KAIREM_DEMO_MODE to literal false"),
        ("neg_prod_web_demo_mode_fallback_false", check(env, dev, prod.replace('KAIREM_DEMO_MODE: "false"', "KAIREM_DEMO_MODE: ${KAIREM_DEMO_MODE:-false}")), "must explicitly pin KAIREM_DEMO_MODE to literal false"),
        ("neg_missing_hardened_web", check(env, dev, prod.replace("  kairem-web:", "  other-web:")), "missing required hardened service 'kairem-web'"),
        ("neg_prod_read_only_false", check(env, dev, prod.replace("read_only: true", "read_only: false", 1)), "service 'kairem-gateway' must set read_only: true"),
        ("neg_prod_nested_read_only_spoof", check(env, dev, prod.replace("    read_only: true\n", "", 1).replace("    environment:\n", "    environment:\n      read_only: true\n", 1)), "service 'kairem-gateway' must set read_only: true"),
        ("neg_prod_missing_cap_drop", check(env, dev, prod.replace("      - ALL\n", "      - NET_RAW\n")), "service 'kairem-gateway' must drop ALL capabilities"),
        ("neg_prod_missing_no_new_privs", check(env, dev, prod.replace('security_opt: ["no-new-privileges:true"]', 'security_opt: ["seccomp:unconfined"]')), "service 'kairem-web' must set security_opt no-new-privileges:true"),
        ("neg_prod_missing_user", check(env, dev, prod.replace('    user: "10001:10001"\n', "", 1)), "service 'kairem-gateway' must declare non-root user (got missing)"),
        ("neg_prod_root_user", check(env, dev, prod.replace('user: "10001:10001"', 'user: "root:root"', 1)), "service 'kairem-gateway' must declare non-root user (got root:root)"),
        ("neg_prod_uid0_user", check(env, dev, prod.replace('user: "10001:10001"', 'user: "0:10001"', 1)), "service 'kairem-gateway' must declare non-root user (got 0:10001)"),
        ("neg_prod_gid0_user", check(env, dev, prod.replace('user: "10001:10001"', 'user: "10001:0"', 1)), "service 'kairem-gateway' must declare non-root user (got 10001:0)"),
        ("neg_prod_missing_mem_limit", check(env, dev, prod.replace("    mem_limit: 512m\n", "", 1)), "service 'kairem-gateway' must declare mem_limit"),
        ("neg_prod_missing_cpus", check(env, dev, prod.replace("    cpus: 2.0\n", "", 1)), "service 'kairem-gateway' must declare cpus"),
        ("neg_prod_missing_tmpfs_tmp", check(env, dev, prod.replace("    tmpfs:\n      - /tmp:rw,noexec,nosuid,size=64m\n", "", 1)), "service 'kairem-gateway' must mount tmpfs at /tmp"),
        ("neg_prod_missing_web_cache_tmpfs", check(env, dev, prod.replace(', "/app/.next/cache:rw,noexec,nosuid,size=64m"', "")), "service 'kairem-web' must mount tmpfs at /app/.next/cache"),
        ("neg_prod_missing_internal_net", check(env, dev, prod.replace("networks:\n  kairem_internal:\n    internal: true\n  kairem_edge:\n", "")), "network 'kairem_internal' must declare internal: true"),
        ("neg_prod_internal_net_false", check(env, dev, prod.replace("    internal: true\n", "    internal: false\n")), "network 'kairem_internal' must declare internal: true"),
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
