#!/usr/bin/env python3
"""Deterministic 62-provider Kairem protocol conformance & optional live probe.

Loads the single-source-of-truth provider catalog (`docs/04-quality/provider-catalog.json`)
and validates offline conformance invariants across 62 AI inference provider profiles
spanning all 4 canonical Kairem dialects (`openai`, `anthropic`, `gemini`, `ollama`):
  - Catalog metadata (`schema_version == "1.0"`, `owner == "@duyendojhs"`) and
    completeness (`>= 62` unique providers, all 4 dialects & 3 cost tiers)
  - Explicit `verification_tier` honesty (`configured`, `contract_tested`, `live_verified`)
  - `I-04` SSRF hygiene (remote profiles strictly `https://` + public host; local
    engine profiles strictly `local_loopback=True` + loopback host)
  - `I-01` ZPR hygiene (explicit zero-prompt-retention opt-out or local-only isolation)
  - `I-18` Capability & cost-tier parity (`tier1_free`, `tier2_paid`, `local_node` +
    strict boolean `streaming`, `tools`, `vision`, `structured_json` flags)
  - Canonical dialect endpoint path conformance

Default execution is 100% offline (`I-12`) and emits optional zero-skip JUnit XML
validated by `scripts/ci/check_no_skips.py`. Explicit `--live` enables opt-in
HTTPS health probing (never used in PR CI).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import tempfile
import time
from typing import Any
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

MIN_PROVIDER_COUNT = 62
SUITE_NAME = "provider-conformance-probe"
DEFAULT_CATALOG_REL = Path("docs/04-quality/provider-catalog.json")
EXPECTED_SCHEMA_VERSION = "1.0"
EXPECTED_OWNER = "@duyendojhs"
VALID_DIALECTS = frozenset({"openai", "anthropic", "gemini", "ollama"})
VALID_COST_TIERS = frozenset({"tier1_free", "tier2_paid", "local_node"})
VALID_VERIFICATION_TIERS = frozenset({"configured", "contract_tested", "live_verified"})
REMOTE_ZPR_MODES = frozenset({"api_opt_out", "enterprise_zero_retention"})
LOCAL_ZPR_MODE = "local_loopback_only"
REQUIRED_CAPABILITIES = ("streaming", "tools", "vision", "structured_json")
REQUIRED_STR_FIELDS = (
    "provider_id",
    "display_name",
    "category",
    "dialect",
    "base_url",
    "endpoint_path",
    "cost_tier",
    "zpr_isolation_mode",
    "zpr_policy_ref",
    "verification_tier",
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
FORBIDDEN_REMOTE_TLDS = (".local", ".localhost", ".internal", ".lan", ".home", ".arpa")
PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
XML_DTD_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

DIALECT_ENDPOINT_SUFFIXES: dict[str, tuple[str, ...]] = {
    "openai": ("/chat/completions",),
    "anthropic": ("/v1/messages",),
    "gemini": (":generateContent", ":streamGenerateContent"),
    "ollama": ("/api/chat",),
}


@dataclass(frozen=True, slots=True)
class ProviderProfile:
    provider_id: str
    display_name: str
    category: str
    dialect: str
    base_url: str
    endpoint_path: str
    cost_tier: str
    local_loopback: bool
    zpr_opt_out_supported: bool
    zpr_isolation_mode: str
    zpr_policy_ref: str
    capabilities: dict[str, Any]
    verification_tier: str


def default_catalog_path() -> Path:
    """Resolve default path to docs/04-quality/provider-catalog.json."""
    candidate = Path(__file__).resolve().parents[2] / DEFAULT_CATALOG_REL
    return candidate if candidate.is_file() else Path.cwd() / DEFAULT_CATALOG_REL


def load_catalog_file(path: Path) -> tuple[list[str], tuple[ProviderProfile, ...]]:
    """Load and validate the SSOT provider-catalog.json envelope and entries."""
    if not path.is_file():
        return [f"catalog file not found: {path}"], ()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"invalid catalog JSON in {path}: {exc}"], ()
    if not isinstance(raw, dict):
        return ["catalog root must be a JSON object"], ()

    errs: list[str] = []
    if raw.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errs.append(
            f"invalid schema_version {raw.get('schema_version')!r} (expected {EXPECTED_SCHEMA_VERSION!r})"
        )
    if raw.get("owner") != EXPECTED_OWNER:
        errs.append(f"invalid owner {raw.get('owner')!r} (expected {EXPECTED_OWNER!r})")

    providers_raw = raw.get("providers")
    if not isinstance(providers_raw, list):
        errs.append("catalog 'providers' must be a list")
        return errs, ()

    profiles: list[ProviderProfile] = []
    for idx, item in enumerate(providers_raw):
        if not isinstance(item, dict):
            errs.append(f"provider entry at index {idx} must be a JSON object")
            continue
        bad_fields = [f for f in REQUIRED_STR_FIELDS if not isinstance(item.get(f), str)]
        if bad_fields:
            errs.append(f"provider entry at index {idx} has non-string field(s): {', '.join(bad_fields)}")
            continue
        profiles.append(
            ProviderProfile(
                provider_id=item["provider_id"],
                display_name=item["display_name"],
                category=item["category"],
                dialect=item["dialect"],
                base_url=item["base_url"],
                endpoint_path=item["endpoint_path"],
                cost_tier=item["cost_tier"],
                local_loopback=item.get("local_loopback"),  # type: ignore[arg-type]
                zpr_opt_out_supported=item.get("zpr_opt_out_supported"),  # type: ignore[arg-type]
                zpr_isolation_mode=item["zpr_isolation_mode"],
                zpr_policy_ref=item["zpr_policy_ref"],
                capabilities=item.get("capabilities"),  # type: ignore[arg-type]
                verification_tier=item["verification_tier"],
            )
        )
    return errs, tuple(profiles)


def summarize_tiers(catalog: tuple[ProviderProfile, ...] | list[ProviderProfile]) -> dict[str, int]:
    """Count providers per honest verification tier."""
    return {
        tier: sum(1 for p in catalog if p.verification_tier == tier)
        for tier in ("contract_tested", "configured", "live_verified")
    }


def _is_forbidden_remote_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET)
    )


def validate_profile(profile: ProviderProfile) -> list[str]:
    """Validate a single provider profile against I-01, I-04, I-18, and dialect contracts."""
    errs: list[str] = []
    pid = profile.provider_id
    if not isinstance(pid, str) or not PROVIDER_ID_RE.match(pid):
        errs.append(f"invalid provider_id {pid!r}")
    if not isinstance(profile.display_name, str) or not profile.display_name.strip():
        errs.append(f"{pid}: empty display_name")
    if profile.dialect not in VALID_DIALECTS:
        errs.append(f"{pid}: unknown dialect {profile.dialect!r}")
    if profile.cost_tier not in VALID_COST_TIERS:
        errs.append(f"{pid}: invalid cost_tier {profile.cost_tier!r}")
    if profile.verification_tier not in VALID_VERIFICATION_TIERS:
        errs.append(f"{pid}: invalid verification_tier {profile.verification_tier!r}")
    if type(profile.local_loopback) is not bool:
        errs.append(f"{pid}: local_loopback must be bool")

    # I-04 SSRF & URL hygiene
    parsed = urlsplit(profile.base_url)
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or parsed.username or parsed.password or parsed.query or parsed.fragment:
        errs.append(f"{pid}: malformed base_url {profile.base_url!r}")
    elif profile.local_loopback:
        if parsed.scheme not in {"http", "https"}:
            errs.append(f"{pid}: local loopback must use http/https (got {parsed.scheme!r})")
        if host not in LOOPBACK_HOSTS:
            errs.append(f"{pid}: local_loopback profile must use loopback host (got {host!r})")
        if profile.cost_tier != "local_node":
            errs.append(f"{pid}: local_loopback profile must use cost_tier='local_node'")
    else:
        if parsed.scheme != "https":
            errs.append(f"{pid}: remote provider must strictly use https:// (got {parsed.scheme!r})")
        if host in LOOPBACK_HOSTS or any(host.endswith(suf) for suf in FORBIDDEN_REMOTE_TLDS):
            errs.append(f"{pid}: I-04 SSRF violation: forbidden local/internal hostname {host!r}")
        elif _is_forbidden_remote_ip(host):
            errs.append(f"{pid}: I-04 SSRF violation: forbidden private/reserved IP {host!r}")
        elif "." not in host:
            errs.append(f"{pid}: remote provider host must be a public FQDN (got {host!r})")
        if profile.cost_tier == "local_node":
            errs.append(f"{pid}: remote provider cannot use cost_tier='local_node'")

    # I-01 ZPR hygiene
    if type(profile.zpr_opt_out_supported) is not bool:
        errs.append(f"{pid}: zpr_opt_out_supported must be bool")
    if not isinstance(profile.zpr_policy_ref, str) or not profile.zpr_policy_ref.strip():
        errs.append(f"{pid}: empty zpr_policy_ref")
    if profile.local_loopback:
        if profile.zpr_isolation_mode != LOCAL_ZPR_MODE or profile.zpr_opt_out_supported is not True:
            errs.append(f"{pid}: local loopback profile must declare local_loopback_only ZPR isolation")
    elif profile.zpr_isolation_mode not in REMOTE_ZPR_MODES:
        errs.append(f"{pid}: remote profile has invalid zpr_isolation_mode {profile.zpr_isolation_mode!r}")

    # I-18 Capability parity
    if not isinstance(profile.capabilities, dict):
        errs.append(f"{pid}: capabilities must be a mapping")
    else:
        for cap in REQUIRED_CAPABILITIES:
            if cap not in profile.capabilities:
                errs.append(f"{pid}: missing required capability field {cap!r}")
            elif type(profile.capabilities[cap]) is not bool:
                errs.append(f"{pid}: capability {cap!r} must be bool")

    # Dialect path conformance
    ep = profile.endpoint_path
    if not isinstance(ep, str) or not ep.startswith("/") or ".." in ep or any(ch.isspace() for ch in ep):
        errs.append(f"{pid}: invalid endpoint_path {ep!r}")
    elif profile.dialect in DIALECT_ENDPOINT_SUFFIXES:
        suffixes = DIALECT_ENDPOINT_SUFFIXES[profile.dialect]
        if not any(ep.endswith(suf) for suf in suffixes):
            errs.append(
                f"{pid}: endpoint_path {ep!r} does not conform to {profile.dialect} suffixes {suffixes}"
            )

    return errs


def validate_catalog(catalog: tuple[ProviderProfile, ...] | list[ProviderProfile]) -> tuple[list[str], dict[str, list[str]]]:
    """Validate full catalog invariants and return (global_errors, per_provider_errors)."""
    global_errs: list[str] = []
    per_provider: dict[str, list[str]] = {}
    if len(catalog) < MIN_PROVIDER_COUNT:
        global_errs.append(f"catalog count {len(catalog)} is below required minimum {MIN_PROVIDER_COUNT}")

    seen_ids: set[str] = set()
    dialects_seen: set[str] = set()
    tiers_seen: set[str] = set()

    for prof in catalog:
        pid = prof.provider_id
        p_errs = validate_profile(prof)
        if pid in seen_ids:
            p_errs.append(f"duplicate provider_id {pid!r}")
            global_errs.append(f"duplicate provider_id {pid!r}")
        seen_ids.add(pid)
        if prof.dialect in VALID_DIALECTS:
            dialects_seen.add(prof.dialect)
        if prof.cost_tier in VALID_COST_TIERS:
            tiers_seen.add(prof.cost_tier)
        per_provider[pid] = p_errs if pid not in per_provider else [*per_provider[pid], *p_errs]

    if missing_dialects := sorted(VALID_DIALECTS - dialects_seen):
        global_errs.append(f"missing canonical dialect(s) in catalog: {', '.join(missing_dialects)}")
    if missing_tiers := sorted(VALID_COST_TIERS - tiers_seen):
        global_errs.append(f"missing cost tier(s) in catalog: {', '.join(missing_tiers)}")

    return global_errs, per_provider


def emit_junit_xml(
    path: Path,
    catalog: tuple[ProviderProfile, ...],
    global_errs: list[str],
    per_provider: dict[str, list[str]],
    elapsed_s: float,
) -> None:
    """Emit zero-skip JUnit XML compatible with scripts/ci/check_no_skips.py."""
    total_tests = len(catalog) + 1
    failures = (1 if global_errs else 0) + sum(1 for p in catalog if per_provider.get(p.provider_id))
    root = ET.Element(
        "testsuite",
        {
            "name": SUITE_NAME,
            "tests": str(total_tests),
            "failures": str(failures),
            "errors": "0",
            "skipped": "0",
            "time": f"{elapsed_s:.6f}",
        },
    )

    cat_tc = ET.SubElement(
        root,
        "testcase",
        {"classname": SUITE_NAME, "name": "catalog_global_invariants", "time": f"{elapsed_s:.6f}"},
    )
    if global_errs:
        fail_el = ET.SubElement(cat_tc, "failure", {"message": "catalog invariant violation"})
        fail_el.text = "\n".join(global_errs)

    per_case_t = elapsed_s / max(len(catalog), 1)
    for prof in catalog:
        tc = ET.SubElement(
            root,
            "testcase",
            {
                "classname": f"{SUITE_NAME}.{prof.dialect}.{prof.cost_tier}",
                "name": prof.provider_id,
                "time": f"{per_case_t:.6f}",
            },
        )
        p_errs = per_provider.get(prof.provider_id, [])
        if p_errs:
            fail_el = ET.SubElement(tc, "failure", {"message": f"{prof.provider_id} conformance failure"})
            fail_el.text = "\n".join(p_errs)

    path.parent.mkdir(parents=True, exist_ok=True)
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    path.write_bytes(xml_bytes)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP to prevent DNS-rebinding TOCTOU."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = 5.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def probe_live_remote(profile: ProviderProfile, timeout_s: float = 5.0) -> tuple[bool, str]:
    """Opt-in HTTPS HEAD health probe with strict https://, SSRF check, and IP pinning."""
    if profile.local_loopback:
        return True, "local_loopback_not_probed_remotely"
    parsed = urlsplit(profile.base_url)
    host = (parsed.hostname or "").rstrip(".").lower()
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username
        or parsed.password
        or host in LOOPBACK_HOSTS
        or any(host.endswith(suf) for suf in FORBIDDEN_REMOTE_TLDS)
        or _is_forbidden_remote_ip(host)
    ):
        return False, f"blocked_non_https_or_private_host:{profile.base_url}"
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"dns_error:{exc}"
    if not infos:
        return False, f"dns_empty:{host}"
    validated_ips: list[str] = []
    for info in infos:
        resolved_ip = str(info[4][0])
        if _is_forbidden_remote_ip(resolved_ip):
            return False, f"ssrf_blocked_resolved_ip:{resolved_ip}"
        validated_ips.append(resolved_ip)
    host_fmt = f"[{host}]" if ":" in host else host
    host_header = host_fmt if port == 443 else f"{host_fmt}:{port}"
    conn = PinnedHTTPSConnection(
        host,
        pinned_ip=validated_ips[0],
        port=port,
        timeout=timeout_s,
        context=ssl.create_default_context(),
    )
    try:
        conn.request(
            "HEAD",
            "/",
            headers={"Host": host_header, "User-Agent": "kairem-provider-probe/1.0"},
        )
        resp = conn.getresponse()
        resp.read()
        return True, f"http_{resp.status}"
    except (OSError, http.client.HTTPException) as exc:
        return False, f"connect_error:{exc}"
    finally:
        conn.close()


def run_self_tests() -> int:
    """Run fault-detecting self-tests proving offline conformance & mutation rejection."""
    load_errs, loaded = load_catalog_file(default_catalog_path())
    if load_errs or not loaded:
        print(f"[self-test] FAIL: unable to load SSOT catalog: {load_errs}")
        return 1
    base = list(loaded)
    remote_sample = base[1]
    local_profiles = [p for p in base if p.local_loopback]
    local_sample = local_profiles[0]
    anthropic_sample = next(p for p in base if p.dialect == "anthropic")

    def collect_errs(items: list[ProviderProfile]) -> list[str]:
        g_errs, p_errs = validate_catalog(items)
        return [*g_errs, *(err for errs in p_errs.values() for err in errs)]

    def with_replaced(target: ProviderProfile, mutated: ProviderProfile) -> list[ProviderProfile]:
        return [mutated if p.provider_id == target.provider_id else p for p in base]

    # SSOT JSON loader negative & edge checks
    loader_cases: list[tuple[str, list[str], str | None]] = []
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        missing_errs, _ = load_catalog_file(td / "missing.json")
        loader_cases.append(("neg_catalog_file_missing", missing_errs, "catalog file not found"))

        bad_json = td / "bad.json"
        bad_json.write_text("{broken", encoding="utf-8")
        bad_json_errs, _ = load_catalog_file(bad_json)
        loader_cases.append(("neg_catalog_invalid_json", bad_json_errs, "invalid catalog JSON"))

        root_list = td / "list.json"
        root_list.write_text("[]", encoding="utf-8")
        root_list_errs, _ = load_catalog_file(root_list)
        loader_cases.append(("neg_catalog_non_object_root", root_list_errs, "catalog root must be a JSON object"))

        bad_ver = td / "ver.json"
        bad_ver.write_text(json.dumps({"schema_version": "2.0", "owner": "@duyendojhs", "providers": []}), encoding="utf-8")
        bad_ver_errs, _ = load_catalog_file(bad_ver)
        loader_cases.append(("neg_catalog_bad_schema_version", bad_ver_errs, "invalid schema_version"))

        bad_owner = td / "owner.json"
        bad_owner.write_text(json.dumps({"schema_version": "1.0", "owner": "@outsider", "providers": []}), encoding="utf-8")
        bad_owner_errs, _ = load_catalog_file(bad_owner)
        loader_cases.append(("neg_catalog_bad_owner", bad_owner_errs, "invalid owner"))

        bad_provs = td / "provs.json"
        bad_provs.write_text(json.dumps({"schema_version": "1.0", "owner": "@duyendojhs", "providers": {}}), encoding="utf-8")
        bad_provs_errs, _ = load_catalog_file(bad_provs)
        loader_cases.append(("neg_catalog_providers_not_list", bad_provs_errs, "catalog 'providers' must be a list"))

        bad_entry = td / "entry.json"
        bad_entry.write_text(json.dumps({"schema_version": "1.0", "owner": "@duyendojhs", "providers": ["nope"]}), encoding="utf-8")
        bad_entry_errs, _ = load_catalog_file(bad_entry)
        loader_cases.append(("neg_catalog_entry_not_object", bad_entry_errs, "must be a JSON object"))

        bad_str = td / "bad_str.json"
        bad_str.write_text(
            json.dumps({"schema_version": "1.0", "owner": "@duyendojhs", "providers": [{"provider_id": 123, "base_url": ["bad"]}]}),
            encoding="utf-8",
        )
        bad_str_errs, _ = load_catalog_file(bad_str)
        loader_cases.append(("neg_catalog_non_string_fields", bad_str_errs, "has non-string field(s):"))

    # Tier summary checks
    tier_errs: list[str] = []
    actual_tiers = summarize_tiers(base)
    if actual_tiers != {"contract_tested": 5, "configured": 57, "live_verified": 0}:
        tier_errs.append(f"unexpected tier summary: {actual_tiers}")
    live_tiers = summarize_tiers([replace(remote_sample, verification_tier="live_verified")])
    if live_tiers != {"contract_tested": 0, "configured": 0, "live_verified": 1}:
        tier_errs.append(f"unexpected live_verified tier summary: {live_tiers}")

    # Direct validate_profile & _is_forbidden_remote_ip edge checks
    public_ip_profile = replace(remote_sample, base_url="https://1.1.1.1")
    live_verified_profile = replace(remote_sample, verification_tier="live_verified")
    ip_helper_errs: list[str] = []
    if _is_forbidden_remote_ip("1.1.1.1"):
        ip_helper_errs.append("public IPv4 1.1.1.1 falsely blocked")
    if _is_forbidden_remote_ip("2606:4700:4700::1111"):
        ip_helper_errs.append("public IPv6 falsely blocked")
    for bad_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1"):
        if not _is_forbidden_remote_ip(bad_ip):
            ip_helper_errs.append(f"forbidden IP {bad_ip} not blocked")

    # JUnit XML positive + failure rendering checks
    junit_errs: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        jp = Path(tmp) / "probe-junit.xml"
        g_ok, p_ok = validate_catalog(base)
        emit_junit_xml(jp, tuple(base), g_ok, p_ok, 0.01)
        raw_xml = jp.read_text(encoding="utf-8")
        if XML_DTD_RE.search(raw_xml):
            junit_errs.append("unexpected DOCTYPE/ENTITY in generated JUnit XML")
        else:
            parsed_root = ET.fromstring(raw_xml)  # nosec B314 - local self-test XML checked for DTD above
            if parsed_root.attrib.get("skipped") != "0":
                junit_errs.append(f"expected skipped=0, got {parsed_root.attrib.get('skipped')}")
            if int(parsed_root.attrib.get("tests", "0")) != len(base) + 1:
                junit_errs.append(f"unexpected tests count: {parsed_root.attrib.get('tests')}")
            if int(parsed_root.attrib.get("failures", "1")) != 0:
                junit_errs.append(f"unexpected failures count: {parsed_root.attrib.get('failures')}")
            if list(parsed_root.iter("skipped")):
                junit_errs.append("found unexpected <skipped> element")

        jp_fail = Path(tmp) / "probe-fail-junit.xml"
        emit_junit_xml(jp_fail, (remote_sample,), ["global boom"], {remote_sample.provider_id: ["provider boom"]}, 0.01)
        fail_root = ET.fromstring(jp_fail.read_text(encoding="utf-8"))  # nosec B314 - local self-test XML
        if fail_root.attrib.get("failures") != "2" or len(list(fail_root.iter("failure"))) != 2:
            junit_errs.append("failing JUnit XML did not record both global and provider failures")

    # Mocked probe_live_remote checks (zero network calls; restored in try/finally)
    live_errs: list[str] = []
    orig_getaddrinfo = socket.getaddrinfo
    orig_conn_cls = globals()["PinnedHTTPSConnection"]
    try:
        ok_local, msg_local = probe_live_remote(local_sample)
        if not ok_local or msg_local != "local_loopback_not_probed_remotely":
            live_errs.append(f"local_loopback live probe mismatch: {(ok_local, msg_local)}")

        for bad_url in (
            "http://api.groq.com",
            "https://localhost.",
            "https://metadata.internal.",
            "https://user:pw@api.groq.com",
            "https://10.0.0.5",
            "https://",
        ):
            ok_bad, msg_bad = probe_live_remote(replace(remote_sample, base_url=bad_url))
            if ok_bad or not msg_bad.startswith("blocked_non_https_or_private_host:"):
                live_errs.append(f"expected pre-DNS block for {bad_url}, got {(ok_bad, msg_bad)}")

        def _dns_fail(*_a: Any, **_kw: Any) -> list[Any]:
            raise OSError("nxdomain")

        socket.getaddrinfo = _dns_fail  # type: ignore[assignment]
        ok_dns, msg_dns = probe_live_remote(remote_sample)
        if ok_dns or not msg_dns.startswith("dns_error:"):
            live_errs.append(f"expected dns_error, got {(ok_dns, msg_dns)}")

        socket.getaddrinfo = lambda *_a, **_kw: []  # type: ignore[assignment]
        ok_empty, msg_empty = probe_live_remote(remote_sample)
        if ok_empty or not msg_empty.startswith("dns_empty:"):
            live_errs.append(f"expected dns_empty, got {(ok_empty, msg_empty)}")

        for resolved_bad in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1"):
            socket.getaddrinfo = (  # type: ignore[assignment]
                lambda *_a, _ip=resolved_bad, **_kw: [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (_ip, 443)),
                ]
            )
            ok_ssrf, msg_ssrf = probe_live_remote(remote_sample)
            if ok_ssrf or not msg_ssrf.startswith("ssrf_blocked_resolved_ip:"):
                live_errs.append(f"expected resolved-IP block for {resolved_bad}, got {(ok_ssrf, msg_ssrf)}")

        captured: dict[str, Any] = {}

        class _FakeResp:
            status = 200

            def read(self) -> bytes:
                return b""

        class _FakeConn:
            def __init__(self, host: str, *, pinned_ip: str, port: int = 443, timeout: float = 5.0, context: Any = None) -> None:
                captured["host"] = host
                captured["pinned_ip"] = pinned_ip
                captured["port"] = port
                captured["closed"] = False

            def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> None:
                captured["method"] = method
                captured["headers"] = headers or {}
                if captured.get("raise_exc") is not None:
                    raise captured["raise_exc"]

            def getresponse(self) -> _FakeResp:
                return _FakeResp()

            def close(self) -> None:
                captured["closed"] = True

        socket.getaddrinfo = lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]  # type: ignore[assignment]
        globals()["PinnedHTTPSConnection"] = _FakeConn

        ok_pub, msg_pub = probe_live_remote(remote_sample)
        if not ok_pub or msg_pub != "http_200" or captured.get("pinned_ip") != "1.1.1.1" or captured.get("headers", {}).get("Host") != "api.groq.com" or not captured.get("closed"):
            live_errs.append(f"public live probe failed: {(ok_pub, msg_pub, captured)}")

        ok_port, msg_port = probe_live_remote(replace(remote_sample, base_url="https://api.groq.com:8443"))
        if not ok_port or msg_port != "http_200" or captured.get("headers", {}).get("Host") != "api.groq.com:8443":
            live_errs.append(f"custom port Host header failed: {(ok_port, msg_port, captured)}")

        socket.getaddrinfo = lambda *_a, **_kw: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700:4700::1111", 443, 0, 0))]  # type: ignore[assignment]
        ok_v6, msg_v6 = probe_live_remote(replace(remote_sample, base_url="https://[2606:4700:4700::1111]"))
        if not ok_v6 or msg_v6 != "http_200" or captured.get("headers", {}).get("Host") != "[2606:4700:4700::1111]":
            live_errs.append(f"IPv6 default port Host header failed: {(ok_v6, msg_v6, captured)}")

        ok_v6p, msg_v6p = probe_live_remote(replace(remote_sample, base_url="https://[2606:4700:4700::1111]:8443"))
        if not ok_v6p or msg_v6p != "http_200" or captured.get("headers", {}).get("Host") != "[2606:4700:4700::1111]:8443":
            live_errs.append(f"IPv6 custom port Host header failed: {(ok_v6p, msg_v6p, captured)}")

        socket.getaddrinfo = lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]  # type: ignore[assignment]

        for exc in (http.client.BadStatusLine("garbled"), OSError("reset")):
            captured["raise_exc"] = exc
            ok_err, msg_err = probe_live_remote(remote_sample)
            if ok_err or not msg_err.startswith("connect_error:") or not captured.get("closed"):
                live_errs.append(f"expected connect_error for {exc!r}, got {(ok_err, msg_err)}")
    finally:
        socket.getaddrinfo = orig_getaddrinfo
        globals()["PinnedHTTPSConnection"] = orig_conn_cls

    cases: list[tuple[str, list[str], str | None]] = [
        ("pos_valid_62_provider_catalog", collect_errs(base) + tier_errs + ip_helper_errs + junit_errs + live_errs, None),
        ("pos_public_literal_ipv4_allowed", validate_profile(public_ip_profile), None),
        ("pos_live_verified_tier_allowed", validate_profile(live_verified_profile), None),
        *loader_cases,
        ("neg_duplicate_provider_id", collect_errs([*base, base[0]]), "duplicate provider_id"),
        ("neg_catalog_count_below_62", collect_errs(base[:-1]), "below required minimum 62"),
        ("neg_missing_canonical_dialect", collect_errs([p for p in base if p.dialect != "gemini"]), "missing canonical dialect"),
        ("neg_missing_cost_tier", collect_errs([p for p in base if p.cost_tier != "local_node"]), "missing cost tier"),
        ("neg_invalid_provider_id", validate_profile(replace(remote_sample, provider_id="Bad_ID")), "invalid provider_id"),
        ("neg_empty_display_name", validate_profile(replace(remote_sample, display_name="   ")), "empty display_name"),
        ("neg_invalid_verification_tier", validate_profile(replace(remote_sample, verification_tier="unverified")), "invalid verification_tier"),
        ("neg_non_bool_local_loopback", validate_profile(replace(remote_sample, local_loopback=1)), "local_loopback must be bool"),  # type: ignore[arg-type]
        ("neg_empty_host_url", validate_profile(replace(remote_sample, base_url="https://")), "malformed base_url"),
        ("neg_userinfo_in_url", validate_profile(replace(remote_sample, base_url="https://user@api.groq.com")), "malformed base_url"),
        ("neg_password_in_url", validate_profile(replace(remote_sample, base_url="https://:secret@api.groq.com")), "malformed base_url"),
        ("neg_query_in_url", validate_profile(replace(remote_sample, base_url="https://api.groq.com?x=1")), "malformed base_url"),
        ("neg_fragment_in_url", validate_profile(replace(remote_sample, base_url="https://api.groq.com#frag")), "malformed base_url"),
        ("neg_remote_http_scheme", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="http://api.groq.com"))), "must strictly use https://"),
        ("neg_remote_trailing_dot_localhost", validate_profile(replace(remote_sample, base_url="https://localhost.")), "I-04 SSRF violation"),
        ("neg_remote_trailing_dot_internal", validate_profile(replace(remote_sample, base_url="https://metadata.internal.")), "I-04 SSRF violation"),
        ("neg_remote_local_tld", validate_profile(replace(remote_sample, base_url="https://node.local")), "I-04 SSRF violation"),
        ("neg_remote_dotless_host", validate_profile(replace(remote_sample, base_url="https://intranet")), "must be a public FQDN"),
        ("neg_remote_private_ip_ssrf", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="https://10.0.0.5"))), "I-04 SSRF violation"),
        ("neg_remote_link_local_ssrf", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="https://169.254.169.254"))), "I-04 SSRF violation"),
        ("neg_remote_cgnat_ssrf", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="https://100.64.0.1"))), "I-04 SSRF violation"),
        ("neg_remote_ipv4_mapped_ipv6_ssrf", validate_profile(replace(remote_sample, base_url="https://[::ffff:127.0.0.1]")), "I-04 SSRF violation"),
        ("neg_remote_local_node_tier", validate_profile(replace(remote_sample, cost_tier="local_node")), "cannot use cost_tier='local_node'"),
        ("neg_local_bad_scheme", validate_profile(replace(local_sample, base_url="ftp://127.0.0.1:11434")), "local loopback must use http/https"),
        ("neg_local_non_loopback_host", collect_errs(with_replaced(local_sample, replace(local_sample, base_url="http://api.example.com"))), "must use loopback host"),
        ("neg_local_bad_cost_tier", validate_profile(replace(local_sample, cost_tier="tier1_free")), "must use cost_tier='local_node'"),
        ("neg_local_bad_zpr_mode", validate_profile(replace(local_sample, zpr_isolation_mode="api_opt_out")), "must declare local_loopback_only ZPR isolation"),
        ("neg_local_bad_zpr_opt_out", validate_profile(replace(local_sample, zpr_opt_out_supported=False)), "must declare local_loopback_only ZPR isolation"),
        ("neg_unknown_dialect", collect_errs(with_replaced(remote_sample, replace(remote_sample, dialect="cohere_legacy"))), "unknown dialect"),
        ("neg_non_dict_capabilities", validate_profile(replace(remote_sample, capabilities=["streaming"])), "capabilities must be a mapping"),  # type: ignore[arg-type]
        ("neg_missing_capability_field", collect_errs(with_replaced(remote_sample, replace(remote_sample, capabilities={"streaming": True, "tools": True, "vision": True}))), "missing required capability field"),
        ("neg_non_bool_capability_field", collect_errs(with_replaced(remote_sample, replace(remote_sample, capabilities={"streaming": 1, "tools": True, "vision": True, "structured_json": True}))), "must be bool"),
        ("neg_invalid_cost_tier", collect_errs(with_replaced(remote_sample, replace(remote_sample, cost_tier="free_unlimited"))), "invalid cost_tier"),
        ("neg_non_bool_zpr_opt_out", validate_profile(replace(remote_sample, zpr_opt_out_supported=1)), "zpr_opt_out_supported must be bool"),  # type: ignore[arg-type]
        ("neg_empty_zpr_policy_ref", validate_profile(replace(remote_sample, zpr_policy_ref="  ")), "empty zpr_policy_ref"),
        ("neg_invalid_zpr_mode", collect_errs(with_replaced(remote_sample, replace(remote_sample, zpr_isolation_mode="unknown_mode"))), "invalid zpr_isolation_mode"),
        ("neg_endpoint_no_leading_slash", validate_profile(replace(remote_sample, endpoint_path="v1/chat/completions")), "invalid endpoint_path"),
        ("neg_endpoint_dotdot_traversal", validate_profile(replace(remote_sample, endpoint_path="/v1/../chat/completions")), "invalid endpoint_path"),
        ("neg_endpoint_whitespace", validate_profile(replace(remote_sample, endpoint_path="/v1/chat completions")), "invalid endpoint_path"),
        ("neg_dialect_path_mismatch", collect_errs(with_replaced(anthropic_sample, replace(anthropic_sample, endpoint_path="/v1/chat/completions"))), "does not conform to anthropic"),
    ]
    results = [(name, (not errs) if exp is None else any(exp in m for m in errs), len(errs)) for name, errs, exp in cases]
    for name, ok, count in results:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name} (errors={count})")
    return 0 if all(ok for _, ok, _ in results) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Kairem 62-provider protocol conformance probe.")
    parser.add_argument("--self-test", action="store_true", help="Run fault-detecting self-tests.")
    parser.add_argument(
        "--catalog",
        type=Path,
        default=None,
        help="Path to provider-catalog.json SSOT (defaults to docs/04-quality/provider-catalog.json).",
    )
    parser.add_argument("--junit", type=Path, default=None, help="Write zero-skip JUnit XML report to path.")
    parser.add_argument(
        "--live",
        action="store_true",
        help="Opt-in live HTTPS HEAD probe against remote providers (never used in PR CI).",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-provider live HTTPS timeout in seconds.")
    args = parser.parse_args()

    if args.self_test:
        return run_self_tests()

    start = time.perf_counter()
    catalog_path = args.catalog if args.catalog is not None else default_catalog_path()
    load_errs, catalog = load_catalog_file(catalog_path)
    cat_global_errs, per_provider = validate_catalog(catalog)
    global_errs = [*load_errs, *cat_global_errs]
    elapsed_s = time.perf_counter() - start

    if args.junit is not None:
        emit_junit_xml(args.junit, catalog, global_errs, per_provider, elapsed_s)

    all_errs = [*global_errs, *(err for errs in per_provider.values() for err in errs)]
    if all_errs:
        for err in all_errs:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    remote_count = sum(1 for p in catalog if not p.local_loopback)
    local_count = sum(1 for p in catalog if p.local_loopback)
    tiers = summarize_tiers(catalog)
    print(
        f"OK: {len(catalog)}/{MIN_PROVIDER_COUNT} provider conformance profiles verified offline "
        f"(remote={remote_count}, local_loopback={local_count}, "
        f"contract_tested={tiers['contract_tested']}, configured={tiers['configured']}, "
        f"live_verified={tiers['live_verified']}, elapsed={elapsed_s * 1000:.2f}ms)."
    )

    if args.live:
        reachable = 0
        for prof in catalog:
            if prof.local_loopback:
                continue
            ok, detail = probe_live_remote(prof, timeout_s=args.timeout)
            status = "UP" if ok else "UNREACHABLE"
            print(f"[live] {status}: {prof.provider_id} ({prof.base_url}) -> {detail}")
            if ok:
                reachable += 1
        print(f"[live] summary: {reachable}/{remote_count} remote HTTPS endpoints responded.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
