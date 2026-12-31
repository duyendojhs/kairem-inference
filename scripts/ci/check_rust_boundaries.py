"""Enforce the ADR-001 workspace DAG and transitive dependency restrictions (I-16)."""

import argparse
import json
import subprocess
from pathlib import Path


CORE = {"kairem-ir", "kairem-sse", "kairem-security"}
PURE = CORE | {"kairem-profiles", "kairem-registry"}
CODECS = {f"kairem-proto-{name}" for name in ("openai", "anthropic", "gemini", "ollama")}
ALLOWED = {
    **{name: set() for name in CORE},
    **{name: {"kairem-ir", "kairem-sse"} for name in CODECS},
    "kairem-profiles": {"kairem-ir"},
    "kairem-registry": {"kairem-ir"},
    "kairem-storage": {"kairem-ir", "kairem-security"},
    "kairem-router": {"kairem-ir", "kairem-registry", "kairem-storage", "kairem-profiles"},
    "kairem-gateway": CODECS | {"kairem-router", "kairem-profiles", "kairem-registry",
                               "kairem-storage", "kairem-security", "kairem-sse"},
    "kairem-node": CORE | {"kairem-proto-openai", "kairem-proto-ollama"},
}
NETWORK = {
    "reqwest", "hyper", "axum", "ureq", "socket2", "actix-web", "surf",
    "tungstenite", "tokio-tungstenite", "async-tungstenite",
}
DATABASE = {
    "sqlx", "sqlx-core", "redis", "postgres", "tokio-postgres", "diesel", "rusqlite",
    "mysql", "mysql_async",
}


def check_graph(metadata: dict) -> list[str]:
    names = {pkg["id"]: pkg["name"] for pkg in metadata["packages"]}
    graph = {node["id"]: node["dependencies"] for node in metadata["resolve"]["nodes"]}
    members = set(metadata["workspace_members"])
    errors = [f"missing core crate: {name}" for name in CORE - {names[key] for key in members}]
    for package_id, name in names.items():
        if name.startswith("kairem-") and package_id not in members:
            errors.append(f"non-member Kairem package: {package_id}")
    for key in members:
        source = names[key]
        if source == "kairem-invariant-tests":
            continue
        if source not in ALLOWED:
            errors.append(f"unknown workspace crate: {source}")
            continue
        # Follow Cargo package IDs, including renames, and stop at each workspace
        # boundary. That crate's own edges are checked separately.
        pending = list(graph[key])
        seen = set()
        while pending:
            dep = pending.pop()
            if dep in seen:
                continue
            seen.add(dep)
            target = names[dep]
            if dep in members:
                if target not in ALLOWED[source]:
                    errors.append(f"{source} cannot depend on {target}")
                continue
            if target in DATABASE and source != "kairem-storage":
                errors.append(f"{source} cannot own database driver {target}")
            if source in PURE and target in NETWORK:
                errors.append(f"{source} cannot use network crate {target}")
            pending.extend(graph[dep])
    return sorted(errors)


def self_test() -> int:
    cases = [
        ("transport", {"kairem-gateway": ["hyper"], "kairem-ir": ["bytes"]}, ""),
        ("allowed", {"kairem-storage": ["sqlx"], "kairem-router": ["kairem-storage"]}, ""),
        ("codec", {"kairem-proto-openai": ["kairem-ir", "kairem-sse"]}, ""),
        ("cycle", {"kairem-ir": ["kairem-sse"], "kairem-sse": ["kairem-ir"]}, "cannot depend"),
        ("indirect", {"kairem-ir": ["helper"], "helper": ["reqwest"]}, "network crate reqwest"),
        ("driver", {"kairem-sse": ["helper"], "helper": ["redis"]}, "database driver redis"),
        ("websocket", {"kairem-ir": ["helper"], "helper": ["tungstenite"]}, "network crate tungstenite"),
        ("mysql", {"kairem-sse": ["helper"], "helper": ["mysql"]}, "database driver mysql"),
        ("excluded", {"kairem-ir": ["kairem-storage"]}, "non-member Kairem package: kairem-storage@1"),
        ("node", {"kairem-node": ["kairem-storage"]}, "cannot depend on kairem-storage"),
        ("unknown", {"kairem-extra": []}, "unknown workspace crate"),
        ("missing", {}, "missing core crate"),
    ]
    for label, edges, expected in cases:
        crates = set(edges).union(*edges.values())
        if label != "missing":
            crates.update(CORE)
        members = {c + "@1" for c in crates if c.startswith("kairem-")}
        if label == "excluded":
            members.remove("kairem-storage@1")
        metadata = {
            "packages": [{"name": c, "id": c + "@1"} for c in crates],
            "workspace_members": sorted(members),
            "resolve": {"nodes": [
                {"id": c + "@1", "dependencies": [d + "@1" for d in edges.get(c, [])]}
                for c in crates
            ]},
        }
        result = check_graph(metadata)
        if bool(result) != bool(expected) or expected not in "\n".join(result):
            print(f"FAIL: {label}: {result}")
            return 1
        print(f"PASS: {label}")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    if parser.parse_args().self_test:
        raise SystemExit(self_test())
    output = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--all-features", "--locked", "--offline"],
        cwd=Path(__file__).resolve().parents[2] / "rust",
    )
    errors = check_graph(json.loads(output))
    if errors:
        raise SystemExit("\n".join(errors))
    print("OK: Rust crate boundaries verified.")
