"""L5 - Sandbox.

#16 Container isolation (non-root, read-only FS, no extra capabilities)
#17 Egress allowlist (app network is internal; only the egress proxy may reach the internet)

Static checks of docker-compose.prod.yml - real enforcement happens when Docker runs it (Step 7).
"""
import os
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
APP_SERVICES = ("api", "ui")
EDGE_SERVICES = ("egress-proxy", "gateway")  # the only services allowed on a non-internal network


def check_compose(path=None) -> list[str]:
    """Return a list of violations (empty = compliant)."""
    path = Path(path or ROOT / "docker-compose.prod.yml")
    if not path.exists():
        return [f"{path.name} missing"]
    cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    services, networks = cfg.get("services", {}), cfg.get("networks", {})
    problems = []
    for name in APP_SERVICES:
        s = services.get(name)
        if s is None:
            problems.append(f"{name}: service missing")
            continue
        user = str(s.get("user", ""))
        if not user or user.split(":")[0] in ("0", "root"):
            problems.append(f"{name}: must run as non-root")
        if s.get("read_only") is not True:
            problems.append(f"{name}: read_only filesystem required")
        if "ALL" not in (s.get("cap_drop") or []):
            problems.append(f"{name}: cap_drop ALL required")
        if not any("no-new-privileges" in str(o) for o in (s.get("security_opt") or [])):
            problems.append(f"{name}: no-new-privileges required")
        if s.get("privileged"):
            problems.append(f"{name}: privileged containers forbidden")
        if "healthcheck" not in s:
            problems.append(f"{name}: healthcheck required")
        for net in (s.get("networks") or []):
            if not networks.get(net, {}).get("internal"):
                problems.append(f"{name}: network '{net}' must be internal (no direct egress)")
    proxy = services.get("egress-proxy")
    if proxy is None:
        problems.append("egress-proxy service missing (egress allowlist)")
    elif not any(not networks.get(n, {}).get("internal") for n in (proxy.get("networks") or [])):
        problems.append("egress-proxy must be the only service on a non-internal network")
    for name, s in services.items():
        if name not in EDGE_SERVICES and any(not networks.get(n, {}).get("internal") for n in (s.get("networks") or [])):
            problems.append(f"{name}: only egress-proxy/gateway may attach to an external network")
        if name in APP_SERVICES and s.get("ports"):
            problems.append(f"{name}: must not publish ports (use the gateway)")
    return problems


def running_as_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def run_isolated(args: list[str], timeout_s: int = 10) -> subprocess.CompletedProcess:
    """Run an untrusted helper (e.g. a file parser) without a shell, with an empty environment and a timeout.
    This is a lightweight stand-in; real isolation is the container/microVM above."""
    return subprocess.run([sys.executable, "-I", *args], capture_output=True, text=True,
                          timeout=timeout_s, env={}, shell=False)
