# scanner/docker_scanner.py
# Builds assessed container objects from raw data in data_provider.py.
# Works in demo, lab, and live modes without any changes here.

from scanner.security_checks import run_all_checks
from scanner.risk_engine import calculate_score
from scanner.data_provider import (
    get_raw_containers,
    get_raw_container_by_name,
    get_raw_container_by_id,
)


def _flatten_config(container: dict) -> dict:
    flat = {}
    flat.update(container.get("HostConfig", {}))
    flat.update(container.get("Config", {}))
    return flat


def _format_ports(container: dict) -> list:
    ports = container.get("NetworkSettings", {}).get("Ports", {})
    result = []
    for container_port, bindings in ports.items():
        if bindings:
            for b in bindings:
                result.append(f"{b.get('HostPort','?')} -> {container_port}")
        else:
            result.append(container_port)
    return result if result else ["None"]


def _build_container(raw: dict) -> dict:
    config     = _flatten_config(raw)
    findings   = run_all_checks(config)
    assessment = calculate_score(findings)

    return {
        "id":              raw["Id"],
        "name":            raw["Name"],
        "image":           raw["Image"],
        "status":          raw["Status"],
        "data_source":     raw.get("data_source", "DEMO DATA"),
        "network_mode":    raw.get("HostConfig", {}).get("NetworkMode", "bridge"),
        "user":            raw.get("Config", {}).get("User", "") or "default (root)",
        "privileged":      raw.get("HostConfig", {}).get("Privileged", False),
        "readonly_rootfs": raw.get("HostConfig", {}).get("ReadonlyRootfs", False),
        "binds":           raw.get("HostConfig", {}).get("Binds", []) or [],
        "exposed_ports":   list(raw.get("Config", {}).get("ExposedPorts", {}).keys()),
        "port_mappings":   _format_ports(raw),
        "findings":        findings,
        "score":           assessment["score"],
        "risk_level":      assessment["risk_level"],
        "is_demo":         raw.get("data_source", "DEMO DATA") not in ("LIVE DATA", "REAL LAB DATA"),
        "scan_status":     "Not scanned",
        "scan_time":       None,
    }


def get_all_containers() -> list:
    return [_build_container(r) for r in get_raw_containers()]


def get_container_by_name(name: str):
    raw = get_raw_container_by_name(name)
    return _build_container(raw) if raw else None


def get_container_by_id(cid: str):
    raw = get_raw_container_by_id(cid)
    return _build_container(raw) if raw else None


def get_dashboard_summary(containers: list) -> dict:
    total     = len(containers)
    secure    = sum(1 for c in containers if c["risk_level"] in ("SECURE", "LOW RISK"))
    avg_score = round(sum(c["score"] for c in containers) / total, 1) if total else 0

    sev   = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    rdist = {"SECURE": 0, "LOW RISK": 0, "MEDIUM RISK": 0, "HIGH RISK": 0, "CRITICAL RISK": 0}

    for c in containers:
        rdist[c["risk_level"]] = rdist.get(c["risk_level"], 0) + 1
        for f in c["findings"]:
            if f["status"] == "FAIL":
                s = f["severity"].upper()
                if s in sev:
                    sev[s] += 1

    return {
        "total_containers":      total,
        "secure_containers":     secure,
        "vulnerable_containers": total - secure,
        "average_score":         avg_score,
        "critical_findings":     sev["CRITICAL"],
        "high_findings":         sev["HIGH"],
        "medium_findings":       sev["MEDIUM"],
        "low_findings":          sev["LOW"],
        "risk_distribution":     rdist,
    }


def get_recommendations(containers: list) -> list:
    seen, recs = set(), []
    for c in containers:
        for f in c["findings"]:
            if f["status"] in ("FAIL", "WARNING") and f["recommendation"] not in seen:
                seen.add(f["recommendation"])
                recs.append({
                    "recommendation": f["recommendation"],
                    "severity":       f["severity"],
                    "check":          f["check"],
                })
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    recs.sort(key=lambda r: order.get(r["severity"], 5))
    return recs
