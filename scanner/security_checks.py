# scanner/security_checks.py
# Defensive security checks for Docker container configuration data.
# Each function accepts a container config dict and returns a structured result.


def _result(check, status, severity, description, recommendation):
    """Helper to build a consistent check result dict."""
    return {
        "check": check,
        "status": status,          # PASS | WARNING | FAIL
        "severity": severity,      # CRITICAL | HIGH | MEDIUM | LOW | INFO
        "description": description,
        "recommendation": recommendation,
    }


def is_privileged(config: dict) -> dict:
    privileged = config.get("Privileged", False)
    if privileged:
        return _result(
            "Privileged Mode",
            "FAIL", "CRITICAL",
            "Container is running in privileged mode, giving full host access.",
            "Remove the --privileged flag unless absolutely required.",
        )
    return _result(
        "Privileged Mode",
        "PASS", "CRITICAL",
        "Container is not running in privileged mode.",
        "No action needed.",
    )


def is_running_as_root(config: dict) -> dict:
    user = config.get("User", "")
    # Empty string or "0" or "root" means root
    if user in ("", "0", "root"):
        return _result(
            "Container Running as Root",
            "FAIL", "HIGH",
            "Container is configured to run as root (UID 0).",
            "Run the application using a dedicated non-root user (e.g. USER appuser in Dockerfile).",
        )
    return _result(
        "Container Running as Root",
        "PASS", "HIGH",
        f"Container runs as user '{user}'.",
        "No action needed.",
    )


def uses_host_network(config: dict) -> dict:
    network_mode = config.get("NetworkMode", "bridge")
    if network_mode == "host":
        return _result(
            "Host Network Mode",
            "FAIL", "HIGH",
            "Container shares the host network stack, bypassing network isolation.",
            "Use the default bridge network or a custom Docker network instead.",
        )
    return _result(
        "Host Network Mode",
        "PASS", "HIGH",
        f"Container uses network mode: '{network_mode}'.",
        "No action needed.",
    )


def has_read_only_filesystem(config: dict) -> dict:
    read_only = config.get("ReadonlyRootfs", False)
    if not read_only:
        return _result(
            "Read-Only Filesystem",
            "WARNING", "MEDIUM",
            "Container root filesystem is writable. An attacker could modify files.",
            "Use --read-only flag to mount the root filesystem as read-only.",
        )
    return _result(
        "Read-Only Filesystem",
        "PASS", "MEDIUM",
        "Container root filesystem is read-only.",
        "No action needed.",
    )


def check_sensitive_mounts(config: dict) -> dict:
    sensitive_paths = ["/etc", "/proc", "/sys", "/var/run"]
    binds = config.get("Binds", []) or []
    found = [b for b in binds if any(b.startswith(p) for p in sensitive_paths)]
    if found:
        return _result(
            "Sensitive Directory Mount",
            "FAIL", "HIGH",
            f"Sensitive host paths are mounted: {', '.join(found)}.",
            "Avoid mounting sensitive host directories into containers.",
        )
    return _result(
        "Sensitive Directory Mount",
        "PASS", "HIGH",
        "No sensitive host directories are mounted.",
        "No action needed.",
    )


def check_docker_socket_mount(config: dict) -> dict:
    binds = config.get("Binds", []) or []
    socket_mounted = any("/var/run/docker.sock" in b for b in binds)
    if socket_mounted:
        return _result(
            "Docker Socket Mount",
            "FAIL", "CRITICAL",
            "Docker socket (/var/run/docker.sock) is mounted inside the container. "
            "This grants full control over the Docker daemon.",
            "Remove the Docker socket mount unless this container is a management tool.",
        )
    return _result(
        "Docker Socket Mount",
        "PASS", "CRITICAL",
        "Docker socket is not mounted inside the container.",
        "No action needed.",
    )


def check_exposed_ports(config: dict) -> dict:
    ports = config.get("ExposedPorts", {}) or {}
    sensitive_ports = {"22", "23", "3389", "5900"}
    exposed = list(ports.keys())  # e.g. ["22/tcp", "80/tcp"]
    port_numbers = {p.split("/")[0] for p in exposed}
    risky = port_numbers & sensitive_ports

    if risky:
        return _result(
            "Sensitive Ports Exposed",
            "FAIL", "MEDIUM",
            f"Potentially sensitive ports are exposed: {', '.join(risky)}.",
            "Avoid exposing SSH (22), Telnet (23), RDP (3389), or VNC (5900) ports.",
        )
    if exposed:
        return _result(
            "Sensitive Ports Exposed",
            "WARNING", "LOW",
            f"Ports exposed: {', '.join(exposed)}. Verify these are intentional.",
            "Expose only the ports required by the application.",
        )
    return _result(
        "Sensitive Ports Exposed",
        "PASS", "LOW",
        "No ports are exposed.",
        "No action needed.",
    )


def run_all_checks(config: dict) -> list:
    """Run all security checks against a container config dict."""
    return [
        is_privileged(config),
        is_running_as_root(config),
        uses_host_network(config),
        has_read_only_filesystem(config),
        check_sensitive_mounts(config),
        check_docker_socket_mount(config),
        check_exposed_ports(config),
    ]
