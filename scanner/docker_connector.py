# scanner/docker_connector.py
#
# Connects to Kali Linux via SSH and runs Docker CLI commands.
# Uses Paramiko exec_command — no Docker SDK, no socat, no TCP tunnel needed.
#
# Architecture:
#   Windows (Paramiko SSH) --> Kali SSH port 22
#     --> docker ps / docker inspect (CLI on Kali)
#     --> returns JSON output back to Windows
#
# All settings come from .env — nothing is hard-coded.

import json
import os
import socket

import paramiko
from dotenv import load_dotenv

load_dotenv()


# ---------------------------------------------------------------------------
# Read SSH settings from environment — never hard-coded
# ---------------------------------------------------------------------------
def _cfg():
    host = os.environ.get("KALI_SSH_HOST", "")
    port = int(os.environ.get("KALI_SSH_PORT", "2222"))
    user = os.environ.get("KALI_SSH_USER", "")
    pw   = os.environ.get("KALI_SSH_PASSWORD", "")
    if not host:
        raise EnvironmentError("KALI_SSH_HOST is not set in .env")
    if not user:
        raise EnvironmentError("KALI_SSH_USER is not set in .env")
    if not pw:
        raise EnvironmentError("KALI_SSH_PASSWORD is not set in .env")
    return host, port, user, pw


def _open_ssh() -> paramiko.SSHClient:
    """Open a fresh SSH connection to Kali. Raises on any failure."""
    host, port, user, pw = _cfg()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(
            hostname=host, port=port, username=user, password=pw,
            timeout=10, banner_timeout=10, auth_timeout=10,
        )
    except paramiko.AuthenticationException:
        raise ConnectionError(
            f"SSH authentication failed for {user}@{host}:{port}. "
            "Check KALI_SSH_PASSWORD in .env"
        )
    except (paramiko.SSHException, socket.error, OSError) as e:
        raise ConnectionError(
            f"SSH connection to {host}:{port} failed: {e}. "
            "Is Kali running? Is VirtualBox port forward 2222->22 active?"
        )
    return ssh


def _run(ssh: paramiko.SSHClient, cmd: str) -> str:
    """Run a command on Kali via SSH. Returns stdout. Raises on error."""
    _, stdout, stderr = ssh.exec_command(cmd, timeout=15)
    exit_code = stdout.channel.recv_exit_status()
    out = stdout.read().decode("utf-8", errors="replace").strip()
    err = stderr.read().decode("utf-8", errors="replace").strip()
    if exit_code != 0:
        raise RuntimeError(f"Command failed (exit {exit_code}): {err or out}")
    return out


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def fetch_containers() -> list:
    """
    SSH into Kali, run docker ps + docker inspect, return list of raw
    container dicts in the same shape as DEMO/LAB data.
    Raises ConnectionError or RuntimeError on any failure — never returns
    demo/lab data silently.
    """
    ssh = _open_ssh()
    try:
        # Step 1: get all container IDs (running + stopped)
        ids_out = _run(ssh, "docker ps -aq")
        if not ids_out:
            return []   # Docker is running but no containers exist

        ids = [i.strip() for i in ids_out.splitlines() if i.strip()]

        # Step 2: inspect all containers in one call
        ids_str = " ".join(ids)
        inspect_out = _run(ssh, f"docker inspect {ids_str}")
        raw_list = json.loads(inspect_out)

        result = []
        for attrs in raw_list:
            hc  = attrs.get("HostConfig", {})
            cfg = attrs.get("Config", {})
            ns  = attrs.get("NetworkSettings", {})
            state = attrs.get("State", {})

            # Normalise ports to same shape as Docker SDK
            ports_raw = ns.get("Ports", {})
            ports_norm = {}
            for port_key, bindings in ports_raw.items():
                if bindings:
                    ports_norm[port_key] = [
                        {"HostIp": b.get("HostIp", ""), "HostPort": b.get("HostPort", "")}
                        for b in bindings
                    ]
                else:
                    ports_norm[port_key] = []

            result.append({
                "Id":          attrs["Id"][:12],
                "Name":        attrs["Name"].lstrip("/"),
                "Image":       cfg.get("Image", ""),
                "Status":      state.get("Status", "unknown"),
                "data_source": "LIVE DATA",
                "Config": {
                    "User":         cfg.get("User", ""),
                    "ExposedPorts": cfg.get("ExposedPorts") or {},
                },
                "HostConfig": {
                    "Privileged":     hc.get("Privileged", False),
                    "NetworkMode":    hc.get("NetworkMode", "bridge"),
                    "ReadonlyRootfs": hc.get("ReadonlyRootfs", False),
                    "Binds":          hc.get("Binds") or [],
                },
                "NetworkSettings": {"Ports": ports_norm},
            })

        print(f"[DockerConnector] Fetched {len(result)} containers from Kali via SSH CLI.")
        return result

    finally:
        ssh.close()


def test_connection() -> dict:
    """
    Full diagnostic test: SSH + Docker CLI.
    Returns a detailed status dict — never raises.
    """
    host, port, user, _ = _cfg()
    result = {
        "status":         "error",
        "ssh_status":     "not tested",
        "docker_status":  "not tested",
        "kali_hostname":  "",
        "docker_version": "",
        "containers":     0,
        "running":        0,
        "container_names": [],
        "message":        "",
        "ssh_target":     f"{user}@{host}:{port}",
    }

    # ── Step 1: SSH connection ──────────────────────────────────────────
    try:
        ssh = _open_ssh()
        result["ssh_status"] = "connected"
    except ConnectionError as e:
        result["ssh_status"] = "failed"
        result["message"]    = str(e)
        return result

    # ── Step 2: Kali hostname ───────────────────────────────────────────
    try:
        result["kali_hostname"] = _run(ssh, "hostname").strip()
    except Exception:
        result["kali_hostname"] = "unknown"

    # ── Step 3: Docker version ──────────────────────────────────────────
    try:
        ver_out = _run(ssh, "docker version --format '{{.Server.Version}}'")
        result["docker_version"] = ver_out.strip("'\"")
        result["docker_status"]  = "connected"
    except RuntimeError as e:
        result["docker_status"] = "failed"
        result["message"] = (
            f"SSH OK but Docker CLI failed: {e}. "
            "Is Docker running on Kali? Does the user have Docker access?"
        )
        ssh.close()
        return result

    # ── Step 4: Container list ──────────────────────────────────────────
    try:
        all_ids  = _run(ssh, "docker ps -aq")
        run_ids  = _run(ssh, "docker ps -q")
        names_out = _run(ssh, "docker ps -a --format '{{.Names}}'") if all_ids else ""
        result["containers"]      = len([x for x in all_ids.splitlines() if x]) if all_ids else 0
        result["running"]         = len([x for x in run_ids.splitlines() if x]) if run_ids else 0
        result["container_names"] = [n for n in names_out.splitlines() if n]
    except Exception as e:
        result["message"] = f"Could not list containers: {e}"
        ssh.close()
        return result

    ssh.close()
    result["status"]  = "connected"
    result["message"] = (
        f"Connected to Kali Docker via SSH. "
        f"Host: {result['kali_hostname']} | "
        f"Docker: {result['docker_version']} | "
        f"{result['containers']} container(s) found."
    )
    return result
