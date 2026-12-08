# scanner/data_provider.py
#
# Three data modes:
#   DATA_MODE = "demo"  — simulated containers, no Kali needed
#   DATA_MODE = "lab"   — real Kali data stored statically, no live connection
#   DATA_MODE = "live"  — real Docker data via SSH to Kali (never fakes data)
#
# Change DATA_MODE below to switch modes.

import os
from dotenv import load_dotenv
load_dotenv()

DATA_MODE = "live"    # "demo" | "lab" | "live"


class LiveConnectionError(Exception):
    """Raised when LIVE mode cannot reach Kali Docker. Never silently swallowed."""
    pass


# ---------------------------------------------------------------------------
# DEMO containers — simulated data for offline development
# ---------------------------------------------------------------------------
DEMO_CONTAINERS_RAW = [
    {
        "Id": "demo001",
        "Name": "security-test-nginx",
        "Image": "nginx:latest",
        "Status": "running",
        "data_source": "DEMO DATA",
        "Config": {
            "User": "nginx",
            "ExposedPorts": {"80/tcp": {}, "443/tcp": {}},
        },
        "HostConfig": {
            "Privileged": False,
            "NetworkMode": "bridge",
            "ReadonlyRootfs": False,
            "Binds": [],
        },
        "NetworkSettings": {
            "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}], "443/tcp": []},
        },
    },
    {
        "Id": "demo002",
        "Name": "test-ubuntu",
        "Image": "ubuntu:latest",
        "Status": "running",
        "data_source": "DEMO DATA",
        "Config": {"User": "appuser", "ExposedPorts": {}},
        "HostConfig": {
            "Privileged": False,
            "NetworkMode": "bridge",
            "ReadonlyRootfs": True,
            "Binds": [],
        },
        "NetworkSettings": {"Ports": {}},
    },
    {
        "Id": "demo003",
        "Name": "vulnerable-test-container",
        "Image": "vulnerable-image:latest",
        "Status": "running",
        "data_source": "DEMO DATA",
        "Config": {
            "User": "",
            "ExposedPorts": {"22/tcp": {}, "80/tcp": {}},
        },
        "HostConfig": {
            "Privileged": True,
            "NetworkMode": "host",
            "ReadonlyRootfs": False,
            "Binds": ["/var/run/docker.sock:/var/run/docker.sock", "/etc:/etc:ro"],
        },
        "NetworkSettings": {"Ports": {"22/tcp": [], "80/tcp": []}},
    },
]

# ---------------------------------------------------------------------------
# LAB containers — real data captured from Kali, stored statically
# ---------------------------------------------------------------------------
LAB_CONTAINERS_RAW = [
    {
        "Id": "adbee22c5e62",
        "Name": "security-test-nginx",
        "Image": "nginx:latest",
        "Status": "running",
        "data_source": "REAL LAB DATA",
        "Config": {
            "User": "",
            "ExposedPorts": {"80/tcp": {}},
        },
        "HostConfig": {
            "Privileged": False,
            "NetworkMode": "bridge",
            "ReadonlyRootfs": False,
            "Binds": [],
        },
        "NetworkSettings": {
            "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]},
        },
    },
    {
        "Id": "9bf194e74070",
        "Name": "test-nginx",
        "Image": "nginx:latest",
        "Status": "created",
        "data_source": "REAL LAB DATA",
        "Config": {
            "User": "",
            "ExposedPorts": {"80/tcp": {}},
        },
        "HostConfig": {
            "Privileged": False,
            "NetworkMode": "bridge",
            "ReadonlyRootfs": False,
            "Binds": [],
        },
        "NetworkSettings": {"Ports": {}},
    },
]


# ---------------------------------------------------------------------------
# LIVE mode — fetch real containers from Kali via SSH + Docker CLI
# Raises LiveConnectionError on any failure. Never returns fake data.
# ---------------------------------------------------------------------------
def _fetch_live_containers() -> list:
    from scanner.docker_connector import fetch_containers
    try:
        containers = fetch_containers()   # raises ConnectionError / RuntimeError on failure
        return containers
    except (ConnectionError, RuntimeError, Exception) as e:
        raise LiveConnectionError(str(e)) from e


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def get_raw_containers() -> list:
    """
    Returns raw container list for the current DATA_MODE.
    In LIVE mode, raises LiveConnectionError if Kali is unreachable.
    """
    if DATA_MODE == "live":
        return _fetch_live_containers()
    if DATA_MODE == "lab":
        return LAB_CONTAINERS_RAW
    return DEMO_CONTAINERS_RAW


def get_raw_container_by_name(name: str):
    for c in get_raw_containers():
        if c["Name"] == name:
            return c
    return None


def get_raw_container_by_id(cid: str):
    for c in get_raw_containers():
        if c["Id"] == cid:
            return c
    return None


def get_connection_status() -> dict:
    """
    Returns a status dict for the /api/connection-status endpoint.
    In LIVE mode, runs the full SSH + Docker CLI diagnostic.
    """
    if DATA_MODE == "live":
        from scanner.docker_connector import test_connection
        return test_connection()
    if DATA_MODE == "lab":
        return {
            "status":        "lab",
            "ssh_status":    "n/a",
            "docker_status": "n/a",
            "message":       "LAB mode — using statically stored Kali container data.",
        }
    return {
        "status":        "demo",
        "ssh_status":    "n/a",
        "docker_status": "n/a",
        "message":       "DEMO mode — using simulated container data.",
    }
