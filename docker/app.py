"""Real-time DevOps telemetry, CIS audit, and CPU stress API for AegisOps."""

from datetime import datetime, timezone
import glob
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

START_TIME = time.monotonic()
PORT = int(os.environ.get("PORT", "8080"))

_CPU_LOCK = threading.Lock()
_LAST_CPU_SAMPLE = None

_STRESS_LOCK = threading.Lock()
_STRESS_UNTIL = 0.0

SERVICES = ("nginx", "docker", "ssh", "nagios-nrpe-server")


def host_path(path: str) -> str:
    """Resolve host-mounted path when running inside Docker, falling back to local path."""
    mounted = os.path.join("/host", path.lstrip("/"))
    if os.path.exists(mounted):
        return mounted
    return path


def read_cpu_sample() -> tuple[int, int]:
    """Return (idle_ticks, total_ticks) from /proc/stat."""
    with open("/proc/stat", "r", encoding="utf-8") as f:
        line = f.readline()
    parts = [int(x) for x in line.split()[1:]]
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    total = sum(parts)
    return idle, total


def get_cpu_percent() -> float:
    """Compute instantaneous CPU utilization percentage from /proc/stat deltas."""
    global _LAST_CPU_SAMPLE
    with _CPU_LOCK:
        if _LAST_CPU_SAMPLE is None:
            _LAST_CPU_SAMPLE = read_cpu_sample()
            time.sleep(0.12)
        prev_idle, prev_total = _LAST_CPU_SAMPLE
        curr_idle, curr_total = read_cpu_sample()
        _LAST_CPU_SAMPLE = (curr_idle, curr_total)

    delta_total = curr_total - prev_total
    delta_idle = curr_idle - prev_idle
    if delta_total <= 0:
        return 0.0
    usage = (1.0 - (delta_idle / delta_total)) * 100.0
    return round(max(0.0, min(100.0, usage)), 1)


def get_loadavg() -> dict:
    """Read 1m, 5m, 15m load averages from /proc/loadavg."""
    with open("/proc/loadavg", "r", encoding="utf-8") as f:
        parts = f.read().strip().split()
    return {
        "load_1m": float(parts[0]),
        "load_5m": float(parts[1]),
        "load_15m": float(parts[2]),
    }


def get_memory_info() -> dict:
    """Parse /proc/meminfo for total, used, available MB and percentage."""
    mem = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            key, val = line.split(":", 1)
            kb = int(val.strip().split()[0])
            mem[key] = kb

    total_kb = mem.get("MemTotal", 0)
    avail_kb = mem.get(
        "MemAvailable",
        mem.get("MemFree", 0) + mem.get("Buffers", 0) + mem.get("Cached", 0),
    )
    used_kb = max(0, total_kb - avail_kb)
    total_mb = round(total_kb / 1024)
    used_mb = round(used_kb / 1024)
    avail_mb = round(avail_kb / 1024)
    percent = round((used_kb / total_kb) * 100.0, 1) if total_kb > 0 else 0.0
    return {
        "total_mb": total_mb,
        "used_mb": used_mb,
        "available_mb": avail_mb,
        "percent": percent,
    }


def get_disk_info() -> dict:
    """Return exact disk usage for root filesystem in GB and percentage."""
    target = "/host/rootfs" if os.path.exists("/host/rootfs") else "/"
    usage = shutil.disk_usage(target)
    gib = 1024 ** 3
    total_gb = round(usage.total / gib, 2)
    used_gb = round(usage.used / gib, 2)
    free_gb = round(usage.free / gib, 2)
    percent = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
    return {
        "total_gb": total_gb,
        "used_gb": used_gb,
        "free_gb": free_gb,
        "percent": percent,
    }


def get_uptime() -> dict:
    """Read host uptime in seconds from /proc/uptime."""
    with open("/proc/uptime", "r", encoding="utf-8") as f:
        secs = float(f.read().strip().split()[0])
    total_int = int(secs)
    days, rem = divmod(total_int, 86400)
    hours, rem = divmod(rem, 3600)
    mins, s = divmod(rem, 60)
    return {
        "seconds": total_int,
        "formatted": f"{days}d {hours:02d}h {mins:02d}m {s:02d}s",
    }


def check_proc_fallback(service_name: str) -> str:
    """Check /proc/*/comm when systemctl is unavailable."""
    proc_map = {
        "nginx": {"nginx"},
        "docker": {"dockerd"},
        "ssh": {"sshd"},
        "nagios-nrpe-server": {"nrpe"},
    }
    targets = proc_map.get(service_name, {service_name})
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        comm_path = os.path.join("/proc", entry, "comm")
        try:
            with open(comm_path, "r", encoding="utf-8") as f:
                if f.read().strip() in targets:
                    return "active"
        except OSError:
            continue
    return "inactive"


def get_services_status() -> dict:
    """Run systemctl is-active for core services with /proc fallback."""
    statuses = {}
    for svc in SERVICES:
        status = "unknown"
        try:
            proc = subprocess.run(
                ["systemctl", "is-active", svc],
                capture_output=True,
                text=True,
                timeout=3,
            )
            out = proc.stdout.strip()
            if out in ("active", "inactive", "activating", "deactivating", "failed"):
                status = out
            else:
                status = check_proc_fallback(svc)
        except Exception:
            status = check_proc_fallback(svc)
        statuses[svc] = status
    return statuses


def get_listening_ports() -> list[int]:
    """Parse /proc/1/net/tcp (or /proc/net/tcp) for listening TCP ports."""
    tcp_path = "/proc/1/net/tcp" if os.path.exists("/proc/1/net/tcp") else "/proc/net/tcp"
    ports = set()
    try:
        with open(tcp_path, "r", encoding="utf-8") as f:
            lines = f.readlines()[1:]
        for line in lines:
            cols = line.split()
            if len(cols) >= 4 and cols[3] == "0A":  # TCP_LISTEN
                hex_port = cols[1].split(":")[1]
                ports.add(int(hex_port, 16))
    except OSError:
        pass
    return sorted(ports)


def check_ssh_hardening() -> dict:
    """Verify PermitRootLogin no in sshd_config and check overrides."""
    sshd_path = host_path("/etc/ssh/sshd_config")
    result = {
        "path": "/etc/ssh/sshd_config",
        "permit_root_login": "missing",
        "compliant": False,
        "detail": "sshd_config not readable",
    }
    try:
        with open(sshd_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        active_val = None
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^PermitRootLogin\s+(\S+)", line, re.IGNORECASE)
            if m:
                active_val = m.group(1).lower()

        override_yes = False
        for conf in sorted(glob.glob(host_path("/etc/ssh/sshd_config.d/*.conf"))):
            try:
                with open(conf, "r", encoding="utf-8") as cf:
                    for raw in cf:
                        line = raw.split("#", 1)[0].strip()
                        m = re.match(r"^PermitRootLogin\s+(\S+)", line, re.IGNORECASE)
                        if m and m.group(1).lower() != "no":
                            override_yes = True
            except OSError:
                continue

        if active_val == "no" and not override_yes:
            result["permit_root_login"] = "no"
            result["compliant"] = True
            result["detail"] = "PermitRootLogin no enforced in /etc/ssh/sshd_config"
        elif active_val:
            result["permit_root_login"] = active_val
            result["detail"] = f"PermitRootLogin set to {active_val}"
        else:
            result["detail"] = "PermitRootLogin directive not explicitly set"
    except OSError as exc:
        result["detail"] = str(exc)
    return result


def check_index_integrity() -> dict:
    """Verify /var/www/html/index.html presence, size, and SHA-256 checksum."""
    index_path = host_path("/var/www/html/index.html")
    result = {
        "path": "/var/www/html/index.html",
        "exists": False,
        "size_bytes": 0,
        "sha256": None,
        "sha256_short": None,
        "puppet_managed": False,
    }
    try:
        with open(index_path, "rb") as f:
            data = f.read()
        digest = hashlib.sha256(data).hexdigest()
        text = data.decode("utf-8", errors="ignore")
        result["exists"] = True
        result["size_bytes"] = len(data)
        result["sha256"] = digest
        result["sha256_short"] = digest[:16]
        result["puppet_managed"] = "AegisOps" in text
    except OSError:
        pass
    return result


def build_telemetry() -> dict:
    """Collect full real-time node telemetry payload."""
    loadavg = get_loadavg()
    cpu_pct = get_cpu_percent()
    memory = get_memory_info()
    disk = get_disk_info()
    uptime = get_uptime()
    services = get_services_status()
    ssh_check = check_ssh_hardening()
    index_check = check_index_integrity()
    listening_ports = get_listening_ports()
    now_iso = datetime.now(timezone.utc).isoformat()

    with _STRESS_LOCK:
        stress_active = time.monotonic() < _STRESS_UNTIL

    return {
        "timestamp": now_iso,
        "hostname": socket.gethostname(),
        "cpu": {
            "percent": cpu_pct,
            "cores": os.cpu_count() or 1,
            **loadavg,
        },
        "memory": memory,
        "disk": disk,
        "uptime": uptime,
        "services": services,
        "security": {
            "ssh": ssh_check,
            "web_index": index_check,
            "listening_ports": listening_ports,
        },
        "stress_active": stress_active,
    }


def run_security_audit() -> dict:
    """Execute a live CIS & configuration compliance audit across SSH, Nginx, Firewall, Puppet, and NRPE."""
    now_iso = datetime.now(timezone.utc).isoformat()
    services = get_services_status()
    ssh_check = check_ssh_hardening()
    index_check = check_index_integrity()
    ports = get_listening_ports()

    checks = []

    # 1. SSH Hardening
    checks.append(
        {
            "id": "CIS-5.2.1",
            "category": "SSH Daemon",
            "control": "PermitRootLogin disabled",
            "status": "PASS" if ssh_check["compliant"] and services.get("ssh") == "active" else "FAIL",
            "detail": f"{ssh_check['detail']}; ssh service is {services.get('ssh')}",
        }
    )

    # 2. Nginx Service & Reverse Proxy
    nginx_conf_path = host_path("/etc/nginx/sites-available/default")
    proxy_ok = False
    try:
        with open(nginx_conf_path, "r", encoding="utf-8") as f:
            conf_text = f.read()
        proxy_ok = "proxy_pass http://127.0.0.1:8080/api/" in conf_text
    except OSError:
        proxy_ok = False

    checks.append(
        {
            "id": "WEB-01",
            "category": "Nginx Proxy",
            "control": "Nginx active & /api/ proxy configured",
            "status": "PASS" if services.get("nginx") == "active" and proxy_ok else "WARN",
            "detail": f"nginx={services.get('nginx')}, reverse_proxy={'configured' if proxy_ok else 'missing'}",
        }
    )

    # 3. Web Content Integrity
    checks.append(
        {
            "id": "PUP-01",
            "category": "Puppet Drift",
            "control": "Dashboard index.html integrity verified",
            "status": "PASS" if index_check["exists"] and index_check["puppet_managed"] else "FAIL",
            "detail": (
                f"sha256:{index_check['sha256_short']} ({index_check['size_bytes']} bytes)"
                if index_check["exists"]
                else "/var/www/html/index.html missing"
            ),
        }
    )

    # 4. Puppet Manifest Presence
    puppet_manifest = host_path("/etc/puppetlabs/code/environments/production/modules/web_hardening/manifests/init.pp")
    puppet_exists = os.path.exists(puppet_manifest)
    checks.append(
        {
            "id": "PUP-02",
            "category": "Puppet State",
            "control": "web_hardening module deployed",
            "status": "PASS" if puppet_exists else "WARN",
            "detail": "class web_hardening manifest present" if puppet_exists else "manifest not found on node",
        }
    )

    # 5. Firewall & Listening Ports
    required_ports = [22, 80, 5666, 8080]
    missing_ports = [p for p in required_ports if p not in ports]
    checks.append(
        {
            "id": "NET-01",
            "category": "Firewall / Ports",
            "control": "Required service ports listening (22, 80, 5666, 8080)",
            "status": "PASS" if not missing_ports else "WARN",
            "detail": (
                f"All required ports listening: {required_ports}"
                if not missing_ports
                else f"Missing listening ports: {missing_ports}"
            ),
        }
    )

    # 6. Nagios NRPE + Docker Runtime
    nrpe_ok = services.get("nagios-nrpe-server") == "active"
    docker_ok = services.get("docker") == "active"
    checks.append(
        {
            "id": "OPS-01",
            "category": "Monitoring & Runtime",
            "control": "NRPE & Docker daemon operational",
            "status": "PASS" if nrpe_ok and docker_ok else "FAIL",
            "detail": f"nagios-nrpe-server={services.get('nagios-nrpe-server')}, docker={services.get('docker')}",
        }
    )

    passed = sum(1 for c in checks if c["status"] == "PASS")
    warnings = sum(1 for c in checks if c["status"] == "WARN")
    failed = sum(1 for c in checks if c["status"] == "FAIL")

    return {
        "audit_id": f"AUD-{int(time.time())}",
        "timestamp": now_iso,
        "summary": {
            "total": len(checks),
            "passed": passed,
            "warnings": warnings,
            "failed": failed,
            "score_percent": round((passed / len(checks)) * 100),
        },
        "checks": checks,
    }


def trigger_cpu_stress(duration: float = 5.0) -> dict:
    """Spawn background Python CPU workers for 5 seconds without blocking HTTP response."""
    global _STRESS_UNTIL
    now = time.monotonic()
    with _STRESS_LOCK:
        if now < _STRESS_UNTIL:
            remaining = round(_STRESS_UNTIL - now, 1)
            return {
                "status": "already_running",
                "remaining_seconds": remaining,
                "message": f"CPU load test already active ({remaining}s remaining)",
            }
        _STRESS_UNTIL = now + duration

    workers = max(2, os.cpu_count() or 2)
    worker_code = (
        f"import time\n"
        f"end = time.monotonic() + {duration}\n"
        f"x = 1\n"
        f"while time.monotonic() < end:\n"
        f"    x = (x * 1664525 + 1013904223) & 0xFFFFFFFF\n"
    )
    procs = [subprocess.Popen([sys.executable, "-c", worker_code]) for _ in range(workers)]

    def _reap():
        for p in procs:
            p.wait()

    threading.Thread(target=_reap, daemon=True).start()

    return {
        "status": "started",
        "duration_seconds": int(duration),
        "workers": workers,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "message": f"Triggered {int(duration)}s CPU load spike across {workers} workers",
    }


class AegisOpsHandler(BaseHTTPRequestHandler):
    """HTTP router for /health, /api/telemetry, /api/audit, and /api/stress."""

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/health"):
            self._send_json(
                200,
                {
                    "service": "aegisops-container-api",
                    "status": "healthy",
                    "runtime": "Docker",
                    "managed_by": "Ansible",
                    "hostname": socket.gethostname(),
                    "uptime_seconds": round(time.monotonic() - START_TIME, 2),
                },
            )
            return

        if path == "/api/telemetry":
            self._send_json(200, build_telemetry())
            return

        self._send_json(404, {"error": "Not Found", "path": path})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/audit":
            self._send_json(200, run_security_audit())
            return

        if path == "/api/stress":
            self._send_json(200, trigger_cpu_stress(5.0))
            return

        self._send_json(404, {"error": "Not Found", "path": path})

    def log_message(self, format: str, *args) -> None:
        print(f"[{self.log_date_time_string()}] {self.address_string()} - {format % args}")


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), AegisOpsHandler)
    print(f"Starting aegisops-container-api telemetry server on 0.0.0.0:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
