"""Real-time DevOps telemetry, CIS audit, chaos drift, Puppet self-heal, and hybrid proxy API."""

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
import urllib.error
import urllib.request

START_TIME = time.monotonic()
PORT = int(os.environ.get("PORT", "8080"))
LOCAL_VM_TELEMETRY_URL = os.environ.get("LOCAL_VM_TELEMETRY_URL", "http://192.168.64.13/api/telemetry")

EXPECTED_POLICY_CONTENT = (
    "# Managed by Puppet (class web_hardening)\n"
    "AEGISOPS_POLICY_STATE=ENFORCED\n"
    "SSH_ROOT_LOGIN=disabled\n"
    "NGINX_PROXY_ACTIVE=true\n"
    "DRIFT_PROTECTION=enabled\n"
)

_CPU_LOCK = threading.Lock()
_LAST_CPU_SAMPLE = None

_STRESS_LOCK = threading.Lock()
_STRESS_UNTIL = 0.0

SERVICES = ("nginx", "docker", "ssh", "nagios-nrpe-server")


def host_path(path: str) -> str:
    """Resolve host-mounted path when running inside Docker, falling back to local path."""
    mounted = os.path.join("/host", path.lstrip("/"))
    if os.path.exists(mounted) or os.path.exists(os.path.dirname(mounted)):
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


def get_host_identity() -> dict:
    """Read real host hostname and OS description when /host/rootfs is mounted."""
    hostname = socket.gethostname()
    os_name = "Ubuntu 24.04 LTS"
    hostname_file = "/host/rootfs/etc/hostname"
    if os.path.exists(hostname_file):
        try:
            with open(hostname_file, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                hostname = val
        except OSError:
            pass
    os_release = "/host/rootfs/etc/os-release"
    if os.path.exists(os_release):
        try:
            with open(os_release, "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        os_name = line.split("=", 1)[1].strip().strip('"')
                        break
        except OSError:
            pass
    return {"hostname": hostname, "os": os_name}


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
            if len(cols) >= 4 and cols[3] == "0A":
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


def check_policy_drift() -> dict:
    """Verify /var/www/html/managed_policy.conf matches Puppet enforced state."""
    policy_path = host_path("/var/www/html/managed_policy.conf")
    try:
        with open(policy_path, "r", encoding="utf-8") as f:
            content = f.read()
        drifted = ("UNAUTHORIZED_CHANGE=true" in content) or ("AEGISOPS_POLICY_STATE=ENFORCED" not in content)
        return {
            "path": "/var/www/html/managed_policy.conf",
            "exists": True,
            "drifted": drifted,
            "content": content.strip(),
        }
    except OSError:
        return {
            "path": "/var/www/html/managed_policy.conf",
            "exists": False,
            "drifted": True,
            "content": "FILE_MISSING",
        }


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
    policy_check = check_policy_drift()
    listening_ports = get_listening_ports()
    host_ident = get_host_identity()
    now_iso = datetime.now(timezone.utc).isoformat()

    drift_detected = policy_check["drifted"] or (not ssh_check["compliant"]) or (not index_check["exists"])
    compliance_score = 83 if drift_detected else 100

    with _STRESS_LOCK:
        stress_active = time.monotonic() < _STRESS_UNTIL

    return {
        "timestamp": now_iso,
        "reachable": True,
        "hostname": socket.gethostname(),
        "host_hostname": host_ident["hostname"],
        "os": host_ident["os"],
        "cpu": {
            "percent": cpu_pct,
            "cores": os.cpu_count() or 1,
            **loadavg,
        },
        "memory": memory,
        "disk": disk,
        "uptime": uptime,
        "services": services,
        "drift_detected": drift_detected,
        "compliance_score": compliance_score,
        "policy": policy_check,
        "security": {
            "ssh": ssh_check,
            "web_index": index_check,
            "listening_ports": listening_ports,
        },
        "stress_active": stress_active,
    }


def inject_config_drift() -> dict:
    """Deliberately corrupt /var/www/html/managed_policy.conf to simulate unauthorized drift."""
    policy_path = host_path("/var/www/html/managed_policy.conf")
    os.makedirs(os.path.dirname(policy_path), exist_ok=True)
    with open(policy_path, "w", encoding="utf-8") as f:
        f.write("UNAUTHORIZED_CHANGE=true\nMODIFIED_BY=chaos-simulator\n")
    return {
        "status": "DRIFT_DETECTED",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "file": "/var/www/html/managed_policy.conf",
        "drift_detected": True,
        "compliance_score": 83,
        "message": "Injected UNAUTHORIZED_CHANGE=true into /var/www/html/managed_policy.conf",
    }


def run_puppet_self_heal() -> dict:
    """Execute real Puppet apply via nsenter on the host to remediate configuration drift."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cmd = [
        "nsenter",
        "-t",
        "1",
        "-m",
        "-u",
        "-i",
        "-n",
        "--",
        "/usr/bin/puppet",
        "apply",
        "--color=false",
        "--modulepath=/etc/puppetlabs/code/environments/production/modules",
        "-e",
        "include web_hardening",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        output = (proc.stdout + "\n" + proc.stderr).strip()
        notice_lines = [line for line in output.splitlines() if "Notice:" in line or "Error:" in line]
        summary_output = "\n".join(notice_lines) if notice_lines else output
        policy_after = check_policy_drift()
        healed = (proc.returncode == 0) and (not policy_after["drifted"])
        return {
            "status": "SELF_HEALED" if healed else "HEAL_FAILED",
            "timestamp": now_iso,
            "returncode": proc.returncode,
            "drift_detected": policy_after["drifted"],
            "compliance_score": 83 if policy_after["drifted"] else 100,
            "puppet_output": summary_output,
            "message": (
                "Puppet remediated /var/www/html/managed_policy.conf and verified class web_hardening"
                if healed
                else "Puppet self-heal encountered an error"
            ),
        }
    except Exception as exc:
        return {
            "status": "HEAL_FAILED",
            "timestamp": now_iso,
            "returncode": 1,
            "drift_detected": check_policy_drift()["drifted"],
            "compliance_score": 83,
            "puppet_output": str(exc),
            "message": f"Failed to execute Puppet self-heal: {exc}",
        }


def run_security_audit() -> dict:
    """Execute a live CIS & configuration compliance audit across SSH, Nginx, Firewall, Puppet, and NRPE."""
    now_iso = datetime.now(timezone.utc).isoformat()
    services = get_services_status()
    ssh_check = check_ssh_hardening()
    index_check = check_index_integrity()
    policy_check = check_policy_drift()
    ports = get_listening_ports()

    checks = []

    checks.append(
        {
            "id": "CIS-5.2.1",
            "category": "SSH Daemon",
            "control": "PermitRootLogin disabled",
            "status": "PASS" if ssh_check["compliant"] and services.get("ssh") == "active" else "FAIL",
            "detail": f"{ssh_check['detail']}; ssh service is {services.get('ssh')}",
        }
    )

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

    checks.append(
        {
            "id": "PUP-01",
            "category": "Puppet Drift",
            "control": "managed_policy.conf & index.html integrity",
            "status": "PASS" if (not policy_check["drifted"] and index_check["exists"]) else "FAIL",
            "detail": (
                f"managed_policy=ENFORCED, index sha256:{index_check['sha256_short']}"
                if not policy_check["drifted"]
                else f"DRIFT DETECTED in /var/www/html/managed_policy.conf ({policy_check['content']})"
            ),
        }
    )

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


def proxy_local_node() -> dict:
    """Proxy http://192.168.64.13/api/telemetry with a 2-second timeout fallback."""
    try:
        req = urllib.request.Request(LOCAL_VM_TELEMETRY_URL, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        data["proxy_source"] = "live_proxy"
        return data
    except Exception as exc:
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "reachable": False,
            "proxy_source": "timeout_fallback",
            "host_hostname": "local-ubuntu-node",
            "os": "Ubuntu 24.04 LTS (Local Hybrid VM)",
            "direct_url": "http://192.168.64.13/",
            "error": f"Timeout/unreachable from this node to 192.168.64.13 ({exc})",
            "cpu": {"percent": 0.0, "cores": 2, "load_1m": 0.0, "load_5m": 0.0, "load_15m": 0.0},
            "memory": {"total_mb": 0, "used_mb": 0, "available_mb": 0, "percent": 0.0},
            "disk": {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "percent": 0.0},
            "uptime": {"seconds": 0, "formatted": "Offline / LAN Only"},
            "services": {
                "nginx": "unknown",
                "docker": "unknown",
                "ssh": "unknown",
                "nagios-nrpe-server": "unknown",
            },
            "drift_detected": False,
            "compliance_score": 0,
            "security": {
                "ssh": {"compliant": False, "detail": "Private LAN VM 192.168.64.13"},
                "web_index": {"sha256_short": "lan-only"},
                "listening_ports": [],
            },
            "stress_active": False,
        }


class AegisOpsHandler(BaseHTTPRequestHandler):
    """HTTP router for health, telemetry, audit, stress, drift, heal, and hybrid proxy."""

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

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

        if path == "/api/node/local":
            self._send_json(200, proxy_local_node())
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

        if path == "/api/drift":
            self._send_json(200, inject_config_drift())
            return

        if path == "/api/heal":
            self._send_json(200, run_puppet_self_heal())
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
