#!/usr/bin/env python3
"""
Distributed Backup Agent — Lab Deployment Script

Scans a subnet for live hosts with a valid marker file, copies the agent
to each qualifying host, and launches it. Designed for isolated lab use only.

Usage:
    python distributed_backup.py --subnet 192.168.1.0/24
    python distributed_backup.py --subnet 10.0.0.0/24 --max-deploys 20 --dry-run
"""

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import paramiko


# ---------------------------------------------------------------------------
# Type aliases
# ---------------------------------------------------------------------------

ResultDict = dict


# ---------------------------------------------------------------------------
# Subnet scanner
# ---------------------------------------------------------------------------

def scan_subnet(subnet: str, timeout: float = 1.0, ports: tuple[int, ...] = (80, 443, 22, 3389)) -> list[str]:
    """Scan a /24 subnet for live hosts using ICMP echo + TCP SYN fallback.

    Args:
        subnet: Network in CIDR notation, e.g. "192.168.1.0/24"
        timeout: Seconds to wait per probe (default 1.0)
        ports: Ports to try in TCP fallback (default common ones)

    Returns:
        List of live IP addresses as strings, sorted numerically.
    """
    import ipaddress

    live_hosts: list[str] = []
    network = ipaddress.ip_network(subnet, strict=False)

    def probe_host(ip_str: str) -> str | None:
        # Try ICMP first (requires root on Linux; skip with PermissionError)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            sock.settimeout(timeout)
            sock.sendto(b'', (ip_str, 0))
            sock.close()
            return ip_str
        except (OSError, PermissionError):
            pass

        # TCP SYN fallback — try each port
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((ip_str, port))
                sock.close()
                if result == 0:
                    return ip_str
            except OSError:
                continue
        return None

    with ThreadPoolExecutor(max_workers=254) as executor:
        futures = {executor.submit(probe_host, str(ip)): str(ip) for ip in network.hosts()}
        for future in as_completed(futures):
            result = future.result()
            if result:
                live_hosts.append(result)

    return sorted(live_hosts, key=lambda x: list(map(int, x.split('.'))))


# ---------------------------------------------------------------------------
# Marker checker
# ---------------------------------------------------------------------------

def check_marker(
    ip: str,
    marker_path: str = "/etc/lab_marker",
    expected: str = "ACTIVE",
    key_path: str = "~/.ssh/lab_key",
    timeout: int = 10,
) -> ResultDict:
    """Check for a marker file on a remote host via SSH.

    Args:
        ip: Remote host IP address
        marker_path: Path to marker file on remote (default /etc/lab_marker)
        expected: Expected content string (default ACTIVE)
        key_path: Path to SSH private key (default ~/.ssh/lab_key)
        timeout: SSH command timeout in seconds (default 10)

    Returns:
        dict with status, matched (bool), content (str), and error (if any)
    """
    key_path = Path(key_path).expanduser()

    try:
        key = paramiko.Ed25519Key.from_private_key_file(str(key_path))
    except FileNotFoundError:
        return {"status": "error", "error": f"Key not found: {key_path}", "matched": False}
    except paramiko.PasswordRequiredException:
        return {"status": "error", "error": "Key is encrypted", "matched": False}
    except paramiko.SSHException:
        return {"status": "error", "error": f"Invalid key: {key_path}", "matched": False}

    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(hostname=ip, port=22, username="root", pkey=key, timeout=timeout)
    except socket.gaierror:
        return {"status": "error", "error": f"Could not resolve: {ip}", "matched": False}
    except socket.timeout:
        return {"status": "error", "error": f"Connection timed out: {ip}", "matched": False}
    except socket.error as e:
        return {"status": "error", "error": f"Socket error ({ip}): {e}", "matched": False}
    except paramiko.AuthenticationException:
        return {"status": "error", "error": f"Auth failed for {ip}", "matched": False}
    except paramiko.SSHException as e:
        return {"status": "error", "error": f"SSH error ({ip}): {e}", "matched": False}

    try:
        stdin, stdout, stderr = ssh.exec_command(f"cat {marker_path}", timeout=timeout)
        exit_code = stdout.channel.recv_exit_status()
        content = stdout.read().decode().strip()
        stderr_data = stderr.read().decode().strip()
    except socket.timeout:
        return {"status": "timeout", "error": f"Read timed out on {ip}", "matched": False}
    except Exception as e:
        return {"status": "error", "error": f"Read error ({ip}): {e}", "matched": False}
    finally:
        ssh.close()

    if exit_code != 0:
        return {"status": "missing", "error": f"Marker file not found", "matched": False}

    matched = content == expected
    return {
        "status": "ok",
        "matched": matched,
        "content": content,
        "expected": expected,
    }


# ---------------------------------------------------------------------------
# Secure file copy
# ---------------------------------------------------------------------------

def copy_to_remote(
    ip: str,
    local_path: str,
    remote_path: str = "/tmp",
    key_path: str = "~/.ssh/lab_key",
    timeout: int = 30,
) -> ResultDict:
    """Securely copy a local file to a remote host via SSH (SFTP).

    Args:
        ip: Remote host IP address
        local_path: Path to local file
        remote_path: Destination directory on remote (default /tmp)
        key_path: Path to SSH private key (default ~/.ssh/lab_key)
        timeout: SFTP timeout in seconds (default 30)

    Returns:
        dict with status, remote_path, and error (if any)
    """
    key_path = Path(key_path).expanduser()
    local_file = Path(local_path)

    if not local_file.exists():
        return {"status": "error", "error": f"Local file not found: {local_path}"}

    remote_full = f"{remote_path.rstrip('/')}/{local_file.name}"

    try:
        key = paramiko.Ed25519Key.from_private_key_file(str(key_path))
    except FileNotFoundError:
        return {"status": "error", "error": f"Key not found: {key_path}"}
    except paramiko.PasswordRequiredException:
        return {"status": "error", "error": "Key is encrypted — use ssh-agent or an unencrypted key"}
    except paramiko.SSHException:
        return {"status": "error", "error": f"Invalid key format: {key_path}"}

    try:
        transport = paramiko.Transport((ip, 22))
        transport.connect(username="root", pkey=key)
        transport.set_keepalive(10)
    except socket.gaierror:
        return {"status": "error", "error": f"Could not resolve hostname: {ip}"}
    except socket.timeout:
        return {"status": "error", "error": f"Connection timed out: {ip}:22"}
    except socket.error as e:
        return {"status": "error", "error": f"Socket error connecting to {ip}: {e}"}
    except paramiko.AuthenticationException:
        return {"status": "error", "error": f"Authentication failed for {ip}"}

    try:
        sftp = paramiko.SFTPClient.from_transport(transport)
        sftp.put(str(local_file), remote_full, confirm=True)
        sftp.close()
    except FileNotFoundError:
        return {"status": "error", "error": f"Remote directory does not exist: {remote_path}"}
    except PermissionError:
        return {"status": "error", "error": f"Permission denied writing to {remote_full} on {ip}"}
    except socket.timeout:
        return {"status": "error", "error": f"SFTP transfer timed out on {ip}"}
    except Exception as e:
        return {"status": "error", "error": f"SFTP error: {e}"}
    finally:
        transport.close()

    return {"status": "ok", "remote_path": remote_full}


# ---------------------------------------------------------------------------
# Remote command executor
# ---------------------------------------------------------------------------

def execute_remote(
    ip: str,
    command: str,
    key_path: str = "~/.ssh/lab_key",
    timeout: int = 30,
) -> ResultDict:
    """Execute a command on a remote host via SSH and return stdout.

    Args:
        ip: Remote host IP address
        command: Command string to execute
        key_path: Path to SSH private key (default ~/.ssh/lab_key)
        timeout: Command execution timeout in seconds (default 30)

    Returns:
        dict with status, exit_code, stdout, stderr, and error (if any)
    """
    key_path = Path(key_path).expanduser()

    try:
        key = paramiko.Ed25519Key.from_private_key_file(str(key_path))
    except FileNotFoundError:
        return {"status": "error", "error": f"Key not found: {key_path}"}
    except paramiko.SSHException:
        return {"status": "error", "error": f"Invalid key: {key_path}"}

    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(
            hostname=ip,
            port=22,
            username="root",
            pkey=key,
            timeout=10,
            banner_timeout=10,
        )
    except socket.gaierror:
        return {"status": "error", "error": f"Could not resolve: {ip}"}
    except socket.timeout:
        return {"status": "error", "error": f"Connection timed out: {ip}"}
    except socket.error as e:
        return {"status": "error", "error": f"Socket error ({ip}): {e}"}
    except paramiko.AuthenticationException:
        return {"status": "error", "error": f"Authentication failed for {ip}"}
    except paramiko.SSHException as e:
        return {"status": "error", "error": f"SSH error ({ip}): {e}"}

    try:
        stdin, stdout, stderr = ssh.exec_command(command, timeout=timeout)
        exit_code = stdout.channel.recv_exit_status()
        stdout_data = stdout.read().decode().strip()
        stderr_data = stderr.read().decode().strip()
    except socket.timeout:
        return {"status": "timeout", "error": f"Command timed out on {ip} after {timeout}s"}
    except Exception as e:
        return {"status": "error", "error": f"Execution error ({ip}): {e}"}
    finally:
        ssh.close()

    return {
        "status": "ok" if exit_code == 0 else "failed",
        "exit_code": exit_code,
        "stdout": stdout_data,
        "stderr": stderr_data,
    }


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

LOG_FILE = Path("deploy.log")


def log_event(event_type: str, ip: str, result: ResultDict) -> None:
    """Append a JSON log entry to deploy.log.

    Args:
        event_type: One of scan, marker, copy, execute
        ip: Target IP address
        result: Result dict from the operation
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        "ip": ip,
        "result": result,
    }
    with LOG_FILE.open("a") as fh:
        fh.write(json.dumps(entry) + "\n")


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Distributed Backup Agent — Lab Deployment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--subnet",
        type=str,
        default="192.168.1.0/24",
        help="Subnet to scan in CIDR notation (default: 192.168.1.0/24)",
    )
    parser.add_argument(
        "--max-deploys",
        type=int,
        default=50,
        help="Stop after this many successful deploys (default: 50)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Scan and check markers but do not copy or execute",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Maximum runtime in seconds (default: 300)",
    )
    parser.add_argument(
        "--marker-path",
        type=str,
        default="/etc/lab_marker",
        help="Path to marker file on remote hosts (default: /etc/lab_marker)",
    )
    parser.add_argument(
        "--marker-expected",
        type=str,
        default="ACTIVE",
        help="Expected marker content (default: ACTIVE)",
    )
    parser.add_argument(
        "--key-path",
        type=str,
        default="~/.ssh/lab_key",
        help="Path to SSH private key (default: ~/.ssh/lab_key)",
    )
    parser.add_argument(
        "--remote-dir",
        type=str,
        default="/tmp",
        help="Remote destination directory (default: /tmp)",
    )
    args = parser.parse_args()

    start_time = time.monotonic()
    deploy_count = 0
    script_path = Path(__file__).resolve()

    print(f"[+] Distributed Backup Agent")
    print(f"    subnet:      {args.subnet}")
    print(f"    max deploys: {args.max-deploys}")
    print(f"    dry-run:     {args.dry_run}")
    print(f"    timeout:     {args.timeout}s")
    print(f"    marker:      {args.marker_path} == {args.marker_expected}")
    print()

    # 1. Scan subnet
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Scanning {args.subnet} ...")
    elapsed = time.monotonic() - start_time
    if elapsed > args.timeout:
        print(f"[!] Timeout reached before scan started")
        return
    live_hosts = scan_subnet(args.subnet)
    print(f"[+] Found {len(live_hosts)} live hosts")

    if not live_hosts:
        print("[!] No live hosts found — exiting")
        return

    print()

    # 2. Filter by marker
    print(f"[{'DRY-RUN' if args.dry_run else 'SCAN'}] Checking markers on {len(live_hosts)} hosts ...")
    eligible: list[str] = []

    for ip in live_hosts:
        elapsed = time.monotonic() - start_time
        if elapsed > args.timeout:
            print(f"[!] Timeout reached during marker check at {ip}")
            break
        result = check_marker(ip, marker_path=args.marker_path, expected=args.marker_expected, key_path=args.key_path)
        log_event("marker", ip, result)
        if result.get("matched"):
            eligible.append(ip)
            print(f"    [MARKER] {ip} — eligible")
        else:
            reason = result.get("error", "content mismatch")
            print(f"    [SKIP  ] {ip} — {reason}")

    print(f"[+] {len(eligible)} eligible hosts")

    if not eligible:
        print("[!] No eligible hosts — exiting")
        return

    print()

    # 3 & 4. Copy and execute on eligible hosts
    print(f"[{'DRY-RUN' if args.dry_run else 'DEPLOY'}] Deploying to {len(eligible)} hosts ...")

    for ip in eligible:
        elapsed = time.monotonic() - start_time
        if elapsed > args.timeout:
            print(f"[!] Timeout reached at {ip} — stopping")
            break
        if deploy_count >= args.max_deploys:
            print(f"[!] Max deploys ({args.max_deploys}) reached — stopping")
            break

        print(f"\n--- {ip} ---")

        # Copy
        if not args.dry_run:
            copy_result = copy_to_remote(
                ip,
                str(script_path),
                remote_path=args.remote_dir,
                key_path=args.key_path,
            )
            log_event("copy", ip, copy_result)
            if copy_result["status"] != "ok":
                print(f"    [COPY ERR] {copy_result.get('error')}")
                continue
            remote_file = copy_result["remote_path"]
            print(f"    [COPY OK]  {remote_file}")

        # Execute
        remote_file_path = f"{args.remote_dir}/{script_path.name}"
        cmd = f"python3 {remote_file_path} --seed-ip {ip}"
        print(f"    [CMD]   {cmd}")

        if not args.dry_run:
            exec_result = execute_remote(ip, cmd, key_path=args.key_path)
            log_event("execute", ip, exec_result)
            status = exec_result.get("status", "unknown")
            stdout = exec_result.get("stdout", "")
            stderr = exec_result.get("stderr", "")
            exit_code = exec_result.get("exit_code")

            if status == "ok":
                print(f"    [EXEC OK]  exit={exit_code}")
                if stdout:
                    for line in stdout.splitlines()[:5]:
                        print(f"           {line}")
                deploy_count += 1
                print(f"    [DEPLOY #{deploy_count}]")
            else:
                print(f"    [EXEC ERR] {exec_result.get('error', stderr or 'unknown')}")
        else:
            deploy_count += 1
            print(f"    [DRY DEPLOY #{deploy_count}]")

    print()
    print(f"[+] Done. {deploy_count} deploys completed in {time.monotonic() - start_time:.1f}s")
    print(f"[+] Log written to {LOG_FILE}")


if __name__ == "__main__":
    main()
