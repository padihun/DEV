#!/usr/bin/env python3
"""Fetch CPU and memory stats from a Check Point SMB appliance.

Tries the Check Point Web API login at /web_api/login first and fetches
CPU/memory via the Check Point Web API.

Dependencies: requests
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from typing import Any, Optional

import requests
import urllib3


def api_login(host: str, user: str, password: str, port: int = 4434, verify: bool = True, debug: bool = False) -> Optional[str]:
    login_paths = ["/web-api/login", "/web_api/login", "/login", "/web-api/login/", "/web_api/login/"]
    for path in login_paths:
        url = f"https://{host}:{port}{path}"
        if debug:
            print(f"[DEBUG] API login attempt: {url}", file=sys.stderr)
        try:
            r = requests.post(url, json={"user": user, "password": password}, verify=verify, timeout=10)
            if debug:
                print(f"[DEBUG] login status: {r.status_code}", file=sys.stderr)
                print(f"[DEBUG] login response: {r.text}", file=sys.stderr)
            r.raise_for_status()
            payload = r.json()
            sid = payload.get("sid")
            if sid:
                return sid
        except Exception as e:
            if debug:
                print(f"[DEBUG] login exception for {url}: {e}", file=sys.stderr)
            continue
    return None


def decode_api_output(output: str, debug: bool = False) -> str:
    try:
        decoded = base64.b64decode(output, validate=True).decode(errors="ignore")
        if debug:
            print(f"[DEBUG] decoded run-clish output:\n{decoded}", file=sys.stderr)
        return decoded
    except Exception:
        if debug:
            print("[DEBUG] run-clish output is not valid base64; preserving raw output", file=sys.stderr)
        return output


def api_run_clish_command(host: str, sid: str, command: str, port: int = 4434, verify: bool = True, debug: bool = False) -> Optional[str]:
    url = f"https://{host}:{port}/web-api/run-clish-command"
    headers = {"X-chkp-sid": sid, "Content-Type": "application/json"}
    script = base64.b64encode(command.encode()).decode()
    if debug:
        print(f"[DEBUG] run-clish-command URL: {url}", file=sys.stderr)
        print(f"[DEBUG] run-clish-command command: {command}", file=sys.stderr)
        print(f"[DEBUG] run-clish-command script base64: {script}", file=sys.stderr)
    try:
        r = requests.post(url, json={"script": script}, headers=headers, verify=verify, timeout=20)
        if debug:
            print(f"[DEBUG] run-clish-command status: {r.status_code}", file=sys.stderr)
            print(f"[DEBUG] run-clish-command response: {r.text}", file=sys.stderr)
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict) and isinstance(data.get("output"), str):
            return decode_api_output(data["output"], debug=debug)
        if debug:
            print(f"[DEBUG] run-clish-command returned unexpected payload: {data}", file=sys.stderr)
        return None
    except Exception as e:
        if debug:
            print(f"[DEBUG] run-clish-command exception for {url}: {e}", file=sys.stderr)
        return None


def api_get_host_stats(host: str, sid: str, port: int = 4434, verify: bool = True, debug: bool = False) -> Optional[dict]:
    # Use the SMB appliance clish command endpoint to fetch CPU/memory when available.
    out = api_run_clish_command(host, sid, "show system resources", port=port, verify=verify, debug=debug)
    if out:
        cpu = parse_clish_cpu(out)
        mem = parse_clish_memory(out)
        if cpu is not None or mem is not None:
            if debug:
                print(f"[DEBUG] show system resources output:\n{out}", file=sys.stderr)
            return {"cpu_percent": cpu, "memory": mem, "output": out}

    out_cpu = api_run_clish_command(host, sid, "cpstat os -f cpu", port=port, verify=verify, debug=debug)
    out_mem = api_run_clish_command(host, sid, "show memory-usage", port=port, verify=verify, debug=debug)
    cpu = parse_clish_cpu(out_cpu or "") if out_cpu else None
    mem = parse_clish_memory(out_mem or "") if out_mem else None
    if debug:
        print(f"[DEBUG] show cpu output:\n{out_cpu}", file=sys.stderr)
        print(f"[DEBUG] show memory-usage output:\n{out_mem}", file=sys.stderr)
    if out_cpu or out_mem:
        return {
            "cpu_percent": cpu,
            "memory": mem,
            "cpu_output": out_cpu,
            "memory_output": out_mem,
        }

    return None


def parse_clish_cpu(output: str) -> Optional[float]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None

    # Try header/data cpstat output parsing first
    for i, line in enumerate(lines):
        if "%usr" in line.lower() or "%idle" in line.lower() or "cpu[%]" in line.lower():
            headers = re.split(r"\s+", line)
            if i + 1 < len(lines):
                values = re.split(r"\s+", lines[i + 1])
                if len(values) >= len(headers):
                    try:
                        header_map = {h.lower(): idx for idx, h in enumerate(headers)}
                        if "%idle" in header_map:
                            idle = float(values[header_map["%idle"]].replace(",", "."))
                            return round(100.0 - idle, 2)
                        if "%usr" in header_map and "%sys" in header_map:
                            usr = float(values[header_map["%usr"]].replace(",", "."))
                            sys = float(values[header_map["%sys"]].replace(",", "."))
                            nice = float(values[header_map.get("%nice", -1)].replace(",", ".")) if "%nice" in header_map else 0.0
                            return round(usr + sys + nice, 2)
                    except Exception:
                        pass

    # Fallback: parse single percentage values
    m = re.search(r"CPU.*?(\d+\.?\d*)%", output, re.IGNORECASE)
    if m:
        try:
            return float(m.group(1))
        except Exception:
            return None
    m2 = re.search(r"(\d+\.?\d*)\s*percent", output, re.IGNORECASE)
    if m2:
        try:
            return float(m2.group(1))
        except Exception:
            return None
    m3 = re.search(r"(\d+\.?\d*)\s*%", output)
    if m3:
        try:
            return float(m3.group(1))
        except Exception:
            return None
    return None


def parse_clish_memory(output: str) -> Optional[dict]:
    # Parse examples like "Memory usage: 1234 MB used / 2048 MB total"
    total = None
    used = None
    free = None
    m_total = re.search(r"(\d+\.?\d*)\s*(MB|GB)\s*total", output, re.IGNORECASE)
    m_used = re.search(r"(\d+\.?\d*)\s*(MB|GB)\s*(used|in use)", output, re.IGNORECASE)
    m_free = re.search(r"(\d+\.?\d*)\s*(MB|GB)\s*(free|available)", output, re.IGNORECASE)

    def to_mb(value: str, unit: str) -> int:
        val = float(value)
        if unit.lower().startswith("g"):
            return int(round(val * 1024))
        return int(round(val))

    if m_total:
        total = to_mb(m_total.group(1), m_total.group(2))
    if m_used:
        used = to_mb(m_used.group(1), m_used.group(2))
    if m_free:
        free = to_mb(m_free.group(1), m_free.group(2))

    if total is not None and used is not None:
        return {"total_mb": total, "used_mb": used, "free_mb": total - used if free is None else free}
    return None


def format_result(via: str, stats: dict) -> dict[str, Any]:
    result: dict[str, Any] = {"via": via}
    cpu = stats.get("cpu_percent")
    memory = stats.get("memory")

    if cpu is not None:
        result["cpu_percent"] = cpu
    if isinstance(memory, dict):
        result["memory"] = memory
    elif memory is not None:
        result["memory_raw"] = memory

    if stats.get("cpu_output"):
        result["cpu_output"] = stats["cpu_output"]
    if stats.get("memory_output"):
        result["memory_output"] = stats["memory_output"]
    if stats.get("output"):
        result["output"] = stats["output"]

    summary_parts = []
    if cpu is not None:
        summary_parts.append(f"CPU: {cpu}%")
    if isinstance(memory, dict):
        used = memory.get("used_mb")
        total = memory.get("total_mb")
        if used is not None and total is not None:
            summary_parts.append(f"Memory: {used}/{total} MB")
        elif used is not None:
            summary_parts.append(f"Memory used: {used} MB")
        elif total is not None:
            summary_parts.append(f"Memory total: {total} MB")
    elif memory is not None:
        summary_parts.append("Memory: raw output available")

    if summary_parts:
        result["summary"] = " | ".join(summary_parts)

    result["raw"] = stats
    return result


def render_result_text(result: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Source: {result.get('via', 'unknown')}")
    if result.get("summary"):
        lines.append(f"Summary: {result['summary']}")
    if "cpu_percent" in result and result["cpu_percent"] is not None:
        lines.append(f"CPU usage: {result['cpu_percent']}%")
    if isinstance(result.get("memory"), dict):
        mem = result["memory"]
        lines.append(f"Memory: {mem.get('used_mb', '?')} / {mem.get('total_mb', '?')} MB")
        if mem.get("free_mb") is not None:
            lines.append(f"Memory free: {mem['free_mb']} MB")
    elif result.get("memory_raw") is not None:
        lines.append(f"Memory: {result['memory_raw']}")

    if result.get("cpu_output"):
        lines.append("\nCPU output:")
        lines.append(result["cpu_output"].rstrip())
    if result.get("memory_output"):
        lines.append("\nMemory output:")
        lines.append(result["memory_output"].rstrip())
    if result.get("output"):
        lines.append("\nOutput:")
        lines.append(result["output"].rstrip())

    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description="Fetch Check Point SMB CPU/memory via API only")
    p.add_argument("host")
    p.add_argument("--api-user", help="API username")
    p.add_argument("--api-pass", help="API password")
    p.add_argument("--api-port", type=int, default=4434, help="API port for Web API, default 4434 for SMB appliances")
    p.add_argument("--insecure", action="store_true", help="Ignore TLS cert verification for API")
    p.add_argument("--debug", action="store_true", help="Enable debug logging for API operations")
    args = p.parse_args()

    if args.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    result = None
    if args.api_user and args.api_pass:
        sid = api_login(args.host, args.api_user, args.api_pass, port=args.api_port, verify=not args.insecure, debug=args.debug)
        if sid:
            stats = api_get_host_stats(args.host, sid, port=args.api_port, verify=not args.insecure, debug=args.debug)
            if stats:
                result = format_result("api", stats)

    if not result:
        print("Could not collect stats via API. Provide valid API credentials.")
        sys.exit(2)

    print(render_result_text(result))


if __name__ == "__main__":
    main()
