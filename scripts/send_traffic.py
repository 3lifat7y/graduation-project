#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SCOUT: Dedicated Dataset / API Testing & Model Evaluation Script
================================================================
Streams pre-extracted flow feature records from the test dataset (`test_set.csv`)
over the network to the Receiver's dedicated `/api/replay-feature` endpoint.

Validates model inference accuracy, class prediction distribution, and confidence scores
without generating raw network packets or injecting synthetic traffic onto the physical wire.

Key Principles:
- Uses `test_set.csv` (or configured dataset) as the source of pre-extracted features.
- Never sends the ground-truth label as an input feature (strictly excludes 'Label' key).
- Sends feature records exclusively to `/api/replay-feature` on the Receiver API.
- Displays real-time prediction feedback: Ground Truth, Prediction, Confidence, Match, Latency.
- Provides comprehensive summary statistics (Accuracy %, Mismatches, Latency, Throughput).
- Completely independent from live network packet generation (`scripts/send_live_traffic.py`).
"""

import os
import sys
import json
import math
import time
import random
import socket
import getpass
import argparse
import ipaddress
import threading
import webbrowser
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from pathlib import Path
from typing import Optional, Tuple, Dict, Any, List

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')


def get_project_root() -> Path:
    p = Path(__file__).resolve().parent
    while p != p.parent:
        if (p / ".git").exists() or (p / "requirements.txt").exists() or (p / "api.py").exists():
            return p
        p = p.parent
    return Path(__file__).resolve().parent.parent


BASE_DIR = get_project_root()
DEFAULT_CSV_DATASET = BASE_DIR / "final_output_new_dataset" / "datasets" / "test_set.csv"
DEFAULT_JSON_DATASET = BASE_DIR / "features_by_label.json"

TEST_SET_PATH = str(DEFAULT_CSV_DATASET if DEFAULT_CSV_DATASET.exists() else DEFAULT_JSON_DATASET)

# ==================== USER CONFIGURATION ====================

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 8080                          # Traffic sink port (for backward compatibility)
API_PORT = 5000                             # Monitoring API port

# Workflow Configuration: Dataset Replay is the DEFAULT
DEFAULT_WORKFLOW = "dataset"
ENABLE_DATASET_MODE = True

# Dataset Replay settings
DATASET_LABEL: Optional[str] = None         # None = prompt user interactively to choose
DATASET_RECORD_COUNT: Optional[int] = None # None = continuous until Ctrl+C; or int for bounded
DATASET_CONTINUOUS = True                   # Continuous replay by default
DATASET_INTERVAL_SECONDS = 0.5              # Delay between replay requests

# Real Wire Traffic settings (BACKWARD COMPATIBILITY ONLY: Use send_live_traffic.py instead)
TRAFFIC_PROTOCOL = "http"                   # http, tcp, or udp
TRAFFIC_COUNT = 200                         # Count when real wire traffic is explicitly chosen
TRAFFIC_INTERVAL_SECONDS = 0.5              # Delay between real traffic transmissions
CONNECT_TIMEOUT_SECONDS = 3.0
CONNECTIVITY_CHECK_INTERVAL_SECONDS = 5.0
CONTINUOUS_MODE = False
TRAFFIC_PAYLOAD_SIZE_BYTES = 256

# ============================================================

# Backward compatibility aliases for existing external module imports
DEFAULT_MONITORING_HOST: str = TARGET_HOST
DEFAULT_BENIGN_TRAFFIC_PORT: int = TARGET_PORT
DEFAULT_API_PORT: int = API_PORT


# ==============================================================================
# VALIDATION & PRE-FLIGHT CONNECTIVITY CHECKS
# ==============================================================================

def validate_ip_or_host(host: str) -> Tuple[bool, str, Optional[str]]:
    """
    Validates host string format and resolves DNS if hostname.
    Returns: (is_valid, resolved_ip, error_message)
    """
    clean_host = str(host).strip()
    if not clean_host:
        return False, "", "Target host address cannot be empty."

    # Try literal IP address parsing first (IPv4 / IPv6)
    try:
        ip = ipaddress.ip_address(clean_host)
        return True, str(ip), None
    except ValueError:
        pass

    # Try hostname resolution
    try:
        resolved_ip = socket.gethostbyname(clean_host)
        return True, resolved_ip, None
    except socket.gaierror as ge:
        return False, "", f"Unable to resolve host '{clean_host}': {ge}"
    except Exception as ex:
        return False, "", f"Invalid host or IP address '{clean_host}': {ex}"


def check_destination_service(
    host: str,
    port: int,
    protocol: str = "tcp",
    timeout: float = 3.0,
    check_http_endpoint: bool = False,
    http_path: str = "/api/health"
) -> Tuple[bool, Optional[str]]:
    """
    Performs real network connectivity check against intended destination service/port.
    - For TCP/HTTP: verifies TCP connect.
    - For UDP: verifies route & socket assignment (with clear connectionless semantics).
    - If check_http_endpoint: verifies HTTP status on endpoint.
    Returns: (is_reachable, failure_reason)
    """
    valid, resolved_ip, err = validate_ip_or_host(host)
    if not valid:
        return False, f"Host validation failed for '{host}': {err}"

    proto_lower = protocol.lower()

    if proto_lower == "udp":
        # UDP is connectionless: test routing table & local interface binding
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.connect((resolved_ip, port))
            return True, None
        except Exception as ex:
            return False, f"UDP destination route to {resolved_ip}:{port} failed: {ex}"

    # For TCP / HTTP: attempt TCP handshake to destination port
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            res = s.connect_ex((resolved_ip, port))
            if res != 0:
                return False, f"Connection refused on {resolved_ip}:{port} (errno {res})"
    except socket.timeout:
        return False, f"Connection timed out after {timeout:.1f}s connecting to {resolved_ip}:{port}"
    except Exception as ex:
        return False, f"Network error connecting to {resolved_ip}:{port}: {ex}"

    # If HTTP endpoint verification requested (e.g. for API mode)
    if check_http_endpoint:
        try:
            url = f"http://{resolved_ip}:{port}{http_path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "SCOUT-PreflightCheck/3.0"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status not in (200, 204, 301, 302):
                    return False, f"HTTP endpoint returned unexpected status code: {resp.status}"
        except urllib.error.HTTPError:
            # Server answered with HTTP error code, meaning HTTP service is running
            pass
        except urllib.error.URLError as ue:
            return False, f"HTTP endpoint unreachable on {resolved_ip}:{port}{http_path}: {ue.reason}"
        except Exception as ex:
            return False, f"HTTP check error on {resolved_ip}:{port}: {ex}"

    return True, None


def check_remote_connectivity(host: str, traffic_port: int, api_port: int, timeout: float = 2.0) -> Dict[str, Any]:
    """
    Backward-compatible diagnostics function testing reachability of both ports
    with actionable error diagnoses and remediation instructions.
    """
    results: Dict[str, Any] = {
        "host": host,
        "traffic_port": traffic_port,
        "api_port": api_port,
        "host_resolvable": False,
        "api_port_open": False,
        "traffic_port_open": False,
        "api_online": False,
        "api_health": None,
        "error_reason": None,
        "remediation": None
    }

    valid, resolved_ip, err = validate_ip_or_host(host)
    if not valid:
        results["error_reason"] = f"Host resolution failed for '{host}': {err}"
        results["remediation"] = (
            f"Could not resolve host '{host}'. Verify the IP address is correct.\n"
            f"When connecting over an Ethernet cable, use the Monitoring Computer's Ethernet IPv4 address (e.g. 192.168.1.X)."
        )
        return results

    results["resolved_ip"] = resolved_ip
    results["host_resolvable"] = True

    # 1. API Port Check
    api_probe, _ = check_destination_service(resolved_ip, api_port, protocol="tcp", timeout=timeout)
    results["api_port_open"] = api_probe
    if api_probe:
        try:
            req = urllib.request.Request(
                f"http://{resolved_ip}:{api_port}/api/health",
                headers={"User-Agent": "SCOUT-TrafficSender/3.0"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    results["api_online"] = True
                    results["api_health"] = json.loads(resp.read().decode('utf-8'))
        except Exception:
            pass

    # 2. Traffic Port Check
    traffic_probe, traffic_err = check_destination_service(resolved_ip, traffic_port, protocol="tcp", timeout=timeout)
    results["traffic_port_open"] = traffic_probe
    if not traffic_probe:
        results["traffic_errno"] = 10060 if "timed out" in str(traffic_err).lower() else 10035

    # 3. Actionable Diagnostics
    if not results["api_port_open"] and not results["traffic_port_open"]:
        if host in ("127.0.0.1", "localhost"):
            results["error_reason"] = (
                f"Connection refused on 127.0.0.1:{traffic_port} and 127.0.0.1:{api_port}. "
                f"You are currently targeting localhost on the Sender Computer."
            )
            results["remediation"] = (
                "When running send_traffic.py on a separate Sender Computer, you MUST specify the Monitoring "
                "Computer's Ethernet IPv4 address (not 127.0.0.1).\n"
                "Example: python scripts/send_traffic.py --host 192.168.1.11 --api-port 5000\n"
                "Or set TARGET_HOST at the top of scripts/send_traffic.py."
            )
        else:
            results["error_reason"] = f"Unable to establish TCP connection to {host} on ports {api_port} or {traffic_port}."
            results["remediation"] = (
                f"Troubleshooting checklist for connecting to {host}:\n"
                f" 1. Physical Layer : Ensure the Ethernet cable is securely connected to both computers and link LEDs are active.\n"
                f" 2. Subnet Config  : Confirm both computers share the same IPv4 subnet (e.g. Sender: 192.168.1.X, Monitor: 192.168.1.Y).\n"
                f" 3. Service Status : On the Monitoring Computer, ensure 'python api.py' is running.\n"
                f" 4. Firewall Rule  : On the Monitoring Computer, configure Windows Firewall to permit inbound TCP on ports {api_port} and {traffic_port}."
            )
    elif results["api_port_open"] and not results["traffic_port_open"]:
        results["error_reason"] = f"API port {api_port} is reachable, but traffic sink port {traffic_port} is not responding."
        results["remediation"] = (
            f"The Flask API is active on {host}:{api_port}, but benign traffic service on port {traffic_port} is closed.\n"
            f"Ensure api.py was started with benign traffic service enabled (default: port 8080)."
        )

    return results


# ==============================================================================
# CONFIGURATION RESOLUTION & ARGUMENT PARSING
# ==============================================================================

def parse_args():
    parser = argparse.ArgumentParser(
        description="SCOUT: Dedicated Dataset Feature Replay & Model Inference Evaluation Tool."
    )
    parser.add_argument(
        "--host",
        type=str,
        default=None,
        help=f"Target Monitoring Computer host or IP address (default: {TARGET_HOST})."
    )
    parser.add_argument(
        "--api-port",
        type=int,
        default=None,
        help=f"Monitoring Flask API port (default: {API_PORT})."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help=f"Traffic sink port (backward compatibility; default: {TARGET_PORT})."
    )
    parser.add_argument(
        "--dataset",
        type=str,
        default=None,
        help="Path to CSV test dataset file (default: final_output_new_dataset/datasets/test_set.csv) or JSON."
    )
    parser.add_argument(
        "--label",
        type=str,
        default=None,
        help="Dataset traffic label to replay (e.g. 'Benign', 'DDoS', 'PortScan'). If omitted, interactive menu opens."
    )
    parser.add_argument(
        "--count",
        type=int,
        default=None,
        help="Number of records to replay. If omitted, replays continuously until Ctrl+C."
    )
    parser.add_argument(
        "--continuous",
        action="store_true",
        default=None,
        help="Replay dataset records continuously in random loop until Ctrl+C."
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help=f"Delay between replay transmissions in seconds (default: {DATASET_INTERVAL_SECONDS}s)."
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=f"HTTP request timeout in seconds (default: {CONNECT_TIMEOUT_SECONDS}s)."
    )
    parser.add_argument(
        "--check-interval",
        type=float,
        default=None,
        help=f"Target connectivity check interval during continuous stream (default: {CONNECTIVITY_CHECK_INTERVAL_SECONDS}s)."
    )
    parser.add_argument(
        "--list-labels", "--list",
        action="store_true",
        help="Discover and display available labels and record counts in dataset, then exit."
    )
    parser.add_argument(
        "--check-only", "--check",
        action="store_true",
        help="Run pre-flight connectivity check to target API and exit."
    )
    parser.add_argument(
        "-y", "--yes",
        dest="auto_confirm",
        action="store_true",
        help="Bypass interactive user confirmation prompt."
    )
    parser.add_argument(
        "--username", "--identifier",
        dest="username",
        type=str,
        default=None,
        help="SCOUT account email, phone, or username for API authentication."
    )
    parser.add_argument(
        "--password",
        type=str,
        default=None,
        help="SCOUT account password (prompted securely if omitted)."
    )
    parser.add_argument(
        "--token",
        type=str,
        default=None,
        help="Pre-obtained Bearer authentication token for /api/replay-feature."
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Force terminal interactive CLI mode instead of launching the web UI."
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the browser when launching the web UI."
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=8765,
        help="Local port for the built-in web UI server (default: 8765)."
    )
    parser.add_argument(
        "--web-host",
        type=str,
        default="127.0.0.1",
        help="Local bind host for the built-in web UI server (default: 127.0.0.1)."
    )

    # Backward-compatibility flags (for legacy wire traffic tests):
    parser.add_argument(
        "--wire-traffic",
        action="store_true",
        help="[Compatibility] Switch to wire traffic generation (prefer scripts/send_live_traffic.py)."
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="[Compatibility] Alias for wire traffic probe."
    )
    parser.add_argument(
        "--protocol",
        type=str,
        default=None,
        help="[Compatibility] Transport protocol for wire traffic ('http', 'tcp', 'udp')."
    )
    parser.add_argument(
        "--payload-size",
        type=int,
        default=None,
        help="[Compatibility] Wire packet payload size in bytes."
    )

    return parser.parse_args()


def _safe_get(obj: Any, attr: str, expected_type: Any = None, default: Any = None) -> Any:
    val = getattr(obj, attr, default)
    if val is None or hasattr(val, '_mock_name') or type(val).__name__ in ('MagicMock', 'Mock'):
        return default
    if expected_type is not None:
        try:
            return expected_type(val)
        except (ValueError, TypeError):
            return default
    return val


def resolve_effective_config(args) -> Dict[str, Any]:
    """
    Consolidates CLI arguments, environment variables, and file-level defaults
    into a validated configuration dictionary.
    """
    # 1. Target URL parsing (e.g. --target http://192.168.1.99:9090)
    target_url_arg = _safe_get(args, "target", str, default=None)
    target_url_host = None
    target_url_port = None
    if target_url_arg:
        t_clean = str(target_url_arg).strip()
        if "://" not in t_clean:
            t_clean = f"http://{t_clean}"
        p_parsed = urlparse(t_clean)
        if p_parsed.hostname:
            target_url_host = p_parsed.hostname
        if p_parsed.port:
            target_url_port = p_parsed.port

    # 2. Host Resolution
    host_arg = _safe_get(args, "host", str, default=None)
    if host_arg is not None and str(host_arg).strip():
        host = str(host_arg).strip()
    elif target_url_host:
        host = target_url_host
    elif os.environ.get("SOCNET_TARGET_HOST"):
        host = os.environ["SOCNET_TARGET_HOST"].strip()
    elif TARGET_HOST:
        host = str(TARGET_HOST).strip()
    else:
        raise ValueError("Target host is not configured. Provide --host <IP> or set TARGET_HOST.")

    valid, resolved_ip, err = validate_ip_or_host(host)
    if not valid:
        raise ValueError(f"Invalid host address '{host}': {err}")

    # 3. Port Resolutions
    api_port_arg = _safe_get(args, "api_port", int, default=None)
    if api_port_arg is not None:
        api_port = int(api_port_arg)
    elif os.environ.get("SOCNET_API_PORT"):
        api_port = int(os.environ["SOCNET_API_PORT"])
    else:
        api_port = int(API_PORT)

    traffic_port_arg = _safe_get(args, "port", int, default=None)
    if traffic_port_arg is not None:
        traffic_port = int(traffic_port_arg)
    elif target_url_port is not None:
        traffic_port = int(target_url_port)
    elif os.environ.get("SOCNET_TRAFFIC_PORT"):
        traffic_port = int(os.environ["SOCNET_TRAFFIC_PORT"])
    else:
        traffic_port = int(TARGET_PORT)

    # 4. Mode Resolution: Dataset Replay is default
    is_wire_traffic = bool(_safe_get(args, "wire_traffic", bool, default=False) or _safe_get(args, "probe", bool, default=False))
    mode = "real_traffic" if is_wire_traffic else "dataset"

    # 4. Dataset Path Resolution
    dataset_arg = _safe_get(args, "dataset", str, default=None)

    # 5. Continuous vs Bounded Count Resolution
    continuous_arg = _safe_get(args, "continuous", bool, default=None)
    count_arg = _safe_get(args, "count", int, default=None)
    label_arg = _safe_get(args, "label", str, default=None)

    if mode == "dataset":
        if continuous_arg is True:
            is_continuous = True
            count = None
        elif count_arg is not None:
            is_continuous = False
            count = max(1, int(count_arg))
        elif DATASET_RECORD_COUNT is not None:
            is_continuous = False
            count = max(1, int(DATASET_RECORD_COUNT))
        else:
            is_continuous = True
            count = None
    else:
        if continuous_arg is not None:
            is_continuous = bool(continuous_arg)
        else:
            is_continuous = bool(CONTINUOUS_MODE)

        if is_continuous:
            count = None
        elif count_arg is not None:
            count = max(0, int(count_arg))
        else:
            count = max(0, int(TRAFFIC_COUNT))

    # 6. Interval Resolution
    interval_arg = _safe_get(args, "interval", float, default=None)
    if interval_arg is not None:
        interval = max(0.001, float(interval_arg))
    elif mode == "dataset":
        interval = max(0.001, float(DATASET_INTERVAL_SECONDS))
    else:
        interval = max(0.001, float(TRAFFIC_INTERVAL_SECONDS))

    # 7. Protocol Resolution (for wire traffic mode)
    proto_arg = _safe_get(args, "protocol", str, default=None)
    if proto_arg is not None:
        protocol = str(proto_arg).strip().lower()
    else:
        protocol = str(TRAFFIC_PROTOCOL).strip().lower()
    if protocol not in ("http", "tcp", "udp"):
        raise ValueError(f"Unsupported protocol '{protocol}'. Choose from 'http', 'tcp', or 'udp'.")

    # 8. Payload Size Resolution (for wire traffic mode)
    payload_arg = _safe_get(args, "payload_size", int, default=None)
    if payload_arg is not None:
        payload_size = max(1, min(65507, int(payload_arg)))
    else:
        payload_size = max(1, min(65507, int(TRAFFIC_PAYLOAD_SIZE_BYTES)))

    # 9. Timeout & Connectivity Check Interval
    timeout_arg = _safe_get(args, "timeout", float, default=None)
    if timeout_arg is not None:
        timeout = max(0.1, float(timeout_arg))
    else:
        timeout = max(0.1, float(CONNECT_TIMEOUT_SECONDS))

    check_interval_arg = _safe_get(args, "check_interval", float, default=None)
    if check_interval_arg is not None:
        check_interval = max(0.5, float(check_interval_arg))
    else:
        check_interval = max(0.5, float(CONNECTIVITY_CHECK_INTERVAL_SECONDS))

    label = label_arg
    if not label and mode == "dataset" and DATASET_LABEL:
        label = DATASET_LABEL

    auto_confirm = bool(_safe_get(args, "auto_confirm", bool, default=False))

    return {
        "host": host,
        "resolved_ip": resolved_ip,
        "traffic_port": traffic_port,
        "api_port": api_port,
        "mode": mode,
        "protocol": protocol,
        "continuous": is_continuous,
        "count": count,
        "interval": interval,
        "payload_size": payload_size,
        "timeout": timeout,
        "check_interval": check_interval,
        "label": label,
        "dataset_path": dataset_arg,
        "auto_confirm": auto_confirm,
        "username": _safe_get(args, "username", str, default=None),
        "password": _safe_get(args, "password", str, default=None),
        "token": _safe_get(args, "token", str, default=None),
        "check_only": bool(_safe_get(args, "check_only", bool, default=False)),
        "list_labels": bool(_safe_get(args, "list_labels", bool, default=False) or _safe_get(args, "list", bool, default=False))
    }


def resolve_target_config(args) -> Tuple[str, int, int]:
    """Backward compatibility wrapper returning (host, traffic_port, api_port)."""
    cfg = resolve_effective_config(args)
    return cfg["host"], cfg["traffic_port"], cfg["api_port"]


# ==============================================================================
# DATASET RESOLUTION & PARSING (CSV / JSON)
# ==============================================================================

def resolve_dataset_path(custom_path: Optional[str] = None) -> Path:
    """Locates primary test dataset file (defaults to test_set.csv)."""
    if custom_path:
        p = Path(custom_path)
        if p.exists():
            return p
        raise FileNotFoundError(f"Specified dataset file '{custom_path}' does not exist.")

    candidates = [
        BASE_DIR / "final_output_new_dataset" / "datasets" / "test_set.csv",
        BASE_DIR / "features_by_label.json",
        BASE_DIR / "scripts" / "features_by_label.json",
        BASE_DIR / "features_by_label_test.json",
        BASE_DIR / "scripts" / "features_by_label_test.json",
    ]
    for c in candidates:
        if c.exists():
            return c
    return BASE_DIR / "final_output_new_dataset" / "datasets" / "test_set.csv"


def load_dataset_records(dataset_path: Path) -> Tuple[Dict[str, List[Dict[str, Any]]], List[Tuple[str, int]]]:
    """
    Loads and groups pre-extracted records by Label from CSV (test_set.csv) or JSON dataset.
    Preserves all 77 numerical flow feature keys while retaining 'Label' for evaluation.
    """
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset file '{dataset_path}' not found.")

    ext = dataset_path.suffix.lower()

    # 1. Handle CSV Datasets (test_set.csv)
    if ext == ".csv":
        try:
            import pandas as pd
            df = pd.read_csv(dataset_path, low_memory=False)
            df.columns = df.columns.str.strip()

            if "Label" not in df.columns:
                raise ValueError(f"Dataset CSV '{dataset_path}' is missing required 'Label' column.")

            # Replace NaNs/Infs with zero defaults to preserve clean numeric types
            df = df.replace([float('inf'), float('-inf')], float('nan')).fillna(0.0)

            records_by_label: Dict[str, List[Dict[str, Any]]] = {}
            for lbl, grp in df.groupby("Label"):
                lbl_clean = str(lbl).strip()
                records_by_label[lbl_clean] = grp.to_dict(orient="records")

            counts = [(lbl, len(rec_list)) for lbl, rec_list in records_by_label.items()]
            counts.sort(key=lambda x: (x[0].lower() != "benign", -x[1], x[0]))
            return records_by_label, counts
        except Exception as ex:
            raise ValueError(f"Failed to parse CSV dataset '{dataset_path}': {ex}")

    # 2. Handle JSON Datasets (features_by_label.json)
    with open(dataset_path, "r", encoding="utf-8") as f:
        try:
            raw_data = json.load(f)
        except Exception as ex:
            raise ValueError(f"Corrupted or invalid JSON format in '{dataset_path}': {ex}")

    if isinstance(raw_data, dict) and "all_data" in raw_data:
        records = raw_data["all_data"]
    elif isinstance(raw_data, list):
        records = raw_data
    elif isinstance(raw_data, dict):
        records_by_label = raw_data
        counts = [(k, len(v)) for k, v in records_by_label.items() if isinstance(v, list)]
        counts.sort(key=lambda x: (x[0].lower() != "benign", -x[1], x[0]))
        return records_by_label, counts
    else:
        raise ValueError(f"Unsupported dataset structure in '{dataset_path}'. Expected CSV or JSON list/dict with 'all_data'.")

    if not records:
        raise ValueError(f"Dataset file '{dataset_path}' contains zero records.")

    records_by_label = {}
    for r in records:
        lbl = str(r.get("Label", "Unknown")).strip()
        if lbl not in records_by_label:
            records_by_label[lbl] = []
        records_by_label[lbl].append(r)

    counts = [(lbl, len(rec_list)) for lbl, rec_list in records_by_label.items()]
    counts.sort(key=lambda x: (x[0].lower() != "benign", -x[1], x[0]))
    return records_by_label, counts


MIXED_LABEL_KEY = "Mixed (All Labels - Random)"


def build_mixed_balanced_records(records_by_label: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """
    Builds a randomly shuffled, balanced pool of records across all dataset labels
    so minority attack classes (e.g. XSS, Brute Force, PortScan) are tested alongside
    majority classes instead of being drowned out by Benign traffic.
    """
    per_label_shuffled: List[List[Dict[str, Any]]] = []
    for rec_list in records_by_label.values():
        if rec_list:
            copied = list(rec_list)
            random.shuffle(copied)
            per_label_shuffled.append(copied)

    if not per_label_shuffled:
        return []

    mixed: List[Dict[str, Any]] = []
    max_len = max(len(lst) for lst in per_label_shuffled)
    for i in range(max_len):
        round_items = [lst[i] for lst in per_label_shuffled if i < len(lst)]
        random.shuffle(round_items)
        mixed.extend(round_items)
    return mixed


def select_dataset_label_interactively(sorted_label_counts: List[Tuple[str, int]]) -> Optional[str]:
    """Displays terminal menu listing available labels and prompts user selection."""
    total_all = sum(c for _, c in sorted_label_counts)
    print("\n" + "=" * 78)
    print("           SCOUT SENDER: DYNAMIC DATASET LABELS DISCOVERED")
    print("=" * 78)
    print(f" {'#':<4} | {'Label Name':<32} | {'Available Records':<18}")
    print("-" * 78)
    print(f" {'0':<4} | {'Mixed / All Labels [Random]':<32} | {total_all:>6} records")
    for idx, (lbl, count) in enumerate(sorted_label_counts, start=1):
        is_attack_marker = " [Attack]" if lbl.lower() not in ["benign", "safe", "normal"] else " [Baseline]"
        print(f" {idx:<4} | {lbl + is_attack_marker:<32} | {count:>6} records")
    print("=" * 78)

    while True:
        try:
            choice = input(f"\nSelect label by number (0-{len(sorted_label_counts)}) or name [q to cancel]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n[CANCELLED] Selection aborted by user.")
            return None

        if not choice:
            continue
        if choice.lower() in ['q', 'quit', 'exit', 'cancel']:
            print("[CANCELLED] Operation cancelled by user.")
            return None
        if choice.lower() in ['0', 'all', 'mixed', 'random']:
            return MIXED_LABEL_KEY

        try:
            num = int(choice)
            if 1 <= num <= len(sorted_label_counts):
                return sorted_label_counts[num - 1][0]
            else:
                print(f"Invalid selection: '{choice}'. Enter a number between 0 and {len(sorted_label_counts)}.")
                continue
        except ValueError:
            pass

        choice_clean = choice.lower().replace("-", " ").replace("_", " ").strip()
        matches = [lbl for lbl, _ in sorted_label_counts if lbl.lower().replace("-", " ").replace("_", " ").strip() == choice_clean]
        if len(matches) == 1:
            return matches[0]

        partials = [lbl for lbl, _ in sorted_label_counts if choice_clean in lbl.lower().replace("-", " ").replace("_", " ")]
        if len(partials) == 1:
            return partials[0]

        print(f"Invalid label: '{choice}'. Please pick a valid number (1-{len(sorted_label_counts)}) or label name from above.")


def resolve_label_argument(label_arg: str, sorted_label_counts: List[Tuple[str, int]]) -> Optional[str]:
    """Resolves label argument to exact label name in dataset."""
    clean = str(label_arg).strip()
    if clean.lower() in ("0", "all", "mixed", "random"):
        return MIXED_LABEL_KEY
    try:
        num = int(clean)
        if 1 <= num <= len(sorted_label_counts):
            return sorted_label_counts[num - 1][0]
    except ValueError:
        pass

    clean_norm = clean.lower().replace("-", " ").replace("_", " ").strip()
    for lbl, _ in sorted_label_counts:
        if lbl.lower().replace("-", " ").replace("_", " ").strip() == clean_norm:
            return lbl

    partials = [lbl for lbl, _ in sorted_label_counts if clean_norm in lbl.lower().replace("-", " ").replace("_", " ")]
    if len(partials) == 1:
        return partials[0]

    return None


def select_sending_mode_interactively(unit_name: str = "records") -> Tuple[bool, Optional[int]]:
    """
    Displays the interactive sending mode selection menu:
    [1] Continuous Real-Time
    [2] Send a Specific Number
    [0] Exit

    Returns:
        (is_continuous: bool, count: Optional[int])
    """
    print("\n" + "=" * 40)
    print("       SCOUT Traffic Testing")
    print("=" * 40)
    print("\nSelect Sending Mode:\n")
    print("[1] Continuous Real-Time")
    print("[2] Send a Specific Number")
    print("[0] Exit\n")

    while True:
        try:
            choice = input("Choose an option: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n[CANCELLED] Operation aborted by user.")
            sys.exit(0)

        if not choice:
            continue

        if choice in ['0', 'q', 'quit', 'exit', 'cancel', 'n', 'no']:
            print("\n[CANCELLED] Operation aborted by user.")
            sys.exit(0)

        if choice == '1':
            return True, None

        if choice == '2':
            while True:
                try:
                    count_input = input(f"\nEnter the number of {unit_name} to send: ").strip()
                except (KeyboardInterrupt, EOFError):
                    print("\n[CANCELLED] Operation aborted by user.")
                    sys.exit(0)

                if not count_input:
                    continue

                if count_input.lower() in ['q', 'quit', 'exit', 'cancel']:
                    print("\n[CANCELLED] Operation aborted by user.")
                    sys.exit(0)

                try:
                    cnt = int(count_input)
                    if cnt <= 0:
                        print(f"❌ Error: Count must be a positive integer greater than zero (received {cnt}). Please try again.")
                        continue
                    return False, cnt
                except ValueError:
                    print(f"❌ Error: '{count_input}' is not a valid integer. Please enter a positive integer.")
                    continue

        print(f"❌ Invalid selection '{choice}'. Please select 1, 2, or 0.")


def confirm_replay_transmission(
    label: str,
    target_url: str,
    record_count: int,
    is_continuous: bool = True,
    interval: float = 0.5,
    auto_confirm: bool = False,
    available_count: Optional[int] = None
) -> bool:
    """Displays the selected label and session details and prompts for confirmation."""
    if auto_confirm:
        return True

    count_desc = "Continuous (Ctrl+C to stop)" if is_continuous else f"{record_count} records"
    avail_str = f"{available_count} records" if available_count is not None else (f"{record_count} records" if is_continuous else "Available in dataset")

    print("\n" + "=" * 78)
    print("                 CONFIRMATION REQUIRED: DATASET REPLAY")
    print("=" * 78)
    print(f"  Target Destination    : {target_url.rstrip('/')}/api/replay-feature")
    print(f"  Selected Label        : {label}")
    if available_count is not None:
        print(f"  Available in Dataset  : {avail_str}")
    print(f"  Transmission Mode     : {count_desc}")
    print(f"  Transmission Interval : {interval}s")
    print(f"  Workflow Architecture : Layer-7 Feature Replay (Dedicated ML Evaluation)")
    print("=" * 78)

    try:
        confirm = input(f"Start replaying '{label}' dataset records to {target_url}? [y/N]: ").strip().lower()
        if confirm in ['y', 'yes']:
            return True
        else:
            print(f"\n[CANCELLED] Replay of '{label}' cancelled by user.")
            return False
    except (KeyboardInterrupt, EOFError):
        print("\n[CANCELLED] Operation aborted by user.")
        return False


def confirm_attack_transmission(label: str, target_url: str, record_count: int) -> bool:
    """Legacy helper: prompts for user confirmation before sending attack-labelled records."""
    if label.lower() in ["benign", "safe", "normal"]:
        return True

    print("\n" + "!" * 78)
    print(f"⚠️  SECURITY CONFIRMATION REQUIRED: ATTACK DATASET SELECTED")
    print("!" * 78)
    print(f"  Target Destination : {target_url} (Monitoring API)")
    print(f"  Selected Vector    : '{label}'")
    print(f"  Records to Send    : {record_count}")
    print(f"  Safety Policy      : Bounded test transmission to authorized monitoring endpoint.")
    print("!" * 78)

    try:
        confirm = input(f"Are you sure you want to transmit '{label}' attack records to {target_url}? [y/N]: ").strip().lower()
        if confirm in ['y', 'yes']:
            return True
        else:
            print(f"[CANCELLED] Transmission of '{label}' aborted by user.")
            return False
    except (KeyboardInterrupt, EOFError):
        print("\n[CANCELLED] Transmission aborted by user.")
        return False


# ==============================================================================
# DATASET FEATURE STREAMING (MODEL INFERENCE API)
# ==============================================================================

def authenticate_with_api(
    target_api_url: str,
    identifier: Optional[str] = None,
    password: Optional[str] = None,
    timeout: float = 5.0
) -> Optional[str]:
    """
    Authenticates against /api/auth/login to obtain a session Bearer token
    for protected endpoints such as /api/replay-feature.
    """
    login_url = f"{target_api_url.rstrip('/')}/api/auth/login"
    interactive = not (identifier and password)

    while True:
        current_id = identifier.strip() if identifier else ""
        if not current_id:
            print("\n" + "-" * 78)
            print("  SCOUT API AUTHENTICATION REQUIRED (/api/replay-feature)")
            print("  Enter your SCOUT account credentials (or 'q' to cancel):")
            print("-" * 78)
            current_id = input("  Email / Phone / Username: ").strip()
            if not current_id or current_id.lower() in ("q", "quit", "exit"):
                print("Authentication cancelled.")
                return None

        current_pw = password if password is not None else getpass.getpass("  Password: ")
        if not current_pw:
            print("❌ Password cannot be empty.")
            if not interactive:
                return None
            identifier = None
            password = None
            continue

        payload = json.dumps({"identifier": current_id, "password": current_pw}).encode("utf-8")
        req = urllib.request.Request(
            login_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "SCOUT-DatasetReplayStreamer/3.0"
            },
            method="POST"
        )

        try:
            with urllib.request.urlopen(req, timeout=max(timeout, 5.0)) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
                token = resp_data.get("token")
                if token:
                    user_info = resp_data.get("user") or {}
                    display_user = user_info.get("username") or user_info.get("email") or current_id
                    role = user_info.get("role", "User")
                    print(f"[AUTH] Authenticated successfully as '{display_user}' (Role: {role}).")
                    return str(token)
                print("❌ Login response did not contain a session token.")
        except urllib.error.HTTPError as he:
            err_msg = f"HTTP {he.code}"
            try:
                raw_err = he.read().decode("utf-8", errors="replace")
                err_json = json.loads(raw_err)
                err_msg = err_json.get("message") or err_json.get("error") or err_msg
            except Exception:
                pass
            print(f"❌ Authentication failed: {err_msg}")
        except Exception as ex:
            print(f"❌ Connection error during authentication: {ex}")
            return None

        if not interactive:
            return None

        # Reset credentials for next interactive attempt
        identifier = None
        password = None


def run_dataset_feature_stream(
    records: List[Dict[str, Any]],
    label: str,
    target_api_url: str,
    interval: float = 0.5,
    count: Optional[int] = 20,
    continuous: bool = False,
    timeout: float = 3.0,
    check_interval: float = 5.0,
    auth_token: Optional[str] = None
) -> Dict[str, Any]:
    """
    Streams pre-extracted flow feature JSON records directly to /api/replay-feature
    for real-time ML model classification and evaluation.

    Strict Requirements:
    - Never passes the 'Label' column as an input feature (strictly excludes 'Label' key).
    - Sends ground truth exclusively under the 'ground_truth' key for receiver comparison.
    - Captures and displays real-time prediction, confidence score, and match status.
    - Cycles through records sequentially when count > len(records) or in continuous mode.
    - Computes and prints comprehensive evaluation metrics at conclusion.
    """
    endpoint = f"{target_api_url.rstrip('/')}/api/replay-feature"
    stream_records = list(records)
    if len(stream_records) > 1 and label != MIXED_LABEL_KEY:
        random.shuffle(stream_records)
    total_available = len(stream_records)
    is_continuous = (continuous or count is None or count <= 0)
    count_desc = "Continuous (Ctrl+C to stop)" if is_continuous else f"{count}"

    parsed_url = urlparse(target_api_url)
    api_host = parsed_url.hostname or "127.0.0.1"
    api_port = parsed_url.port or 5000

    print("\n" + "=" * 78)
    print("        SCOUT: DATASET REPLAY & INFERENCE EVALUATION WORKFLOW")
    print("=" * 78)
    print(f"  Target Destination    : {endpoint}")
    print(f"  Selected Label        : {label} ({total_available} records available)")
    print(f"  Payload Architecture  : Pre-extracted 77-feature flow JSON + Ground Truth")
    print(f"                          (Real-time ML Model Evaluation, NOT raw wire L2/L3 packets)")
    print(f"  Transmission Count    : {count_desc}")
    print(f"  Transmission Interval : {interval}s")
    print(f"  Request Timeout       : {timeout}s")
    if is_continuous:
        print(f"  Periodic Health Check : Every {check_interval}s")
    print("=" * 78)
    print(f"Replaying '{label}' flow records to {endpoint}...\n")

    sent = 0
    successful_inferences = 0
    correct_predictions = 0
    mismatched_predictions = 0
    failed_requests = 0
    consecutive_errors = 0
    latencies: List[float] = []
    confidences: List[float] = []
    per_class_stats: Dict[str, Dict[str, Any]] = {}
    mismatch_details: Dict[Tuple[str, str], int] = {}
    start_time = time.time()
    last_check_time = time.time()

    try:
        while True:
            # Periodic reachability check during continuous transmission
            now = time.time()
            if is_continuous and (now - last_check_time) >= check_interval:
                last_check_time = now
                is_alive, check_err = check_destination_service(
                    api_host, api_port, protocol="tcp", timeout=min(timeout, 2.0), check_http_endpoint=True, http_path="/api/health"
                )
                if not is_alive:
                    print(f"\n[STOP] Target is no longer reachable ({check_err}). Replay stopped.")
                    break

            # Random cycling through shuffled records (re-shuffles on wrap-around for single-label mode)
            if sent > 0 and (sent % total_available == 0) and total_available > 1 and label != MIXED_LABEL_KEY:
                random.shuffle(stream_records)
            pkt = stream_records[sent % total_available]

            # NEVER send ground truth label as an input feature
            features = {k: v for k, v in pkt.items() if k != "Label"}
            record_label = str(pkt.get("Label", label)).strip()
            payload = {
                "features": features,
                "ground_truth": record_label
            }
            frame_start = time.time()

            req_bytes = json.dumps(payload).encode('utf-8')
            req_headers = {
                "Content-Type": "application/json",
                "User-Agent": "SCOUT-DatasetReplayStreamer/3.0"
            }
            if auth_token:
                req_headers["Authorization"] = f"Bearer {auth_token}"
            req = urllib.request.Request(
                endpoint,
                data=req_bytes,
                headers=req_headers,
                method="POST"
            )

            seq_num = sent + 1
            seq_str = f"#{seq_num}" if (is_continuous or count is None) else f"#{seq_num}/{count}"

            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    dur_ms = (time.time() - frame_start) * 1000
                    resp_bytes = resp.read()
                    try:
                        resp_data = json.loads(resp_bytes.decode('utf-8'))
                    except Exception:
                        resp_data = {}

                    status = resp_data.get("status")
                    if status == "success" and ("predicted_label" in resp_data or "prediction" in resp_data):
                        sent += 1
                        successful_inferences += 1
                        consecutive_errors = 0
                        latencies.append(dur_ms)

                        pred_label = resp_data.get("predicted_label", "Unknown")
                        truth_label = resp_data.get("ground_truth", record_label)
                        conf = float(resp_data.get("confidence", 0.0))
                        match = bool(resp_data.get("match", False))
                        confidences.append(conf)

                        cls_entry = per_class_stats.setdefault(
                            truth_label, {"total": 0, "correct": 0, "wrong": 0, "conf_sum": 0.0}
                        )
                        cls_entry["total"] += 1
                        cls_entry["conf_sum"] += conf

                        if match:
                            correct_predictions += 1
                            cls_entry["correct"] += 1
                            match_str = "YES"
                        else:
                            mismatched_predictions += 1
                            cls_entry["wrong"] += 1
                            pair_key = (truth_label, pred_label)
                            mismatch_details[pair_key] = mismatch_details.get(pair_key, 0) + 1
                            match_str = "NO "

                        print(f"[REPLAY] {seq_str:>8} | Truth={truth_label:<14} | Prediction={pred_label:<14} | Confidence={conf:>5.1f}% | Match={match_str} | Latency={dur_ms:.1f}ms")
                    else:
                        sent += 1
                        failed_requests += 1
                        consecutive_errors += 1
                        err_msg = resp_data.get("error", "Invalid inference response from receiver")
                        print(f"[REPLAY] {seq_str:>8} | Truth={record_label:<14} | Result=invalid_response | Error={err_msg}")

            except urllib.error.HTTPError as he:
                dur_ms = (time.time() - frame_start) * 1000
                sent += 1
                failed_requests += 1
                consecutive_errors += 1
                err_body = ""
                try:
                    raw_err = he.read().decode('utf-8', errors='replace')
                    err_json = json.loads(raw_err)
                    err_body = err_json.get("error", raw_err)
                except Exception:
                    pass
                print(f"[REPLAY] {seq_str:>8} | Truth={record_label:<14} | Result=failed  | Error=HTTP {he.code}: {err_body or he.reason}")

            except Exception as ex:
                dur_ms = (time.time() - frame_start) * 1000
                sent += 1
                failed_requests += 1
                consecutive_errors += 1
                print(f"[REPLAY] {seq_str:>8} | Truth={record_label:<14} | Result=failed  | Error={ex}")

            if consecutive_errors >= 10:
                print(f"\n[STOP] Reached 10 consecutive transmission errors. Replay stopped cleanly.")
                break

            if not is_continuous and count is not None and (successful_inferences >= count or sent >= count):
                break
            time.sleep(interval)

    except KeyboardInterrupt:
        print("\n\n[STOP] Replay stopped cleanly by user (Ctrl+C).")

    elapsed = max(0.001, round(time.time() - start_time, 2))
    throughput = round(sent / elapsed, 2)
    avg_lat = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    avg_conf = round(sum(confidences) / len(confidences), 1) if confidences else 0.0
    acc_pct = round((correct_predictions / successful_inferences) * 100, 2) if successful_inferences > 0 else 0.0
    mismatch_pct = round((mismatched_predictions / successful_inferences) * 100, 2) if successful_inferences > 0 else 0.0

    print("\n" + "=" * 84)
    print("                  SCOUT: MODEL EVALUATION & REPLAY SUMMARY")
    print("=" * 84)
    print(f"  Target Endpoint       : {endpoint}")
    print(f"  Test Mode / Label     : {label}")
    print(f"  Feature Pipeline      : 77 Flow Features (Label stripped before inference)")
    if not is_continuous and count is not None:
        print(f"  Requested Records     : {count}")
    print(f"  Total Requests Sent   : {sent} (Failed: {failed_requests})")
    print("-" * 84)
    print(f"  Evaluated by Model    : {successful_inferences} records")
    print(f"  Correctly Classified  : {correct_predictions} / {successful_inferences}  ({acc_pct:.2f}%)")
    print(f"  Misclassified (Wrong) : {mismatched_predictions} / {successful_inferences}  ({mismatch_pct:.2f}%)")
    print(f"  Average Confidence    : {avg_conf:.1f}%")
    print("-" * 84)
    print(f"  Total Elapsed Time    : {elapsed}s  |  Throughput: {throughput} records/sec")
    if latencies:
        print(f"  Inference Latency     : Avg {avg_lat} ms (Min: {round(min(latencies), 1)}ms, Max: {round(max(latencies), 1)}ms)")

    if per_class_stats:
        print("\n" + "-" * 84)
        print("  PER-CLASS EVALUATION BREAKDOWN")
        print("-" * 84)
        print(f"  {'Class (Ground Truth)':<34} | {'Tested':>6} | {'Right':>5} | {'Wrong':>5} | {'Accuracy':>8} | {'Avg Conf':>8}")
        print("-" * 84)
        for cls_name in sorted(per_class_stats.keys()):
            st = per_class_stats[cls_name]
            c_tot = st["total"]
            c_ok = st["correct"]
            c_bad = st["wrong"]
            c_acc = (c_ok / c_tot * 100.0) if c_tot > 0 else 0.0
            c_conf = (st["conf_sum"] / c_tot) if c_tot > 0 else 0.0
            print(f"  {cls_name:<34} | {c_tot:>6} | {c_ok:>5} | {c_bad:>5} | {c_acc:>7.1f}% | {c_conf:>7.1f}%")
        print("-" * 84)
        print(f"  {'TOTAL':<34} | {successful_inferences:>6} | {correct_predictions:>5} | {mismatched_predictions:>5} | {acc_pct:>7.2f}% | {avg_conf:>7.1f}%")

    if mismatch_details:
        print("\n" + "-" * 84)
        print("  MISCLASSIFICATION DETAILS (Confusion Breakdown)")
        print("-" * 84)
        for (truth_c, pred_c), m_cnt in sorted(mismatch_details.items(), key=lambda x: -x[1]):
            print(f"  - Truth: {truth_c:<28} --> Predicted: {pred_c:<28} ({m_cnt}x)")

    print("=" * 84)
    if successful_inferences > 0:
        print(f"✅ Evaluation complete: {correct_predictions} right, {mismatched_predictions} wrong out of {successful_inferences} records ({acc_pct:.2f}% accuracy).\n")
    else:
        print("⚠️ No inference results were successfully obtained from the Monitoring API.")
        print(f"   Confirm that api.py is running on {target_api_url}.\n")

    return {
        "sent": sent,
        "successful_inferences": successful_inferences,
        "correct_predictions": correct_predictions,
        "mismatches": mismatched_predictions,
        "failed_requests": failed_requests,
        "accuracy_pct": acc_pct,
        "elapsed_seconds": elapsed,
        "throughput": throughput,
        "avg_latency_ms": avg_lat
    }


# ==============================================================================
# BACKWARD COMPATIBILITY: WIRE TRAFFIC GENERATOR DELEGATION
# ==============================================================================

def run_benign_traffic_generator(
    host: str,
    port: int,
    protocol: str = 'http',
    interval: float = 0.5,
    count: Optional[int] = 20,
    timeout: float = 3.0,
    payload_size: int = 256,
    check_interval: float = 5.0
):
    """
    Backward compatibility shim delegating real network traffic generation
    to scripts.send_live_traffic.run_live_traffic_generator.
    """
    try:
        from scripts.send_live_traffic import run_live_traffic_generator
        return run_live_traffic_generator(
            host=host,
            port=port,
            protocol=protocol,
            interval=interval,
            count=count,
            timeout=timeout,
            payload_size=payload_size,
            check_interval=check_interval
        )
    except ImportError:
        # Standalone inline fallback if send_live_traffic is not yet in path
        from send_live_traffic import run_live_traffic_generator
        return run_live_traffic_generator(
            host=host,
            port=port,
            protocol=protocol,
            interval=interval,
            count=count,
            timeout=timeout,
            payload_size=payload_size,
            check_interval=check_interval
        )


# ==============================================================================
# BUILT-IN WEB UI SERVER (ARABIC 5-STEP REPLAY DASHBOARD)
# ==============================================================================

SEND_TRAFFIC_HTML_PATH = Path(__file__).resolve().parent / "send_traffic.html"
MAX_WEB_STORED_EVENTS = 5000


def _mask_token(token: str) -> str:
    if not token:
        return ""
    if len(token) <= 10:
        return "*" * len(token)
    return f"{token[:6]}...{token[-4:]}"


def _sanitize_feature_value(val: Any) -> Any:
    """Convert numpy/pandas scalars and non-finite floats into JSON-safe Python types."""
    if hasattr(val, "item") and callable(val.item):
        val = val.item()
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return 0.0
        return val
    if isinstance(val, (int, str, bool)) or val is None:
        return val
    return str(val)


def _extract_features(record: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of record features with 'Label' strictly excluded."""
    return {
        k: _sanitize_feature_value(v)
        for k, v in record.items()
        if k != "Label"
    }


def _is_attack_label(label: str) -> bool:
    return label.lower() not in ("benign", "safe", "normal")


class WebTrafficState:
    """Thread-safe application state for dataset, auth session, and replay stream."""

    def __init__(
        self,
        host: str = TARGET_HOST,
        api_port: int = API_PORT,
        interval: float = DATASET_INTERVAL_SECONDS,
        dataset_path: Optional[str] = None,
    ) -> None:
        self.lock = threading.Lock()
        self.host = host
        self.api_port = int(api_port)
        self.interval = float(interval)
        self.custom_dataset_path = dataset_path

        self.dataset_loaded = False
        self.dataset_file: Optional[Path] = None
        self.records_by_label: Dict[str, List[Dict[str, Any]]] = {}
        self.sorted_label_counts: List[Tuple[str, int]] = []
        self.dataset_error: Optional[str] = None

        self.auth_token: Optional[str] = None
        self.auth_user: Optional[Dict[str, Any]] = None
        self.auth_role: Optional[str] = None
        self.auth_display_user: Optional[str] = None

        self.stream_status: str = "idle"
        self.stream_thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        self.stream_label: Optional[str] = None
        self.stream_mode: str = "count"
        self.stream_requested_count: Optional[int] = None
        self.stream_interval: float = float(interval)
        self.stream_error_message: Optional[str] = None
        self.events: List[Dict[str, Any]] = []
        self.last_event_index: int = 0
        self.stats: Dict[str, Any] = self._empty_stats()
        self._stream_records: List[Dict[str, Any]] = []
        self._latency_sum: float = 0.0
        self._confidence_sum: float = 0.0
        self._accumulated_elapsed: float = 0.0

    @staticmethod
    def _empty_stats() -> Dict[str, Any]:
        return {
            "sent": 0,
            "successful_inferences": 0,
            "matched": 0,
            "mismatched": 0,
            "failed": 0,
            "accuracy": 0.0,
            "avg_latency_ms": 0.0,
            "avg_confidence": 0.0,
            "elapsed_seconds": 0.0,
            "throughput": 0.0,
        }

    def ensure_dataset_loaded(self) -> None:
        with self.lock:
            if self.dataset_loaded:
                return
            try:
                ds_path = resolve_dataset_path(self.custom_dataset_path)
                records_by_label, sorted_counts = load_dataset_records(ds_path)
                self.dataset_file = ds_path
                self.records_by_label = records_by_label
                self.sorted_label_counts = sorted_counts
                self.dataset_error = None
                self.dataset_loaded = True
            except Exception as ex:
                self.dataset_error = str(ex)
                self.dataset_loaded = False
                raise

    def get_init_payload(self) -> Dict[str, Any]:
        self.ensure_dataset_loaded()
        with self.lock:
            total_records = sum(c for _, c in self.sorted_label_counts)
            labels: List[Dict[str, Any]] = [
                {
                    "label": MIXED_LABEL_KEY,
                    "display_name": "Mixed / All Labels [Random]",
                    "count": total_records,
                    "is_attack": True,
                    "is_mixed": True,
                }
            ]
            for lbl, cnt in self.sorted_label_counts:
                labels.append(
                    {
                        "label": lbl,
                        "display_name": lbl,
                        "count": cnt,
                        "is_attack": _is_attack_label(lbl),
                        "is_mixed": False,
                    }
                )
            return {
                "status": "ok",
                "config": {
                    "host": self.host,
                    "api_port": self.api_port,
                    "interval": self.interval,
                },
                "dataset": {
                    "filename": self.dataset_file.name if self.dataset_file else "",
                    "path": str(self.dataset_file) if self.dataset_file else "",
                    "total_records": total_records,
                },
                "labels": labels,
            }

    def start_stream(
        self,
        label: str,
        mode: str,
        count: Optional[int],
        interval: float,
        host: Optional[str] = None,
        api_port: Optional[int] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        self.ensure_dataset_loaded()

        with self.lock:
            if self.stream_status == "running" and self.stream_thread and self.stream_thread.is_alive():
                return 409, {"status": "error", "error": "A stream is already running."}

            if not self.auth_token:
                return 401, {"status": "error", "error": "Authentication required. Please log in first."}

            target_host = (host or self.host).strip()
            target_port = int(api_port if api_port is not None else self.api_port)
            valid, _, err = validate_ip_or_host(target_host)
            if not valid:
                return 400, {"status": "error", "error": f"Invalid host '{target_host}': {err}"}
            if target_port < 1 or target_port > 65535:
                return 400, {"status": "error", "error": "API port must be between 1 and 65535."}

            mode_clean = str(mode or "").strip().lower()
            if mode_clean not in ("continuous", "count"):
                return 400, {"status": "error", "error": "Mode must be 'continuous' or 'count'."}

            req_count: Optional[int] = None
            if mode_clean == "count":
                if count is None or int(count) <= 0:
                    return 400, {"status": "error", "error": "Count must be a positive integer when mode is 'count'."}
                req_count = int(count)

            try:
                req_interval = max(0.01, float(interval))
            except (TypeError, ValueError):
                return 400, {"status": "error", "error": "Interval must be a valid number."}

            if label == MIXED_LABEL_KEY:
                stream_records = build_mixed_balanced_records(self.records_by_label)
            elif label in self.records_by_label:
                stream_records = list(self.records_by_label[label])
            else:
                return 400, {"status": "error", "error": f"Unknown label '{label}'."}

            if not stream_records:
                return 400, {"status": "error", "error": f"No records available for label '{label}'."}

            self.host = target_host
            self.api_port = target_port
            self.interval = req_interval
            self.stop_event.clear()
            self.stream_status = "running"
            self.stream_label = label
            self.stream_mode = mode_clean
            self.stream_requested_count = req_count
            self.stream_interval = req_interval
            self.stream_error_message = None
            self.events = []
            self.last_event_index = 0
            self.stats = self._empty_stats()
            self._stream_records = stream_records
            self._latency_sum = 0.0
            self._confidence_sum = 0.0
            self._accumulated_elapsed = 0.0

            token_snapshot = self.auth_token
            worker = threading.Thread(
                target=self._run_stream_worker,
                args=(stream_records, label, target_host, target_port, mode_clean, req_count, req_interval, token_snapshot, False),
                daemon=True,
                name="scout-replay-stream",
            )
            self.stream_thread = worker
            worker.start()

            return 200, {
                "status": "ok",
                "stream_status": "running",
                "label": label,
                "mode": mode_clean,
                "count": req_count,
                "interval": req_interval,
            }

    def resume_stream(self) -> Tuple[int, Dict[str, Any]]:
        with self.lock:
            if self.stream_status == "running" and self.stream_thread and self.stream_thread.is_alive():
                return 409, {"status": "error", "error": "A stream is already running."}
            if self.stream_status != "stopped":
                return 400, {"status": "error", "error": "No paused/stopped stream available to resume."}
            if not self.auth_token:
                return 401, {"status": "error", "error": "Authentication required. Please log in first."}
            if not self._stream_records or not self.stream_label:
                return 400, {"status": "error", "error": "No previous stream configuration to resume."}
            if self.stream_mode == "count" and self.stream_requested_count is not None:
                if int(self.stats.get("sent", 0)) >= self.stream_requested_count:
                    return 400, {"status": "error", "error": "Requested record count already completed."}

            self.stop_event.clear()
            self.stream_status = "running"
            self.stream_error_message = None

            worker = threading.Thread(
                target=self._run_stream_worker,
                args=(
                    self._stream_records,
                    self.stream_label,
                    self.host,
                    self.api_port,
                    self.stream_mode,
                    self.stream_requested_count,
                    self.stream_interval,
                    self.auth_token,
                    True,
                ),
                daemon=True,
                name="scout-replay-stream",
            )
            self.stream_thread = worker
            worker.start()

            return 200, {
                "status": "ok",
                "stream_status": "running",
                "label": self.stream_label,
                "mode": self.stream_mode,
                "count": self.stream_requested_count,
                "interval": self.stream_interval,
            }

    def stop_stream(self) -> Dict[str, Any]:
        with self.lock:
            self.stop_event.set()
            worker = self.stream_thread
            if self.stream_status == "running":
                self.stream_status = "stopped"

        if worker and worker.is_alive():
            worker.join(timeout=2.0)

        with self.lock:
            if self.stream_status == "running":
                self.stream_status = "stopped"
            return {
                "status": "ok",
                "stream_status": self.stream_status,
            }

    def get_stream_status(self, since: int = 0) -> Dict[str, Any]:
        with self.lock:
            new_events = [ev for ev in self.events if ev["index"] > since]
            return {
                "status": "ok",
                "stream_status": self.stream_status,
                "label": self.stream_label,
                "mode": self.stream_mode,
                "requested_count": self.stream_requested_count,
                "stats": dict(self.stats),
                "error_message": self.stream_error_message,
                "events": new_events,
                "last_index": self.last_event_index,
            }

    def _run_stream_worker(
        self,
        stream_records: List[Dict[str, Any]],
        label: str,
        host: str,
        api_port: int,
        mode: str,
        count: Optional[int],
        interval: float,
        auth_token: str,
        resume: bool = False,
    ) -> None:
        if not resume and len(stream_records) > 1 and label != MIXED_LABEL_KEY:
            random.shuffle(stream_records)

        total_available = len(stream_records)
        is_continuous = mode == "continuous"
        endpoint = f"http://{host}:{api_port}/api/replay-feature"
        timeout = float(CONNECT_TIMEOUT_SECONDS)
        check_interval = float(CONNECTIVITY_CHECK_INTERVAL_SECONDS)

        if resume:
            with self.lock:
                sent = int(self.stats.get("sent", 0))
                successful_inferences = int(self.stats.get("successful_inferences", 0))
                matched = int(self.stats.get("matched", 0))
                mismatched = int(self.stats.get("mismatched", 0))
                failed = int(self.stats.get("failed", 0))
                latency_sum = float(self._latency_sum)
                confidence_sum = float(self._confidence_sum)
                base_elapsed = float(self._accumulated_elapsed)
        else:
            sent = 0
            successful_inferences = 0
            matched = 0
            mismatched = 0
            failed = 0
            latency_sum = 0.0
            confidence_sum = 0.0
            base_elapsed = 0.0

        consecutive_errors = 0
        start_time = time.time()
        last_check_time = start_time

        final_status = "completed"
        final_error: Optional[str] = None

        try:
            while not self.stop_event.is_set():
                if not is_continuous and count is not None and sent >= count:
                    break
                now = time.time()
                if is_continuous and (now - last_check_time) >= check_interval:
                    last_check_time = now
                    is_alive, check_err = check_destination_service(
                        host,
                        api_port,
                        protocol="tcp",
                        timeout=min(timeout, 2.0),
                        check_http_endpoint=True,
                        http_path="/api/health",
                    )
                    if not is_alive:
                        final_status = "error"
                        final_error = f"Target is no longer reachable ({check_err})."
                        break

                if sent > 0 and (sent % total_available == 0) and total_available > 1 and label != MIXED_LABEL_KEY:
                    random.shuffle(stream_records)

                pkt = stream_records[sent % total_available]
                features = _extract_features(pkt)
                record_label = str(pkt.get("Label", label)).strip()
                payload = {
                    "features": features,
                    "ground_truth": record_label,
                }

                req_bytes = json.dumps(payload).encode("utf-8")
                req_headers = {
                    "Content-Type": "application/json",
                    "User-Agent": "SCOUT-DatasetReplayStreamer/3.0",
                    "Authorization": f"Bearer {auth_token}",
                }
                req = urllib.request.Request(endpoint, data=req_bytes, headers=req_headers, method="POST")

                frame_start = time.time()
                sent += 1
                event_index = sent
                event_ts = time.strftime("%H:%M:%S")
                event_record: Dict[str, Any] = {
                    "index": event_index,
                    "ground_truth": record_label,
                    "prediction": None,
                    "confidence": None,
                    "match": None,
                    "latency_ms": None,
                    "error": None,
                    "timestamp": event_ts,
                }

                try:
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        dur_ms = round((time.time() - frame_start) * 1000.0, 1)
                        resp_data = json.loads(resp.read().decode("utf-8"))
                        if resp_data.get("status") == "success" and (
                            "predicted_label" in resp_data or "prediction" in resp_data
                        ):
                            successful_inferences += 1
                            consecutive_errors = 0
                            latency_sum += dur_ms

                            pred_label = resp_data.get("predicted_label", resp_data.get("prediction", "Unknown"))
                            truth_label = resp_data.get("ground_truth", record_label)
                            conf = round(float(resp_data.get("confidence", 0.0)), 1)
                            is_match = bool(resp_data.get("match", False))
                            confidence_sum += conf

                            if is_match:
                                matched += 1
                            else:
                                mismatched += 1

                            event_record.update(
                                {
                                    "ground_truth": truth_label,
                                    "prediction": pred_label,
                                    "confidence": conf,
                                    "match": is_match,
                                    "latency_ms": dur_ms,
                                }
                            )
                        else:
                            failed += 1
                            consecutive_errors += 1
                            event_record["latency_ms"] = dur_ms
                            event_record["error"] = resp_data.get("error", "Invalid inference response from receiver")

                except urllib.error.HTTPError as he:
                    dur_ms = round((time.time() - frame_start) * 1000.0, 1)
                    failed += 1
                    consecutive_errors += 1
                    err_body = ""
                    try:
                        raw_err = he.read().decode("utf-8", errors="replace")
                        err_json = json.loads(raw_err)
                        err_body = err_json.get("error") or err_json.get("message") or raw_err
                    except Exception:
                        pass
                    event_record["latency_ms"] = dur_ms
                    event_record["error"] = f"HTTP {he.code}: {err_body or he.reason}"

                except Exception as ex:
                    dur_ms = round((time.time() - frame_start) * 1000.0, 1)
                    failed += 1
                    consecutive_errors += 1
                    event_record["latency_ms"] = dur_ms
                    event_record["error"] = str(ex)

                elapsed = max(0.001, round(base_elapsed + (time.time() - start_time), 2))
                avg_lat = round(latency_sum / successful_inferences, 1) if successful_inferences > 0 else 0.0
                avg_conf = round(confidence_sum / successful_inferences, 1) if successful_inferences > 0 else 0.0
                acc_pct = round((matched / successful_inferences) * 100.0, 2) if successful_inferences > 0 else 0.0
                throughput = round(sent / elapsed, 2)

                with self.lock:
                    self.events.append(event_record)
                    if len(self.events) > MAX_WEB_STORED_EVENTS:
                        self.events = self.events[-MAX_WEB_STORED_EVENTS:]
                    self.last_event_index = event_index
                    self._latency_sum = latency_sum
                    self._confidence_sum = confidence_sum
                    self._accumulated_elapsed = elapsed
                    self.stats = {
                        "sent": sent,
                        "successful_inferences": successful_inferences,
                        "matched": matched,
                        "mismatched": mismatched,
                        "failed": failed,
                        "accuracy": acc_pct,
                        "avg_latency_ms": avg_lat,
                        "avg_confidence": avg_conf,
                        "elapsed_seconds": elapsed,
                        "throughput": throughput,
                    }

                if consecutive_errors >= 10:
                    final_status = "error"
                    final_error = "Reached 10 consecutive transmission errors."
                    break

                if not is_continuous and count is not None and (successful_inferences >= count or sent >= count):
                    final_status = "completed"
                    break

                if self.stop_event.wait(interval):
                    final_status = "stopped"
                    break

            if self.stop_event.is_set():
                final_status = "stopped"
        except Exception as ex:
            final_status = "error"
            final_error = str(ex)
        finally:
            with self.lock:
                self.stream_status = final_status
                self.stream_error_message = final_error


class WebTrafficHandler(BaseHTTPRequestHandler):
    """HTTP request handler for SCOUT Web Traffic Sender UI and APIs."""

    server_version = "SCOUTWebTrafficSender/1.0"

    @property
    def app_state(self) -> WebTrafficState:
        return self.server.app_state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        content_len = int(self.headers.get("Content-Length", "0") or "0")
        if content_len <= 0:
            return {}, None
        try:
            raw = self.rfile.read(content_len).decode("utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                return None, "JSON body must be an object."
            return data, None
        except Exception as ex:
            return None, f"Invalid JSON request body: {ex}"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            self._handle_index()
            return

        if path == "/api/ui/init":
            self._handle_init()
            return

        if path == "/api/ui/stream/status":
            qs = parse_qs(parsed.query)
            try:
                since = int(qs.get("since", ["0"])[0])
            except ValueError:
                since = 0
            self._send_json(200, self.app_state.get_stream_status(since=since))
            return

        self._send_json(404, {"status": "error", "error": f"Not found: {path}"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/ui/preflight":
            self._handle_preflight()
            return

        if path == "/api/ui/login":
            self._handle_login()
            return

        if path == "/api/ui/stream/start":
            self._handle_stream_start()
            return

        if path == "/api/ui/stream/resume":
            code, payload = self.app_state.resume_stream()
            self._send_json(code, payload)
            return

        if path == "/api/ui/stream/stop":
            self._send_json(200, self.app_state.stop_stream())
            return

        self._send_json(404, {"status": "error", "error": f"Not found: {path}"})

    def _handle_index(self) -> None:
        if not SEND_TRAFFIC_HTML_PATH.exists():
            self._send_json(404, {"status": "error", "error": "send_traffic.html not found."})
            return
        content = SEND_TRAFFIC_HTML_PATH.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _handle_init(self) -> None:
        try:
            payload = self.app_state.get_init_payload()
            self._send_json(200, payload)
        except Exception as ex:
            self._send_json(500, {"status": "error", "error": str(ex)})

    def _handle_preflight(self) -> None:
        body, err = self._read_json_body()
        if err is not None or body is None:
            self._send_json(400, {"status": "error", "reachable": False, "error": err})
            return

        state = self.app_state
        host = str(body.get("host") or state.host).strip()
        try:
            api_port = int(body.get("api_port") if body.get("api_port") is not None else state.api_port)
        except (TypeError, ValueError):
            self._send_json(400, {"status": "error", "reachable": False, "error": "Invalid API port."})
            return

        if api_port < 1 or api_port > 65535:
            self._send_json(400, {"status": "error", "reachable": False, "error": "API port must be between 1 and 65535."})
            return

        valid, resolved_ip, host_err = validate_ip_or_host(host)
        if not valid:
            self._send_json(
                400,
                {
                    "status": "error",
                    "reachable": False,
                    "host": host,
                    "api_port": api_port,
                    "resolved_ip": "",
                    "error": host_err,
                },
            )
            return

        reachable, reason = check_destination_service(
            host,
            api_port,
            protocol="tcp",
            timeout=max(float(CONNECT_TIMEOUT_SECONDS), 15.0),
            check_http_endpoint=True,
            http_path="/api/health",
        )
        with state.lock:
            state.host = host
            state.api_port = api_port

        self._send_json(
            200,
            {
                "status": "ok" if reachable else "error",
                "reachable": reachable,
                "host": host,
                "api_port": api_port,
                "resolved_ip": resolved_ip,
                "error": reason,
            },
        )

    def _handle_login(self) -> None:
        body, err = self._read_json_body()
        if err is not None or body is None:
            self._send_json(400, {"status": "error", "authenticated": False, "error": err})
            return

        state = self.app_state
        host = str(body.get("host") or state.host).strip()
        try:
            api_port = int(body.get("api_port") if body.get("api_port") is not None else state.api_port)
        except (TypeError, ValueError):
            self._send_json(400, {"status": "error", "authenticated": False, "error": "Invalid API port."})
            return

        identifier = str(body.get("identifier") or "").strip()
        password = body.get("password")
        password = "" if password is None else str(password)

        if not identifier:
            self._send_json(400, {"status": "error", "authenticated": False, "error": "Identifier is required."})
            return
        if not password:
            self._send_json(400, {"status": "error", "authenticated": False, "error": "Password cannot be empty."})
            return

        login_url = f"http://{host}:{api_port}/api/auth/login"
        payload = json.dumps({"identifier": identifier, "password": password}).encode("utf-8")
        req = urllib.request.Request(
            login_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "SCOUT-DatasetReplayStreamer/3.0",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=max(float(CONNECT_TIMEOUT_SECONDS), 5.0)) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
                token = resp_data.get("token")
                if not token:
                    self._send_json(
                        502,
                        {
                            "status": "error",
                            "authenticated": False,
                            "error": "Login response did not contain a session token.",
                        },
                    )
                    return

                user_info = resp_data.get("user") or {}
                display_user = user_info.get("username") or user_info.get("email") or identifier
                role = user_info.get("role", "User")
                token_str = str(token)

                with state.lock:
                    state.host = host
                    state.api_port = api_port
                    state.auth_token = token_str
                    state.auth_user = user_info
                    state.auth_role = role
                    state.auth_display_user = display_user

                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "authenticated": True,
                        "user": user_info,
                        "role": role,
                        "display_user": display_user,
                        "token_masked": _mask_token(token_str),
                    },
                )
        except urllib.error.HTTPError as he:
            err_msg = f"HTTP {he.code}"
            try:
                raw_err = he.read().decode("utf-8", errors="replace")
                err_json = json.loads(raw_err)
                err_msg = err_json.get("message") or err_json.get("error") or err_msg
            except Exception:
                pass
            self._send_json(
                he.code if 400 <= he.code < 600 else 401,
                {"status": "error", "authenticated": False, "error": err_msg},
            )
        except Exception as ex:
            self._send_json(
                502,
                {"status": "error", "authenticated": False, "error": f"Connection error: {ex}"},
            )

    def _handle_stream_start(self) -> None:
        body, err = self._read_json_body()
        if err is not None or body is None:
            self._send_json(400, {"status": "error", "error": err})
            return

        label = str(body.get("label") or "").strip()
        if not label:
            self._send_json(400, {"status": "error", "error": "Label is required."})
            return

        mode = str(body.get("mode") or "count").strip().lower()
        count = body.get("count")
        interval = body.get("interval", self.app_state.interval)
        host = body.get("host")
        api_port = body.get("api_port")

        code, resp = self.app_state.start_stream(
            label=label,
            mode=mode,
            count=count,
            interval=interval,
            host=host,
            api_port=api_port,
        )
        self._send_json(code, resp)


class ScoutWebServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: Tuple[str, int], app_state: WebTrafficState) -> None:
        self.app_state = app_state
        super().__init__(server_address, WebTrafficHandler)


def create_web_server(
    bind_host: str = "127.0.0.1",
    bind_port: int = 8765,
    target_host: str = TARGET_HOST,
    api_port: int = API_PORT,
    interval: float = DATASET_INTERVAL_SECONDS,
    dataset_path: Optional[str] = None,
    state: Optional[WebTrafficState] = None,
) -> ScoutWebServer:
    app_state = state or WebTrafficState(
        host=target_host,
        api_port=api_port,
        interval=interval,
        dataset_path=dataset_path,
    )
    return ScoutWebServer((bind_host, bind_port), app_state)


def run_web_ui(
    bind_host: str = "127.0.0.1",
    bind_port: int = 8765,
    target_host: str = TARGET_HOST,
    api_port: int = API_PORT,
    interval: float = DATASET_INTERVAL_SECONDS,
    dataset_path: Optional[str] = None,
    open_browser: bool = True,
) -> None:
    """Starts the built-in SCOUT Web Traffic Sender UI server and opens the browser."""
    server = create_web_server(
        bind_host=bind_host,
        bind_port=bind_port,
        target_host=target_host,
        api_port=api_port,
        interval=interval,
        dataset_path=dataset_path,
    )
    actual_port = server.server_address[1]
    url = f"http://{bind_host}:{actual_port}/"
    print("=" * 78)
    print(f"  SCOUT Web Traffic Sender running at: {url}")
    print("  Press Ctrl+C to stop. (Use --cli for terminal mode)")
    print("=" * 78)

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[SCOUT] Shutting down Web Traffic Sender...")
    finally:
        server.app_state.stop_stream()
        server.server_close()


# ==============================================================================
# MAIN ENTRYPOINT
# ==============================================================================

def main():
    args = parse_args()

    # 1. Resolve Effective Configuration
    try:
        cfg = resolve_effective_config(args)
    except Exception as ex:
        print(f"\n❌ CONFIGURATION ERROR: {ex}\n")
        sys.exit(1)

    # Launch built-in Web UI by default unless CLI/headless automation flags are used
    use_cli = (
        bool(_safe_get(args, "cli", bool, default=False))
        or cfg["list_labels"]
        or cfg["check_only"]
        or cfg["mode"] == "real_traffic"
        or bool(cfg.get("label") and cfg.get("auto_confirm"))
    )
    if not use_cli:
        web_host = _safe_get(args, "web_host", str, default="127.0.0.1") or "127.0.0.1"
        web_port = _safe_get(args, "web_port", int, default=8765)
        if web_port is None:
            web_port = 8765
        no_browser = bool(_safe_get(args, "no_browser", bool, default=False))
        run_web_ui(
            bind_host=web_host,
            bind_port=web_port,
            target_host=cfg["host"],
            api_port=cfg["api_port"],
            interval=cfg["interval"],
            dataset_path=cfg["dataset_path"],
            open_browser=not no_browser,
        )
        return

    host = cfg["host"]
    target_api_url = f"http://{host}:{cfg['api_port']}"

    # 2. Dataset Discovery (if dataset mode or label listing requested)
    dataset_file = None
    records_by_label = {}
    sorted_label_counts = []
    dataset_error = None

    if cfg["mode"] == "dataset" or cfg["list_labels"]:
        try:
            dataset_file = resolve_dataset_path(cfg["dataset_path"])
            records_by_label, sorted_label_counts = load_dataset_records(dataset_file)
        except Exception as ex:
            dataset_error = str(ex)

    # 3. Handle --list-labels
    if cfg["list_labels"]:
        if dataset_error:
            print(f"\n❌ Error discovering dataset labels: {dataset_error}\n")
            sys.exit(1)
        print("\n" + "=" * 78)
        print(f"   SCOUT: AVAILABLE TRAFFIC LABELS IN DATASET ({dataset_file.name})")
        print("=" * 78)
        print(f" {'#':<4} | {'Label Name':<32} | {'Available Records':<18}")
        print("-" * 78)
        for idx, (lbl, count) in enumerate(sorted_label_counts, start=1):
            is_attack_marker = " [Attack]" if lbl.lower() not in ["benign", "safe", "normal"] else " [Baseline]"
            print(f" {idx:<4} | {lbl + is_attack_marker:<32} | {count:>6} records")
        print("=" * 78 + "\n")
        sys.exit(0)

    # 4. Handle check-only diagnostics
    if cfg["check_only"]:
        target_check_port = cfg["api_port"] if cfg["mode"] == "dataset" else cfg["traffic_port"]
        proto = "tcp" if cfg["mode"] == "dataset" else cfg["protocol"]
        chk_http = (cfg["mode"] == "dataset")
        http_pth = "/api/replay-status" if cfg["mode"] == "dataset" else "/api/health"
        print(f"\n[CHECK] Pre-flight connectivity check to {host}:{target_check_port}...")
        reachable, err_reason = check_destination_service(
            host, target_check_port, protocol=proto, timeout=cfg["timeout"], check_http_endpoint=chk_http, http_path=http_pth
        )
        if reachable:
            print(f"✅ Pre-flight connectivity check passed ({host}:{target_check_port}).")
            sys.exit(0)
        else:
            print(f"❌ Pre-flight check failed ({host}:{target_check_port}): {err_reason}")
            sys.exit(1)

    # 5. Workflow Execution: Real Wire Traffic (Backward Compatibility)
    if cfg["mode"] == "real_traffic":
        count_desc = "Continuous" if cfg["continuous"] else f"{cfg['count']}"
        target_service_str = f"{host}:{cfg['traffic_port']} ({cfg['protocol'].upper()})"

        print("=" * 78)
        print("        SOCNET SENDER: TARGET & CONNECTIVITY INITIALIZATION")
        print("=" * 78)
        print(f"  Target Host Address  : {host} (Resolved: {cfg['resolved_ip']})")
        print(f"  Selected Workflow    : Real Wire Traffic ({cfg['protocol'].upper()})")
        print(f"  Destination Service  : {target_service_str}")
        print(f"  Transmission Count   : {count_desc}")
        print(f"  Transmission Interval: {cfg['interval']}s")
        print(f"  Payload Size         : {cfg['payload_size']} bytes")
        print("=" * 78)

        print(f"\n[CHECK] Checking target {host}:{cfg['traffic_port']} (Protocol: {cfg['protocol'].upper()})...")
        reachable, err_reason = check_destination_service(
            host, cfg["traffic_port"], protocol=cfg["protocol"], timeout=cfg["timeout"], check_http_endpoint=False
        )
        if not reachable:
            print("\n" + "!" * 78)
            print(f"❌ TARGET SERVICE UNREACHABLE: {host}:{cfg['traffic_port']} ({cfg['protocol'].upper()})")
            print(f"   Reason: {err_reason}")
            print("!" * 78)
            print("\n[STOP] Preflight check failed. Absolutely no network traffic will be transmitted.")
            sys.exit(1)

        print("[OK] Target service is reachable.")
        run_benign_traffic_generator(
            host=host,
            port=cfg["traffic_port"],
            protocol=cfg["protocol"],
            interval=cfg["interval"],
            count=cfg["count"],
            timeout=cfg["timeout"],
            payload_size=cfg["payload_size"],
            check_interval=cfg["check_interval"]
        )
        return

    # 6. Workflow Execution: Primary Dataset Replay
    if dataset_error:
        print(f"\n❌ DATASET INITIALIZATION ERROR: {dataset_error}\n")
        sys.exit(1)

    selected_label = None
    if cfg["label"]:
        selected_label = resolve_label_argument(cfg["label"], sorted_label_counts)
        if not selected_label:
            print(f"\n❌ Specified label '{cfg['label']}' was not found in dataset '{dataset_file.name}'.")
            print("   Run with '--list-labels' to view all available traffic classes.\n")
            sys.exit(1)
    else:
        selected_label = select_dataset_label_interactively(sorted_label_counts)
        if not selected_label:
            sys.exit(0)

    if selected_label == MIXED_LABEL_KEY:
        label_records = build_mixed_balanced_records(records_by_label)
    else:
        label_records = records_by_label.get(selected_label, [])
    if not label_records:
        print(f"\n❌ Zero records found for label '{selected_label}' in '{dataset_file.name}'.\n")
        sys.exit(1)

    # 7. Interactive Sending Mode Selection (if count/continuous not explicitly provided)
    if args.count is None and not args.continuous and not cfg["auto_confirm"]:
        is_cont, chosen_cnt = select_sending_mode_interactively(unit_name="records")
        cfg["continuous"] = is_cont
        cfg["count"] = chosen_cnt

    # 8. User Confirmation Prompt (Prompt before probing network)
    send_cnt = cfg["count"] if cfg["count"] is not None else len(label_records)
    if not confirm_replay_transmission(
        label=selected_label,
        target_url=target_api_url,
        record_count=send_cnt,
        is_continuous=cfg["continuous"],
        interval=cfg["interval"],
        auto_confirm=cfg["auto_confirm"],
        available_count=len(label_records)
    ):
        sys.exit(0)

    # 9. Pre-flight check to Replay API endpoint
    print(f"\n[CHECK] Checking target {host}:{cfg['api_port']} (Replay API Endpoint)...")
    reachable, err_reason = check_destination_service(
        host, cfg["api_port"], protocol="tcp", timeout=cfg["timeout"], check_http_endpoint=True, http_path="/api/health"
    )
    if not reachable:
        print("\n" + "!" * 78)
        print(f"❌ RECEIVER REPLAY API UNREACHABLE: {host}:{cfg['api_port']}")
        print(f"   Reason: {err_reason}")
        print("!" * 78)
        print("\n[STOP] Preflight check failed. Ensure api.py is running on the Receiver.")
        sys.exit(1)

    print("[OK] Target Replay API is reachable.")

    # 10. Authenticate to obtain Bearer token for /api/replay-feature
    auth_token = cfg.get("token")
    if not auth_token:
        auth_token = authenticate_with_api(
            target_api_url=target_api_url,
            identifier=cfg.get("username"),
            password=cfg.get("password"),
            timeout=cfg["timeout"]
        )
        if not auth_token:
            sys.exit(1)

    # 11. Execute Replay Stream
    run_dataset_feature_stream(
        records=label_records,
        label=selected_label,
        target_api_url=target_api_url,
        interval=cfg["interval"],
        count=cfg["count"],
        continuous=cfg["continuous"],
        timeout=cfg["timeout"],
        check_interval=cfg["check_interval"],
        auth_token=auth_token
    )


if __name__ == '__main__':
    main()
