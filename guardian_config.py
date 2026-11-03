"""
Phase 17 - admin settings: config.yaml -> validated dict (defaults = validated values).

Usage:  python -m guardian_config    self-test
"""

from pathlib import Path

import yaml

CONFIG_PATH = Path(__file__).parent / "config.yaml"
# Dashboard port. NOT 5000: macOS AirPlay Receiver (ControlCenter) listens on *:5000 (our nmap scans of the
# Mac always show 5000/tcp open) and answers 127.0.0.1:5000 with "403 Access denied".
DASHBOARD_PORT = 8050
DEFAULTS = {"detector": {"threshold": 0.3, "urgent": 0.5},
            "capture": {"margin_s": 2},
            "incidents": {"gap_s": 300, "max_lateness_s": 125},
            "decisions": {"n_block": 10, "notify_cap": 5, "notify_window_s": 60},
            "response": {"block_ttl_s": 600}}       # = enforcer safety default (step 5), not tuned


def load_config(path=CONFIG_PATH):
    raw = yaml.safe_load(Path(path).read_text()) if Path(path).exists() else {}
    cfg = {sec: {**vals, **(raw or {}).get(sec, {})} for sec, vals in DEFAULTS.items()}
    d = cfg["detector"]
    if not 0 < d["threshold"] <= d["urgent"] <= 1:
        raise ValueError(f"need 0 < threshold <= urgent <= 1, got {d}")
    for sec, key in [("capture", "margin_s"), ("incidents", "gap_s"), ("incidents", "max_lateness_s"),
                     ("decisions", "n_block"), ("decisions", "notify_cap"),
                     ("decisions", "notify_window_s"), ("response", "block_ttl_s")]:
        if not cfg[sec][key] > 0:
            raise ValueError(f"{sec}.{key} must be > 0")
    return cfg


def changed_from_validated(cfg):
    return [f"{s}.{k} = {v} (validated {DEFAULTS[s][k]})"
            for s, vals in cfg.items() for k, v in vals.items() if DEFAULTS[s][k] != v]


def port_problem(port, host="127.0.0.1"):
    """None if the dashboard can serve on host:port, else a clear message saying what to do."""
    import socket
    try:
        with socket.create_connection((host, port), timeout=0.5):
            busy = True                              # something already answers there (e.g. AirPlay on 5000)
    except OSError:
        busy = False
    if not busy:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)   # as the server will bind it
        try:
            s.bind((host, port))
            return None
        except OSError:
            busy = True
        finally:
            s.close()
    hint = " (on macOS, port 5000 belongs to the AirPlay Receiver)" if port == 5000 else ""
    return (f"Port {port} is already in use{hint}. Stop the program using it "
            f"(find it with: lsof -nP -iTCP:{port} -sTCP:LISTEN) or choose another port with --port, "
            f"e.g. --port {port + 1}.")


if __name__ == "__main__":
    import socket
    import tempfile

    from inference.flow_table import FLOW_TIMEOUT_US  # noqa: F401  (import check)
    from inference.live_detect import MARGIN_S
    from inference.scorer import URGENT
    from response.blocker import TTL_S
    from response.enforcer import DEFAULT_TTL_S
    from risk.decide import N_BLOCK, NOTIFY_CAP, NOTIFY_WINDOW
    from risk.incidents import GAP, MAX_LATENESS
    import json

    cfg = load_config()
    threshold = json.loads((Path(__file__).parent / "models" / "detection_rf.json").read_text())["threshold"]
    code = {"detector": {"threshold": threshold, "urgent": URGENT}, "capture": {"margin_s": MARGIN_S},
            "incidents": {"gap_s": GAP.total_seconds(), "max_lateness_s": MAX_LATENESS.total_seconds()},
            "decisions": {"n_block": N_BLOCK, "notify_cap": NOTIFY_CAP,
                          "notify_window_s": NOTIFY_WINDOW.total_seconds()},
            "response": {"block_ttl_s": TTL_S}}
    checks = {"config.yaml == validated values used by the code (loading changes nothing)": cfg == code,
              "one block TTL: dry-run proposal == enforcer default == config.yaml": TTL_S == DEFAULT_TTL_S
                                                                                  == cfg["response"]["block_ttl_s"],
              "no setting changed from validated": changed_from_validated(cfg) == []}
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write("detector:\n  threshold: 0.6\n  urgent: 0.5\n")
    try:
        load_config(f.name)
        checks["threshold > urgent -> rejected"] = False
    except ValueError:
        checks["threshold > urgent -> rejected"] = True
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write("decisions:\n  n_block: 20\n")
    c2 = load_config(f.name)
    checks["partial file: override applied, other defaults kept, change reported"] = (
        c2["decisions"]["n_block"] == 20 and c2["decisions"]["notify_cap"] == 5
        and changed_from_validated(c2) == ["decisions.n_block = 20 (validated 10)"])
    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    held.listen()
    busy_port = held.getsockname()[1]
    msg = port_problem(busy_port)
    held.close()
    checks[f"dashboard port {DASHBOARD_PORT} (not 5000 = AirPlay); busy port -> clear message, free port -> None"] = (
        DASHBOARD_PORT == 8050 and msg is not None and "already in use" in msg and "--port" in msg
        and port_problem(busy_port) is None)
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")
