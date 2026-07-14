#!/usr/bin/env python3
"""Manage Xray Reality camouflage target list with probe + failover.

Never logs private keys / UUIDs / shortIds.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

CONFIG_DEFAULT = "/etc/v2ray-agent/reality-manager/config.yaml"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config(path: str) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    if yaml is not None:
        return yaml.safe_load(text)
    # Minimal YAML subset fallback: require JSON if PyYAML missing
    # Prefer installing pyyaml; else accept JSON config.
    return json.loads(text)


def log(msg: str, log_file: str | None) -> None:
    line = f"{utc_now()} {msg}"
    print(line, flush=True)
    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def probe_tls(host: str, port: int, sni: str, timeout: float) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ok": False,
        "host": host,
        "port": port,
        "sni": sni,
        "error": None,
        "peer_cn": None,
        "latency_ms": None,
    }
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        ctx = ssl.create_default_context()
        # Reality dest only needs reachable real TLS; accept chain as-is for probe.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(raw, server_hostname=sni) as ss:
            cert = ss.getpeercert()
            # With CERT_NONE getpeercert() may be empty; parse binary
            if not cert:
                der = ss.getpeercert(binary_form=True)
                # Best-effort CN extract without extra deps
                peer_cn = _cn_from_der(der) if der else None
            else:
                peer_cn = _cn_from_cert_dict(cert)
            result["peer_cn"] = peer_cn
            result["ok"] = True
            result["latency_ms"] = int((time.monotonic() - t0) * 1000)
    except Exception as e:  # noqa: BLE001 — probe boundary
        result["error"] = f"{type(e).__name__}: {e}"
        result["latency_ms"] = int((time.monotonic() - t0) * 1000)
    return result


def _cn_from_cert_dict(cert: dict) -> str | None:
    subj = cert.get("subject") or ()
    for rdn in subj:
        for k, v in rdn:
            if k == "commonName":
                return v
    return None


def _cn_from_der(der: bytes) -> str | None:
    # Extremely small CN scrape from ASN.1 DER (best effort)
    m = re.search(rb"\x06\x03\x55\x04\x03[\x0c\x13](.)(.*?)\x30", der, re.DOTALL)
    if not m:
        # fallback: search ASCII www.
        m2 = re.search(rb"(www\.[A-Za-z0-9.-]+)", der)
        return m2.group(1).decode("ascii", "ignore") if m2 else None
    length = m.group(1)[0]
    return m.group(2)[:length].decode("utf-8", "ignore")


def enabled_targets(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    targets = [t for t in cfg.get("reality_camouflage_targets", []) if t.get("enabled", True)]
    return sorted(targets, key=lambda t: int(t.get("priority", 100)))


def parse_dest(dest: str) -> tuple[str, int]:
    if ":" in dest:
        host, port_s = dest.rsplit(":", 1)
        return host, int(port_s)
    return dest, 443


def read_state(path: str) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def write_json(path: str, data: dict[str, Any]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(Path(path).parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, path)
        # status/state are non-secret operational JSON
        if path.endswith("status.json") or path.endswith("state.json"):
            try:
                os.chmod(path, 0o644)
            except OSError:
                pass
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def load_xray_conf(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save_xray_conf(path: str, data: dict[str, Any]) -> None:
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(dir=str(Path(path).parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def find_inbound(conf: dict[str, Any], tag: str) -> dict[str, Any] | None:
    for ib in conf.get("inbounds", []):
        if ib.get("tag") == tag:
            return ib
    return None


def apply_target(cfg: dict[str, Any], target: dict[str, Any], log_file: str) -> bool:
    listen = cfg["listen"]
    conf_path = listen["xray_conf_file"]
    conf = load_xray_conf(conf_path)
    changed = False

    # Retire orphan tags (e.g. provider-blocked 8444)
    retire = set(listen.get("retire_inbound_tags") or [])
    if retire:
        before = len(conf["inbounds"])
        conf["inbounds"] = [ib for ib in conf["inbounds"] if ib.get("tag") not in retire]
        if len(conf["inbounds"]) != before:
            changed = True
            log(f"retired_inbounds tags={sorted(retire)}", log_file)

    ib = find_inbound(conf, listen["inbound_tag"])
    if not ib:
        log(f"ERROR missing inbound tag={listen['inbound_tag']}", log_file)
        return False
    rs = ib.setdefault("streamSettings", {}).setdefault("realitySettings", {})
    new_dest = target["dest"]
    new_sni = [target["server_name"]]
    if rs.get("dest") != new_dest or rs.get("serverNames") != new_sni:
        rs["dest"] = new_dest
        rs["serverNames"] = new_sni
        changed = True
        log(
            f"apply camouflage id={target.get('id')} dest={new_dest} sni={target['server_name']}",
            log_file,
        )
    if int(ib.get("port") or 0) != int(listen["reality_port"]):
        # do not silently move port; warn only
        log(
            f"WARN inbound port={ib.get('port')} != configured reality_port={listen['reality_port']}",
            log_file,
        )

    if changed:
        save_xray_conf(conf_path, conf)
        # validate + restart
        confdir = listen["xray_confdir"]
        test = subprocess.run(
            ["/usr/local/bin/xray", "run", "-test", "-confdir", confdir],
            capture_output=True,
            text=True,
        )
        if test.returncode != 0:
            log(f"ERROR xray -test failed rc={test.returncode}", log_file)
            return False
        subprocess.run(["systemctl", "restart", "xray"], check=True)
        log("xray restarted", log_file)
    else:
        log(
            f"no xray rewrite needed; active id={target.get('id')} sni={target['server_name']}",
            log_file,
        )
    return True


def rewrite_subscribe(cfg: dict[str, Any], target: dict[str, Any], log_file: str) -> None:
    sync = cfg.get("client_sync") or {}
    if not sync.get("subscribe_rewrite"):
        return
    sni = target["server_name"]
    for path in sync.get("subscribe_paths") or []:
        p = Path(path)
        if not p.exists():
            log(f"WARN subscribe missing path={path}", log_file)
            continue
        raw = p.read_text(encoding="utf-8", errors="replace")
        # Clash Meta: servername: ...
        new = re.sub(
            r"(?m)^(\s*servername:\s*).*$",
            rf"\1{sni}",
            raw,
        )
        # Also reality server_name in sing-box style JSON if present
        new = re.sub(
            r'("server_name"\s*:\s*")[^"]*(")',
            rf"\1{sni}\2",
            new,
        )
        if new != raw:
            bak = p.with_suffix(p.suffix + f".bak.reality.{utc_now().replace(':', '')}")
            bak.write_text(raw, encoding="utf-8")
            p.write_text(new, encoding="utf-8")
            log(f"subscribe rewritten path={path} sni={sni}", log_file)
        else:
            log(f"subscribe unchanged path={path}", log_file)


def publish_status(cfg: dict[str, Any], status: dict[str, Any]) -> None:
    # Also mirror into nginx-served path (world-readable; no secrets)
    pub = Path("/var/www/reality-status/status.json")
    pub.parent.mkdir(parents=True, exist_ok=True)
    write_json(str(pub), status)
    write_json(cfg["healthcheck"]["status_file"], status)
    try:
        os.chmod(str(pub), 0o644)
        os.chmod(cfg["healthcheck"]["status_file"], 0o644)
    except OSError:
        pass


def run_once(cfg_path: str, force_id: str | None = None) -> int:
    cfg = load_config(cfg_path)
    hc = cfg["healthcheck"]
    log_file = hc["log_file"]
    state_path = hc["state_file"]
    timeout = float(hc.get("connect_timeout_seconds", 5))
    targets = enabled_targets(cfg)
    if not targets:
        log("ERROR no enabled camouflage targets", log_file)
        return 2

    probes = []
    chosen = None
    if force_id:
        for t in targets:
            if t.get("id") == force_id:
                host, port = parse_dest(t["dest"])
                pr = probe_tls(host, port, t["server_name"], timeout)
                probes.append({"id": t["id"], **pr})
                if pr["ok"]:
                    chosen = t
                break
        if chosen is None and force_id:
            log(f"ERROR force id={force_id} missing or probe failed", log_file)
            # still allow force if listed even if probe failed? Prefer fail-closed: no
            return 3
    else:
        for t in targets:
            host, port = parse_dest(t["dest"])
            pr = probe_tls(host, port, t["server_name"], timeout)
            probes.append({"id": t["id"], "priority": t.get("priority"), **pr})
            log(
                f"probe id={t['id']} sni={t['server_name']} ok={pr['ok']} "
                f"latency_ms={pr['latency_ms']} err={pr['error']}",
                log_file,
            )
            if pr["ok"] and chosen is None:
                chosen = t

    state = read_state(state_path)
    last_good = state.get("last_good")
    fail_closed = False

    if chosen is None:
        fail_closed = True
        log("ALL probes failed — FAIL_CLOSED (keep last_good if any)", log_file)
        if last_good:
            # reconstruct target dict from last_good
            chosen = {
                "id": last_good.get("id"),
                "server_name": last_good.get("server_name"),
                "dest": last_good.get("dest"),
                "priority": last_good.get("priority"),
                "enabled": True,
            }
        else:
            status = {
                "updated_at": utc_now(),
                "mode": "FAIL_CLOSED",
                "active": None,
                "probes": probes,
                "service_domains": cfg.get("service_domains"),
                "client_hint": "No healthy camouflage target; do not update client SNI.",
                "reality_port": cfg["listen"]["reality_port"],
                "address_hint": (cfg.get("client_sync") or {}).get("address_hint", "direct.example.com or <SERVER_IP>"),
            }
            publish_status(cfg, status)
            write_json(state_path, {"updated_at": utc_now(), "last_good": last_good, "mode": "FAIL_CLOSED"})
            return 4

    prev_id = (last_good or {}).get("id")
    switched = prev_id is not None and prev_id != chosen.get("id")
    if switched:
        log(f"FAILOVER {prev_id} -> {chosen.get('id')} sni={chosen.get('server_name')}", log_file)

    ok = apply_target(cfg, chosen, log_file)
    if not ok:
        return 5
    rewrite_subscribe(cfg, chosen, log_file)

    active = {
        "id": chosen.get("id"),
        "server_name": chosen.get("server_name"),
        "dest": chosen.get("dest"),
        "priority": chosen.get("priority"),
    }
    mode = "FAIL_CLOSED" if fail_closed else ("FAILOVER" if switched else "OK")
    status = {
        "updated_at": utc_now(),
        "mode": mode,
        "active": active,
        "probes": probes,
        "service_domains": [
            {"name": d.get("name"), "role": d.get("role"), "dns": d.get("dns")}
            for d in cfg.get("service_domains", [])
        ],
        "reality_port": cfg["listen"]["reality_port"],
        "address_hint": (cfg.get("client_sync") or {}).get("address_hint", "direct.example.com or <SERVER_IP>"),
        "client_hint": (
            "Client SNI/serverName MUST equal active.server_name. "
            "Re-fetch subscription after mode=FAILOVER."
        ),
        "fingerprint_hint": "chrome",
        "security": "reality",
        "flow": "xtls-rprx-vision",
        "network": "tcp",
    }
    publish_status(cfg, status)
    write_json(
        state_path,
        {
            "updated_at": utc_now(),
            "last_good": active if not fail_closed else last_good,
            "mode": mode,
        },
    )
    # If we kept last_good under fail-closed, do not overwrite last_good with failed pick
    if not fail_closed:
        write_json(
            state_path,
            {"updated_at": utc_now(), "last_good": active, "mode": mode},
        )
    return 0 if not fail_closed else 4


def main() -> int:
    ap = argparse.ArgumentParser(description="Reality camouflage health + apply")
    ap.add_argument("--config", default=CONFIG_DEFAULT)
    ap.add_argument("--force-id", default=None, help="Force a camouflage target id after probe")
    ap.add_argument("command", nargs="?", default="run", choices=["run", "status", "inventory"])
    args = ap.parse_args()
    if args.command == "inventory":
        cfg = load_config(args.config)
        print(json.dumps({"service_domains": cfg.get("service_domains"), "targets": cfg.get("reality_camouflage_targets")}, indent=2))
        return 0
    if args.command == "status":
        cfg = load_config(args.config)
        p = Path(cfg["healthcheck"]["status_file"])
        print(p.read_text(encoding="utf-8") if p.exists() else "{}")
        return 0
    return run_once(args.config, force_id=args.force_id)


if __name__ == "__main__":
    sys.exit(main())
