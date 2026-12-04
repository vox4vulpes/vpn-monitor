#!/usr/bin/env python3
"""External VPN monitor (runs in GitHub Actions).

Checks the real user-facing chain from a clean network, plus Jade health,
and sends Telegram alerts + manages GitHub incident issues on state changes.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

import requests

EXIT_IP = os.environ.get("EXIT_IP", "45.15.178.27")
PANEL = os.environ.get("PANEL_URL", "https://qq.qqwrd.com:8443/")
SUB = os.environ.get("Q1_SUB_URL", "")
WEB = os.environ.get("WEB_URL", "https://qq.qqwrd.com/")
HEALTH_URL = os.environ.get("HEALTH_URL", "")
TROJAN_URL = os.environ.get("TROJAN_URL", "")
TG_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
TG_CHAT = os.environ.get("TELEGRAM_CHAT", "-1005677124269")
GH_TOKEN = os.environ.get("GITHUB_TOKEN", "")
REPO = os.environ.get("GITHUB_REPOSITORY", "")
XRAY_VER = os.environ.get("XRAY_VERSION", "24.12.31")

ONLY = [a for a in sys.argv[1:] if not a.startswith("-")]
results = {}


def rec(name, ok, detail):
    results[name] = {"ok": bool(ok), "detail": str(detail)}


def check_http(name, url):
    for attempt in range(2):
        try:
            r = requests.get(url, timeout=20)
            ok = r.status_code < 500
            if ok or attempt == 1:
                rec(name, ok, f"HTTP {r.status_code}, {len(r.content)}b")
                return
        except Exception as e:
            if attempt == 1:
                rec(name, False, f"{type(e).__name__}: {e}")
                return
        time.sleep(3)


def check_sub():
    if not SUB:
        rec("subscription", False, "Q1_SUB_URL not set")
        return
    try:
        r = requests.get(SUB, timeout=20)
        rec("subscription", r.status_code == 200 and len(r.content) > 0,
            f"HTTP {r.status_code}, {len(r.content)}b")
    except Exception as e:
        rec("subscription", False, f"{type(e).__name__}: {e}")


def check_health():
    if not HEALTH_URL:
        rec("healthz", False, "HEALTH_URL not set")
        return
    try:
        r = requests.get(HEALTH_URL, timeout=20)
        if r.status_code != 200:
            rec("healthz", False, f"HTTP {r.status_code}")
            return
        d = r.json()
        bad = []
        p = d.get("ports", {})
        for k in ("tcp_443", "tcp_8443", "udp_51820", "udp_51821"):
            if not p.get(k):
                bad.append(f"port {k}=down")
        ct = d.get("conntrack") or {}
        if ct.get("max") and ct.get("count", 0) / ct["max"] > 0.8:
            bad.append(f"conntrack {ct['count']}/{ct['max']} >80%")
        mem = d.get("mem") or {}
        if mem.get("avail_kb") is not None and mem["avail_kb"] < 100000:
            bad.append(f"mem avail {mem['avail_kb']}kB <100MB")
        disk = d.get("disk") or {}
        if disk.get("free") is not None and disk["free"] < 500 * 1024 * 1024:
            bad.append(f"disk free {disk['free'] // 1024 // 1024}MB <500MB")
        age = d.get("wg1_handshake_age_s")
        if age is not None and age > 600:
            bad.append(f"wg1 handshake {age}s >600s")
        rec("healthz", not bad,
            "; ".join(bad) if bad else
            f"ok ct={ct.get('count')}/{ct.get('max')} hop={d.get('hop')}")
    except Exception as e:
        rec("healthz", False, f"{type(e).__name__}: {e}")


def parse_trojan(url):
    from urllib.parse import urlparse, parse_qs
    u = urlparse(url)
    q = parse_qs(u.query)
    return (u.username or ""), u.hostname, (u.port or 443), \
        (q.get("sni") or [u.hostname])[0]


def setup_xray(dirpath):
    exe = os.path.join(dirpath, "xray")
    if os.path.exists(exe):
        return exe
    url = (f"https://github.com/XTLS/Xray-core/releases/download/"
           f"v{XRAY_VER}/Xray-linux-64.zip")
    zpath = os.path.join(dirpath, "xray.zip")
    with requests.get(url, timeout=90) as r:
        r.raise_for_status()
        with open(zpath, "wb") as f:
            f.write(r.content)
    with zipfile.ZipFile(zpath) as z:
        z.extractall(dirpath)
    os.chmod(exe, 0o755)
    return exe


def check_e2e():
    if not TROJAN_URL:
        rec("e2e_trojan", False, "TROJAN_URL not set")
        return
    try:
        pw, host, port, sni = parse_trojan(TROJAN_URL)
        tmp = tempfile.mkdtemp(prefix="xray-")
        exe = setup_xray(tmp)
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808,
                          "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"protocol": "trojan",
                           "settings": {"servers": [{"address": host,
                                                     "port": port,
                                                     "password": pw}]},
                           "streamSettings": {"network": "tcp",
                                              "security": "tls",
                                              "tlsSettings": {"serverName": sni}}}],
        }
        cfgp = os.path.join(tmp, "c.json")
        with open(cfgp, "w") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen([exe, "run", "-c", cfgp],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            for _ in range(30):
                try:
                    s = socket.create_connection(("127.0.0.1", 10808), timeout=1)
                    s.close()
                    break
                except Exception:
                    time.sleep(1)
            ip = ""
            for _attempt in range(3):
                try:
                    r = requests.get("https://ipinfo.io/ip", timeout=25,
                                     proxies={"https": "socks5h://127.0.0.1:10808"})
                    ip = r.text.strip()
                    if ip == EXIT_IP:
                        break
                except Exception:
                    pass
                time.sleep(3)
            rec("e2e_trojan", ip == EXIT_IP, f"exit={ip} expected={EXIT_IP}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    except Exception as e:
        rec("e2e_trojan", False, f"{type(e).__name__}: {e}")


def telegram(text):
    if not (TG_TOKEN and TG_CHAT):
        return
    try:
        requests.post(f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
                      data={"chat_id": TG_CHAT, "text": text}, timeout=20)
    except Exception:
        pass


def gh(method, path, **kw):
    if not (GH_TOKEN and REPO):
        return None
    h = {"Authorization": f"Bearer {GH_TOKEN}",
         "Accept": "application/vnd.github+json"}
    try:
        return requests.request(method,
                                f"https://api.github.com/repos/{REPO}{path}",
                                headers=h, timeout=20, **kw)
    except Exception:
        return None


def open_incident():
    r = gh("GET", "/issues?state=open&labels=incident&per_page=1")
    if r is not None and r.ok:
        arr = r.json()
        return arr[0] if arr else None
    return None


def report():
    fails = {k: v for k, v in results.items() if not v["ok"]}
    body = "\n".join(f"{'✅' if v['ok'] else '❌'} {k}: {v['detail']}"
                     for k, v in results.items())
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        try:
            with open(summ, "a") as f:
                f.write("## VPN monitor\n\n" + body + "\n")
        except Exception:
            pass
    print(body)
    inc = open_incident()
    if fails:
        if inc is None:
            telegram("🔴 VPN monitor: сбой\n" + body)
            gh("POST", "/issues", json={
                "title": "🔴 VPN monitor: сбой",
                "body": "Автоматически открыто монитором.\n\n```\n" + body + "\n```",
                "labels": ["incident"]})
    else:
        if inc is not None:
            telegram("🟢 VPN monitor: восстановлено")
            gh("POST", f"/issues/{inc['number']}/comments",
               json={"body": "✅ Восстановлено.\n\n```\n" + body + "\n```"})
            gh("PATCH", f"/issues/{inc['number']}", json={"state": "closed"})
    hc = os.environ.get("HC_MONITOR_URL", "")
    if hc:
        try:
            requests.get(hc, timeout=10)
        except Exception:
            pass
    return 1 if fails else 0


def main():
    checks = {
        "panel": lambda: check_http("panel", PANEL),
        "web": lambda: check_http("web", WEB),
        "subscription": check_sub,
        "healthz": check_health,
        "e2e_trojan": check_e2e,
    }
    for name, fn in checks.items():
        if ONLY and name not in ONLY:
            continue
        fn()
    sys.exit(report())


if __name__ == "__main__":
    main()
