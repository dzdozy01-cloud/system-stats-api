#!/usr/bin/env python3
"""
system-stats-api

A lightweight JSON API exposing fail2ban banned IPs with GeoIP country data,
vnstat bandwidth stats, and Watchtower update history for dashboard widgets.
"""

import http.server
import json
import os
import re
import subprocess

import geoip2.database

PORT = int(os.environ.get("PORT", 9191))
GEOIP_DB = os.environ.get("GEOIP_DB_PATH", "./GeoLite2-Country.mmdb")
NETWORK_INTERFACE = os.environ.get("VNSTAT_INTERFACE", "eth0")
WATCHTOWER_METRICS_URL = os.environ.get("WATCHTOWER_METRICS_URL", "http://localhost:8080/v1/metrics")
WATCHTOWER_TOKEN = os.environ.get("WATCHTOWER_TOKEN", "")
WATCHTOWER_CONTAINER_NAME = os.environ.get("WATCHTOWER_CONTAINER_NAME", "watchtower")


def get_fail2ban_ips():
    try:
        out = subprocess.check_output(["sudo", "fail2ban-client", "status", "sshd"], timeout=10).decode()
        m = re.search(r"Banned IP list:\s*(.*)", out)
        ips = m.group(1).split() if m else []
        results = []
        try:
            reader = geoip2.database.Reader(GEOIP_DB)
            for ip in ips:
                try:
                    country = reader.country(ip).country.iso_code or "??"
                except Exception:
                    country = "??"
                results.append({"ip": ip, "country": country})
            reader.close()
        except Exception:
            results = [{"ip": ip, "country": "??"} for ip in ips]
        return {"banned": results}
    except Exception as e:
        return {"error": str(e)}


def get_vnstat():
    try:
        out = subprocess.check_output(["vnstat", "-i", NETWORK_INTERFACE, "--json"], timeout=10)
        data = json.loads(out)
        iface = data["interfaces"][0]
        day = iface["traffic"]["day"][-1] if iface["traffic"]["day"] else {"rx": 0, "tx": 0}
        month = iface["traffic"]["month"][-1] if iface["traffic"]["month"] else {"rx": 0, "tx": 0}
        total = iface["traffic"]["total"]

        def fmt(gb):
            return f"{round(gb / 1024, 2)} TB" if gb >= 1000 else f"{round(gb, 2)} GB"

        today_rx = day["rx"] / 1073741824
        today_tx = day["tx"] / 1073741824
        month_rx = month["rx"] / 1073741824
        month_tx = month["tx"] / 1073741824

        return {
            "today_rx_gb": round(today_rx, 2),
            "today_tx_gb": round(today_tx, 2),
            "month_rx_gb": round(month_rx, 2),
            "month_tx_gb": round(month_tx, 2),
            "total_rx_gb": round(total["rx"] / 1073741824, 2),
            "total_tx_gb": round(total["tx"] / 1073741824, 2),
            "today_rx_fmt": fmt(today_rx),
            "today_tx_fmt": fmt(today_tx),
            "month_rx_fmt": fmt(month_rx),
            "month_tx_fmt": fmt(month_tx),
        }
    except Exception as e:
        return {"error": str(e)}


def get_watchtower_count():
    try:
        headers = ["-H", f"Authorization: Bearer {WATCHTOWER_TOKEN}"] if WATCHTOWER_TOKEN else []
        text = subprocess.check_output(["curl", "-s", *headers, WATCHTOWER_METRICS_URL], timeout=10).decode()
        m = re.search(r"^watchtower_containers_updated\s+(\d+)", text, re.MULTILINE)
        count = int(m.group(1)) if m else 0
        return {"count": count}
    except Exception as e:
        return {"count": 0, "error": str(e)}


def get_watchtower_updates():
    try:
        out = subprocess.check_output(
            ["docker", "logs", "--since", "24h", "--timestamps", WATCHTOWER_CONTAINER_NAME],
            stderr=subprocess.STDOUT, timeout=15,
        ).decode()
        kv_pattern = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
        updates = []
        for line in out.splitlines():
            if "level=info" not in line:
                continue
            fields = {}
            for k, v in kv_pattern.findall(line):
                fields[k] = v.strip('"')
            msg = fields.get("msg", "")
            if "container" in fields and re.search(r"new image|updat", msg, re.IGNORECASE):
                ts_match = re.match(r"^(\S+)", line)
                updates.append({
                    "time": ts_match.group(1) if ts_match else fields.get("time", ""),
                    "container": fields.get("container", ""),
                    "image": fields.get("image", ""),
                    "msg": msg,
                })
        updates.sort(key=lambda e: e["time"], reverse=True)
        return {"updates": updates}
    except Exception as e:
        return {"updates": [], "error": str(e)}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/fail2ban-ips":
            result = get_fail2ban_ips()
        elif self.path == "/vnstat":
            result = get_vnstat()
        elif self.path == "/watchtower-updates":
            result = get_watchtower_count()
        elif self.path == "/watchtower":
            result = get_watchtower_updates()
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
