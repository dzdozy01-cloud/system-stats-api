# system-stats-api

A small JSON API combining fail2ban ban data (with GeoIP country lookups), vnstat bandwidth stats, and Watchtower update history into endpoints a dashboard widget can poll directly. Built for Glance, but usable anywhere that can consume JSON.

## Why

Rather than standing up a full observability stack for a handful of homelab numbers, this wraps a few CLI tools (fail2ban-client, vnstat, docker logs) and a GeoIP database lookup into a single lightweight HTTP service.

## Endpoints

GET /fail2ban-ips - currently banned IPs (sshd jail) with best-effort country codes via MaxMind GeoLite2.

GET /vnstat - bandwidth usage for today, this month, and all-time, in GB/TB.

GET /watchtower-updates - container update count from Watchtower's metrics endpoint.

GET /watchtower - recent update events, parsed directly from Watchtower's own container logs.

## Running

pip install -r requirements.txt
python3 system_stats_api.py

You'll need a MaxMind GeoLite2 Country database (free, requires a MaxMind account) for GeoIP lookups to work.

## Configuration

PORT (default 9191) - port to listen on
GEOIP_DB_PATH (default ./GeoLite2-Country.mmdb) - path to the GeoLite2 Country database
VNSTAT_INTERFACE (default eth0) - network interface to query with vnstat
WATCHTOWER_METRICS_URL (default http://localhost:8080/v1/metrics) - Watchtower metrics endpoint
WATCHTOWER_TOKEN (default empty) - bearer token for Watchtower's metrics API, if enabled
WATCHTOWER_CONTAINER_NAME (default watchtower) - container name to read logs from

## Requirements

fail2ban-client (may need sudo or group permissions), vnstat installed and already tracking your interface, Docker installed with permission to run docker logs, and a MaxMind GeoLite2 Country .mmdb file.
