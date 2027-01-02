# FireSight

> Self-hosted **firewall log analyzer** and syslog dashboard for UniFi routers.
> One container. No external services. SQLite + FTS5 under the hood for fast
> search even on weeks of logs.

<p align="center">
  <img src="screenshots/overview.png" alt="FireSight overview dashboard" width="900" />
</p>

FireSight acts as a **syslog server** for your UniFi Dream Router / UDM / UXG /
Cloud Gateway. It parses UniFi's firewall, STA-tracker and internal events,
enriches external IPs with country / ASN / threat-level data, and serves a
dark NOC-style web UI with first-class full-text search.

It's designed to run as a **single Docker container on Unraid** with one
volume — and nothing else.

---

## Table of contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Architecture](#architecture)
- [Install — Unraid (Community Apps)](#install--unraid-community-apps)
- [Install — Docker / Docker Compose](#install--docker--docker-compose)
- [Configure your UniFi router](#configure-your-unifi-router)
- [First login](#first-login)
- [Timezone handling](#timezone-handling)
- [UniFi API (optional, read-only)](#unifi-api-optional-read-only)
- [Threat intelligence](#threat-intelligence)
- [Retention & cleanup](#retention--cleanup)
- [JSONL firewall export](#jsonl-firewall-export)
- [Environment variables](#environment-variables)
- [Updating](#updating)
- [Development](#development)
- [License](#license)

---

## Features

- **Syslog UDP/514 listener** for UniFi devices (RFC3164 + CEF).
- **Firewall view** — parsed `[WAN_LOCAL]`, `[LAN_IN]`, … rules, action chips,
  per-row country flag + threat level, red banner on `deny` / `drop` /
  `reject` / `block`, pause/resume so your search view doesn't get yanked
  out from under you. **IPS/IDS alerts** (`UNIFIcategory=Security` +
  `UNIFIipsSignature`/`UNIFIrisk`) are highlighted with a red row accent, an
  `IPS` badge, signature/risk summary and a top-of-page alert banner.
- **Analytics view** — top external sources, repeat offenders, new external
  sources in the last 24 h, top destination ports and per-rule hit counts over
  the selected time range, with throttled GeoIP/threat badges. Includes
  week-over-week deltas vs the previous equal-length window, new source
  countries, per-port change percentages and an **Allowed traffic to risky
  external IPs** section (ALLOW rows reaching blocklisted or high-confidence
  destinations; known IPs excluded) once ALLOW logging is enabled.
- **IP drilldown** — click any external IP (Firewall, Analytics) to open a
  side panel with GeoIP/ASN/organisation/reverse DNS, AbuseIPDB score, feed
  sources, event stats, top destination ports, recent events and a one-click
  *Mark as known / trusted* action.
- **Threat map** — world map coloured by blocked vs allowed external traffic
  per country (CC0 public-domain map data), with all/blocked/allowed modes and
  a top-countries list.
- **New devices** — devices first seen in the DB (WiFi auth, DHCP, firewall
  client MACs, internal events, IP history) with IEEE OUI vendor lookup
  (30-day cached CSV) and one-click *Mark known*.
- **Firewall policies** — read-only UniFi Network firewall-policy inventory
  (via an optional UniFi API key on the integration v1 endpoint) with logged
  hit counts and a warning listing enabled ALLOW policies that still have
  logging disabled.
- **Config changes** — timeline of UniFi `config_modified` audit events (who
  changed what and when) with text search.
- **Saved hunts** — save the Firewall filter state as a named preset, share it
  through URL query parameters, and jump to built-in hunts (SSH, Telnet, SMB,
  high-threat sources, allowed HTTPS).
- **Known / trusted targets** — IPs, CIDRs and MACs excluded from threat
  counts, analytics, risky-allowed, new-country stats and the new-device radar
  (still visible in raw logs). Manage them in Settings or from an IP/device
  panel.
- **Client drilldown** — click a client (Firewall, Internal or Overview top
  clients) to open a side panel with firewall events for that client (by MAC
  or any known IP), unified Wi-Fi/hostapd/CEF event timeline, DHCP lease
  history, IP history and live throughput.
- **Internal view** — Wi-Fi client lifecycle (connect / disconnect / roam / auth
  ok / auth fail), CEF client + admin audit events ("Network Accessed"), DHCP
  leases and STA-TRACKER events merged into one timeline, with a category
  chart driven by the global time range.
- **Events view** — high-level event timeline with severity colouring.
- **Logs view** — full-text search over raw syslog via SQLite FTS5, with a
  dedicated *messages-per-minute* chart driven by the global time range.
- **Raw syslog view** — paste-friendly inspector for any single message.
- **Overview** — wired/wireless client counts (from UniFi API), per-minute
  firewall + internal event charts, donut breakdown of firewall actions /
  internal categories / external-IP threat level, parsing-health widget.
- **GeoIP & threat enrichment** — `ip-api.com` for country/ASN,
  [AbuseIPDB](https://www.abuseipdb.com/) for reputation, and **offline**
  IP/CIDR feeds (FireHOL, Spamhaus) matched in SQLite. A background worker
  automatically enriches external IPs seen in `firewall_events` (GeoIP +
  AbuseIPDB `/check` inside a configurable hourly budget; local feed hits skip
  AbuseIPDB) so data is warm before you open any page or export.
- **Retention** — by age, by firewall-age, and by hard DB size cap, with
  scheduled `VACUUM`.
- **Noise filter** — on by default; ships patterns for known UniFi chatter
  (systemd `hostapd-global-check`, `earlyoom` memory stats, RRM scans, Wi-Fi
  driver `FWLOG` stats, mcad station stats, syslog-ng reloads, hostapd
  crypto-handshake detail) so they never reach the DB. Add your own regexes
  in Settings.
- **JSONL export** — optional one-JSON-object-per-line log of enriched
  firewall events for CrowdSec / Wazuh / Graylog, with action, direction and
  minimum-threat-score filters, duplicate-packet collapsing, and size/age
  rotation.
- **Parsing health** — counts of accepted / rejected / TZ-skewed / CEF-failed
  events over time so you notice when something stops parsing.
- **Auth** — session cookie, forced password change on first login.

## Screenshots

| Overview | Firewall |
| --- | --- |
| ![Overview](screenshots/overview.png) | ![Firewall](screenshots/firewall.png) |

| Internal | Events |
| --- | --- |
| ![Internal](screenshots/internal.png) | ![Events](screenshots/events.png) |

| Logs (FTS5) | Raw syslog |
| --- | --- |
| ![Logs](screenshots/logs.png) | ![Raw syslog](screenshots/raw.png) |

## Architecture

```
┌─────────────────────── firesight ───────────────────────┐
│  UDP :514   → parser → enrich → SQLite (WAL + FTS5)     │
│  HTTP :8095 → REST + WS + static React UI               │
│  worker     → UniFi controller poll (read-only, 10s)    │
│  worker     → threat-feed refresh (FireHOL/Spamhaus)    │
│  volume     → /data  (unifi.db + config.json)           │
└─────────────────────────────────────────────────────────┘
```

Frontend: React + TanStack Router + Tailwind v4 + Recharts.
Runtime: Node 22, Fastify, `better-sqlite3`, native `dgram` for UDP,
`undici` for the UniFi API (self-signed cert tolerated).

---

## Install — Unraid (Community Apps)

FireSight ships as a Community Apps template.

1. In Unraid: **Apps** → search for **FireSight** → click **Install**.
2. Confirm the default ports and `Appdata` path
   (`/mnt/user/appdata/firesight`).
3. Set **TZ** to your router's timezone (e.g. `Europe/Stockholm`). UniFi
   syslog timestamps have no timezone field — if this is wrong, your logs
   will appear 1–14 hours off. See [Timezone handling](#timezone-handling).
4. Click **Apply**. The container will boot, bind UDP/514, and serve the UI
   on `http://<unraid-ip>:8095`.

> Network mode is **host** by default so the syslog source IP matches the
> real UniFi device. If you need bridge mode, expose `8095/tcp` and
> `514/udp` and accept that every message will look like it came from the
> Docker gateway.

If you maintain your own Unraid Community Apps repository fork, point it at
[`unraid/ca_profile.xml`](unraid/ca_profile.xml) and
[`unraid/templates/firesight.xml`](unraid/templates/firesight.xml).

## Install — Docker / Docker Compose

### Docker run

```bash
docker run -d --name firesight \
  --network host \
  -e TZ=Europe/Stockholm \
  -v /mnt/user/appdata/firesight:/data \
  --restart unless-stopped \
  ghcr.io/tjindarr/unifi-insights-hub:latest
```

Without host networking:

```bash
docker run -d --name firesight \
  -p 8095:8095/tcp -p 514:514/udp \
  -e TZ=Europe/Stockholm \
  -v /mnt/user/appdata/firesight:/data \
  --restart unless-stopped \
  ghcr.io/tjindarr/unifi-insights-hub:latest
```

### docker-compose

See [`docker-compose.example.yml`](docker-compose.example.yml).

```bash
docker compose -f docker-compose.example.yml up -d
```

### Build locally

```bash
git clone https://github.com/Tjindarr/unifi-insights-hub.git
cd unifi-insights-hub
docker build -t firesight:local .
```

---

## Configure your UniFi router

In the UniFi console:

1. **Settings → System → Remote Logging / Remote Syslog**
2. Enable forwarding to your Unraid IP, **UDP**, port **514**.
3. Enable as many categories as you want (firewall is the most useful).

Within ~10 seconds you'll see events in **Logs** and **Firewall**.

### Enable syslog on the built-in firewall rules

To see both outbound internet traffic and inbound connection attempts, turn
on logging for UniFi's two default firewall rules:

1. **Settings → Security → Firewall & Port Forwarding**
2. Open the rule named **Allow All Traffic** (this is the default rule that
   lets all internal traffic go out to the internet).
3. Click **Edit** → enable **Syslog** → **Save**.
4. Open the rule named **Block All Traffic** (this is the default rule that
   blocks all incoming traffic on the external address).
5. Click **Edit** → enable **Syslog** → **Save**.

With these two rules logging, FireSight will show every connection your
clients make to the internet and every inbound probe blocked by the router.

### Read-only UniFi user (optional but recommended)



For client-name resolution in firewall logs and wired/wireless counts on the
Overview, create a UniFi **local** read-only admin:

1. UniFi console → **Admins & Users → Admins → Add Admin**
2. Choose **Restrict to local access only** and role **View Only**.
3. In FireSight → **Settings → UniFi controller**, enter the host
   (`192.168.1.1`), site (`default`), username, password.

The API poller is disabled if you leave these blank. The syslog half works
fine without it.

## First login

Default credentials are `admin` / `admin`. You'll be forced to set a new
password on first login. The session cookie is signed with a per-instance
secret stored in `/data/config.json`.

## Timezone handling

UniFi syslog uses RFC3164, which **has no timezone field**. The parser
interprets timestamps in the container's local timezone — so you must set
`TZ` to whatever your router is configured for.

```bash
docker run … -e TZ=Europe/Stockholm …
```

On Unraid, set the `TZ` variable on the template (default
`Europe/Stockholm`). You can also nudge by minutes in
**Settings → Time correction** without restarting the container.

## UniFi API (optional, read-only)

When configured, the API poller runs every 10 seconds and caches:

- Clients (for MAC → hostname / alias resolution).
- Device status (gateway / AP / switch).
- WAN counters.

All credentials live in `/data/config.json`, never in env vars after the
first launch. Rotate by editing in the UI; restart not required.

An optional **API key** (UniFi Network → Settings → Control Plane →
Integrations → Create API key, read-only) is used only for the Policies page:
FireSight calls the integration v1 firewall-policy endpoint with
`X-API-Key` and caches the result for 5 minutes. It is stored in
`config.json`, never returned to the browser, and the classic cookie/session
poller is unchanged.

## Threat intelligence

- **GeoIP** lookups via `ip-api.com` (free, batched, cached; country, city,
  ISP, ASN, organisation and reverse DNS).
- **AbuseIPDB** — paste an API key in **Settings → AbuseIPDB** to colour
  rows by abuse confidence score. The key also enables the daily
  AbuseIPDB Blacklist feed (one request/day, separate from `/check`).
- **Offline feeds** — FireHOL Level 1, Spamhaus DROP and IPsum level 4
  (aggregated from many public lists, no API key) are pulled daily and
  matched against firewall events using IP/CIDR ranges stored in SQLite.
  No outbound calls per packet. IPsum levels 3 (higher coverage) and 5
  (more conservative) plus extra feeds can be toggled in Settings.
- **Quota-friendly enrichment** — cached lookups last `cacheTtlDays`
  (default 30 days) and only blocked external sources are sent to
  AbuseIPDB (allowed outbound destinations get GeoIP only), prioritised by
  hit count. While background enrichment is on, the Firewall page never
  spends AbuseIPDB quota itself. The worker respects `X-RateLimit-Remaining`
  / `-Reset` headers and `Retry-After` on 429, and uses the separate free
  `/check-block` allowance (100 requests/day, one per /24 when ≥2 queued
  IPs share it; free-plan blocks cover a 30-day report window) before
  falling back to per-IP `/check` within the hourly budget
  (`autoEnrichMaxPerHour`, default 40).

## Retention & cleanup

Three layered policies (configurable from **Settings**):

| Policy | Default | What it does |
| --- | --- | --- |
| `retentionDays` | 30 | Drops `syslog` rows older than N days. |
| `retentionFirewallDays` | 30 | Drops parsed `firewall_events` separately. |
| `maxDbMb` | 2048 | Hard ceiling on on-disk DB size. Oldest rows pruned to fit. |

Cleanup runs every `intervalMin` (default 60). `VACUUM` runs every
`vacuumHours` (default 24) to actually return freed pages to the
filesystem. A **Run cleanup now** button lives in Settings and at
`POST /api/retention/run`.

## JSONL firewall export

Optional, off by default. When enabled (Settings → **Firewall event log
export**), FireSight tails `firewall_events` and appends one JSON object per
line to `/data/logs/firewall-events.jsonl` for external tools such as CrowdSec,
Wazuh or Graylog. It is passive and local: no blocking, no external calls at
export time, and no AbuseIPDB quota is spent — threat fields come from the
local blocklist cache and already-cached scores.

```json
{
  "schema": "firesight.firewall-event.v1",
  "kind": "iptables",
  "event_id": 4211,
  "ts": 1798884248000,
  "time": "2027-01-02T10:04:08.000Z",
  "count": 1,
  "action": "deny",
  "direction": "inbound",
  "rule": "Block All Traffic",
  "rule_tag": "WAN_LOCAL",
  "src_ip": "162.219.178.250",
  "src_port": 24314,
  "dst_ip": "83.253.187.68",
  "dst_port": 23,
  "proto": "TCP",
  "src_zone": "wan",
  "dst_zone": "router",
  "src_interface": "eth3",
  "dst_interface": null,
  "client_mac": null,
  "client_name": null,
  "event_type": null,
  "message_type": null,
  "reason": null,
  "threat": {
    "level": "high",
    "score": 100,
    "external_ip": "162.219.178.250",
    "abuseipdb_confidence": null,
    "abuseipdb_reports": null,
    "sources": ["firehol_level1"],
    "feed_sources": ["firehol_level1"]
  }
}
```

Field notes:

| Field | Meaning |
| --- | --- |
| `kind` | `iptables` for classic firewall-syslog rows, `cef` for UniFi Network 10.x CEF zone-firewall events |
| `count` | Number of identical per-packet rows collapsed into this line (same second + fields); `1` when unique or collapsing is off |
| `direction` | `inbound` / `outbound` / `internal` / `unknown`, from the rule chain (e.g. `WAN_LOCAL` → inbound), explicit CEF zones, or address heuristics |
| `src_zone` / `dst_zone` | Verbatim UniFi zones for Network 10.x CEF events (e.g. `IoT` → `External`); for classic iptables logs derived from the chain (`wan` → `router`, `lan` → `wan`, …) |
| `rule_tag` | Chain / numeric rule tag (`WAN_LOCAL`), while `rule` is the friendly rule name |
| `threat.score` | 0–100; 100 for a local blocklist hit, otherwise the cached AbuseIPDB confidence, `null` when no data |
| `threat.abuseipdb_confidence` | Real cached AbuseIPDB confidence only — a blocklist hit is never written here as a fake 100 |
| `threat.feed_sources` / `threat.sources` | Which local feeds flagged the external IP, and the combined list of intel sources |

Filters live in Settings and are saved in `/data/config.json`:

| Setting | Default | Purpose |
| --- | --- | --- |
| `enabled` | `false` | Master switch |
| `dir` / `fileName` | `/data/logs` / `firewall-events.jsonl` | Output location (must be under `/data`) |
| `actions` | `[]` (all) | Include only these actions, e.g. `["deny","reject"]` |
| `directions` | `[]` (all) | Include only these directions, e.g. `["inbound"]` |
| `minThreatScore` | `0` | Drop events with an unknown score or one below this value |
| `maxFileMb` | `10` | Rotate when the next line would exceed this size |
| `maxFiles` | `5` | Total files kept (current + `.1`, `.2`, …) |
| `retentionDays` | `30` | Delete rotated files older than this (`0` = keep forever) |
| `collapseDuplicates` | `true` | Merge identical per-packet rows into one line with `count` |

The exporter keeps its cursor in `/data/logs/.firesight-export-cursor.json`,
so restarts resume without gaps or duplicates; while the export is disabled
the cursor still advances, so re-enabling only exports new events. Status is
visible in Settings and at `GET /api/export/status`. Wi-Fi `STA-TRACKER`
association rows (which share the `firewall_events` table for legacy reasons)
are never exported — only real firewall decisions are.

Identical per-packet rows from the same timestamp (same kind/action/direction/
rule/IPs/ports/proto/zones/MAC) are collapsed into a single line whose `count`
is the number of rows merged (`event_id` is the first row's id). Disable with
`collapseDuplicates: false` (or `LOG_EXPORT_COLLAPSE_DUPLICATES=false`) to emit
one line per packet with `count: 1`.

CrowdSec example (file acquisition):

```yaml
filenames:
  - /var/log/firesight/firewall-events.jsonl
labels:
  type: firesight
```

The threat fields only reflect data FireSight already has: enable the offline
feeds (and optionally view the Firewall page or configure AbuseIPDB) to
populate them. Events for IPs with no cached data still export, with
`threat.level = "unknown"`.

> **Internal events API**: `GET /api/internal/events?since&until&limit&category&q`
> returns the merged Wi-Fi/CEF/hostapd/STA-tracker/DHCP timeline (rows carry
> `source`, `event_type`, `outcome`, `category` = `connect` | `disconnect` |
> `auth-success` | `auth-failure` | `roam` | `other`, client fields and
> `raw_json`). `GET /api/internal/buckets` returns the category histogram used
> by the chart. Non-firewall CEF client/audit events and hostapd client
> lifecycle lines are parsed into `internal_events`; STA-tracker blobs and
> DHCP leases stay in `wifi_auth_events` / `dhcp_leases` and are merged at read
> time.
>
> **Analytics API**: `GET /api/analytics?rangeMs=...` (or `since`/`until`)
> returns `totals`, `topTalkers`, `repeatOffenders`, `topPorts`, `topRules` and
> `newSources` (external first seen within 24 h), decorated with cached
> `cc`/`country`/`abuseScore` and `feedSources`.
>
> **Enrichment worker**: `GET /api/enrichment/status` shows queue sizes,
> lookups used in the last hour (`autoEnrichMaxPerHour`, default 40), last run
> and the shared AbuseIPDB quota state. Configure in Settings → Threat
> intelligence (`autoEnrich`, `autoEnrichMaxPerHour`).
>
> **Client drilldown**: `GET /api/clients/:mac/details` now also returns
> `dhcpLeases`, a unified `wifiEvents` timeline (STA + hostapd + CEF) and
> `firewallEvents` (matched by MAC or any IP in the client's IP history).
> Clicking a client in Firewall / Internal / Overview opens the drilldown panel.

## Environment variables

Almost everything is configurable from the UI and persisted in
`/data/config.json`. Env vars only **seed** the file on first launch.

| Variable | Default | Purpose |
| --- | --- | --- |
| `TZ` | container default | Timezone used to interpret RFC3164 syslog timestamps |
| `HTTP_PORT` | `8095` | HTTP port for the dashboard |
| `SYSLOG_UDP_PORT` | `514` | UDP port the syslog listener binds to |
| `DB_PATH` | `/data/unifi.db` | SQLite database path |
| `CONFIG_PATH` | `/data/config.json` | Persistent settings file |
| `DASH_USER` | `admin` | Seed username (first launch only) |
| `DASH_PASSWORD` | `admin` | Seed password (forced change on first login) |
| `SESSION_MAX_AGE_DAYS` | `7` | Session cookie lifetime in days (1–3650) |
| `DISABLE_AUTH` | `false` | Set to `true` to disable built-in login and API/WebSocket auth (for use behind an authenticating reverse proxy such as Nginx + Organizr) |
| `RETENTION_DAYS` | `30` | Seed retention for syslog |
| `RETENTION_FIREWALL_DAYS` | `RETENTION_DAYS` | Seed retention for firewall events |
| `RETENTION_MAX_DB_MB` | `2048` | Seed hard cap on DB size |
| `RETENTION_INTERVAL_MIN` | `60` | Seed cleanup interval |
| `RETENTION_VACUUM_HOURS` | `24` | Seed VACUUM interval |
| `LOG_EXPORT_ENABLED` | `false` | Seed JSONL export switch |
| `LOG_EXPORT_DIR` | `/data/logs` | Seed export directory (under `/data`) |
| `LOG_EXPORT_FILE` | `firewall-events.jsonl` | Seed export file name |
| `LOG_EXPORT_MIN_THREAT` | `0` | Seed minimum threat score filter |
| `LOG_EXPORT_MAX_FILE_MB` | `10` | Seed rotation size |
| `LOG_EXPORT_MAX_FILES` | `5` | Seed kept file count |
| `LOG_EXPORT_RETENTION_DAYS` | `30` | Seed rotated-file age limit |
| `LOG_EXPORT_COLLAPSE_DUPLICATES` | `true` | Seed duplicate-packet collapsing |
| `AUTO_ENRICH` | `true` | Background enrichment worker on/off (seed) |
| `AUTO_ENRICH_MAX_PER_HOUR` | `40` | AbuseIPDB `/check` budget per hour for the worker (seed) |
| `THREAT_CACHE_TTL_DAYS` | `30` | Seed GeoIP/AbuseIPDB cache lifetime in days |
| `ABUSEIPDB_CHECK_BLOCK_PER_DAY` | `100` | Seed daily `/check-block` cap (one per /24; free tier allows 100; 0 disables) |

## Container image & releases

Images are built and published automatically by
[`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml)
to **GitHub Container Registry**:

```
ghcr.io/tjindarr/unifi-insights-hub:latest
```

Triggers:

| Event | Tags produced |
| --- | --- |
| Push to `main` | `latest`, `main-<sha>` |
| Push of a `vX.Y.Z` git tag | `vX.Y.Z`, `X.Y`, `X`, `latest` |
| Manual `workflow_dispatch` | `latest` |

All images are multi-arch (`linux/amd64` + `linux/arm64`) so they run on
Unraid x86_64 boxes and on ARM hosts. The Unraid Community Apps template
([`unraid/templates/firesight.xml`](unraid/templates/firesight.xml)) pins
the `latest` tag, so cutting a release is just:

```bash
git tag v1.2.3
git push --tags
```

GitHub Actions builds, pushes, and Unraid users get the update through
**Apps → Check for Updates**.

### One-time GHCR setup

The workflow uses the built-in `GITHUB_TOKEN` (no PAT needed). After the
first successful run, open the package on GHCR and set its visibility to
**Public** so Unraid users can pull it without authentication.

## Updating

Unraid: **Apps → Installed Apps → Check for Updates → Update**.

Docker:

```bash
docker pull ghcr.io/tjindarr/unifi-insights-hub:latest
docker rm -f firesight
# re-run your `docker run …` command
```

The SQLite schema is migrated automatically on boot.

## Development

```bash
# frontend (Vite, mock-data only)
bun install
bun run dev          # http://localhost:8080

# backend (real syslog + UniFi)
cd server
npm install
DASH_USER=admin DASH_PASSWORD=admin npm start
```

The frontend proxies `/api` and `/ws` to `http://localhost:8095`. When
backend endpoints are unreachable the UI falls back to anonymized mock data
so every screen is designable without a real router.

## License

MIT — see [LICENSE](LICENSE).
