# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.1] - 2026-12-20

### Fixed
- **Mobile retest fixes**: on phones the panels now flow and scroll with
  the page over the fixed globe instead of fixed overlays — the smart-alert
  toast is a compact in-flow sticky bar (one at a time, closable,
  auto-dismisses after 6s) that no longer covers the legend or the globe,
  all six control buttons fit in a wrapping 3 x 2 grid instead of a
  sideways-scrolling row that looked cut off, and the events table scrolls
  sideways inside its own container with a pinned header row and process
  column.
- **Mobile layout**: smart alerts now have a close button (one toast at a
  time on phones, Escape dismisses), the timeline bar wraps so
  **Back to Live** stays reachable, and the HUD header/controls fit narrow
  screens instead of clipping.
- **Active Links** (and Countries / High-Risk / country list) now count
  only layer-visible connections.
- **Empty globe**: pinned globe.gl/three-globe CDN versions, guarded globe
  creation so a CDN failure shows a fallback instead of killing the page,
  graticules/atmosphere/solid tint keep the sphere visible while the earth
  texture loads or if it fails, invalid coordinates are filtered, and the
  globe resizes with the viewport.

## [1.1.0] - 2026-12-20

### Added
- **STIX 2.1 export** (`stix_export.py`, `GET /api/export/stix`): indicator
  + observed-data + relationship bundle per suspicious connection for
  MISP/OpenCTI/TAXII ingestion, deterministic IDs, no PID/home/tokens.

## [1.0.0] - 2026-12-20

First packaged platform release, together with
[ai-soc-triage-agent](https://github.com/shakeddadon6-ui/ai-soc-triage-agent)
v1.0.0: this radar detects and visualizes, the SOC platform triages and
contains.

### Added
- **Radar → SOC handoff**: any suspicious connection can be exported in the
  exact JSON format the SOC platform ingests (`soc_export.py`,
  `GET /api/export/soc`). In the demo, **"Send top threat to SOC Triage"**
  and the per-row **→ SOC** button open the SOC live demo with the event
  attached for immediate triage; **Export SOC JSON** downloads the events as
  a file its log upload accepts as-is. The export never includes PIDs, home
  coordinates, or tokens — only the connection evidence and risk score.
- **Docker, one command**: `docker compose up --build` runs the safe
  synthetic demo on <http://localhost:8000> (non-root, read-only filesystem,
  all capabilities dropped, `RADAR_DEMO_MODE=1`, containment disabled).
- **Product README**: Mermaid architecture diagram, one-platform story with
  the SOC agent, Docker quick start, and the exported event format.
- `VERSION` file (`1.0.0`) and this changelog.

### Already in the radar (pre-1.0.0, now packaged)
- Live synthetic demo (no sign-up): 3D globe, simulated RFC 5737 traffic,
  neutral demo node, containment disabled.
- Explainable 0-100 risk score with named factors, smart threshold alerts,
  timeline/replay, map layers + source-country aggregation, ops-wall mode.
- Local live mode: real socket telemetry (`psutil`), abuse.ch/CINS CTI
  correlation, GeoIP, and token-gated process containment (fail-closed).

### Release note
- v1.0.0 is documented in this changelog. A GitHub Release/tag for `v1.0.0`
  still needs to be created by the maintainer: the automation used for this
  release cannot create GitHub releases, so no release object was published.
