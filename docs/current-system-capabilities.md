# UGNAY Current System Capabilities

## Purpose and scope

UGNAY is a local Windows network-health checker. Its primary interface is a
browser application served on `http://127.0.0.1:8000`; it is not intended to be
an internet-facing service. The system discovers IPv4 devices that respond to
ICMP, runs selected-device ping tests, stores scan history locally, and presents
the resulting measurements in dashboards and reports.

This document describes the current web system. The legacy Tkinter desktop path
(`python main.py --desktop`) is separate and should not be treated as the source
of truth for the web application's roles, approval flow, or PDF export.

> **Refactor note:** the repository is currently being moved into `domain`,
> `services`, and `repositories` folders. The capability descriptions below
> describe the intended web system. Before running it after the move, update the
> imports in `ugnay/web_server.py` and the helper/script paths in
> `ugnay/services/discovery.py`; they still reference the pre-refactor locations.

## Minimum requirements coverage

| Required feature | Current status | Delivered behavior |
| --- | --- | --- |
| Network discovery | Implemented | Reads a connected Windows IPv4 adapter, identifies its local IP and CIDR range, then probes the range for ICMP responders. |
| Local IP address and network range | Implemented | The dashboard shows the detected adapter IP and actual subnet range. |
| Active-device list | Implemented | A successful scan saves and displays responding devices with resolved hostnames when available. |
| Connectivity testing | Implemented | Users/admins can ping a selected device using 4, 10, or 20 requests and a 1, 2, or 5 second per-request timeout. |
| Response time | Implemented | Individual reply times, average latency, maximum latency, and response status are saved and displayed. |
| Packet loss | Implemented | Loss is calculated from unanswered requests and shown as a percentage. An all-timeout test is recorded as unreachable with 100% loss. |
| Network statistics | Implemented | Hostname, IP address, ping status, average latency, maximum latency, packet loss, sent/received counts, and timestamps are shown where measured data exists. |
| Network report | Implemented | Saved scans include historical device membership, measured ping history, summary charts, packet results, and a downloadable two-page PDF for administrators. |
| Security recommendations | Implemented with limits | The Reports screen derives connectivity guidance from measured loss, timeout, and latency conditions. PDF reports include general firewall, router-firmware, and password recommendations. These are best-practice reminders, not configuration or vulnerability scans. |

## Main workflows

### 1. Discover a local network

1. An approved user or administrator selects **Scan network**.
2. The service reads the local Windows adapter configuration using native Windows
   networking APIs.
3. The system validates the detected IPv4 CIDR range and applies a maximum-host
   safety limit.
4. Hosts in the range are probed concurrently with Windows ICMP APIs.
5. Responding hosts are saved in SQLite with discovery timestamps and optional
   reverse-DNS hostnames.
6. The dashboard, map, device list, history, and metrics refresh from the saved
   scan.

The application does not send probes automatically at startup or login.

### 2. Test a selected device

1. A user selects a current device in Devices or Tests.
2. The system sends one Windows `ping` request for each requested packet.
3. Each reply is retained as either a latency measurement or a timeout.
4. UGNAY calculates average latency, maximum latency, packet loss, and an
   overall status: Responding, Packet loss, Unreachable, or Not tested.
5. The result is stored locally and appears in charts, device details, and the
   relevant report interval.

Discovery scans and ping tests are serialized so that conflicting network
operations do not run at the same time.

### 3. Review and export a report

1. Select a saved scan and device in **Reports**.
2. Review latency trends, reply/no-response counts, individual packet rows,
   device facts, and generated recommendations.
3. Administrators can choose **Export PDF** to download a two-page report based
   on the saved scan and selected device.

PDF export requires the `reportlab` dependency listed in `requirements.txt`.

## Roles and access

| Role/state | Available behavior |
| --- | --- |
| Guest | Temporary, password-free, read-only network overview. Guests can view the latest basic discovery results but cannot scan, ping, edit devices, export reports, or manage accounts. |
| Pending user | Sees an approval waiting screen. Protected dashboard features are unavailable until an administrator approves the account. |
| Approved user | Can use the shared Dashboard, Devices, Tests, and Reports workspace; run scans and ping tests; inspect device data; and view reports. Device labels and trust status are read-only. |
| Administrator | Has all approved-user features plus Network Map, History, Security, Settings, Access, device recognition/trust editing, device forgetting, user approval, role/account management, password resets, account deletion, and PDF export. |

New public registrations always create regular pending-user accounts. An approved
administrator must approve the account before it receives normal user
permissions. Approval, role changes, disabling, password changes, and deletion
revoke the affected account's existing sessions.

## Dashboard and device features

### Dashboard

- Local IP, subnet, detected-device count, last scan, average latency, and
  packet-loss summary.
- Read-only network visualization showing membership in the scanned subnet.
- Map-node device profile popup.
- Trust-status legend: Trusted, Review, and Flagged.
- Zoom in, zoom out, fit-to-view, mouse/touch dragging, and pagination for
  larger maps.
- Collapsible lower board with latest measurements, device preview, activity,
  and report navigation.

The visual map is a subnet-membership diagram. It does not claim to identify
physical Ethernet, Wi-Fi, router, switch, or device-to-device connections.

### Devices

- Scrollable device list with search and trust filters.
- Device detail facts: hostname, IP, subnet, first discovery, latest scan
  response, latest ping result, and available device metadata.
- Per-device recent activity and saved ping history.
- Reply-latency line chart using recent tests; timeout replies remain visible as
  gaps rather than invented latency values.
- Administrator-only editable label and trust status.

### Tests

- Target selector for discovered devices.
- Packet-count and timeout controls.
- Per-request reply/timeout list.
- Response-time chart and summary metrics: sent, received, loss, average, and
  maximum latency.
- Contextual connectivity feedback for no replies, packet loss, and successful
  tests.
- Ability to add a saved test result to the current report draft.

### Reports

- Scan and device selection from retained history.
- Historical membership: a report retains the devices found in that scan even
  if a later scan changes the current device list.
- Latency chart, reply/no-response comparison chart, packet table, and device
  facts.
- Connectivity alerts and security best-practice recommendations.
- Administrator PDF export using ReportLab.

### Security and device recognition

- New devices begin in the **Review** state.
- Administrators can mark devices Trusted, Review, or Flagged.
- Flagged devices are listed in the Security blacklist view.
- Administrators can forget a device. Forgetting removes it from active lists
  and creates a retained archive entry; a later rediscovery returns it as Review.

Trust and blacklist states are application-level recognition labels. They do not
configure a firewall, block network traffic, or prove device ownership.

## Persistence and data handling

- Data is stored in a local SQLite database at `data/ugnay.sqlite3` by default.
- Stored records include accounts, roles, sessions, discovery scans, devices,
  ping tests, network activity, security state, and forgotten-device archives.
- Scan history is bounded to 100 records; ping tests and activity are bounded to
  1,000 records each.
- The latest successful scan is restored when the server restarts.
- Accounts use PBKDF2-SHA256 password hashes. Session cookies are HttpOnly and
  SameSite=Strict. Mutating requests require a local origin and CSRF token.
- The server listens only on loopback. It is intended for one local machine and
  does not provide cloud synchronization or public HTTPS deployment.

## Additional features beyond the minimum requirements

- Role-based authentication: guest, pending user, approved user, and admin.
- Administrator approval workflow for new accounts.
- User lifecycle management: role changes, enable/disable, password reset, and
  protected account deletion.
- Session revocation and login/signup/guest rate limiting.
- Device trust labels, blacklist view, and forgotten-device archive.
- Interactive network map with pan, zoom, fit, legend, and device popups.
- Device search and trust filters.
- Scan, device, ping, and activity history retained in SQLite.
- Dashboard, test, device, and report charts.
- Downloadable branded PDF network-health report.
- Responsive browser UI and reduced-motion support.
- Native Windows adapter and ICMP helper processes with operation timeouts.

## Important limitations

- Windows-only discovery and ICMP probing.
- IPv4-only network discovery.
- A device that blocks ICMP, is asleep, or does not reply to ping may not appear
  in discovery results. Nonappearance does not prove the device is disconnected.
- Reverse DNS hostnames are optional and may be unavailable or slow.
- MAC address, device type, and hardware identity are not reliably discovered.
  Recognition is currently scoped to subnet plus IP, so DHCP address reuse can
  represent a different physical device.
- The system is not a port scanner, packet sniffer, Wireshark integration,
  firewall manager, intrusion-detection tool, email notifier, cloud service, or
  continuous real-time monitoring platform.
- Recommendations are general connectivity/security guidance; they are not a
  security audit and do not verify firewall or password settings.

## Runtime dependencies

- Python 3.10 or newer.
- Windows networking APIs and the Windows `ping` utility for live scans/tests.
- `reportlab>=4.0` for administrator PDF export.

Install the Python dependency in the same interpreter that starts UGNAY:

```powershell
python -m pip install -r requirements.txt
python main.py
```

## Source areas for maintainers

| Area | Current source location |
| --- | --- |
| Web server and routes | `ugnay/web_server.py` |
| Accounts, roles, and sessions | `ugnay/repositories/auth.py`, `ugnay/schema.sql` |
| Persisted dashboard data | `ugnay/repositories/dashboard_store.py` |
| Domain models | `ugnay/domain/models.py` |
| Network discovery | `ugnay/services/discovery.py`, `ugnay/windows_network.py`, `ugnay/icmp_probe.py` |
| Ping testing | `ugnay/services/connectivity.py` |
| PDF generation | `ugnay/services/pdf_export.py` |
| Browser shell and feature scripts | `web/index.html`, `web/app.js`, `web/dashboard.js`, `web/reports.js`, `web/security.js` |
| Browser styles and assets | `web/styles.css`, `web/dashboard.css`, `web/assets/` |
