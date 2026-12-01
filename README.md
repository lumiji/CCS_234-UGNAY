# UGNAY — LAN Health Checker interface

UGNAY is a local Windows network health checker with a browser interface. It
discovers responding IPv4 devices, runs ping tests, saves results in SQLite,
and provides network summaries and reports. The HTML, CSS, JavaScript, and
graphics are served locally, with no CDN dependencies.

## Installation

### Requirements

- **Windows** for live network discovery and ping tests.
- **Python 3.11 or newer**, with pip and the Python launcher (`py`).
- **Git** if cloning the repository; downloading and extracting a ZIP also works.
- A browser and an active Wi-Fi or Ethernet connection for scanning your LAN.
- Internet access to download the source and Python dependencies during setup.

Run the following commands in **PowerShell**. If `py` is unavailable, use
`python` instead after checking that `python --version` reports 3.11 or newer.

### 1. Get the source code

```powershell
git clone https://github.com/lumiji/CCS_234-UGNAY.git
cd CCS_234-UGNAY
```

If you already have the project or downloaded a ZIP, open PowerShell in the
extracted project folder containing `main.py` and `requirements.txt` instead.
Run all remaining commands from that folder.

### 2. Create a virtual environment and install dependencies

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Check that the displayed Python version is 3.11 or newer before creating the
environment. `requirements.txt` installs `reportlab>=4.0` for PDF reports and
its dependencies. No Node.js, npm build, or separate database server is required.
The commands below use the virtual environment's Python directly, so activating
it or changing PowerShell's execution policy is unnecessary.

### 3. Create the first administrator

```powershell
.\.venv\Scripts\python.exe main.py --create-admin
```

Enter a username, email address, and a password of **12–128 characters**, then
confirm the password. Password entry is hidden. There are no default credentials.
This command creates the account and exits; it does not start the server.

The local SQLite database at `data/ugnay.sqlite3` and its tables are created
automatically. No manual database initialization is needed.

### 4. Start UGNAY

```powershell
.\.venv\Scripts\python.exe main.py
```

Keep the terminal running and open **http://127.0.0.1:8000** in your browser.
Sign in with the administrator account and select **Scan network** to discover
responding devices. Scans do not run automatically at startup. New accounts
created through **Sign up** require approval in the administrator's **Access**
page; approved users must sign in again.

Press **Ctrl+C** in the terminal to stop the server. To run UGNAY again, open
PowerShell in the project folder and repeat the start command. Your saved
accounts and network results remain in the database.

### Run without an IDE

After installing the dependencies, double-click **Start UGNAY.bat** in File
Explorer, then open **http://127.0.0.1:8000** in your browser. The launcher uses
`.venv\Scripts\python.exe` when available; otherwise it uses the installed
Python through `py -3` or `python`. It checks the Python version and ReportLab
before starting and keeps error messages visible if startup fails.

Keep the command window open while using UGNAY and press **Ctrl+C** to stop.
For quicker access, create a desktop shortcut to `Start UGNAY.bat`.

### Startup options and troubleshooting

If port 8000 is already in use, start on another port and open the matching URL:

```powershell
.\.venv\Scripts\python.exe main.py --port 8080
```

Open **http://127.0.0.1:8080**. The application accepts local connections only.
Serve it through Python; opening `ugnay/web/static/index.html` directly cannot
use the application API.

To store the database elsewhere, use the same `--database` path for account
creation, startup, and password recovery. For example:

```powershell
.\.venv\Scripts\python.exe main.py --database data/custom.sqlite3 --create-admin
.\.venv\Scripts\python.exe main.py --database data/custom.sqlite3
```

| Issue | What to check |
| --- | --- |
| `py` or `python` is not recognized | Install Python 3.11+ with pip and the launcher, or enable Python on PATH, then reopen PowerShell. |
| `No module named reportlab` | Repeat the dependency installation command using `.\.venv\Scripts\python.exe`, then use that same interpreter to start UGNAY. |
| `.venv\Scripts\python.exe` is missing | Create the virtual environment from the project folder before running the remaining commands. |
| The browser cannot connect | Keep the server terminal open and use the exact address and port printed by UGNAY. |
| Login fails after creating an administrator | Ensure account creation and startup use the same database path. |
| No devices appear | Run a scan on Windows with an active LAN connection. Sleeping devices or devices blocking ICMP may not respond. |

For the current feature and role guide, see
[System Capabilities and Role Guide](docs/current-system-capabilities.md).

## Web interface and authentication

After completing the installation above, use `#login`, `#signup`, or `#guest`
on the local application URL to open a specific authentication screen.

SQLite creates `data/ugnay.sqlite3` automatically, including the roles,
role_permissions, users, and sessions tables. The database and its journal files
are ignored by Git. Back up the database with the server stopped. To choose a
different database, pass `--database path/to/ugnay.sqlite3` to each command.

Create the first administrator through the local terminal as shown in the
installation steps. Public signup always creates a pending regular user,
regardless of fields submitted by the client. An administrator must approve
the account before it can use the workspace.

| Role | Permissions |
| --- | --- |
| Guest | View the latest discovery results; temporary access for up to two hours |
| User | Dashboard, Devices, Tests, and Reports; run discovery and ping tests; view names/trust; export reports |
| Admin | User permissions plus label devices, set device trust, list accounts, change user/admin roles, enable/disable accounts, and reset passwords |

The guest screen keeps the reference layout but disables the password field and
Remember me because guests do not need credentials. Guest names are optional;
a unique temporary account is created in SQLite. Expired guest records are
cleaned up when another guest session starts. Guests sign up for a separate
permanent account to gain discovery access.

Passwords use salted PBKDF2-SHA256 with 600,000 iterations and a 12–128 character
length requirement. Random session tokens are stored as SHA-256 hashes in SQLite.
Cookies are HttpOnly and SameSite=Strict. Ordinary logins have an eight-hour server
expiry and a browser-session cookie; Remember me uses a persistent cookie and a
30-day expiry. Closing a browser does not explicitly revoke a server-side session,
and some browsers restore session cookies. Log out to revoke the session.

Permissions are checked by the server for every privileged action. Mutations
require the local Origin and, for authenticated requests, a CSRF token. Login,
signup, and guest creation are rate-limited in server memory (10 requests per
name and 30 per client address per 10 minutes). Restarting clears those limits.
Role, status, and password changes revoke all sessions for the affected account.
An administrator cannot remove their own access or disable the last active admin.

Forgot password opens recovery guidance. An admin can reset a password from the
Account access panel. A person who manages the local installation can also run:

```powershell
.\.venv\Scripts\python.exe main.py --reset-password USERNAME
```

There is no email delivery or email-based recovery configured. The server binds
only to loopback and uses HTTP. It is intended for local use; public deployment
requires a production server, HTTPS with Secure cookies, and deployment-specific
security configuration. Web authentication does not protect direct OS or
database access.

Administrators and users share the Dashboard, Devices, Tests, and Reports layouts:
the sidebar, top measurements, interactive dashboard map, collapsible lower board,
device explorer, ping charts, and report selectors/exports. Users have these four
tabs and read-only device names and trust statuses. Device editing/forgetting,
Network Map, History, Security, Access, and Settings remain administrator-only.
Guests open a separate read-only basic network overview.
Scan network uses the same
`DiscoveryService.detect_network()` and `scan_network()` path as the desktop app,
on a background thread. No probes run at startup or login. The most recent
successful scan is restored from SQLite after a server restart. Results are
shared through role-appropriate APIs. Administrator endpoints still require the
admin role and `dashboard.view`. User workspace endpoints require a user/admin
account and `network.view`, and expose operational activities without actor names
or recognition-management/archive events. Guests cannot use these endpoints.
Signing out clears rendered data and report drafts before another account signs in.

### Dashboard and device recognition

- The Dashboard is a read-only overview. Scan network and View Reports are its
  action buttons. The map includes a trust legend, zoom in/out, and Fit controls
  in its upper-right corner. Hide collapses the device list and activity feed while keeping
  latency, packet loss, and View Reports visible; Show restores the details.
  The map viewport extends to the dashboard's bottom behind the lower board, so
  zoomed nodes remain visible in the space revealed when the board is hidden.
- Select a map node or device row to open a compact profile popup. Escape, the
  close button, or a click outside dismisses it. The central network node opens
  subnet details. Dashboard profiles have no editing or ping controls.
- In Dashboard or Network Map, use +/minus/Fit to zoom, or Ctrl+mouse wheel.
  Zoom in on the Dashboard, then drag the map to pan with a mouse or touch.
  Network Map also supports dragging. Fit restores the original position and zoom.
  Larger scans
  use map pages (eight devices per page on desktop, four on mobile) to keep labels
  readable. The Devices tab provides search and the full list; the Dashboard
  previews up to four devices.
- Network Map dedicates the main area to the map without a sliding device/activity
  board. Clicking a device still opens its profile popup. The bottom action bar
  shows the selected device's icon, name, trust, hostname, IP, and available MAC
  address. Missing MAC information is shown as unavailable. The bar's Open Device
  button opens the same device in the Devices tab, or the
  first detected device when none has been selected. It is disabled before devices
  are detected. Dashboard panel visibility is preserved when switching tabs.
- Devices provides a scrollable list with search and All/Trusted/Review/Flagged
  filters. Selecting a device updates its inline profile, editable name and trust,
  measured ping results, and device-specific recent activity. Run ping test sends
  four requests to the selected device. The Reply Latency graph compares its latest
  three saved tests by request number, leaving gaps for timeouts. Untested devices
  show an empty graph until a test runs. Background refreshes preserve unsaved edits.
  Users see the same device list, charts, facts, and operational activity, with
  read-only recognition details in place of the administrator editing controls.
- Device details include detected hostname, subnet, IP, first discovery, last scan
  response, and latest ping metrics. Device type and MAC address are marked as
  unavailable when discovery has not identified them. The device history endpoint
  returns up to 20 activities and three tests for that device, independently of
  the global dashboard feed.
- Check means Trusted, warning means Review, and x means Flagged. Every newly
  discovered device starts in Review. Administrators can edit its label and trust
  in Devices. These decisions persist across rescans and restarts.
- Security has separate Blacklist and Deleted Devices tables. The blacklist
  includes all saved flagged devices, including devices outside the latest scan
  or on a previously scanned subnet. Its Status/Action menu can move a device to
  Review, mark it Trusted, or forget it. Flag dates are saved independently of
  activity-feed retention. Startup preserves older flag dates from retained activity when available;
  missing flag dates display Not recorded. Undetected MAC addresses display a dash.
- Forget device is also available in the Devices panel. It removes a device from
  active lists and saves an immutable archive entry with its name, address, first
  discovery, and deletion time. Offline devices are not automatically forgotten.
  Rediscovery returns a forgotten device as Review with a fresh recognition date
  and no previous label or latest ping; the archive and historical report tests
  remain saved. Forgetting waits for any running scan or ping test to finish.
- Recognition is keyed by subnet and IP, because the discovery service does not
  collect MAC addresses or hardware identity. DHCP address reuse can represent a
  different device. Trust labels do not configure a firewall or block traffic.
- Map lines show membership in the scanned subnet. ICMP discovery does not reveal
  physical switch, router, Wi-Fi attachment, or device-to-device topology. The
  central node represents the local subnet, without inventing physical links.
- Use Test connection in a profile outside the Dashboard, or the Tests screen
  with 4, 10, or 20 requests. Tests also offers a per-request timeout of 1, 2,
  or 5 seconds, defaulting to 2 seconds. Existing profile tests retain a
  1-second timeout. The Tests screen shows individual response pills, a line
  chart comparing the selected device's latest three tests, and measured sent,
  received, loss, average, and maximum values. Timeout replies leave chart gaps.
  This calls the desktop `ConnectivityService.test_connection()` implementation.
  Ping metrics stay blank until an actual test completes. Latest Average Latency
  and Packet Loss aggregate the latest saved replies for currently detected
  devices; each profile includes its test time. All-timeout tests have no latency
  value and 100% loss. Scan response and detailed ping results are distinct.
- Scan and ping operations are serialized, matching the desktop busy state.
  The browser polls for updates without blocking. Failures restore controls and
  retain the last successful results. No-response devices may be asleep or block
  ICMP; absence from a scan does not prove disconnection.
- History shows saved scan timestamps/counts and recent activity. Reports offers
  device and scan selectors, measured summary cards, a reply-latency line chart,
  reply/timeout counts, device information, and individual packet results. Select
  from the latest 30 saved scans, including devices absent from the current scan.
  Tests belong to the interval from the selected scan until the next scan; device
  details use current saved values. Charts compare up to three tests, while the
  packet table includes all retained tests in that interval. The Sent card counts
  packets across those tests; Tested counts completed tests. Packet error codes
  are unavailable and display an em dash.
  Export PDF opens the browser print dialog; choose Save as PDF. The print layout
  includes every packet row and omits application navigation and controls.
  A plain-text download is also available.
  Add to Report on the Tests screen attaches a copy of the selected test to
  that report. Added tests remain available until reload or sign-out; download
  the report to keep them. Running another test does not change an added copy.
  This does not use or complete the desktop reporting service stub.
- Settings controls background/map motion locally. System reduced-motion settings
  take priority. Access retains the existing administrator account controls.

SQLite additionally stores `discovered_devices`, `network_scans`,
`device_ping_tests`, `network_activity`, `device_security`, and `forgotten_devices`.
History retains up to 100 scans,
1,000 ping tests, and 1,000 activity entries. The API exposes the latest 30 scan
and test summaries and 50 activities. Known device recognition records persist.
Active device lists show the latest successful scan excluding forgotten devices.
Security retains flags and forget records independently of that scan.

| API | Access |
| --- | --- |
| `GET /api/network` | Any signed-in account; basic device and ping results, without admin metadata |
| `GET /api/dashboard` | User/admin; shared dashboard data and operational activities without actor identities or management/archive events |
| `GET /api/devices/{id}` | User/admin; current device details and ping history, read-only recognition and filtered activities |
| `GET /api/reports/{scan_id}` | User/admin; saved scan membership, read-only device information and measured test history |
| `GET /api/admin/dashboard` | Admin only; full map, recognition, activity, metrics, and history |
| `GET /api/admin/devices/{id}` | Admin only; complete saved device details, its latest 20 activities and three ping tests |
| `GET /api/admin/reports/{scan_id}` | Admin only; saved scan membership and retained ping tests from that scan until the next scan |
| `GET /api/admin/security` | Admin only; all saved flagged devices and explicit forget archives |
| `POST /api/network/scan` | User/admin; no client-supplied subnet or command |
| `POST /api/devices/{id}/ping` | User/admin; a device in the latest scan, `count` 4/10/20, and optional `timeout_seconds` 1/2/5 (defaults to 1) |
| `POST /api/devices/{id}` | Admin; `label` and/or `trust` (`trusted`, `review`, `flagged`) |
| `POST /api/admin/devices/{id}/forget` | Admin with `devices.manage`; empty object, no running scan/ping; archives recognition without removing historical reports |

Device mutations also require the existing Origin and CSRF checks. New tables
and permissions are added automatically at startup; existing accounts and
credentials are preserved.

### Replace the placeholder graphics

`web/assets/` contains clearly named SVG placeholders for the logo, user, email,
lock, eye, network, chevron, and optional backdrop. Replace these files in place,
or update the paths in `web/index.html` and `web/styles.css`. The backdrop is
transparent by default so the CSS gradients remain visible; adjust
`.backdrop-placeholder` opacity for your replacement. The server serves SVG, PNG,
JPEG, WebP, and ICO files with simple filenames from this folder. The orbital map is inline SVG in
`web/index.html`; edit its paths and `animateMotion` durations there. Colors and
gradient motion are controlled by `web/styles.css`. Reduced-motion preferences
disable animations.

### Verify the web application

```powershell
python -m unittest discover -s tests -v
```

These tests use a temporary SQLite database and a fake discovery service. They
cover registration, hashed credentials and session tokens, cookie lifetime,
login, logout, expiry, role escalation attempts, guest restrictions, CSRF/Origin
checks, admin changes, password recovery, rate limits, and persistence. They do
not scan the real network or create accounts in your application database.
`tests/test_dashboard.py` additionally checks scan integration, subnet membership,
trust/label persistence and scope, guest/user restrictions, measured ping results,
timeouts, invalid targets, serialized operations, failed scans, and empty results.
Report checks cover historical membership, inclusive/exclusive scan boundaries,
UTC offsets, complete retained test history, empty scans, and administrator access.
Security checks cover saved flags, flag timestamps, immutable forget archives,
rediscovery, historical measurement retention, permissions, CSRF, and busy states.
User workspace checks cover shared view data, read-only recognition, filtered
activities, historical reports, guest exclusion, and unchanged admin restrictions.
`tests/test_connectivity.py` verifies the selected timeout passed to Windows ping,
the default timeout, and rejection of unsupported timeout values.

## Original desktop interface

> Historical reference: the remaining sections describe an earlier Tkinter
> version. Its desktop modules and the `--desktop` option are absent from the
> current source tree. Use the web installation instructions above for this
> version.

A runnable Python Tkinter interface based on the supplied Overview, Devices,
Ping tests, and Reports designs, with Windows IPv4 network detection and ICMP
device discovery. Detailed ping tests, statistics calculations, report generation,
recommendation analysis, and text export remain unimplemented service stubs.

For the complete Module 1 user guide, architecture, API reference, configuration,
error handling, verification history, and limitations, see
[Module 1: Network Discovery](docs/module-1-network-discovery.md).

## Run

Use Python 3.10 or newer with Tkinter installed:

```powershell
python main.py --desktop
```

There are no pip dependencies. The normal Windows Python installer includes
Tkinter. Keep `main.py`, `ugnay/`, and the supplied `icons/` folder together.
Icons use Tk's built-in PNG support; no Pillow dependency is needed. If an icon
is missing, its control still works with its text label. The `icons_svg/` folder
is the original design asset pack and is not needed at runtime.

## What works now

- Sidebar navigation between all four screens.
- Device tables, shared selection, device details, and status labels.
- Device and ping-count dropdowns (4, 10, or 20 requests).
- Displays for average/max latency, packet loss, individual replies, and timeouts.
- A small reply-latency chart drawn directly with Tkinter Canvas.
- Read-only report preview, report selection, and recommendations area.
- Busy states, empty tables, no-selection states, and error dialogs.
- Scrollable pages and result areas at smaller window sizes.
- A background-worker/UI-queue bridge for the future services.
- Windows local IPv4 detection using the adapter's actual subnet prefix.
- Concurrent ICMP device discovery, optional hostname lookup, and actual scan results.

The application starts with an undetected network, zero devices, no reports, and
a prompt to use **Scan Network**. Startup does not send probes or load sample
results. Scan Network reads the local Windows adapter configuration and discovers
ICMP responders in the detected subnet. A successful scan renders actual results;
a failed scan retains the previous results. Other service buttons display
integration messages (Export first opens a Save As dialog). They do not generate
reports or write files.

Sample devices, replies, and reports in `ugnay/demo_data.py` are used only when
`UgnayApp(demo=True)` is requested explicitly, including in presentation tests.
Those fixtures do not describe your actual network.

## File layout and member assignments

| File | Responsibility |
| --- | --- |
| `main.py` | Application entry point |
| `ugnay/app.py` | Member 3: main window, four screens, UI events and result rendering |
| `ugnay/widgets.py` | Shared cards, buttons, tables, notices, icons, and chart |
| `ugnay/models.py` | Shared typed data contracts for all members |
| `ugnay/demo_data.py` | Clearly labeled presentation fixtures |
| `ugnay/discovery.py` | Member 1: Windows network detection, concurrent ICMP probes, and hostname lookup |
| `ugnay/connectivity.py` | Member 2: `test_connection(device, count)` stub |
| `ugnay/reporting.py` | Member 3: report, recommendations, and export stubs |

## Integrate the actual functionality later

Keep service modules independent of Tkinter. Replace each `NotImplementedError`
with the member's implementation and return the corresponding model. All lengthy
service calls already run on a daemon worker thread. Results are passed back
through a queue; Tkinter updates run on the main thread.

### Member 1: discovery

1. `DiscoveryService.detect_network()` now returns the actual Windows `NetworkInfo`.
2. `scan_network(subnet)` returns `DiscoveryResult` with the detected local IP,
   scanned CIDR range, completion timestamp, and a sorted tuple of `Device` records.
3. It uses `hostname=None` if reverse lookup is unavailable; the interface displays
   “Hostname unavailable.” Use `devices=()` for a successful scan with no hosts.
4. It raises an exception for an actual scan failure. The shell displays it and keeps
   the previous view available.

The **Scan Network** button is already connected through `on_scan_network()` to
both service methods. `apply_discovery_result()` renders the returned data.

#### Scan Network workflow

The existing button and tables use this complete path:

```text
Scan Network -> on_scan_network() -> _start_task()
  background worker: detect_network() -> scan_network(network.subnet)
  UI queue: _finish_task() -> apply_discovery_result() -> refresh_views()
  device tables: DeviceTable.set_devices()
```

`_start_task()` starts the progress indicator and disables action buttons before
starting the worker. Further scan requests are ignored while it is busy. The
worker calls only services and `post_to_ui()`, which enqueues a callback without
calling Tkinter. The main thread's queue poll restores controls and renders the
completed result, including network information, timestamp, device counts, and
both device tables. Selection is preserved if the selected IP remains in the
result; otherwise the first returned device is selected, or no device for an
empty result.

Both service errors and a failure to start the worker stop the progress indicator,
restore controls, and show an error on the UI thread while retaining previous
scan results. UI tests use a controlled background scan to verify the thread
boundaries, queue handoff, responsive event loop, and disabled buttons without
performing network operations. This follows
[Tkinter's threading model](https://docs.python.org/3/library/tkinter.html#threading-model).

An address that does not respond is skipped without an error dialog. A missing
hostname keeps the device and displays `Hostname unavailable`. A completed scan
with no responders clears both tables and selection, and displays
`No devices responded to discovery in this range` in the status bar and tables.
Before the first scan, an empty table instead prompts the user to begin scanning.

An unavailable interface raises `NetworkDetectionError` and is displayed as
`Network detection failed`. Invalid subnets, missing probe commands, malformed
probe output, and backend failures raise exceptions and preserve the previous
network, timestamp, devices, and selection. A partially completed scan that
encounters a backend failure does not publish partial results as a successful scan.

#### Local IP and subnet detection

Detection reads Windows' native IP Helper APIs through an isolated Python helper
(`ugnay/windows_network.py`). It does not start PowerShell or query CIM/WMI.
`GetAdaptersAddresses`, `GetIfEntry2`, and `GetUnicastIpAddressEntry` provide the
adapter status, physical-interface flag, metric, address state, source eligibility,
and real IPv4 prefix as JSON. Python's `ipaddress` computes the subnet from that prefix;
for example, `192.168.1.24/26` returns `192.168.1.0/26`.

The selection rule is deterministic:

1. Ignore disconnected adapters, loopback, unspecified/multicast/broadcast
   addresses, IPv6, addresses not in the `Preferred` state, and `SkipAsSource`
   addresses.
2. Prefer physical Ethernet or Wi-Fi over other connected adapters.
3. Within that group, prefer non-link-local addresses, then the lowest IPv4
   interface metric, lowest interface index, and lowest numeric IPv4 address.
4. Link-local IPv4 (`169.254.x.x`) is allowed when no better address is available
   within the selected adapter group. A gateway, DNS server, and internet access
   are not required. No connectivity probe is sent.

To select an intended interface explicitly, use a literal, case-insensitive alias:

```python
from ugnay.discovery import DiscoveryService

network = DiscoveryService(interface_alias="Wi-Fi").detect_network()
print(network.local_ip, network.subnet)
```

Omit `interface_alias` for automatic selection. An explicitly requested interface
must be connected and have a usable IPv4 address; detection does not silently
switch to another interface. The alias is matched in Python, never interpolated
into a shell command. Each call reads fresh adapter data.

Detection raises `NetworkDetectionError` for unsupported platforms, native API
or helper failures (including permission errors), a 20-second helper
timeout, malformed output, or no usable interface. The existing UI error handling
can display these errors while retaining previous scan results.

The adapter and address information follow Microsoft's
[GetAdaptersAddresses documentation](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses),
[GetIfEntry2 documentation](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2),
and [GetUnicastIpAddressEntry documentation](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getunicastipaddressentry).

#### Device discovery

`scan_network(subnet)` accepts an IPv4 CIDR string and enumerates `network.hosts()`.
Host bits are normalized to that prefix; no range is silently reduced to `/24`.
Network/broadcast addresses are excluded for ordinary subnets, both `/31`
addresses are included, and `/32` scans its single address. Each candidate,
including the local machine, is included only if it responds to an ICMP echo.

A bounded thread pool runs lightweight, isolated Python helpers from
`ugnay/icmp_probe.py`, calling Windows' native `IcmpSendEcho` API through `ctypes`.
Adapter detection also uses a native Python helper; discovery does not start PowerShell.
Each probe exchanges JSON over stdin and stdout. Only a success status
(numeric value `0`) from the requested address
counts as a response; ICMP timeouts and unreachable statuses are ordinary misses.
Resource/hardware errors and unknown ICMP statuses fail the scan rather than
being counted as nonresponding devices.
A missing helper, failed process, repeated process timeout, or malformed output
raises `NetworkScanError` instead of reporting a misleading empty scan.
An interpreter/probe process timeout is retried once with a fresh helper. A normal
ICMP no-response status is skipped without retry. The native handle is closed
after each probe, and the parent can still terminate a stalled helper.

Responders receive a best-effort `socket.gethostbyaddr()` lookup in a separate
Python process with its own deadline. Lookup failures and timeouts leave
`hostname=None`, keeping the device with the display name `Hostname unavailable`.
Successful lookups use the primary hostname (`socket.gethostbyaddr(ip)[0]`).
Devices have an aware `last_seen` timestamp captured after the response and
`result=None`. The table shows `Not tested` until Member 2's detailed
connectivity test is run.
Records are deduplicated by IP address, then sorted numerically. A successful
scan with no responders returns `devices=()`.

Limits and deadlines are configurable without adding third-party dependencies:

```python
service = DiscoveryService(
    max_workers=8,
    icmp_timeout_ms=1000,
    process_timeout=15.0,  # Seconds per helper attempt, including interpreter startup.
    hostname_timeout=2.0,  # Seconds for each optional reverse lookup.
    max_hosts=1024,        # Usable candidate addresses, checked before any probes.
)
network = service.detect_network()
result = service.scan_network(network.subnet)
```

The process timeout must exceed the ICMP timeout by at least one second. The
default host limit allows up to 1,024 candidates; an oversized range raises
`ValueError` with its host count and configured limit. This prevents enumerating
an unexpectedly large LAN. At most eight probe/lookup tasks run concurrently by
default, limiting simultaneous interpreter and native probe startup.
The 15-second helper deadline is separate from the one-second ICMP reply timeout.

The scan reuses the last successful detection on the same service instance. If
called before detection, it detects the local network first. The UI calls
`detect_network()` before every scan, refreshing the adapter context each time.

ICMP discovery finds responders rather than every connected device: devices
that block ICMP or are asleep may be absent. ARP discovery is not implemented.
The API behavior follows
[Python's usable-host enumeration](https://docs.python.org/3/library/ipaddress.html#ipaddress.IPv4Network.hosts)
and [Microsoft's native ICMP API documentation](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho).

Probe regression tests cover native response parsing, handle cleanup, ordinary
no-response results, startup timeout recovery, and repeated helper failures:

```powershell
python -m unittest discover -s tests -p test_discovery_probe.py -v
```

### Member 2: connectivity and statistics

1. Implement `ConnectivityService.test_connection(device, count)`.
2. Return `PingResult` with one `PingReply` per request and the calculated average,
   maximum, loss percentage, status, and timestamp.
3. Use `latency_ms=None` for a timeout. When all requests time out, return `None`
   for both latency values, `100.0` for packet loss, and `UNREACHABLE` status.
4. Distinguish an unreachable device (a valid result) from failure to execute the
   test (an exception).

Both **Test Connection** and **Run ping test** call `on_test_connection()`;
`apply_ping_result()` updates the shared device table and result displays.
Changing the ping count affects the next request; it does not alter an existing
test's displayed reply count.

### Member 3: reports and recommendations

1. Implement `ReportingService.generate_report(network, devices, generated_at)`
   to return `Report`. Include date/time, detected devices, ping results, and a
   network performance summary in `Report.text`.
2. Implement `get_recommendations(devices)` and call it from `generate_report()`;
   place its results in `Report.recommendations`. The UI displays supplied
   recommendations; it does not inspect firewall or password settings.
3. Implement `export_report(report, destination)` to write UTF-8 text and raise
   exceptions on write failures. The UI opens a Save As dialog and calls the
   method with the selected path. Canceling the dialog does not call the exporter.

The callbacks are `on_generate_report()`, `apply_report()`, and
`on_export_report()`. Report history is held in memory for this UI stage.
The app does not claim to save reports across restarts.

The entry point and the default `UgnayApp()` both start with real-data mode:

```python
from ugnay.app import UgnayApp

UgnayApp(demo=False).mainloop()
```

For the optional sample-data presentation, use `UgnayApp(demo=True).mainloop()`.

You may also inject service objects with the same methods into
`UgnayApp(discovery=..., connectivity=..., reporting=..., demo=False)`.
For a worker you manage yourself, use `app.post_to_ui(callback, result)` to
schedule rendering. Do not call Tkinter widgets from a worker thread.

## Scope

The optional PDF, email, port-scanning, packet-capture, live-monitoring, and cloud
features are omitted. The UI covers the required discovery, connectivity,
statistics, report, and recommendations areas first.

## Verify the interface

The test files described below are absent in the working tree reviewed on
17 November 2026. Restore the maintained suite before running these commands;
the coverage description reflects the earlier 58-test validation. See the
[Module 1 verification section](docs/module-1-network-discovery.md#13-verification-and-recorded-results)
for the recorded results and a live acceptance checklist.

```powershell
python -m unittest discover -s tests -v
```

Discovery checks mock command output, probes, and hostname lookups, covering real
prefixes, adapter selection, offline/link-local networks, bounded concurrency,
`/31` and `/32`, scan-size limits, ICMP statuses, and execution failures. UI checks
inject a fake discovery service, create actual Tkinter windows, and exercise
successful and empty scans, navigation, shared
selection, untested/empty/unreachable states, stub callbacks, export cancellation,
request-count handoff, scan errors, and the smaller-window layout. They do not
perform network operations or write reports.

The startup check verifies an undetected network, zero devices, disabled
device-dependent actions, and the Scan Network prompt. Presentation tests request
`demo=True` and inject a fake discovery service; only the remaining unimplemented
connectivity/reporting actions are expected to show an integration message.

For a live LAN check, run `python main.py --desktop`, use **Scan Network**, and switch
between Overview and Devices while scanning. Confirm both tables show the same
actual devices. Scan again and confirm rows are replaced rather than duplicated.
Live LAN verification is separate from the automated tests above.
