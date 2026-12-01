"use strict";

// Shared dashboard workspace;
// administrator-only controls remain server-enforced.

window.UgnayDashboard = (() => {
  const byId = (id) => document.getElementById(id);
  const NS = "http://www.w3.org/2000/svg";

  const trustNames = {
    trusted: "Trusted",
    review: "Review",
    flagged: "Flagged"
  };

  const trustSymbols = {
    trusted: "✓",
    review: "!",
    flagged: "×"
  };

  const trustColors = {
    trusted: "#a9df82",
    review: "#dca52f",
    flagged: "#c12949"
  };

  let context, data, initialized = false, selected = null;
  let currentView = "dashboard";
  let collapsed = false;
  let lastFingerprint = "";
  let mapPage = 0;

  let box = {
    x: 0,
    y: 0,
    width: 1000,
    height: 430
  };

  let drag = null;
  let suppressMapClick = false;

  let browserSelected = null;
  let browserFilter = "all";
  let browserDetail = null;
  let browserRequest = 0;
  let browserDraft = null;
  let browserListFingerprint = "";

  let deviceSaving = false;
  let devicePinging = false;
  let deviceForgetting = false;

  let testsDetail = null;
  let testsRequest = 0;
  let testsSubmitting = false;
  let reportTests = [];

  let motionEnabled = true;

  try {
    motionEnabled =
      localStorage.getItem("ugnay-motion") !== "off";
  } catch {
    /* Storage is optional. */
  }

  const reducedMotion =
    matchMedia("(prefers-reduced-motion: reduce)");

  const mobileMap =
    matchMedia("(max-width: 700px)");

  function node(tag, text, className) {
    const element = document.createElement(tag);

    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;

    return element;
  }

  function svg(tag, attrs = {}, text) {
    const element = document.createElementNS(NS, tag);

    Object.entries(attrs).forEach(([key, value]) => {
      element.setAttribute(key, value);
    });

    if (text !== undefined) {
      element.textContent = text;
    }

    return element;
  }

  function notify(id, text = "", success = false) {
    const element = byId(id);

    element.textContent = text;
    element.hidden = !text;
    element.classList.toggle("success", success);
  }

  const can = (permission) =>
    context?.session.user.permissions.includes(permission);

  const isAdmin = () =>
    context?.session.user.role === "admin";

  const commonViews = [
    "dashboard",
    "devices",
    "tests",
    "reports"
  ];

  const canView = (view) =>
    commonViews.includes(view) ||
    isAdmin() &&
    [
      "map",
      "history",
      "security",
      "settings",
      "access"
    ].includes(view);

  const readPrefix = () =>
    isAdmin() ? "/api/admin" : "/api";

  const date = (value) =>
    value
      ? new Date(value).toLocaleString([], {
          dateStyle: "short",
          timeStyle: "short"
        })
      : "Never";

  const latency = (value) =>
    value == null ? "—" : `${value.toFixed(1)} ms`;

  const loss = (value) =>
    value == null ? "—" : `${Number(value.toFixed(1))}%`;

  const initials = (value) =>
    value
      .split(/[\s_.-]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((word) => [...word][0])
      .join("")
      .toUpperCase() || "?";

  // ==================================================
  // ENHANCED DEVICE IDENTIFICATION
  // ==================================================

  // Match device names by words or model families. A manufacturer alone
  // cannot distinguish, for example, an Apple phone from an Apple laptop.
  const deviceTypes = {
    router:   { title: "Router", pattern: /\b(router|gateway|modem|access[ -]?point)\b/i,
                path: "M-12 1H12V11H-12ZM-8 1V-10M8 1V-10M-8 6H-5M0 6H3" },
    laptop:   { title: "Laptop", pattern: /\b(laptop|notebook|macbook(?:air|pro)?|thinkpad|chromebook|pixelbook|galaxy[ -]?book|elitebook|ideapad|vivobook|latitude)(?=\b|\d)/i,
                path: "M-10-9H10V5H-10ZM-10 5L-14 10H14L10 5" },
    tablet:   { title: "Tablet", pattern: /\b(ipad(?:air|pro|mini)?|tablet|galaxy[ -]?tab|surface[ -]?pro)(?=\b|\d)/i,
                path: "M-8-12H8Q10-12 10-10V10Q10 12 8 12H-8Q-10 12-10 10V-10Q-10-12-8-12ZM-1 8H1" },
    watch:    { title: "Smartwatch", pattern: /\b(?:(?:apple|galaxy|pixel|smart)[ -]?)?watch\b/i,
                path: "M-5-7L-4-13H4L5-7M-5 7L-4 13H4L5 7M-7-7H7V7H-7ZM0-4V0L3 2" },
    tv:       { title: "TV / media player", pattern: /\b(?:(?:apple|smart|android|fire|google)[ -]?)?tv\b|\b(television|roku|chromecast)\b/i,
                path: "M-13-9H13V7H-13ZM-7 11L-5 7M7 11L5 7" },
    speaker:  { title: "Speaker", pattern: /\b(speaker|homepod|sonos|echo[ -]?dot)(?=\b|\d)/i,
                path: "M-8-12H8V12H-8ZM-2-7H2M5 4A5 5 0 1 1-5 4A5 5 0 1 1 5 4Z" },
    phone:    { title: "Mobile phone", pattern: /\b(iphone|smartphone|cellphone|phone|mobile|android|pixel|redmi|oneplus|galaxy)(?=\b|\d)/i,
                path: "M-5-12H5Q7-12 7-10V10Q7 12 5 12H-5Q-7 12-7 10V-10Q-7-12-5-12ZM-2-9H2M0 8V9" },
    computer: { title: "Computer", pattern: /\b(desktop|workstation|computer|pc|imac|mac[ -]?mini)(?=\b|\d)/i,
                path: "M-12-10H12V6H-12ZM0 6V11M-6 11H6" },
    printer:  { title: "Printer", pattern: /\b(printer|laserjet|officejet|deskjet|pixma)(?=\b|\d)/i,
                path: "M-7-4V-11H7V-4M-8 6H-12V-4H12V6H8M-7 2H7V11H-7Z" },
    camera:   { title: "Camera", pattern: /\b(camera|webcam|ipcam)(?=\b|\d)/i,
                path: "M-12-7H4V7H-12ZM4-2L12-7V7L4 2" },
    console:  { title: "Game console", pattern: /\b(console|xbox|playstation|ps[45]|nintendo[ -]?switch)(?=\b|\d)/i,
                path: "M-6-6H6Q10-6 12 4Q14 13 7 7L4 4H-4L-7 7Q-14 13-12 4Q-10-6-6-6ZM-8-1H-2M-5-4V2M5-2H5.2M8 1H8.2" },
    server:   { title: "Server / network storage", pattern: /\b(server|nas|diskstation)(?=\b|\d)/i,
                path: "M-10-11H10V-2H-10ZM-10 2H10V11H-10ZM-6-7H-4M-6 7H-4" },
    known:    { title: "Network device", path: "M-11-9H11V8H-11ZM-6 3H-4M0 3H6" },
    unknown:  { title: "Unknown device", path: "M-5-6A6 6 0 1 1 4 0Q0 3 0 6M0 10V11" }
  };

  function classifyDevice(device) {
    if (device.is_gateway) return "router";

    // Older scans assigned "computer" to every responding address.
    const kind = (device.kind || "").trim().toLowerCase();
    const hostname = (device.hostname || "").split(".")[0];
    const hints = [kind === "computer" ? "" : kind, device.label, hostname];
    for (const hint of hints) {
      if (!hint) continue;
      const words = hint.replace(/_/g, " ");
      for (const [category, type] of Object.entries(deviceTypes)) {
        if (type.pattern?.test(words)) return category;
      }
    }
    if (device.is_local_device) return "computer";
    const named = [device.label, device.hostname, device.vendor].some(
      value => value && !/^(unknown(?: device)?|hostname unavailable|not identified)$/i.test(value.trim())
    );
    if (named || device.trust === "trusted" || (kind && !["computer", "unknown"].includes(kind))) return "known";
    return "unknown";
  }

  function deviceType(device) {
    if (device.is_gateway) return "Router (default gateway)";
    return deviceTypes[device.category].title;
  }

  function deviceName(device) {
    if (device.label) {
      return device.label;
    }

    if (device.is_local_device) {
      return "This computer";
    }

    if (device.is_gateway) {
      return "Default gateway";
    }

    if (device.hostname) {
      return device.hostname;
    }

    if (isAdmin() && device.vendor) {
      return `${device.vendor} device`;
    }

    if (device.category !== "unknown") {
      return deviceType(device);
    }

    if (isAdmin() && device.mac_address) {
      return `Unknown (${device.mac_address.slice(-5)})`;
    }

    return `Unknown (${device.ip_address})`;
  }

  function identityFacts(device) {
    const rows = [
      [
        "Detected hostname",
        device.hostname || "Hostname unavailable"
      ],
      ["Device type", deviceType(device)]
    ];

    if (isAdmin()) {
      rows.push(
        [
          "MAC address",
          device.mac_address || "Not available"
        ],
        [
          "Registered vendor",
          device.vendor || "Not identified"
        ],
        [
          "Identification source",
          device.identification_source || "Not available"
        ],
        [
          "Locally administered MAC",
          device.is_locally_administered == null
            ? "Unknown"
            : device.is_locally_administered
              ? "Yes (may be randomized)"
              : "No"
        ],
        [
          "Identity verification",
          device.is_local_device
            ? "Local adapter"
            : device.is_gateway
              ? "Configured gateway"
              : "Confirm device identity before trusting"
        ]
      );
    }

    return rows;
  }

  function deviceIcon(device, size = 30) {
    const icon = svg("svg", {
      viewBox: "-16 -16 32 32",
      width: size,
      height: size,
      "aria-hidden": "true"
    });

    icon.append(svg("path", {
      d: deviceTypes[device.category].path,
      fill: "none",
      stroke: "currentColor",
      "stroke-width": 2.5,
      "stroke-linejoin": "round",
      "stroke-linecap": "round"
    }));

    return icon;
  }

  const currentDevice = () =>
    data?.devices.find(
      (device) => device.id === selected
    );

  const mapActionDevice = () =>
    currentDevice() ||
    data?.devices.find(
      (device) => device.id === browserSelected
    ) ||
    data?.devices[0];

  const canEditDevice = () =>
    isAdmin() &&
    ["devices", "security"].includes(currentView) &&
    can("devices.manage");

  const filteredDevices = () => {
    const query = currentView === "devices"
      ? byId("device-search").value.trim().toLowerCase()
      : "";

    return (data?.devices || []).filter((device) =>
      [
        device.name,
        device.hostname,
        device.ip_address,
        deviceType(device),
        ...(isAdmin()
          ? [device.mac_address, device.vendor]
          : [])
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(query)
    );
  };

  // ==================================================
  // MOTION SETTINGS
  // ==================================================

  function syncMotion() {
    const pause = !motionEnabled || reducedMotion.matches;

    document.body.classList.toggle(
      "motion-paused",
      pause
    );

    document
      .querySelectorAll(".network-map, #device-network-map")
      .forEach((map) => {
        if (pause) {
          map.pauseAnimations();
        } else {
          map.unpauseAnimations();
        }
      });

    if (byId("motion-enabled")) {
      byId("motion-enabled").checked = motionEnabled;
    }
  }

  reducedMotion.addEventListener("change", syncMotion);

  // ==================================================
  // WORKSPACE NAVIGATION
  // ==================================================

  function selectView(view) {
    if (!canView(view)) return;

    if (view === "access" && !can("users.manage")) {
      return;
    }

    currentView = view;

    byId("workspace").dataset.view = view;
    byId("device-search").hidden = view !== "devices";
    byId("map-disclosure").hidden = view === "dashboard";

    byId("map-description").textContent =
      view === "dashboard"
        ? "Devices are linked to the scanned subnet. Select a node to view its read-only profile. Zoom in and drag to pan. Use Fit to restore the map."
        : "Devices are linked to the scanned subnet. Select a node for its profile. Drag to pan; use the zoom controls to explore.";

    document
      .querySelectorAll("[data-view]")
      .forEach((button) => {
        const active = button.dataset.view === view;

        button.classList.toggle("active", active);

        if (active) {
          button.setAttribute("aria-current", "page");
        } else {
          button.removeAttribute("aria-current");
        }
      });

    [
      "tests",
      "history",
      "reports",
      "security",
      "settings"
    ].forEach((name) => {
      byId(`${name}-panel`).hidden = view !== name;
    });

    byId("admin-panel").hidden = view !== "access";

    byId("dashboard-overview").hidden =
      !["dashboard", "map"].includes(view);

    byId("devices-panel").hidden = view !== "devices";

    byId("map-stage").hidden =
      !["dashboard", "map"].includes(view);

    byId("device-board").hidden = view !== "dashboard";
    byId("board-toggle").hidden = view !== "dashboard";
    byId("network-map-actions").hidden = view !== "map";

    applyBoard(collapsed);
    closeProfile();

    mapPage = 0;
    fit();

    if (data) {
      renderMap();
      renderDevices();
      renderActivities();
      renderDeviceBrowser();
      loadBrowserDetail();
    }

    renderMapDeviceSummary();

    if (view === "tests" && data) {
      renderTestResult();
      loadTestsDetail();
    }

    window.UgnayReports.setActive(view === "reports");
    window.UgnaySecurity.setActive(view === "security");

    document.title =
      `${view === "map"
        ? "Network Map"
        : view[0].toUpperCase() + view.slice(1)
      } · UGNAY`;

    if (view === "access") {
      context.loadUsers();
    }
  }

  function applyBoard(hide) {
    byId("board-device-details").hidden = hide;
    byId("board-activity").hidden = hide;

    byId("device-board").classList.toggle(
      "collapsed",
      hide
    );

    byId("board-toggle").textContent =
      hide ? "Show" : "Hide";

    byId("board-toggle").setAttribute(
      "aria-expanded",
      String(!hide)
    );
  }

  // ==================================================
  // MAIN DASHBOARD RENDERING
  // ==================================================

  function render(next) {
    if (!canView("dashboard")) return;

    data = {
      ...next,
      devices: next.devices.map((record) => {
        const device = {
          ...record,
          is_local_device: record.is_local_device || record.ip_address === next.network?.local_ip,
          is_gateway: record.is_gateway || next.network?.gateway_addresses?.includes(record.ip_address)
        };
        device.category = classifyDevice(device);
        device.name = deviceName(device);
        return device;
      })
    };

    byId("local-ip").textContent =
      data.network?.local_ip || "Not detected";

    byId("network-subnet").textContent =
      data.network?.subnet || "Not detected";

    byId("device-count").textContent =
      String(data.devices.length);

    byId("last-scan").textContent = data.scanned_at
      ? new Date(data.scanned_at).toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit"
        })
      : "Never";

    byId("last-scan").title = date(data.scanned_at);
    byId("scan").disabled = data.busy;

    byId("scan").textContent =
      data.busy && data.operation === "scan"
        ? "Scanning…"
        : "Scan network";

    byId("scan").setAttribute(
      "aria-busy",
      String(data.busy && data.operation === "scan")
    );

    notify(
      "workspace-message",
      data.error ||
      (
        data.busy
          ? data.operation === "ping"
            ? "Ping test in progress…"
            : "Scanning the local network. This can take a few minutes on larger subnets."
          : ""
      ),
      data.busy
    );

    byId("average-latency").textContent =
      latency(data.metrics.average_latency_ms);

    byId("packet-loss").textContent =
      loss(data.metrics.packet_loss_percent);

    byId("average-latency").title =
      `Latest tests for ${data.metrics.tested_devices} currently detected devices`;

    updateTestControls();

    byId("profile-test").disabled = data.busy;

    renderMapDeviceSummary();

    byId("network-empty").hidden = !!data.network;

    byId("network-empty").querySelector("h2").textContent =
      data.busy
        ? "Looking for connections…"
        : "Every connection. In view.";

    byId("network-empty").querySelector("p").textContent =
      can("network.scan")
        ? "Scan your network to discover responding devices."
        : "An administrator or user can run a scan. Results will appear here.";

    const fingerprint = JSON.stringify(data);

    if (fingerprint === lastFingerprint) return;

    lastFingerprint = fingerprint;

    renderMap();
    renderDevices();
    renderActivities();
    renderTests();
    renderHistory();
    renderReport();
    renderSecurity();
    renderDeviceBrowser();
    loadBrowserDetail();

    if (selected !== null) {
      if (
        currentDevice() ||
        (selected === "network" && data.network)
      ) {
        showProfile(selected, true);
      } else {
        closeProfile();
      }
    }
  }

  // ==================================================
  // NETWORK MAP DEVICE SUMMARY
  // ==================================================

  function renderMapDeviceSummary() {
    if (currentView !== "map") return;

    const device = mapActionDevice();

    byId("map-selected-device").hidden = !device;
    byId("map-device-empty").hidden = !!device;
    byId("open-map-device").disabled = !device;

    if (!device) {
      [
        "map-device-avatar",
        "map-device-name",
        "map-device-trust",
        "map-device-hostname",
        "map-device-ip",
        "map-device-mac"
      ].forEach((id) => byId(id).replaceChildren());

      return;
    }

    byId("map-device-avatar").replaceChildren(deviceIcon(device, 38));
    byId("map-device-name").textContent = device.name;
    byId("map-device-name").title = device.name;

    byId("map-device-trust").className =
      `trust-badge ${device.trust}`;

    byId("map-device-trust").textContent =
      trustNames[device.trust];

    byId("map-device-hostname").textContent =
      device.hostname || "Hostname unavailable";

    byId("map-device-ip").textContent =
      device.ip_address;

    byId("map-device-mac").textContent =
      device.mac_address || "MAC not available";
  }

  // ==================================================
  // ENHANCED NETWORK GRAPH
  // ==================================================

  function renderMap() {
    const graph = svg("g", {
      class: "map-content"
    });

    if (!data.network) {
      byId("map-graph").replaceChildren();
      return;
    }

    const devices = filteredDevices();
    const pageSize = mobileMap.matches ? 4 : 8;

    const pages = Math.max(
      1,
      Math.ceil(devices.length / pageSize)
    );

    mapPage = Math.min(mapPage, pages - 1);

    const visible = devices.slice(
      mapPage * pageSize,
      mapPage * pageSize + pageSize
    );

    byId("map-pager").hidden = pages <= 1;

    byId("map-page").textContent =
      pages > 1 ? `${mapPage + 1} / ${pages}` : "";

    byId("map-prev").hidden =
      byId("map-next").hidden = pages <= 1;

    byId("map-prev").disabled = mapPage === 0;
    byId("map-next").disabled = mapPage >= pages - 1;

    const root = mobileMap.matches
      ? { x: 210, y: 210 }
      : { x: 455, y: 215 };

    const smallLayout = mobileMap.matches
      ? [
          { x: 90, y: 95 },
          { x: 325, y: 95 },
          { x: 325, y: 295 },
          { x: 90, y: 295 }
        ]
      : [
          { x: 250, y: 126 },
          { x: 610, y: 126 },
          { x: 790, y: 223 }
        ];

    visible.forEach((device, index) => {
      const angle =
        (-145 + index * 360 / visible.length) *
        Math.PI / 180;

      const point =
        mobileMap.matches || visible.length <= 3
          ? smallLayout[index]
          : {
              x: 500 + 345 * Math.cos(angle),
              y: 193 + 120 * Math.sin(angle)
            };

      const edge = svg("line", {
        x1: root.x,
        y1: root.y,
        x2: point.x,
        y2: point.y,
        class:
          `map-edge${selected === device.id ? " selected" : ""}`,
        "data-edge": device.id
      });

      graph.append(edge);

      const packet = svg("circle", {
        r: 2.5,
        fill: "#d8eeff",
        opacity: .65
      });

      const motion = svg("animateMotion", {
        dur: `${7 + index % 4}s`,
        begin: `${-(index % 5)}s`,
        repeatCount: "indefinite",
        path:
          `M${root.x} ${root.y} L${point.x} ${point.y}`
      });

      packet.append(motion);
      graph.append(packet);

      const group = svg("g", {
        class:
          `map-node${selected === device.id ? " selected" : ""}`,
        transform:
          `translate(${point.x} ${point.y})`,
        tabindex: "0",
        role: "button",
        "aria-label":
          `${device.name}, ${device.ip_address}, ${deviceType(device)}, ${trustNames[device.trust]}`,
        "data-node": device.id
      });

      group.append(svg(
        "title",
        {},
        [
          device.name,
          device.ip_address,
          deviceType(device),
          trustNames[device.trust]
        ].join(" · ")
      ));

      [48, 38, 29].forEach((r) => {
        group.append(svg("circle", {
          r,
          class: "node-ring"
        }));
      });

      group.append(svg("circle", {
        r: 26,
        class: `node-core palette-${index % 5}`
      }));

      // Device icons replace generic initials.

      const iconGroup = svg("g", {
        transform: "translate(-16 -16)",
        color: "#15283e"
      });

      iconGroup.append(deviceIcon(device, 32));
      group.append(iconGroup);

      const limit = mobileMap.matches ? 16 : 22;

      const label = device.name.length > limit
        ? device.name.slice(0, limit - 1) + "…"
        : device.name;

      group.append(svg(
        "text",
        {
          y: 66,
          class: "node-name"
        },
        label
      ));

      const badgeX =
        Math.min(93, label.length * 3.6 + 12);

      group.append(svg("circle", {
        cx: badgeX,
        cy: 61,
        r: 8,
        fill: trustColors[device.trust]
      }));

      group.append(svg(
        "text",
        {
          x: badgeX,
          y: 61,
          class: "node-symbol"
        },
        trustSymbols[device.trust]
      ));

      group.append(svg(
        "text",
        {
          y: 85,
          class: "node-ip"
        },
        device.ip_address
      ));

      group.addEventListener("click", () => {
        showProfile(device.id);
      });

      group.addEventListener("keydown", (event) => {
        if (["Enter", " "].includes(event.key)) {
          event.preventDefault();
          showProfile(device.id);
        }
      });

      graph.append(group);
    });

    // Central subnet node.
    // This represents membership, not physical links.

    const hub = svg("g", {
      class:
        `map-node${selected === "network" ? " selected" : ""}`,
      "data-node": "network",
      transform: `translate(${root.x} ${root.y})`,
      tabindex: "0",
      role: "button",
      "aria-label":
        `View scanned network ${data.network.subnet}. Lines indicate subnet membership.`
    });

    hub.append(svg("circle", {
      r: 49,
      class: "node-halo"
    }));

    [48, 39, 30].forEach((r) => {
      hub.append(svg("circle", {
        r,
        class: "node-ring"
      }));
    });

    hub.append(svg("circle", {
      r: 26,
      fill: "#fff",
      stroke: "#233a53",
      "stroke-width": 3
    }));

    hub.append(svg("path", {
      d: "M-8-12H8V-3H-8ZM0-3V8M-13 8H13M-13 8V14M13 8V14M-17 14H-9M9 14H17",
      fill: "none",
      stroke: "#15283e",
      "stroke-width": 2.6,
      "stroke-linejoin": "round"
    }));

    hub.append(svg(
      "text",
      {
        y: 66,
        class: "node-name"
      },
      "Local network"
    ));

    hub.append(svg(
      "text",
      {
        y: 84,
        class: "node-ip"
      },
      data.network.subnet
    ));

    hub.addEventListener("click", () => {
      showProfile("network");
    });

    hub.addEventListener("keydown", (event) => {
      if (["Enter", " "].includes(event.key)) {
        event.preventDefault();
        showProfile("network");
      }
    });

    graph.append(hub);

    byId("map-graph").replaceChildren(graph);

    syncMotion();
  }

  // ==================================================
  // DEVICE AND CONNECTIVITY BADGES
  // ==================================================

  function trustBadge(device) {
    return node(
      "span",
      trustNames[device.trust],
      `trust-badge ${device.trust}`
    );
  }

  function pingBadge(device) {
    const status = device.ping?.status;

    const type = !status
      ? "untested"
      : status === "Responding"
        ? "responding"
        : status === "Unreachable"
          ? "unreachable"
          : "loss";

    return node(
      "span",
      type === "untested"
        ? "−  Not tested"
        : type === "responding"
          ? "✓  Responded"
          : type === "unreachable"
            ? "◷  No ping response"
            : "!  Packet loss",
      `ping-badge ${type}`
    );
  }

  // ==================================================
  // DASHBOARD DEVICE TABLE
  // ==================================================

  function renderDevices() {
    const devices = currentView === "dashboard"
      ? filteredDevices().slice(0, 4)
      : filteredDevices();

    byId("scan-time").textContent =
      currentView === "dashboard"
        ? "Go to the Devices tab to see the full list."
        : data.scanned_at
          ? "Select a device to see its latest test."
          : "Start a scan to discover your network.";

    byId("devices-empty").hidden = devices.length > 0;

    byId("devices-empty").textContent =
      data.devices.length
        ? "No devices match your search."
        : data.scanned_at
          ? "No devices responded to the latest scan."
          : "No devices yet. Start a network scan.";

    byId("device-rows").replaceChildren(
      ...devices.map((device) => {
        const row = node("tr");

        row.dataset.device = device.id;
        row.tabIndex = 0;

        row.classList.toggle(
          "selected",
          selected === device.id
        );

        row.setAttribute(
          "aria-label",
          `${device.name}, ${device.ip_address}, ${trustNames[device.trust]}`
        );

        const trust = node("td");
        const ping = node("td");

        trust.append(trustBadge(device));
        ping.append(pingBadge(device));

        row.append(
          node("td", device.name),
          node("td", device.ip_address),
          trust,
          ping
        );

        row.addEventListener("click", () => {
          showProfile(device.id);
        });

        row.addEventListener("keydown", (event) => {
          if (["Enter", " "].includes(event.key)) {
            event.preventDefault();
            showProfile(device.id);
          }
        });

        return row;
      })
    );
  }

  // ==================================================
  // NETWORK ACTIVITIES
  // ==================================================

  function activities(items) {
    return items.map((activity) => {
      const row = node("li");
      const time = node("time", date(activity.at));

      time.dateTime = activity.at;

      row.append(
        time,
        node("span", activity.message)
      );

      if (activity.actor) {
        row.title = `By ${activity.actor}`;
      }

      return row;
    });
  }

  function browserDevice() {
    return data?.devices.find(
      (device) => device.id === browserSelected
    );
  }

  function facts(values) {
    return values.map(([label, value]) => {
      const item = node("div");

      item.append(
        node("dt", label),
        node("dd", value)
      );

      return item;
    });
  }

  // ==================================================
  // DEVICE BROWSER
  // ==================================================

  function renderDeviceBrowser() {
    if (currentView !== "devices" || !data) return;

    const devices = filteredDevices().filter(
      (device) =>
        browserFilter === "all" ||
        device.trust === browserFilter
    );

    if (
      !devices.some(
        (device) => device.id === browserSelected
      )
    ) {
      browserSelected = devices[0]?.id ?? null;
      browserDetail = null;
      browserDraft = null;
      browserRequest += 1;

      notify("selected-device-message");
    }

    document
      .querySelectorAll("[data-device-filter]")
      .forEach((button) => {
        button.setAttribute(
          "aria-pressed",
          String(
            button.dataset.deviceFilter === browserFilter
          )
        );
      });

    byId("device-list-empty").hidden =
      devices.length > 0;

    byId("device-list-empty").textContent =
      data.devices.length
        ? "No devices match your search or trust filter."
        : "No detected devices yet. Scan your network to get started.";

    byId("devices-go-scan").hidden =
      data.devices.length > 0;

    const fingerprint = JSON.stringify([
      browserSelected,
      devices.map((device) => [
        device.id,
        device.name,
        device.category,
        device.trust,
        device.ip_address,
        device.mac_address,
        device.vendor,
        device.is_local_device,
        device.is_gateway
      ])
    ]);

    if (fingerprint !== browserListFingerprint) {
      browserListFingerprint = fingerprint;

      const activeId =
        document.activeElement
          ?.closest("[data-browser-device]")
          ?.dataset.browserDevice;

      byId("device-list").replaceChildren(
        ...devices.map((device) => {
          const button = node(
            "button",
            undefined,
            "device-list-item"
          );

          button.type = "button";
          button.dataset.browserDevice = device.id;

          button.setAttribute(
            "aria-pressed",
            String(device.id === browserSelected)
          );

          button.setAttribute(
            "aria-controls",
            "selected-device-card device-latency-chart"
          );

          const avatar = node(
            "span",
            undefined,
            "profile-avatar"
          );

          avatar.setAttribute("aria-hidden", "true");

          avatar.append(deviceIcon(device, 30));

          const copy = node(
            "span",
            undefined,
            "device-list-copy"
          );

          const name = node(
            "span",
            undefined,
            "profile-name-line"
          );

          name.append(
            node("strong", device.name),
            trustBadge(device)
          );

          copy.append(
            name,
            node("small", device.ip_address)
          );

          const chevron = node(
            "span",
            "›",
            "device-list-chevron"
          );

          chevron.setAttribute(
            "aria-hidden",
            "true"
          );

          button.append(
            avatar,
            copy,
            chevron
          );

          button.addEventListener("click", () => {
            if (browserSelected !== device.id) {
              browserSelected = device.id;
              browserDetail = null;
              browserDraft = null;

              notify("selected-device-message");
            }

            renderDeviceBrowser();
            loadBrowserDetail();
          });

          return button;
        })
      );

      if (activeId) {
        byId("device-list")
          .querySelector(
            `[data-browser-device="${activeId}"]`
          )
          ?.focus({ preventScroll: true });
      }
    }

    renderSelectedDevice();
  }

  async function loadBrowserDetail() {
    if (
      currentView !== "devices" ||
      browserSelected === null ||
      !context
    ) {
      return;
    }

    const identifier = browserSelected;
    const session = context.session;
    const request = ++browserRequest;

    try {
      const result = await context.api(
        `${readPrefix()}/devices/${identifier}`
      );

      if (
        context?.session !== session ||
        currentView !== "devices" ||
        browserSelected !== identifier ||
        request !== browserRequest
      ) {
        return;
      }

      browserDetail = result.device;

      renderSelectedDevice();

    } catch (error) {
      if (
        context?.session === session &&
        currentView === "devices" &&
        browserSelected === identifier &&
        request === browserRequest
      ) {
        notify(
          "selected-device-message",
          `Could not load device history: ${error.message}`
        );
      }
    }
  }

  // ==================================================
  // ENHANCED DEVICE DETAILS
  // ==================================================

  function renderSelectedDevice() {
    if (currentView !== "devices") return;

    const device = browserDevice();

    byId("device-selection-empty").hidden = !!device;

    byId("selected-device-main").hidden =
      byId("selected-device-activity").hidden = !device;

    byId("selected-device-measurements").hidden = !device;

    renderDeviceLatency(device);

    if (!device) return;

    byId("selected-device-name").textContent =
      device.name;

    byId("selected-device-avatar").replaceChildren(
      deviceIcon(device, 30)
    );

    byId("selected-device-ip").textContent =
      device.ip_address;

    byId("selected-device-trust").className =
      `trust-badge ${device.trust}`;

    byId("selected-device-trust").textContent =
      trustNames[device.trust];

    byId("selected-device-facts").replaceChildren(
      ...facts([
        ...identityFacts(device),
        ["Connected subnet", device.subnet],
        ["IP Address", device.ip_address],
        ["First discovered", date(device.first_seen)],
        ["Last scan response", date(device.last_seen)]
      ])
    );

    byId("selected-device-measurements").replaceChildren(
      ...facts([
        [
          "Average latency",
          latency(device.ping?.average_latency_ms)
        ],
        [
          "Maximum latency",
          latency(device.ping?.maximum_latency_ms)
        ],
        [
          "Ping status",
          device.ping?.status || "Not tested"
        ],
        [
          "Packet loss",
          loss(device.ping?.packet_loss_percent)
        ],
        [
          "Replies received",
          device.ping
            ? `${device.ping.replies.filter(
                (reply) => reply.latency_ms != null
              ).length} / ${device.ping.replies.length}`
            : "Not tested"
        ],
        [
          "Last ping test",
          device.ping
            ? date(device.ping.tested_at)
            : "Not tested"
        ]
      ])
    );

    if (browserDraft !== device.id) {
      browserDraft = device.id;

      byId("selected-device-label").value =
        device.label;

      byId("selected-device-trust-input").value =
        device.trust;
    }

    const editable =
      isAdmin() && can("devices.manage");

    byId("selected-device-form").hidden = !editable;

    byId("selected-device-recognition").hidden =
      editable;

    byId("selected-device-read-name").textContent =
      device.label || device.name;

    byId("selected-device-read-trust").replaceChildren(
      trustBadge(device)
    );

    [
      "selected-device-label",
      "selected-device-trust-input",
      "selected-device-save"
    ].forEach((id) => {
      byId(id).disabled =
        deviceSaving ||
        deviceForgetting ||
        !can("devices.manage");
    });

    byId("selected-device-save").textContent =
      deviceSaving ? "Saving…" : "Save changes";

    byId("device-forget").disabled =
      data.busy ||
      deviceSaving ||
      devicePinging ||
      deviceForgetting;

    byId("device-forget").textContent =
      deviceForgetting
        ? "Forgetting…"
        : "Forget device";

    byId("device-run-ping").hidden =
      !can("network.test");

    byId("device-run-ping").disabled =
      data.busy ||
      devicePinging ||
      deviceForgetting;

    byId("device-run-ping")
      .querySelector("span").textContent =
        data.testing_device === device.id ||
        devicePinging
          ? "Testing…"
          : "Run ping test";

    const history = browserDetail?.id === device.id
      ? browserDetail.activities
      : data.activities.filter(
          (item) => item.device_id === device.id
        );

    byId("selected-device-activity-list").replaceChildren(
      ...activities(history || [])
    );

    byId("selected-device-activity-empty").hidden =
      !!history?.length;
  }

  // ==================================================
  // DEVICE PING HISTORY
  // ==================================================

  function latestDeviceTests(device, detail) {
    let tests = device
      ? (
          detail?.id === device.id
            ? detail.ping_history || []
            : data.test_history.filter(
                (test) => test.device_id === device.id
              )
        )
      : [];

    if (
      device?.ping &&
      !tests.some(
        (test) =>
          test.tested_at === device.ping.tested_at
      )
    ) {
      tests = [device.ping, ...tests];
    }

    return tests.slice(0, 3);
  }

  function renderDeviceLatency(device) {
    const tests = latestDeviceTests(
      device,
      browserDetail
    );

    byId("device-latency-empty").hidden =
      !!tests.length;

    byId("device-latency-empty").textContent =
      device
        ? "Run a ping test to see measured reply latency for this device."
        : "Select a device to view its reply latency.";

    const samples = tests
      .flatMap((test) => test.replies)
      .filter((reply) => reply.latency_ms != null);

    byId("device-latency-description").textContent =
      tests.length && !samples.length
        ? "All requests timed out; no latency samples were received."
        : "Latency (ms) by request number; gaps indicate timeouts.";

    drawReplyChart(
      {
        chart: "device-latency-chart",
        plot: "device-chart-plot",
        title: "device-chart-title",
        description: "device-chart-description",
        rows: "device-reply-data",
        legend: "device-latency-legend"
      },
      device,
      tests
    );
  }

  // ==================================================
  // LATENCY CHART
  // ==================================================

  function drawReplyChart(
    ids,
    device,
    tests,
    left = 18,
    right = 416
  ) {
    const plot = byId(ids.plot);

    plot.replaceChildren();
    byId(ids.legend).replaceChildren();
    byId(ids.rows).replaceChildren();

    byId(ids.chart).toggleAttribute(
      "hidden",
      !tests.length
    );

    if (!tests.length) return;

    byId(ids.title).textContent =
      `${device.name} reply latency`;

    byId(ids.description).textContent =
      `Latest ${tests.length} ping test${tests.length === 1 ? "" : "s"} for ${device.name}. ` +
      tests[0].replies.map(
        (reply) =>
          `Request ${reply.sequence}: ${
            reply.latency_ms == null
              ? "timed out"
              : latency(reply.latency_ms)
          }`
      ).join("; ");

    byId(ids.rows).replaceChildren(
      ...tests[0].replies.map((reply) => {
        const row = node("tr");

        row.append(
          node("td", reply.sequence),
          node(
            "td",
            reply.latency_ms == null
              ? "Timed out"
              : latency(reply.latency_ms)
          )
        );

        return row;
      })
    );

    const samples = tests
      .flatMap((test) => test.replies)
      .filter((reply) => reply.latency_ms != null);

    const maximum = Math.max(
      1,
      ...samples.map((reply) => reply.latency_ms)
    );

    const magnitude =
      10 ** Math.floor(Math.log10(maximum / 4));

    const roughStep = maximum / 4 / magnitude;

    const step = (
      roughStep <= 1
        ? 1
        : roughStep <= 2
          ? 2
          : roughStep <= 5
            ? 5
            : 10
    ) * magnitude;

    const ceiling =
      Math.ceil(maximum / step) * step;

    const requests = Math.max(
      2,
      ...tests.flatMap(
        (test) =>
          test.replies.map(
            (reply) => reply.sequence
          )
      )
    );

    const x = (sequence) =>
      left +
      (sequence - 1) /
      (requests - 1) *
      (right - left);

    const y = (value) =>
      264 - value / ceiling * 248;

    for (
      let tick = 0;
      tick <= Math.round(ceiling / step);
      tick += 1
    ) {
      const value =
        Number((tick * step).toPrecision(4));

      const position = y(value);

      plot.append(
        svg("line", {
          x1: left,
          y1: position,
          x2: right,
          y2: position,
          class: "latency-grid"
        }),
        svg(
          "text",
          {
            x: left - 8,
            y: position + 4,
            "text-anchor": "end",
            class: "latency-axis"
          },
          String(value)
        )
      );
    }

    for (
      let sequence = 1;
      sequence <= requests;
      sequence += 1
    ) {
      if (
        sequence !== 1 &&
        sequence !== requests &&
        (sequence - 1) % Math.ceil(requests / 6)
      ) {
        continue;
      }

      plot.append(
        svg("line", {
          x1: x(sequence),
          y1: 16,
          x2: x(sequence),
          y2: 264,
          class: "latency-grid"
        }),
        svg(
          "text",
          {
            x: x(sequence),
            y: 292,
            "text-anchor": "middle",
            class: "latency-axis"
          },
          String(sequence)
        )
      );
    }

    const colors = [
      "#a7d7ff",
      "#ed7da9",
      "#a9df82"
    ];

    tests.forEach((test, index) => {
      const label = node("span");

      const swatch = node(
        "i",
        undefined,
        "latency-swatch"
      );

      swatch.style.setProperty(
        "--series-color",
        colors[index]
      );

      swatch.setAttribute("aria-hidden", "true");

      const labelText =
        ids.chart === "report-line-chart"
          ? (
              index === 0
                ? "Latest"
                : `Previous ${index}`
            )
          : `${index === 0 ? "Latest" : "Previous"} · ${date(test.tested_at)}`;

      label.append(
        swatch,
        document.createTextNode(labelText)
      );

      byId(ids.legend).append(label);

      const group = svg("g", {
        "data-ping-series": index
      });

      let path = "";

      const finish = () => {
        if (path) {
          group.prepend(svg("path", {
            d: path,
            stroke: colors[index],
            class: "latency-path"
          }));
        }

        path = "";
      };

      test.replies.forEach((reply) => {
        const horizontal = x(reply.sequence);

        if (reply.latency_ms == null) {
          finish();

          if (index === 0) {
            const marker = svg("path", {
              d:
                `M${horizontal - 3} 270L${horizontal + 3} 276M${horizontal + 3} 270L${horizontal - 3} 276`,
              class: "latency-timeout"
            });

            marker.append(svg(
              "title",
              {},
              `Request ${reply.sequence}: timed out`
            ));

            group.append(marker);
          }

          return;
        }

        path +=
          `${path ? "L" : "M"}${horizontal} ${y(reply.latency_ms)} `;

        const point = svg("circle", {
          cx: horizontal,
          cy: y(reply.latency_ms),
          r: 3.5,
          fill: colors[index],
          class: "latency-point"
        });

        point.append(svg(
          "title",
          {},
          `Request ${reply.sequence}: ${latency(reply.latency_ms)}`
        ));

        group.append(point);
      });

      finish();
      plot.append(group);
    });
  }

  function renderActivities() {
    byId("activity-list").replaceChildren(
      ...activities(
        currentView === "dashboard"
          ? data.activities.slice(0, 11)
          : data.activities
      )
    );

    byId("activity-empty").hidden =
      data.activities.length > 0;

    byId("history-activity").replaceChildren(
      ...activities(data.activities)
    );
  }

  // ==================================================
  // ENHANCED NETWORK DEVICE PROFILE
  // ==================================================

  function showProfile(identifier, refresh = false) {
    const network =
      identifier === "network" && data?.network;

    const device = data?.devices.find(
      (item) => item.id === identifier
    );

    if (!device && !network) return;

    const changed = selected !== identifier;

    selected = identifier;

    if (device && currentView === "map") {
      browserSelected = device.id;
    }

    renderMapDeviceSummary();

    const pageSize = mobileMap.matches ? 4 : 8;

    const position = filteredDevices().findIndex(
      (item) => item.id === identifier
    );

    if (
      position >= 0 &&
      Math.floor(position / pageSize) !== mapPage
    ) {
      mapPage = Math.floor(position / pageSize);
      renderMap();
    }

    const profile = byId("device-profile");

    profile.hidden = false;

    byId("profile-name").textContent =
      network ? "Local network" : device.name;

    byId("profile-avatar").replaceChildren(
      network
        ? Object.assign(node("img"), {
            src: "/assets/network-placeholder.svg",
            alt: "",
            width: 28,
            height: 28
          })
        : deviceIcon(device, 28)
    );

    byId("profile-ip").textContent =
      network
        ? network.local_ip
        : device.ip_address;

    byId("profile-trust").hidden = !!network;

    byId("profile-trust").className =
      network
        ? "trust-badge"
        : `trust-badge ${device.trust}`;

    byId("profile-trust").textContent =
      network ? "" : trustNames[device.trust];

    const profileFacts = network
      ? [
          ["Network range", network.subnet],
          ["Network type", "Local subnet"],
          [
            "Devices detected",
            String(data.devices.length)
          ],
          [
            "Average latency",
            latency(data.metrics.average_latency_ms)
          ],
          [
            "Last scan",
            date(data.scanned_at)
          ],
          [
            "Packet loss",
            loss(data.metrics.packet_loss_percent)
          ]
        ]
      : [
          ...identityFacts(device),
          ["Connected subnet", device.subnet],
          [
            "Average latency",
            latency(device.ping?.average_latency_ms)
          ],
          [
            "First discovered",
            date(device.first_seen)
          ],
          [
            "Packet loss",
            loss(device.ping?.packet_loss_percent)
          ],
          [
            "Last scan response",
            date(device.last_seen)
          ],
          [
            "Last ping test",
            device.ping
              ? date(device.ping.tested_at)
              : "Not tested"
          ]
        ];

    byId("profile-facts").replaceChildren(
      ...facts(profileFacts)
    );

    const editable = !!device && canEditDevice();

    byId("device-edit-form").hidden = !editable;

    byId("device-label").disabled =
      byId("device-trust").disabled =
      byId("save-device").disabled = !editable;

    byId("profile-test").hidden =
      !device ||
      currentView === "dashboard" ||
      !can("network.test");

    byId("profile-test").disabled = data.busy;

    byId("profile-test").textContent =
      data.testing_device === identifier
        ? "Testing connection…"
        : "Test connection · 4 requests";

    if (changed || !refresh) {
      byId("device-label").value =
        device?.label || "";

      byId("device-trust").value =
        device?.trust || "review";

      notify("profile-message");
    }

    if (!profile.matches(":popover-open")) {
      profile.showPopover();
    }

    positionProfile();

    document
      .querySelectorAll(
        "[data-node], [data-edge], tr[data-device]"
      )
      .forEach((element) => {
        element.classList.toggle(
          "selected",
          (
            element.dataset.node ||
            element.dataset.edge ||
            element.dataset.device
          ) === String(identifier)
        );
      });
  }

  function positionProfile() {
    const profile = byId("device-profile");

    if (profile.hidden) return;

    const viewportWidth =
      document.documentElement.clientWidth;

    profile.style.maxWidth =
      `${viewportWidth - 32}px`;

    profile.style.maxHeight =
      `${Math.max(160, innerHeight - 48)}px`;

    profile.style.overflowY = "auto";

    const anchor =
      ["dashboard", "map"].includes(currentView)
        ? byId("map-stage")
        : document.querySelector(".dashboard-content");

    const bounds = anchor.getBoundingClientRect();

    const left = mobileMap.matches
      ? (viewportWidth - profile.offsetWidth) / 2
      : Math.max(
          16,
          Math.min(
            bounds.left - 8,
            viewportWidth - profile.offsetWidth - 16
          )
        );

    const top = Math.max(
      16,
      Math.min(
        bounds.top +
        (
          ["dashboard", "map"].includes(currentView)
            ? 230
            : 160
        ),
        innerHeight - profile.offsetHeight - 24
      )
    );

    profile.style.left = `${left}px`;
    profile.style.top = `${top}px`;
  }

  function closeProfile() {
    const profile = byId("device-profile");

    const returnFocus =
      profile.contains(document.activeElement)
        ? document.querySelector(
            `[data-node="${selected}"], tr[data-device="${selected}"]`
          )
        : null;

    selected = null;

    if (profile.matches(":popover-open")) {
      profile.hidePopover();
    }

    profile.hidden = true;

    returnFocus?.focus({
      preventScroll: true
    });

    document
      .querySelectorAll(
        "[data-node], [data-edge], tr[data-device]"
      )
      .forEach((element) => {
        element.classList.remove("selected");
      });

    renderMapDeviceSummary();
  }

  // ==================================================
  // PING TEST WORKSPACE
  // ==================================================

  function cards(values) {
    return values.map(([label, value]) => {
      const card = node("div");

      card.append(
        node("span", label),
        node("strong", value)
      );

      return card;
    });
  }

  function renderTests() {
    const previous = byId("test-device").value;

    byId("test-device").replaceChildren(
      ...data.devices.map((device) => {
        const option = node(
          "option",
          `${device.name} / ${device.ip_address}`
        );

        option.value = device.id;

        return option;
      })
    );

    if (
      data.devices.some(
        (device) => String(device.id) === previous
      )
    ) {
      byId("test-device").value = previous;
    }

    updateTestControls();
    renderTestResult();
    loadTestsDetail();

    const status = byId("test-message");

    if (currentView === "tests" && data.busy) {
      notify(
        "test-message",
        data.operation === "ping"
          ? "Ping test in progress. Results update when the test finishes."
          : "A network scan is in progress. Please wait.",
        true
      );

      status.dataset.operation = "true";

    } else if (status.dataset.operation) {
      notify("test-message", data.error || "");

      delete status.dataset.operation;

    } else if (
      currentView === "tests" &&
      data.error
    ) {
      notify("test-message", data.error);
    }
  }

  const testsDevice = () =>
    data?.devices.find(
      (device) =>
        String(device.id) === byId("test-device").value
    );

  const reportTestKey = (device) =>
    `${device.id}:${device.ping.tested_at}`;

  function updateTestControls() {
    const busy = !!data?.busy || testsSubmitting;

    byId("run-test").disabled =
      !can("network.test") ||
      busy ||
      !data?.devices.length;

    byId("run-test-label").textContent =
      testsSubmitting ||
      data?.busy && data.operation === "ping"
        ? "Testing…"
        : "Run ping test";

    byId("run-test").setAttribute(
      "aria-busy",
      String(
        testsSubmitting ||
        !!data?.busy && data.operation === "ping"
      )
    );

    byId("test-device").disabled =
      testsSubmitting ||
      !data?.devices.length;

    byId("test-count").disabled =
      byId("test-timeout").disabled =
        testsSubmitting;
  }

  async function loadTestsDetail() {
    const device = testsDevice();

    if (
      currentView !== "tests" ||
      !device ||
      !context
    ) {
      return;
    }

    const identifier = device.id;
    const session = context.session;
    const request = ++testsRequest;

    try {
      const result = await context.api(
        `${readPrefix()}/devices/${identifier}`
      );

      if (
        context?.session !== session ||
        currentView !== "tests" ||
        testsDevice()?.id !== identifier ||
        request !== testsRequest
      ) {
        return;
      }

      testsDetail = result.device;

      renderTestResult();

    } catch (error) {
      if (
        context?.session === session &&
        currentView === "tests" &&
        testsDevice()?.id === identifier &&
        request === testsRequest
      ) {
        notify(
          "test-message",
          `Could not load test history: ${error.message}`
        );
      }
    }
  }

  function renderTestResult() {
    const device = testsDevice();
    const ping = device?.ping;

    const tests = latestDeviceTests(
      device,
      testsDetail
    );

    drawReplyChart(
      {
        chart: "test-response-chart",
        plot: "test-chart-plot",
        title: "test-chart-title",
        description: "test-chart-description",
        rows: "test-reply-data",
        legend: "test-chart-legend"
      },
      device,
      tests,
      26,
      652
    );

    const empty = device
      ? "Run a ping test to see measured responses for this device."
      : "Scan your network to select a test target.";

    byId("test-chart-empty").hidden = !!tests.length;
    byId("test-chart-empty").textContent = empty;

    byId("test-responses-empty").hidden = !!ping;
    byId("test-responses-empty").textContent = empty;

    const received = ping?.replies.filter(
      (reply) => reply.latency_ms != null
    ).length || 0;

    const sent = ping?.replies.length || 0;
    const lost = sent - received;

    const rows = ping
      ? ping.replies.map((reply) => {
          const timeout = reply.latency_ms == null;

          const row = node(
            "li",
            undefined,
            timeout
              ? received
                ? "reply-timeout"
                : "reply-unreachable"
              : "reply-success"
          );

          const icon = node(
            "span",
            timeout
              ? received
                ? "◷"
                : "×"
              : "✓",
            "test-response-icon"
          );

          icon.setAttribute(
            "aria-hidden",
            "true"
          );

          row.append(
            icon,
            node(
              "span",
              timeout
                ? `No ping response · request ${reply.sequence}`
                : `Ping reply ${reply.sequence}`,
              "test-response-label"
            ),
            node(
              "span",
              timeout
                ? "Timed out"
                : latency(reply.latency_ms),
              "test-response-value"
            )
          );

          return row;
        })
      : [];

    if (lost && received) {
      const row = node(
        "li",
        undefined,
        "reply-loss"
      );

      const icon = node(
        "span",
        "⚠",
        "test-response-icon"
      );

      icon.setAttribute(
        "aria-hidden",
        "true"
      );

      row.append(
        icon,
        node(
          "span",
          "Packet loss detected",
          "test-response-label"
        ),
        node(
          "span",
          loss(ping.packet_loss_percent),
          "test-response-value"
        )
      );

      rows.push(row);
    }

    byId("test-response-list").replaceChildren(
      ...rows
    );

    byId("test-sent").textContent =
      ping ? String(sent) : "—";

    byId("test-received").textContent =
      ping ? String(received) : "—";

    byId("test-loss").textContent =
      loss(ping?.packet_loss_percent);

    byId("test-average").textContent =
      latency(ping?.average_latency_ms);

    byId("test-maximum").textContent =
      latency(ping?.maximum_latency_ms);

    byId("test-chart-caption").textContent =
      ping && !received
        ? "No replies were received in the latest test; gaps indicate timeouts."
        : "Latency (ms) by request number; gaps indicate timeouts.";

    byId("test-recommendation").textContent =
      !ping
        ? "Select a target and run a ping test to check connectivity."
        : !received
          ? "No replies received. Check the device's connection and whether it allows ICMP replies."
          : lost
            ? "Packet loss was detected. Repeat the test and check the device's connection."
            : "No packet loss detected. This device responded to every request.";

    const added =
      !!ping &&
      reportTests.some(
        (entry) => entry.key === reportTestKey(device)
      );

    byId("add-test-report").disabled =
      !ping ||
      data.busy ||
      testsSubmitting ||
      added;

    byId("add-test-report").textContent =
      added ? "Added to Report" : "Add to Report";
  }

  async function runPing(
    identifier,
    count,
    messageId,
    timeoutSeconds
  ) {
    if (
      currentView === "dashboard" ||
      !can("network.test")
    ) {
      return;
    }

    const session = context.session;
    const payload = { count };

    if (timeoutSeconds !== undefined) {
      payload.timeout_seconds = timeoutSeconds;
    }

    try {
      await context.api(
        `/api/devices/${identifier}/ping`,
        payload
      );

      if (context?.session !== session) return;

      notify(messageId);

      await context.refresh();

    } catch (error) {
      if (context?.session === session) {
        notify(messageId, error.message);
      }
    }
  }

  async function runTestsPing(event) {
    event.preventDefault();

    if (
      currentView !== "tests" ||
      !testsDevice() ||
      !can("network.test") ||
      data.busy ||
      testsSubmitting
    ) {
      return;
    }

    const session = context.session;
    const identifier = testsDevice().id;
    const count = Number(byId("test-count").value);
    const timeout = Number(byId("test-timeout").value);

    testsSubmitting = true;

    updateTestControls();
    renderTestResult();

    try {
      await runPing(
        identifier,
        count,
        "test-message",
        timeout
      );

    } finally {
      if (context?.session === session) {
        testsSubmitting = false;

        updateTestControls();
        renderTestResult();
      }
    }
  }

  function addTestToReport() {
    const device = testsDevice();

    if (
      currentView !== "tests" ||
      !device?.ping ||
      data.busy ||
      testsSubmitting
    ) {
      return;
    }

    const key = reportTestKey(device);

    if (
      !reportTests.some(
        (entry) => entry.key === key
      )
    ) {
      reportTests.push({
        key,
        name: device.name,
        ip_address: device.ip_address,
        ping: JSON.parse(
          JSON.stringify(device.ping)
        )
      });
    }

    renderReport();
    renderTestResult();

    notify(
      "test-message",
      "Ping test added to your report. Open Reports to review or download it.",
      true
    );
  }

  // ==================================================
  // ADMINISTRATOR DEVICE RECOGNITION
  // ==================================================

  async function saveBrowserDevice(event) {
    event.preventDefault();

    if (
      currentView !== "devices" ||
      !browserDevice() ||
      !can("devices.manage") ||
      deviceSaving ||
      deviceForgetting
    ) {
      return;
    }

    const identifier = browserSelected;
    const session = context.session;

    deviceSaving = true;

    notify("selected-device-message");
    renderSelectedDevice();

    try {
      await context.api(
        `/api/devices/${identifier}`,
        {
          label:
            byId("selected-device-label").value.trim(),
          trust:
            byId("selected-device-trust-input").value
        }
      );

      if (context?.session !== session) return;

      if (browserSelected === identifier) {
        browserDraft = null;
      }

      await context.refresh();

      if (
        context?.session === session &&
        currentView === "devices" &&
        browserSelected === identifier
      ) {
        notify(
          "selected-device-message",
          "Device details saved.",
          true
        );
      }

    } catch (error) {
      if (
        context?.session === session &&
        currentView === "devices" &&
        browserSelected === identifier
      ) {
        notify(
          "selected-device-message",
          error.message
        );
      }

    } finally {
      if (context?.session === session) {
        deviceSaving = false;

        renderSelectedDevice();
      }
    }
  }

  async function pingBrowserDevice() {
    if (
      currentView !== "devices" ||
      !browserDevice() ||
      !can("network.test") ||
      data.busy ||
      devicePinging ||
      deviceForgetting
    ) {
      return;
    }

    const identifier = browserSelected;
    const session = context.session;

    devicePinging = true;

    notify("selected-device-message");
    renderSelectedDevice();

    try {
      await context.api(
        `/api/devices/${identifier}/ping`,
        { count: 4 }
      );

      if (context?.session === session) {
        await context.refresh();
      }

    } catch (error) {
      if (
        context?.session === session &&
        currentView === "devices" &&
        browserSelected === identifier
      ) {
        notify(
          "selected-device-message",
          error.message
        );
      }

    } finally {
      if (context?.session === session) {
        devicePinging = false;

        renderSelectedDevice();
      }
    }
  }

  // ==================================================
  // HISTORY, REPORTS, AND SECURITY
  // ==================================================

  function renderHistory() {
    byId("scan-history-rows").replaceChildren(
      ...data.scan_history.map((scan) => {
        const row = node("tr");

        row.append(
          node("td", date(scan.scanned_at)),
          node("td", scan.subnet),
          node("td", scan.device_count)
        );

        return row;
      })
    );
  }

  function renderReport() {
    window.UgnayReports.render(data, reportTests);
  }

  function renderSecurity() {
    window.UgnaySecurity.render(data);
  }

  // ==================================================
  // NETWORK MAP ZOOM AND PANNING
  // ==================================================

  const canPanMap = () =>
    currentView === "map" ||
    (
      currentView === "dashboard" &&
      box.width <
        (mobileMap.matches ? 420 : 1000) - .01
    );

  function endDrag(event) {
    if (
      event &&
      drag?.pointerId !== event.pointerId
    ) {
      return;
    }

    const pointerId = drag?.pointerId;
    const stage = byId("map-stage");

    drag = null;

    stage.classList.remove("panning");

    if (
      pointerId !== undefined &&
      stage.hasPointerCapture(pointerId)
    ) {
      stage.releasePointerCapture(pointerId);
    }

    if (event?.type === "pointercancel") {
      suppressMapClick = false;
    }
  }

  function updateBox() {
    byId("device-network-map").setAttribute(
      "viewBox",
      `${box.x} ${box.y} ${box.width} ${box.height}`
    );

    byId("map-stage").classList.toggle(
      "pan-enabled",
      canPanMap()
    );
  }

  function zoom(factor) {
    endDrag();

    const baseWidth =
      mobileMap.matches ? 420 : 1000;

    const width = Math.max(
      baseWidth * .35,
      Math.min(
        baseWidth * 2.4,
        box.width * factor
      )
    );

    const height = width * 430 / baseWidth;

    box = {
      x: box.x + (box.width - width) / 2,
      y: box.y + (box.height - height) / 2,
      width,
      height
    };

    updateBox();
  }

  function fit() {
    endDrag();

    box = {
      x: 0,
      y: 0,
      width: mobileMap.matches ? 420 : 1000,
      height: 430
    };

    updateBox();
  }

  mobileMap.addEventListener("change", () => {
    if (context) {
      mapPage = 0;

      fit();

      if (data) {
        renderMap();
      }
    }
  });

  // ==================================================
  // EVENT INITIALIZATION
  // ==================================================

  function initialize() {
    initialized = true;

    document
      .querySelectorAll("[data-view]")
      .forEach((button) => {
        button.addEventListener("click", () => {
          selectView(button.dataset.view);
        });
      });

    byId("board-toggle").addEventListener(
      "click",
      () => {
        collapsed =
          byId("board-toggle")
            .getAttribute("aria-expanded") === "true";

        applyBoard(collapsed);
      }
    );

    byId("view-reports").addEventListener(
      "click",
      () => selectView("reports")
    );

    byId("open-map-device").addEventListener(
      "click",
      () => {
        const device = mapActionDevice();

        if (!device) return;

        browserSelected = device.id;
        browserFilter = "all";
        browserDraft = null;
        browserDetail = null;

        byId("device-search").value = "";

        selectView("devices");

        byId("device-list")
          .querySelector(
            `[data-browser-device="${device.id}"]`
          )
          ?.scrollIntoView({
            block: "nearest"
          });
      }
    );

    byId("account-menu-toggle").addEventListener(
      "click",
      () => {
        const open = byId("account-menu").hidden;

        byId("account-menu").hidden = !open;

        byId("account-menu-toggle").setAttribute(
          "aria-expanded",
          String(open)
        );
      }
    );

    byId("close-profile").addEventListener(
      "click",
      closeProfile
    );

    window.addEventListener(
      "resize",
      positionProfile
    );

    window.addEventListener(
      "scroll",
      positionProfile,
      { passive: true }
    );

    byId("device-search").addEventListener(
      "input",
      () => {
        renderDeviceBrowser();
        loadBrowserDetail();
      }
    );

    document
      .querySelectorAll("[data-device-filter]")
      .forEach((button) => {
        button.addEventListener("click", () => {
          browserFilter =
            button.dataset.deviceFilter;

          renderDeviceBrowser();
          loadBrowserDetail();
        });
      });

    byId("devices-go-scan").addEventListener(
      "click",
      () => selectView("dashboard")
    );

    byId("selected-device-form").addEventListener(
      "submit",
      saveBrowserDevice
    );

    byId("device-run-ping").addEventListener(
      "click",
      pingBrowserDevice
    );

    byId("device-forget").addEventListener(
      "click",
      async () => {
        if (
          currentView !== "devices" ||
          !browserDevice() ||
          !can("devices.manage") ||
          data.busy ||
          deviceSaving ||
          devicePinging ||
          deviceForgetting
        ) {
          return;
        }

        const identifier = browserSelected;
        const session = context.session;

        deviceForgetting = true;

        renderSelectedDevice();

        try {
          await window.UgnaySecurity.forgetDevice(
            identifier,
            "selected-device-message"
          );

        } finally {
          if (context?.session === session) {
            deviceForgetting = false;

            renderSelectedDevice();
          }
        }
      }
    );

    byId("device-edit-form").addEventListener(
      "submit",
      async (event) => {
        event.preventDefault();

        if (
          !currentDevice() ||
          !canEditDevice()
        ) {
          return;
        }

        const identifier = selected;

        byId("save-device").disabled = true;

        try {
          await context.api(
            `/api/devices/${identifier}`,
            {
              label:
                byId("device-label").value.trim(),
              trust:
                byId("device-trust").value
            }
          );

          await context.refresh();

          notify(
            "profile-message",
            "Device details saved.",
            true
          );

        } catch (error) {
          notify(
            "profile-message",
            error.message
          );

        } finally {
          byId("save-device").disabled = false;
        }
      }
    );

    byId("profile-test").addEventListener(
      "click",
      async () => {
        if (
          !currentDevice() ||
          currentView === "dashboard" ||
          !can("network.test")
        ) {
          return;
        }

        byId("profile-test").disabled = true;

        await runPing(
          selected,
          4,
          "profile-message"
        );

        if (data) {
          byId("profile-test").disabled = data.busy;
        }
      }
    );

    byId("test-form").addEventListener(
      "submit",
      runTestsPing
    );

    byId("test-device").addEventListener(
      "change",
      () => {
        testsDetail = null;
        testsRequest += 1;

        notify("test-message");

        renderTestResult();
        loadTestsDetail();
      }
    );

    byId("add-test-report").addEventListener(
      "click",
      addTestToReport
    );

    byId("motion-enabled").addEventListener(
      "change",
      () => {
        motionEnabled =
          byId("motion-enabled").checked;

        try {
          localStorage.setItem(
            "ugnay-motion",
            motionEnabled ? "on" : "off"
          );
        } catch {
          /* Optional preference. */
        }

        syncMotion();
      }
    );

    byId("map-zoom-in").addEventListener(
      "click",
      () => zoom(.8)
    );

    byId("map-zoom-out").addEventListener(
      "click",
      () => zoom(1.25)
    );

    byId("map-fit").addEventListener(
      "click",
      fit
    );

    byId("map-prev").addEventListener(
      "click",
      () => {
        mapPage = Math.max(0, mapPage - 1);

        closeProfile();
        renderMap();
      }
    );

    byId("map-next").addEventListener(
      "click",
      () => {
        mapPage += 1;

        closeProfile();
        renderMap();
      }
    );

    const map = byId("device-network-map");
    const stage = byId("map-stage");

    stage.addEventListener(
      "pointerdown",
      (event) => {
        if (event.isPrimary === false) return;

        suppressMapClick = false;

        if (
          !canPanMap() ||
          event.button !== 0 ||
          event.target.closest(".map-toolbar")
        ) {
          return;
        }

        const inverse =
          map.getScreenCTM()?.inverse();

        if (!inverse) return;

        drag = {
          pointerId: event.pointerId,
          x: event.clientX,
          y: event.clientY,
          box: { ...box },
          inverse,
          moved: false
        };
      }
    );

    window.addEventListener(
      "pointermove",
      (event) => {
        if (
          !drag ||
          event.pointerId !== drag.pointerId
        ) {
          return;
        }

        const dx = event.clientX - drag.x;
        const dy = event.clientY - drag.y;

        if (
          !drag.moved &&
          Math.hypot(dx, dy) < 4
        ) {
          return;
        }

        if (!drag.moved) {
          drag.moved = true;
          suppressMapClick = true;

          stage.setPointerCapture(
            event.pointerId
          );

          stage.classList.add("panning");
        }

        event.preventDefault();

        box.x =
          drag.box.x -
          dx * drag.inverse.a -
          dy * drag.inverse.c;

        box.y =
          drag.box.y -
          dx * drag.inverse.b -
          dy * drag.inverse.d;

        updateBox();
      },
      { passive: false }
    );

    window.addEventListener(
      "pointerup",
      endDrag
    );

    window.addEventListener(
      "pointercancel",
      endDrag
    );

    stage.addEventListener(
      "lostpointercapture",
      (event) => {
        if (event.target === stage) {
          endDrag(event);
        }
      }
    );

    stage.addEventListener(
      "click",
      (event) => {
        if (
          !suppressMapClick ||
          event.detail === 0
        ) {
          return;
        }

        suppressMapClick = false;

        event.preventDefault();
        event.stopImmediatePropagation();
      },
      true
    );

    stage.addEventListener(
      "wheel",
      (event) => {
        if (event.ctrlKey) {
          event.preventDefault();

          zoom(
            event.deltaY < 0 ? .9 : 1.1
          );
        }
      },
      { passive: false }
    );

    document.addEventListener(
      "keydown",
      (event) => {
        if (event.key === "Escape") {
          closeProfile();

          byId("account-menu").hidden = true;

          byId("account-menu-toggle").setAttribute(
            "aria-expanded",
            "false"
          );
        }
      }
    );

    document.addEventListener(
      "click",
      (event) => {
        if (
          !event.target.closest(".sidebar-account")
        ) {
          byId("account-menu").hidden = true;

          byId("account-menu-toggle").setAttribute(
            "aria-expanded",
            "false"
          );
        }

        if (
          !event.target.closest(
            "#device-profile, .map-node, .map-toolbar, tr[data-device], .security-device, #board-toggle"
          )
        ) {
          closeProfile();
        }
      }
    );
  }

  // ==================================================
  // MOUNT DASHBOARD
  // ==================================================

  function mount(options) {
    const role = options.session.user.role;

    if (
      !(
        (
          role === "admin" &&
          options.session.user.permissions.includes(
            "dashboard.view"
          )
        ) ||
        (
          role === "user" &&
          options.session.user.permissions.includes(
            "network.view"
          )
        )
      )
    ) {
      throw new Error(
        "An approved user account is required for this dashboard."
      );
    }

    context = options;

    if (!initialized) {
      initialize();
    }

    document
      .querySelectorAll("[data-view]")
      .forEach((button) => {
        button.hidden =
          !canView(button.dataset.view);
      });

    window.UgnayReports.mount({
      ...options,
      drawReplyChart
    });
    window.UgnaySecurity.mount(options);

    lastFingerprint = "";
    selected = null;
    data = null;
    mapPage = 0;
    collapsed = false;

    browserSelected = null;
    browserFilter = "all";
    browserDetail = null;
    browserDraft = null;
    browserListFingerprint = "";

    browserRequest += 1;

    deviceSaving = false;
    devicePinging = false;
    deviceForgetting = false;

    testsDetail = null;
    testsRequest += 1;
    testsSubmitting = false;
    reportTests = [];

    byId("workspace").dataset.role = role;

    document
      .querySelectorAll(".sidebar-nav [data-view]")
      .forEach((button) => {
        button.hidden =
          !canView(button.dataset.view);
      });

    byId("account-initials").textContent =
      initials(context.session.user.username);

    byId("account-menu-email").textContent =
      context.session.user.email ||
      "Temporary guest account";

    byId("role-badge").textContent = {
      admin: "Administrator",
      user: "User",
      guest: "Guest"
    }[context.session.user.role];

    byId("device-search").value = "";

    byId("run-test").hidden =
      !can("network.test");

    fit();
    selectView("dashboard");
    syncMotion();
  }

  // ==================================================
  // RESET DASHBOARD AFTER LOGOUT
  // ==================================================

  function reset() {
    endDrag();

    data = null;
    context = null;
    lastFingerprint = "";

    browserSelected = null;
    browserFilter = "all";
    browserDetail = null;
    browserDraft = null;
    browserListFingerprint = "";

    browserRequest += 1;

    deviceSaving = false;
    devicePinging = false;
    deviceForgetting = false;

    testsDetail = null;
    testsRequest += 1;
    testsSubmitting = false;
    reportTests = [];

    closeProfile();

    byId("account-menu").hidden = true;

    window.UgnayReports.reset();
    window.UgnaySecurity.reset();

    // Clear private dashboard information
    // after logout or role changes.

    [
      "map-graph",
      "device-rows",
      "activity-list",
      "history-activity",
      "scan-history-rows",
      "test-device",
      "user-rows",
      "profile-facts",
      "profile-name",
      "profile-ip",
      "profile-avatar",
      "profile-trust",
      "account-menu-email",
      "permissions-list",
      "account-email",
      "session-expiry",
      "welcome-name",
      "role-badge"
    ].forEach((id) => {
      byId(id).replaceChildren();
    });

    [
      "test-response-list",
      "test-chart-plot",
      "test-chart-legend",
      "test-reply-data",
      "test-chart-title",
      "test-chart-description",
      "report-test-rows"
    ].forEach((id) => {
      byId(id).replaceChildren();
    });

    [
      "test-sent",
      "test-received",
      "test-loss",
      "test-average",
      "test-maximum"
    ].forEach((id) => {
      byId(id).textContent = "—";
    });

    byId("test-response-chart").setAttribute(
      "hidden",
      ""
    );

    byId("report-added-tests").hidden = true;
    byId("add-test-report").disabled = true;

    byId("test-responses-empty").hidden =
      byId("test-chart-empty").hidden = false;

    byId("test-form").reset();

    delete byId("test-message").dataset.operation;

    [
      "workspace-message",
      "admin-message",
      "profile-message",
      "test-message"
    ].forEach((id) => notify(id));

    [
      "device-list",
      "selected-device-name",
      "selected-device-avatar",
      "selected-device-ip",
      "selected-device-trust",
      "selected-device-facts",
      "selected-device-measurements",
      "selected-device-activity-list",
      "device-chart-plot",
      "device-latency-legend",
      "device-reply-data",
      "device-chart-title",
      "device-chart-description",
      "selected-device-read-name",
      "selected-device-read-trust"
    ].forEach((id) => {
      byId(id).replaceChildren();
    });

    byId("selected-device-form").reset();

    notify("selected-device-message");

    byId("open-map-device").disabled = true;

    [
      "map-device-avatar",
      "map-device-name",
      "map-device-trust",
      "map-device-hostname",
      "map-device-ip",
      "map-device-mac"
    ].forEach((id) => {
      byId(id).replaceChildren();
    });

    byId("map-device-name").removeAttribute("title");

    byId("map-selected-device").hidden = true;
    byId("map-device-empty").hidden = false;

    [
      "local-ip",
      "network-subnet"
    ].forEach((id) => {
      byId(id).textContent = "Not detected";
    });

    byId("device-count").textContent = "0";
    byId("last-scan").textContent = "Never";

    byId("last-scan").removeAttribute("title");

    byId("device-search").value = "";
    byId("account-initials").textContent = "U";

    byId("average-latency").textContent =
      byId("packet-loss").textContent = "—";

    byId("device-edit-form").reset();
  }

  return {
    mount,
    render,
    reset,
    syncMotion
  };
})();
