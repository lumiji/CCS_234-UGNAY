"use strict";

// Security records include saved devices outside the latest scan.
window.UgnaySecurity = (() => {
  const byId = (id) => document.getElementById(id);
  let context, state, records = null, active = false;
  let request = 0, fingerprint = "", loading = false, saving = false;
  const date = (value) => value ? new Date(value).toLocaleString([], { dateStyle: "short", timeStyle: "short" }) : "Not recorded";
  const canManage = () => context?.session.user.permissions.includes("devices.manage");
  function node(tag, text, className) {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    if (className) item.className = className;
    return item;
  }
  function message(text = "", success = false, id = "security-message") {
    const target = byId(id); target.textContent = text; target.hidden = !text;
    target.classList.toggle("success", success);
  }
  function render(next) {
    state = next; updateControls();
    if (active) load();
  }
  async function load(force = false) {
    if (!active || !context || !state) return;
    const signature = JSON.stringify([state.devices, state.activities, state.scan_history]);
    if (!force && signature === fingerprint) return;
    fingerprint = signature;
    const session = context.session, ticket = ++request;
    loading = true; updateControls();
    if (!records) renderRows();
    try {
      const result = await context.api("/api/admin/security");
      if (context?.session !== session || ticket !== request || !active) return false;
      records = result; loading = false; renderRows(); return true;
    } catch (error) {
      if (context?.session !== session || ticket !== request || !active) return false;
      loading = false; fingerprint = ""; updateControls();
      message(`Could not load security records: ${error.message}`);
      if (!records) {
        byId("security-blacklist-empty").textContent = byId("security-deleted-empty").textContent = "Security records could not be loaded.";
      }
      return false;
    }
  }
  function updateControls() {
    byId("security-panel").setAttribute("aria-busy", String(loading || saving));
    byId("security-blacklist-rows").querySelectorAll("select").forEach((select) => { select.disabled = loading || saving || !!state?.busy || !canManage(); });
  }
  function appendIdentity(row, device) {
    const name = node("td", device.name), ip = node("td", device.ip_address), mac = node("td", device.mac_address || "—");
    name.title = device.hostname || device.name; ip.title = `Subnet: ${device.subnet}`;
    mac.title = device.mac_address ? "Detected MAC address" : "MAC address not detected";
    row.append(name, ip, mac, node("td", date(device.first_seen)));
  }
  function renderRows() {
    const focused = document.activeElement?.dataset.securityDevice;
    const blacklisted = records?.blacklisted_devices || [], forgotten = records?.forgotten_devices || [];
    byId("security-blacklist-rows").replaceChildren(...blacklisted.map((device) => {
      const row = node("tr"); row.dataset.securityRow = device.id;
      appendIdentity(row, device); row.append(node("td", date(device.flagged_at)));
      const cell = node("td"), select = node("select");
      select.dataset.securityDevice = device.id;
      select.setAttribute("aria-label", `Status or action for ${device.name} (${device.ip_address}, ${device.subnet})`);
      [["flagged", "Flagged"], ["review", "Move to Review"], ["trusted", "Mark as Trusted"], ["forget", "Forget device"]].forEach(([value, label]) => { const option = node("option", label); option.value = value; select.append(option); });
      select.addEventListener("change", () => perform(device.id, select.value));
      cell.append(select); row.append(cell); return row;
    }));
    byId("security-deleted-rows").replaceChildren(...forgotten.map((device) => {
      const row = node("tr"); row.dataset.archiveId = device.archive_id;
      appendIdentity(row, device); row.append(node("td", date(device.forgotten_at))); return row;
    }));
    byId("security-blacklist-empty").hidden = !!blacklisted.length;
    byId("security-deleted-empty").hidden = !!forgotten.length;
    byId("security-blacklist-empty").textContent = loading ? "Loading security records…" : "No flagged devices.";
    byId("security-deleted-empty").textContent = loading ? "Loading security records…" : "No deleted or forgotten devices.";
    updateControls();
    if (focused) {
      const target = byId("security-blacklist-rows").querySelector(`[data-security-device="${focused}"]`) || byId("security-blacklist-rows").querySelector("select") || byId("security-blacklist-title");
      if (target.tagName !== "SELECT") target.tabIndex = -1;
      target.focus({ preventScroll: true });
    }
  }
  async function perform(identifier, action, messageId = "security-message") {
    if (!canManage() || saving || state?.busy || action === "flagged") return false;
    const session = context.session;
    saving = true; message("", false, messageId); updateControls();
    try {
      if (action === "forget") await context.api(`/api/admin/devices/${identifier}/forget`, {});
      else await context.api(`/api/devices/${identifier}`, { trust: action });
      if (context?.session !== session) return false;
      await context.refresh();
      if (context?.session !== session) return false;
      if (active && !await load(true)) return true;
      if (context?.session !== session) return false;
      message(action === "forget" ? "Device forgotten and added to Deleted Devices." : action === "trusted" ? "Device marked as Trusted." : "Device moved to Review.", true, messageId);
      return true;
    } catch (error) {
      if (context?.session === session) {
        message(error.message, false, messageId);
        byId("security-blacklist-rows").querySelectorAll("select").forEach((select) => { select.value = "flagged"; });
      }
      return false;
    } finally { if (context?.session === session) { saving = false; updateControls(); } }
  }
  function mount(options) {
    context = options; state = records = null; active = loading = saving = false; request += 1; fingerprint = "";
  }
  function setActive(value) {
    active = value;
    if (active) { message(); load(true); }
    else { request += 1; loading = false; fingerprint = ""; }
  }
  function reset() {
    context = state = records = null; active = loading = saving = false; request += 1; fingerprint = "";
    ["security-blacklist-rows", "security-deleted-rows"].forEach((id) => byId(id).replaceChildren());
    ["security-blacklist-empty", "security-deleted-empty"].forEach((id) => { byId(id).hidden = false; });
    byId("security-panel").setAttribute("aria-busy", "false"); message();
  }
  return { mount, render, setActive, reset, forgetDevice: (identifier, messageId) => perform(identifier, "forget", messageId) };
})();
