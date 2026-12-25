// Aegis dashboard. Log data is attacker-controlled, so everything is inserted as text
// through h(); nothing in this file parses strings as HTML.

const $ = (id) => document.getElementById(id);
const state = { me: null, view: "dashboard", chart: null, stream: null, alerts: { state: "active", severity: "", q: "", offset: 0 }, days: 7 };

function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "class") node.className = value;
    else if (typeof value === "boolean") node.toggleAttribute(key, value);
    else if (value != null) node.setAttribute(key, value);
  }
  node.append(...children.flat(Infinity).filter((c) => c != null && c !== false));
  return node;
}

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(path, method = "GET", body) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && state.me) headers["X-CSRF-Token"] = state.me.csrf;
  const response = await fetch(`/api/v1${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && state.me) showLogin("Your session ended. Sign in again.");
    const detail = Array.isArray(data.detail) ? "Check the values and try again" : data.detail;
    throw new ApiError(response.status, detail || `Request failed (${response.status})`);
  }
  return data;
}

let toastTimer;
function toast(message) {
  $("toast").textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("toast").textContent = ""; }, 5000);
}

// Run an API change from a button: no double clicks, errors shown, view refreshed.
async function act(event, path, method, body, done) {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await api(path, method, body);
    toast(done);
    if ($("dialog").open) $("dialog").close();
    await refresh();
  } catch (error) { toast(error.message); }
  button.disabled = false;
}

// ---- words and formats ----

const STATUS = {
  open: ["Needs review", "amber"], awaiting_approval: ["Awaiting approval", "amber"], responding: ["Responding", "blue"],
  blocked: ["Blocked", "red"], dry_run: ["Dry run", "blue"], contained: ["Contained", "blue"], healed: ["Healed", "purple"], patched: ["Patched", "green"],
  resolved: ["Resolved", "green"], dismissed: ["Dismissed", ""], failed: ["Response failed", "red"],
  proposed: ["Awaiting approval", "amber"], approved: ["Approved", "blue"], running: ["Running", "blue"], active: ["Active", "red"],
  succeeded: ["Done", "green"], rejected: ["Rejected", ""], reverted: ["Undone", ""], expired: ["Expired", ""],
};
const SEVERITY = { critical: "red", high: "red", medium: "amber", low: "" };
const ACTION = {
  block_ip: "Block address", quarantine_file: "Quarantine file", restore_file: "Restore trusted file",
  heal_service: "Restart service", patch_dependency: "Patch dependency",
};
const tag = (text, color) => h("span", { class: `tag ${color}` }, text);
const statusTag = (s) => tag(...(STATUS[s] || [s, ""]));
const severityTag = (s) => tag(s[0].toUpperCase() + s.slice(1), SEVERITY[s]);
const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" }) : "Never");
const clock = (ts) => new Date(ts * 1000).toLocaleTimeString();
const can = (role) => ["viewer", "analyst", "admin"].indexOf(state.me.role) >= ["viewer", "analyst", "admin"].indexOf(role);
const button = (text, onclick, primary = false) => h("button", { class: primary ? "button primary" : "button", type: "button", onclick }, text);

function table(heads, rows, empty) {
  if (!rows.length) return h("p", { class: "empty" }, empty);
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, heads.map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, rows.map((cells) => h("tr", {}, cells.map((c) => h("td", {}, c)))))));
}
const card = (title, ...body) => h("section", { class: "card" }, title && h("h3", {}, title), body);

// ---- shared pieces ----

function decisionButtons(action) {
  if (!can("analyst")) return null;
  return h("div", { class: "actions" },
    button("Reject", (e) => act(e, `/actions/${action.id}/reject`, "POST", undefined, "Rejected")),
    button("Approve", (e) => act(e, `/actions/${action.id}/approve`, "POST", undefined, "Approved. Running now."), true));
}

function proposalRow(action) {
  const { from, to, package: name } = action.params;
  const target = action.kind === "patch_dependency" ? `${name} ${from} to ${to}` : action.target;
  return h("div", { class: "row" },
    h("div", {}, h("strong", {}, `${ACTION[action.kind]}: ${target}`),
      h("p", { class: "muted" }, `${action.title || "Requested manually"}, ${when(action.created)}`)),
    decisionButtons(action));
}

const incidentRow = (i) => [
  h("span", { class: "muted" }, when(i.updated)),
  h("button", { class: "link", type: "button", onclick: () => openIncident(i.id) }, i.title),
  severityTag(i.severity), i.ip || i.target || i.source, i.note || (i.count > 1 ? `Seen ${i.count} times` : "Seen once"), statusTag(i.status),
];
const INCIDENT_HEADS = ["Last seen", "Event", "Severity", "Source or target", "Response", "Status"];

async function openIncident(id) {
  let i;
  try { i = await api(`/incidents/${id}`); } catch (error) { return toast(error.message); }
  const fact = (name, value) => (value ? [h("dt", {}, name), h("dd", {}, value)] : []);
  const undoable = (a) => can("analyst") && ((a.kind === "block_ip" && a.status === "active")
    || (["quarantine_file", "restore_file"].includes(a.kind) && a.status === "succeeded"));
  const open = ["open", "awaiting_approval", "failed", "blocked", "dry_run"].includes(i.status);
  $("dialog").replaceChildren(h("div", {},
    h("div", { class: "card-head" }, h("h3", { id: "dialog-title" }, i.title), statusTag(i.status)),
    h("dl", {}, fact("Severity", severityTag(i.severity)), fact("Address", i.ip), fact("Target", i.target), fact("Detected by", i.source),
      fact("Rule", i.rule), fact("MITRE ATT&CK", i.mitre), fact("First seen", when(i.created)), fact("Last seen", when(i.updated)),
      fact("Times seen", String(i.count)), fact("Note", i.note)),
    h("h4", {}, "Evidence"), h("pre", {}, i.evidence.join("\n") || "None recorded"),
    h("h4", {}, "Response"),
    i.actions.length ? i.actions.map((a) => h("div", { class: "row" },
      h("div", {}, h("strong", {}, ACTION[a.kind]), " ", statusTag(a.status),
        h("p", { class: "muted" }, [a.detail, a.decided_by && `Decided by ${a.decided_by}`].filter(Boolean).join(". "))),
      a.status === "proposed" ? decisionButtons(a)
        : undoable(a) && button("Undo", (e) => act(e, `/actions/${a.id}/revert`, "POST", undefined, "Undone"))))
      : h("p", { class: "muted" }, "No response was needed or allowed by the current mode."),
    h("div", { class: "actions" },
      open && can("analyst") && button("Dismiss as false alarm", (e) => act(e, `/incidents/${i.id}/dismiss`, "POST", undefined, "Dismissed for 24 hours")),
      button("Close", () => $("dialog").close()))));
  if (!$("dialog").open) $("dialog").showModal();
}

// ---- views: each returns the nodes to show ----

const views = {
  async dashboard() {
    const [o, traffic, services, host, log, proposed] = await Promise.all([
      api("/overview"), api("/traffic"), api("/services"), api("/host"), api("/incidents?limit=10"), api("/actions?status=proposed&limit=5")]);
    let status = ["All systems nominal", "good"];
    if (!o.engine_ok) status = ["Protection has stopped", "bad"];
    else if (o.services_down) status = [`${o.services_down} service${o.services_down > 1 ? "s" : ""} down`, "bad"];
    else if (o.urgent) status = ["Attention needed", "warn"];
    const stat = (label, value, note, color = "") => h("section", { class: "card" },
      h("p", { class: "muted" }, label), h("p", { class: `stat-value ${color}` }, String(value)), h("p", { class: "muted" }, note));
    const canvas = h("canvas", { role: "img", "aria-label": "Requests and detections over the last ten minutes" });
    state.draw = () => drawTraffic(canvas, traffic); // charts need a mounted canvas to size
    const color = { ok: "good", degraded: "warn", down: "bad", pending: "" };
    const word = { ok: "OK", degraded: "Unstable", down: "Down", pending: "Waiting" };
    return [
      h("div", { class: "stats" },
        stat("System status", status[0], `${o.open_incidents} open incident${o.open_incidents === 1 ? "" : "s"}`, status[1]),
        stat("Threats neutralized (24h)", o.neutralized_24h, state.me.dry_run ? `${o.simulated_24h} more in dry run` : `${o.active_blocks} addresses blocked now`),
        stat("Vulnerabilities patched", o.patched, `${o.vulnerable} still open`),
        stat("Systems healed (24h)", o.healed_24h, "Services and files recovered")),
      proposed.length > 0 && h("section", { class: "card" },
        h("div", { class: "card-head" }, h("h3", {}, "Waiting for your decision"), o.awaiting_approval > proposed.length && h("a", { href: "#approvals" }, `See all ${o.awaiting_approval}`)),
        proposed.map(proposalRow)),
      h("div", { class: "split" },
        card("Web traffic", h("div", { class: "chart" }, canvas)),
        card("System health",
          services.length ? services.map((s) => h("div", { class: "row" },
            h("div", {}, h("strong", {}, s.name), h("p", { class: "muted" }, s.latency_ms == null ? s.detail : `${s.detail}, ${Math.round(s.latency_ms)} ms`)),
            h("strong", { class: color[s.status] }, word[s.status]))) : h("p", { class: "empty" }, "No services are monitored yet. Add them under services in the configuration."),
          h("p", { class: "muted" }, `This server: CPU ${Math.round(host.cpu)}%, memory ${Math.round(host.memory)}%, disk ${Math.round(host.disk)}%`))),
      card("Live security event log", table(INCIDENT_HEADS, log.items.map(incidentRow), "Nothing detected yet.")),
    ];
  },

  async alerts() {
    const f = state.alerts;
    const query = new URLSearchParams({ state: f.state, q: f.q, offset: f.offset, limit: 50 });
    if (f.severity) query.set("severity", f.severity);
    const { items, total } = await api(`/incidents?${query}`);
    const select = (name, label, options) => h("label", {}, label, h("select", { name },
      options.map(([value, text]) => h("option", { value, selected: f[name] === value }, text))));
    const move = (by) => () => { f.offset += by; refresh(); };
    return [h("section", { class: "card" },
      h("form", { class: "form", onsubmit: (e) => { e.preventDefault(); Object.assign(f, Object.fromEntries(new FormData(e.target)), { offset: 0 }); refresh(); } },
        select("state", "Show", [["active", "Open"], ["closed", "Handled"], ["all", "All"]]),
        select("severity", "Severity", [["", "Any"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]]),
        h("label", {}, "Search", h("input", { name: "q", type: "search", value: f.q, placeholder: "Address, file or title" })),
        h("button", { class: "button primary" }, "Apply")),
      table(INCIDENT_HEADS, items.map(incidentRow), "No incidents match."),
      h("div", { class: "row" }, h("span", { class: "muted" }, `${total} incident${total === 1 ? "" : "s"}`),
        h("div", { class: "actions" }, f.offset > 0 && button("Newer", move(-50)), f.offset + 50 < total && button("Older", move(50)))))];
  },

  async approvals() {
    const items = await api("/actions?status=proposed&limit=200");
    return [card("Waiting for a decision", items.length ? items.map(proposalRow) : h("p", { class: "empty" }, "Nothing is waiting for you."))];
  },

  async blocks() {
    const items = await api("/actions?status=active&limit=200");
    const block = (e) => {
      e.preventDefault();
      const form = new FormData(e.target);
      act({ currentTarget: e.submitter }, "/blocks", "POST", { ip: form.get("ip"), seconds: Number(form.get("seconds")), reason: form.get("reason") }, "Block requested");
    };
    return [
      can("analyst") && card("Block an address", h("form", { class: "form", onsubmit: block },
        h("label", {}, "IP address", h("input", { name: "ip", required: true, maxlength: 64 })),
        h("label", {}, "For", h("select", { name: "seconds" }, [[3600, "1 hour"], [86400, "1 day"], [604800, "7 days"], [2592000, "30 days"]].map(([v, t]) => h("option", { value: v }, t)))),
        h("label", {}, "Reason", h("input", { name: "reason", maxlength: 300 })),
        h("button", { class: "button primary" }, "Block"))),
      card(state.me.dry_run ? "Would be blocked now (dry run)" : "Blocked now", table(["Address", "Reason", "Until", "Decided by", ""], items.map((a) => [
        a.target, a.title || a.params.reason || "Manual block", when(a.expires), a.decided_by === "policy" ? "Automatic" : a.decided_by,
        can("analyst") && button("Unblock", (e) => act(e, `/actions/${a.id}/revert`, "POST", undefined, `${a.target} unblocked`))]), "No addresses are blocked.")),
    ];
  },

  async dependencies() {
    const { configured, last_scan: scan, items } = await api("/vulnerabilities");
    const status = !configured ? "Add manifests under vulnerabilities in the configuration to start scanning."
      : !scan ? "The first scan has not finished yet."
        : `Last scan: ${when(scan.at)}${scan.errors.length ? `. Failed for ${scan.errors.join(", ")}` : ""}`;
    return [h("section", { class: "card" },
      h("div", { class: "card-head" }, h("h3", {}, "Vulnerable dependencies"),
        configured && can("analyst") && button("Scan now", (e) => act(e, "/scan", "POST", undefined, "Scan started"))),
      h("p", { class: scan?.errors.length ? "bad" : "muted" }, status),
      table(["Package", "Vulnerability", "Severity", "Fixed in", "Status"], items.map((v) => [
        `${v.package} ${v.version}`, h("div", {}, h("strong", {}, v.vuln_id), h("p", { class: "muted" }, v.summary)),
        severityTag(v.severity), v.fixed_version || "No fix yet", statusTag(v.status)]), "No known vulnerabilities."))];
  },

  async reports() {
    const r = await api(`/reports/summary?days=${state.days}`);
    const list = (title, rows) => card(title, table(["", "Count"], rows.map((x) => [x.label, String(x.count)]), "None in this period."));
    const seconds = r.median_response_seconds;
    const name = (rows, words) => rows.map((x) => ({ ...x, label: words(x.label) }));
    return [h("section", { class: "card" }, h("div", { class: "card-head" },
      h("div", {}, h("h3", {}, `${r.incidents} incidents`),
        h("p", { class: "muted" }, seconds == null ? "No completed responses in this period" : `Median time from detection to completed response: ${seconds < 60 ? `${seconds.toFixed(1)} seconds` : `${Math.round(seconds / 60)} minutes`}`)),
      h("div", { class: "actions" },
        h("select", { "aria-label": "Period", onchange: (e) => { state.days = Number(e.target.value); refresh(); } },
          [[1, "Last 24 hours"], [7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]].map(([v, t]) => h("option", { value: v, selected: v === state.days }, t))),
        h("a", { class: "button", href: `/api/v1/reports/incidents.csv?days=${state.days}` }, "Download CSV"),
        h("a", { class: "button", href: `/api/v1/reports/print?days=${state.days}`, target: "_blank", rel: "noopener" }, "Printable report")))),
      h("div", { class: "split" }, list("Most frequent detections", r.top_rules), list("By severity", name(r.by_severity, (s) => s[0].toUpperCase() + s.slice(1)))),
      h("div", { class: "split" }, list("Most active addresses", r.top_sources), list("By status", name(r.by_status, (s) => STATUS[s]?.[0] || s))),
      card("Response actions", table(["Action", "Succeeded", "Failed", "Rejected"], r.actions.map((a) => [ACTION[a.label], String(a.succeeded), String(a.failed), String(a.rejected)]), "None in this period."))];
  },

  async settings() {
    const s = await api("/settings");
    const audit = can("admin") ? await api("/audit?limit=50") : null;
    const save = (e) => act({ currentTarget: e.target }, "/settings/modes", "PUT", { modes: { [e.target.name]: e.target.value } }, "Saved");
    const modes = [["observe", "Observe only"], ["approve", "Ask for approval"], ["auto", "Act automatically"]];
    return [
      card("How Aegis responds", Object.entries(s.modes).map(([kind, mode]) => h("div", { class: "row" },
        h("label", { for: `mode-${kind}` }, ACTION[kind]),
        h("select", { id: `mode-${kind}`, name: kind, disabled: !can("admin"), onchange: save }, modes.map(([v, t]) => h("option", { value: v, selected: v === mode }, t)))))),
      card("Firewall", h("dl", {}, h("dt", {}, "Backend"), h("dd", {}, s.firewall.backend === "nftables" ? "nftables (blocking for real)" : "Dry run (decisions are recorded, nothing is blocked)"),
        h("dt", {}, "Never blocked"), h("dd", {}, s.firewall.never_block.join(", ")),
        h("dt", {}, "Automatic limit"), h("dd", {}, `${s.firewall.max_auto_blocks_per_hour} blocks per hour`))),
      s.integrity.paths.length > 0 && h("section", { class: "card" }, h("div", { class: "card-head" }, h("h3", {}, "Trusted files"),
        can("admin") && button("Trust current files", (e) => confirm("Trust every monitored file exactly as it is now? Do this only after a deployment you planned.")
          && act(e, "/baseline", "POST", undefined, "Trusted copy updated"))),
        h("p", {}, `${s.integrity.files} files in ${s.integrity.paths.join(", ")}`), h("p", { class: "muted" }, `Trusted copy taken: ${when(s.integrity.baseline_at)}`)),
      card("Detection rules", table(["Rule", "Severity", "Fires after", "MITRE ATT&CK"], s.rules.map((r) => [
        h("div", {}, r.title, h("p", { class: "muted" }, r.id)), severityTag(r.severity), r.threshold === 1 ? "First match" : `${r.threshold} in ${r.window} s`, r.mitre || ""]), "")),
      audit && card("Audit log", h("p", { class: audit.intact ? "good" : "bad" }, audit.intact ? `Intact: ${audit.checked} entries verified` : `Altered at entry ${audit.first_bad}`),
        table(["Time", "Who", "What", "Details"], audit.items.map((a) => [when(a.ts), a.actor, a.event, a.detail]), "")),
    ];
  },
};

const NAV = [["dashboard", "Dashboard"], ["alerts", "Alerts"], ["approvals", "Approvals"], ["blocks", "Blocked addresses"], ["dependencies", "Dependencies"], ["reports", "Reports"], ["settings", "Settings"]];
// Which live topics matter to each view. Reports and settings refresh only on demand.
const TOPICS = { dashboard: null, alerts: ["incidents"], approvals: ["actions"], blocks: ["actions"], dependencies: ["vulnerabilities"], reports: [], settings: ["settings"] };

function drawTraffic(canvas, { points, bucket_seconds: size }) {
  const line = (label, key, color) => ({ label, data: points.map((p) => p[key]), borderColor: color, backgroundColor: `${color}1a`, fill: true, cubicInterpolationMode: "monotone", pointRadius: 0, borderWidth: 2 });
  state.chart = new Chart(canvas, {
    type: "line",
    data: { labels: points.map((p) => clock(p.ts)), datasets: [line(`Requests per ${size} s`, "requests", "#3b82f6"), line("Detections", "flagged", "#dc2626")] },
    options: {
      animation: false, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { ticks: { maxTicksLimit: 6, maxRotation: 0 }, grid: { display: false } } },
    },
  });
}

// ---- shell ----

let refreshing = false, again = false;
async function refresh() {
  if (refreshing) { again = true; return; }
  refreshing = true;
  try {
    do {
      again = false;
      const view = state.view;
      const [nodes, overview] = await Promise.all([views[view](), api("/overview")]);
      if (view !== state.view) { again = true; continue; }
      state.chart?.destroy();
      state.chart = null;
      $("view").replaceChildren(...nodes.filter(Boolean));
      state.draw?.();
      state.draw = null;
      const pending = overview.awaiting_approval;
      $("nav").replaceChildren(...NAV.map(([id, label]) => h("a", { class: "nav-link", href: `#${id}`, "aria-current": id === view ? "page" : null },
        label, id === "approvals" && pending > 0 && h("span", { class: "pill" }, String(pending)))));
      $("bell-count").hidden = !overview.urgent;
      $("bell-count").textContent = overview.urgent;
      $("bell").setAttribute("aria-label", `${overview.urgent} urgent alerts`);
    } while (again);
  } catch (error) {
    if (error.status !== 401) toast(error.message || "Could not reach Aegis");
  } finally { refreshing = false; }
}

function route() {
  const id = location.hash.slice(1);
  state.view = Object.hasOwn(views, id) ? id : "dashboard";
  $("title").textContent = NAV.find(([v]) => v === state.view)[1];
  $("sidebar").classList.remove("open");
  $("menu").setAttribute("aria-expanded", "false");
  $("view").scrollTop = 0;
  if (state.me) refresh();
}

let queued;
function connect() {
  state.stream?.close();
  const stream = state.stream = new EventSource("/api/v1/stream");
  stream.onopen = () => { $("live").textContent = "Live"; $("live").className = "live on"; refresh(); };
  stream.onerror = () => {
    $("live").textContent = "Reconnecting"; $("live").className = "live";
    if (stream.readyState === EventSource.CLOSED && state.me) { api("/me").then(() => setTimeout(connect, 3000), () => setTimeout(() => state.me && connect(), 3000)); }
  };
  stream.onmessage = ({ data }) => {
    const wanted = TOPICS[state.view];
    if (wanted && !JSON.parse(data).some((t) => wanted.includes(t))) return;
    // Do not pull a form or menu out from under someone who is using it.
    if ($("view").contains(document.activeElement) && ["INPUT", "SELECT"].includes(document.activeElement.tagName)) return;
    clearTimeout(queued);
    queued = setTimeout(refresh, 300);
  };
}

function showLogin(message = "") {
  state.me = null;
  state.stream?.close();
  if ($("dialog").open) $("dialog").close();
  $("app").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = message;
}

async function start() {
  try { state.me = await api("/me"); } catch (error) { return showLogin(error.status === 401 ? "" : error.message); }
  const { username, role, demo, dry_run: dry } = state.me;
  $("login").hidden = true;
  $("app").hidden = false;
  $("who-name").textContent = username;
  $("who-role").textContent = role;
  $("banner").hidden = !(demo || dry);
  $("banner").textContent = demo ? "Demo: these attacks are simulated, and the firewall is in dry-run mode."
    : "Firewall is in dry-run mode: blocks are recorded but not enforced.";
  route();
  connect();
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = event.submitter || event.target.querySelector("button");
  submit.disabled = true;
  try {
    await api("/login", "POST", Object.fromEntries(new FormData(event.target)));
    event.target.reset();
    $("login-error").textContent = "";
    await start();
  } catch (error) { $("login-error").textContent = error.message; }
  submit.disabled = false;
});
$("logout").addEventListener("click", async () => { try { await api("/logout", "POST"); } catch { /* already signed out */ } showLogin(); });
$("menu").addEventListener("click", () => $("menu").setAttribute("aria-expanded", String($("sidebar").classList.toggle("open"))));
window.addEventListener("hashchange", route);
start();
