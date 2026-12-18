/* ReconHive front-end. Vanilla JS, no build step.
   All tool output is inserted as text (never innerHTML) because it can contain
   attacker-controlled content such as page titles. Markdown is sanitised with DOMPurify. */
"use strict";

// ------------------------------------------------------------------ utils --
const $ = (sel, root = document) => root.querySelector(sel);
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
function mount(...kids) { const app = $("#app"); app.replaceChildren(...kids); }
function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast" + (err ? " err" : "");
  clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.add("hidden"), err ? 7000 : 3000);
}
async function api(path, opts = {}) {
  const o = { method: opts.method || "GET", headers: {} };
  if (opts.body instanceof FormData) o.body = opts.body;
  else if (opts.body !== undefined) { o.body = JSON.stringify(opts.body); o.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, o);
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) {
    let d = data && data.detail !== undefined ? data.detail : data;
    if (d && typeof d === "object") {
      d = (d.message || "") + (d.errors ? "\n" + d.errors.map(e => `${e.side}: "${e.line}" -> ${e.error}`).join("\n") : "");
    }
    const e = new Error(d || r.statusText); e.status = r.status; throw e;
  }
  return data;
}
const enc = encodeURIComponent;
function md(text) {
  const html = window.marked ? marked.parse(text || "") : (text || "");
  const div = h("div", { class: "md" });
  div.innerHTML = window.DOMPurify ? DOMPurify.sanitize(html, { FORBID_TAGS: ["img", "style", "form", "input", "iframe"] }) : "";
  if (!window.DOMPurify) div.textContent = text;
  return div;
}
function fmtTime(s) { if (!s) return "-"; const d = new Date(s); return isNaN(d) ? s : d.toLocaleString(); }
function ago(s) {
  if (!s) return "never"; const d = (Date.now() - new Date(s)) / 1000;
  if (d < 60) return "just now"; if (d < 3600) return Math.floor(d / 60) + "m ago";
  if (d < 86400) return Math.floor(d / 3600) + "h ago"; return Math.floor(d / 86400) + "d ago";
}
function fmtSize(n) { if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024).toFixed(1) + " KB"; return (n / 1048576).toFixed(1) + " MB"; }
function badge(status) { const s = status || "pending"; return h("span", { class: "badge st-" + s }, s === "missing" ? "tool missing" : s); }
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied to clipboard"); }
  catch { const ta = h("textarea", { value: text }); document.body.append(ta); ta.select(); document.execCommand("copy"); ta.remove(); toast("Copied"); }
}
function modal(...kids) { $("#modalBox").replaceChildren(...kids); $("#modal").classList.remove("hidden"); }
function closeModal() { $("#modal").classList.add("hidden"); }
$("#modal").addEventListener("click", e => { if (e.target.id === "modal") closeModal(); });
document.addEventListener("keydown", e => { if (e.key === "Escape") closeModal(); });

// theme
if (localStorage.rhTheme === "light") document.documentElement.classList.add("light");
$("#themeBtn").onclick = () => {
  document.documentElement.classList.toggle("light");
  localStorage.rhTheme = document.documentElement.classList.contains("light") ? "light" : "dark";
};

// ---------------------------------------------------------------- state ----
const S = {
  health: null, keywords: null, settings: null, kwRe: null,
  project: null, es: null, esName: null,
  logs: {},          // stage -> [lines]
  claudeLogs: {},    // key -> [lines]
  noteDirty: false, noteKey: null, noteFile: null,
  view: null,
};

async function loadMeta() {
  [S.health, S.keywords, S.settings] = await Promise.all([api("/api/health"), api("/api/keywords"), api("/api/settings")]);
  const words = (S.keywords.highlight || []).map(w => String(w).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  S.kwRe = words.length ? new RegExp("(" + words.join("|") + ")", "gi") : null;
  const missing = Object.entries(S.health.tools).filter(([n, t]) => t.required && !t.found).map(([n]) => n);
  const pill = $("#toolpill");
  pill.textContent = missing.length ? `${missing.length} tool(s) missing` : "all tools found";
  pill.style.color = missing.length ? "var(--warn)" : "var(--ok)";
  pill.title = missing.length ? "Missing: " + missing.join(", ") + " (see Settings)" : "";
  pill.onclick = () => location.hash = "#/settings";
  pill.style.cursor = "pointer";
}
const stageMeta = key => S.health.stages.find(s => s.key === key);

function highlightLine(text) {
  const span = h("span", { class: "tx" });
  if (!S.kwRe) { span.textContent = text; return span; }
  let last = 0; S.kwRe.lastIndex = 0; let m;
  while ((m = S.kwRe.exec(text))) {
    if (m.index > last) span.append(text.slice(last, m.index));
    span.append(h("mark", {}, m[0])); last = m.index + m[0].length;
    if (m[0].length === 0) S.kwRe.lastIndex++;
  }
  if (last < text.length) span.append(text.slice(last));
  return span;
}
function hasKw(text) { if (!S.kwRe) return false; S.kwRe.lastIndex = 0; return S.kwRe.test(text); }

// ----------------------------------------------------------------- events --
function connectEvents(name) {
  if (S.esName === name && S.es) return;
  if (S.es) S.es.close();
  S.logs = {}; S.claudeLogs = {};
  S.esName = name;
  S.es = new EventSource(`/api/events/${enc(name)}`);
  S.es.onmessage = ev => {
    let d; try { d = JSON.parse(ev.data); } catch { return; }
    if (d.type === "log") {
      const arr = (S.logs[d.stage] = S.logs[d.stage] || []);
      arr.push(d.line); if (arr.length > 4000) arr.splice(0, arr.length - 4000);
      appendLive("log", d.stage, d.line);
    } else if (d.type === "claude_log") {
      const arr = (S.claudeLogs[d.stage] = S.claudeLogs[d.stage] || []);
      arr.push(d.line); if (arr.length > 4000) arr.splice(0, 1000);
      appendLive("claude", d.stage, d.line);
    } else if (d.type === "status" || d.type === "run_all" || d.type === "claude") {
      refreshProjectSoon();
      if (d.type === "status" && d.status && d.status !== "running") {
        const t = stageMeta(d.stage)?.title || d.stage;
        toast(`${t}: ${d.status}${d.message ? " - " + d.message : ""}`, d.status === "error");
      }
      if (d.type === "claude" && d.state === "finished") toast("Claude run finished (exit " + d.rc + ")");
    } else if (d.type === "note_changed") {
      onNoteChanged(d.file);
    }
  };
}
let _refreshT = null;
function refreshProjectSoon() {
  clearTimeout(_refreshT);
  _refreshT = setTimeout(async () => {
    if (!S.project) return;
    try { S.project = await api(`/api/projects/${enc(S.project.name)}`); } catch { return; }
    renderSide(); if (S.view && S.view.onProject) S.view.onProject();
  }, 250);
}
function appendLive(kind, stage, line) {
  const box = document.querySelector(`[data-live="${kind}:${stage}"]`);
  if (!box) return;
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
  box.append(h("div", { class: "ln" }, highlightLine(line)));
  while (box.childNodes.length > 4000) box.firstChild.remove();
  if (atBottom) box.scrollTop = box.scrollHeight;
}

// ----------------------------------------------------------------- router --
async function route() {
  const hash = location.hash || "#/";
  const parts = hash.slice(2).split("/").map(decodeURIComponent);
  closeModal();
  S.view = null; S.noteKey = null;
  try {
    if (!S.health) await loadMeta();
    if (parts[0] === "" || parts[0] === undefined) { S.project = null; if (S.es) { S.es.close(); S.es = null; S.esName = null; } return viewHome(); }
    if (parts[0] === "settings") return viewSettings();
    if (parts[0] === "new") return viewNew();
    if (parts[0] === "p") return viewProject(parts[1], parts[2] || "overview", parts[3]);
    mount(h("div", { class: "empty" }, "Not found"));
  } catch (e) {
    if (e.status === 401) { mount(h("div", { class: "card" }, h("h2", {}, "Locked"), h("p", {}, "Open the link printed by ./run.sh (it carries the session token)."))); return; }
    mount(h("div", { class: "card" }, h("h2", {}, "Error"), h("pre", {}, String(e.message || e))));
  }
}
window.addEventListener("hashchange", route);
window.addEventListener("beforeunload", e => { if (S.noteDirty) { e.preventDefault(); e.returnValue = ""; } });

// ------------------------------------------------------------------- home --
async function viewHome() {
  $("#crumb").textContent = "";
  const list = await api("/api/projects");
  const fileIn = h("input", { type: "file", accept: ".zip", class: "hidden", onchange: e => doImport(e.target.files[0]) });
  const rows = list.map(p => h("tr", {},
    h("td", {}, h("a", { href: `#/p/${enc(p.name)}` }, p.name)),
    h("td", {}, p.platform || "-"),
    h("td", { title: fmtTime(p.last_run) }, ago(p.last_run)),
    h("td", {}, h("div", { class: "row" }, h("div", { class: "progress" }, h("div", { style: `width:${(p.stages_done / p.stages_total) * 100}%` })), `${p.stages_done}/${p.stages_total}`)),
    h("td", {}, String(p.hosts_tested)),
    h("td", {}, String(p.findings)),
    h("td", {}, h("div", { class: "row" },
      h("a", { class: "btn sm", href: `#/p/${enc(p.name)}` }, "Open"),
      h("button", { class: "sm", onclick: () => exportDialog(p.name) }, "Export"),
      h("button", { class: "sm danger", onclick: () => deleteDialog(p.name) }, "Delete")))));
  mount(
    h("div", { class: "row", style: "margin-bottom:14px" },
      h("h1", { style: "margin:0" }, "Projects"), h("span", { class: "spacer" }),
      h("a", { class: "btn primary", href: "#/new" }, "+ New project"),
      h("button", { onclick: () => fileIn.click() }, "Import project (.zip)"), fileIn),
    h("div", { class: "card" }, list.length ? h("table", {},
      h("thead", {}, h("tr", {}, ...["Name", "Platform", "Last run", "Stages", "Hosts tested", "Findings", ""].map(t => h("th", {}, t)))),
      h("tbody", {}, rows)) : h("div", { class: "empty" }, "No projects yet. Create one to start recon.")),
    toolsCard(true));
}

async function doImport(file, mode = "") {
  if (!file) return;
  const fd = new FormData(); fd.append("file", file); fd.append("mode", mode);
  try {
    const p = await api("/api/projects/import", { method: "POST", body: fd });
    toast("Imported " + p.name); location.hash = `#/p/${enc(p.name)}`;
  } catch (e) {
    if (e.status === 409) {
      modal(h("h2", {}, "Project already exists"), h("p", {}, String(e.message)),
        h("div", { class: "row" },
          h("button", { class: "danger", onclick: () => { closeModal(); doImport(file, "overwrite"); } }, "Overwrite"),
          h("button", { class: "primary", onclick: () => { closeModal(); doImport(file, "copy"); } }, "Import as copy"),
          h("button", { onclick: closeModal }, "Cancel")));
    } else toast("Import failed: " + e.message, true);
  }
}

function exportDialog(name) {
  const large = h("input", { type: "checkbox" }), strip = h("input", { type: "checkbox", checked: true });
  modal(h("h2", {}, "Export " + name),
    h("p", { class: "muted" }, "Creates a .zip with the whole project folder (config, outputs, AI notes, findings)."),
    h("label", { class: "row" }, large, ` Exclude raw files larger than ${S.settings.export_large_file_mb} MB`),
    h("label", { class: "row" }, strip, " Strip custom headers (they may contain tokens or cookies)"),
    h("div", { class: "row", style: "margin-top:12px" },
      h("button", { class: "primary", onclick: () => {
        location.href = `/api/projects/${enc(name)}/export?exclude_large=${large.checked ? 1 : 0}&strip_headers=${strip.checked ? 1 : 0}`;
        closeModal();
      } }, "Download .zip"), h("button", { onclick: closeModal }, "Cancel")));
}

function deleteDialog(name) {
  const inp = h("input", { placeholder: name });
  modal(h("h2", {}, "Delete " + name + "?"),
    h("p", {}, "This removes the project folder and all results. Type the project name to confirm."), inp,
    h("div", { class: "row", style: "margin-top:12px" },
      h("button", { class: "danger", onclick: async () => {
        try { await api(`/api/projects/${enc(name)}?confirm=${enc(inp.value)}`, { method: "DELETE" }); closeModal(); toast("Deleted"); location.hash = "#/"; route(); }
        catch (e) { toast(e.message, true); }
      } }, "Delete forever"), h("button", { onclick: closeModal }, "Cancel")));
}

function toolsCard(onlyMissing = false) {
  const tools = Object.entries(S.health.tools).filter(([n, t]) => !onlyMissing || !t.found);
  if (onlyMissing && !tools.length) return h("span");
  return h("div", { class: "card" }, h("h3", {}, onlyMissing ? "Missing tools" : "Tools"),
    h("p", { class: "muted small" }, "Missing tools do not break the app: their stage shows \"tool missing\". Make sure ~/go/bin is in your PATH."),
    h("table", {}, h("tbody", {}, tools.map(([n, t]) => h("tr", {},
      h("td", {}, h("b", {}, n), t.required ? "" : h("span", { class: "muted small" }, " (optional)")),
      h("td", {}, t.found ? h("span", { class: "scope-ok" }, "found") : h("span", { class: "scope-bad" }, "missing")),
      h("td", { class: "wrap mono small" }, t.found ? t.path : t.install, t.warning ? h("div", { class: "scope-bad" }, t.warning) : ""))))));
}

// ------------------------------------------------------------ new project --
function scopeForm(init = {}) {
  const f = {
    in_scope: h("textarea", { rows: 6, placeholder: "*.example.com\nexample.com\nhttps://api.example.com/v1\n10.0.0.0/24", value: init.in_scope || "" }),
    out_scope: h("textarea", { rows: 4, placeholder: "*.dev.example.com\nblog.example.com\nhttps://app.example.com/admin", value: init.out_scope || "" }),
    root: h("input", { type: "checkbox", checked: init.root }),
  };
  const prev = h("div", { class: "small" });
  async function preview() {
    try {
      const r = await api("/api/scope/preview", { method: "POST", body: { in_scope: f.in_scope.value, out_scope: f.out_scope.value, treat_root_as_wildcard: f.root.checked } });
      const line = (r, side) => h("div", { class: "mono" }, h("span", { class: side === "in" ? "scope-ok" : "scope-bad" }, side === "in" ? "IN  " : "OUT "), `${r.raw}  ->  ${r.kind}${r.path ? " path " + r.path : ""}`);
      prev.replaceChildren(
        ...r.in.map(x => line(x, "in")), ...r.out.map(x => line(x, "out")),
        ...r.errors.map(e => h("div", { class: "mono scope-bad" }, `ERROR ${e.side}: "${e.line}" -> ${e.error}`)),
        h("div", { class: "muted", style: "margin-top:6px" },
          `subfinder runs on: ${r.seeds.subfinder.join(", ") || "(nothing: no wildcards)"} | httpx direct: ${[...r.seeds.httpx_hosts, ...r.seeds.httpx_urls].join(", ") || "-"}`));
    } catch (e) { prev.textContent = e.message; }
  }
  return { f, prev, preview, el: h("div", {},
    h("div", { class: "field" }, h("label", {}, "In-scope targets ", h("span", { class: "muted" }, "(required, one per line or comma separated)")), f.in_scope),
    h("div", { class: "field" }, h("label", {}, "Out-of-scope targets ", h("span", { class: "muted" }, "(optional, out always wins)")), f.out_scope),
    h("label", { class: "row" }, f.root, " Treat plain root domains (example.com) as wildcards too ", h("span", { class: "muted small" }, "(default off: example.com means only example.com)")),
    h("div", { class: "row", style: "margin:8px 0" }, h("button", { type: "button", onclick: preview }, "Preview scope")), prev) };
}

function viewNew() {
  $("#crumb").textContent = "/ new project";
  const name = h("input", { placeholder: "hackerone-acme" });
  const platform = h("select", {}, ...["", "HackerOne", "Bugcrowd", "Intigriti", "YesWeHack", "Private", "Other"].map(p => h("option", { value: p }, p || "(none)")));
  const url = h("input", { placeholder: "https://hackerone.com/acme" });
  const desc = h("textarea", { rows: 4, placeholder: "Program rules, payout notes, special testing instructions (markdown)" });
  const headers = h("textarea", { rows: 3, placeholder: "X-Bug-Bounty: yourname\nUser-Agent: Mozilla/5.0 (bugbounty-yourname)" });
  const rate = h("input", { type: "number", min: 1, value: S.settings.default_rate_limit });
  const ports = h("input", { type: "checkbox" });
  const sf = scopeForm();
  async function submit(e) {
    e.preventDefault();
    try {
      const p = await api("/api/projects", { method: "POST", body: {
        name: name.value.trim().toLowerCase(), platform: platform.value, program_url: url.value, description: desc.value,
        in_scope: sf.f.in_scope.value, out_scope: sf.f.out_scope.value, treat_root_as_wildcard: sf.f.root.checked,
        headers: headers.value, rate_limit: +rate.value, port_scan_allowed: ports.checked } });
      toast("Project created"); location.hash = `#/p/${enc(p.name)}`;
    } catch (err) { toast(err.message, true); sf.preview(); }
  }
  mount(h("form", { class: "card", style: "max-width:860px", onsubmit: submit },
    h("h1", {}, "New project"),
    h("div", { class: "grid2" },
      h("div", { class: "field" }, h("label", {}, "Project name ", h("span", { class: "muted" }, "(a-z 0-9 . _ -)")), name),
      h("div", { class: "field" }, h("label", {}, "Platform"), platform)),
    h("div", { class: "field" }, h("label", {}, "Program URL ", h("span", { class: "muted" }, "(optional)")), url),
    h("div", { class: "field" }, h("label", {}, "Short description / notes ", h("span", { class: "muted" }, "(optional)")), desc),
    sf.el,
    h("div", { class: "grid2", style: "margin-top:12px" },
      h("div", { class: "field" }, h("label", {}, "Custom headers ", h("span", { class: "muted" }, "(optional, sent by httpx/katana/nuclei/ffuf)")), headers),
      h("div", {},
        h("div", { class: "field" }, h("label", {}, "Rate limit ", h("span", { class: "muted" }, "(requests/second)")), rate),
        h("label", { class: "row" }, ports, " Port scanning allowed by this program"))),
    h("div", { class: "row", style: "margin-top:12px" }, h("button", { class: "primary", type: "submit" }, "Create project"), h("a", { class: "btn", href: "#/" }, "Cancel"))));
  name.focus();
}

// ---------------------------------------------------------------- project --
async function viewProject(name, section, sub) {
  S.project = await api(`/api/projects/${enc(name)}`);
  connectEvents(name);
  $("#crumb").textContent = "/ " + name;
  const side = h("nav", { class: "side", id: "side" });
  const content = h("section", { id: "content" });
  mount(h("div", { class: "layout" }, side, content));
  S.section = section;
  renderSide();
  if (section === "overview") return viewOverview(content);
  if (section === "stage") return viewStage(content, sub);
  if (section === "findings") return viewFindings(content, sub);
  if (section === "report") return viewReport(content);
  if (section === "search") return viewSearch(content);
  if (section === "activity") return viewActivity(content);
  content.textContent = "Unknown section";
}

function renderSide() {
  const side = $("#side"); if (!side || !S.project) return;
  const p = S.project, n = enc(p.name), cur = location.hash;
  const link = (href, label, right) => h("a", { href, class: cur === href || cur.startsWith(href + "/") && href.includes("/findings") ? "active" : "" }, h("span", {}, label), right || "");
  const running = p.running.length > 0 || p.run_all;
  side.replaceChildren(
    h("div", { class: "title" }, p.name, p.platform ? h("div", { class: "muted small" }, p.platform) : ""),
    link(`#/p/${n}`, "Overview"),
    h("hr"),
    ...S.health.stages.map(s => {
      const st = p.stages[s.key] || {};
      const right = h("span", { class: "row", style: "gap:4px" }, st.new ? h("span", { class: "badge new" }, "+" + st.new) : "", badge(st.status));
      return link(`#/p/${n}/stage/${s.key}`, `${s.id} ${s.title}`, right);
    }),
    h("hr"),
    link(`#/p/${n}/findings`, "Findings", h("span", { class: "pill" }, String(p.findings.length))),
    link(`#/p/${n}/report`, "Master report"),
    link(`#/p/${n}/search`, "Search"),
    link(`#/p/${n}/activity`, "Activity log"),
    h("div", { class: "actions" },
      p.run_all || running
        ? h("button", { class: "danger", onclick: stopAll }, "■ Stop all")
        : h("button", { class: "primary", onclick: runAll, title: "Runs stages 1 to 6 in order, stops at the first error" }, "▶ Run all (1-6)"),
      h("button", { onclick: () => exportDialog(p.name) }, "Export")));
}
async function runAll() { try { await api(`/api/projects/${enc(S.project.name)}/run-all`, { method: "POST" }); toast("Run all started"); refreshProjectSoon(); } catch (e) { toast(e.message, true); } }
async function stopAll() { await api(`/api/projects/${enc(S.project.name)}/stop-all`, { method: "POST" }); toast("Stopping..."); }

// overview
function viewOverview(c) {
  const p = S.project;
  const tester = h("input", { placeholder: "Paste any URL or host, e.g. https://x.dev.example.com/login" });
  const res = h("div", { class: "mono" });
  async function test() {
    if (!tester.value.trim()) return;
    const r = await api(`/api/projects/${enc(p.name)}/scope/test`, { method: "POST", body: { target: tester.value } });
    res.replaceChildren(h("span", { class: r.in_scope ? "scope-ok" : "scope-bad" }, r.in_scope ? "IN SCOPE" : "OUT OF SCOPE"), `  ${r.reason}${r.rule ? ": " + r.rule : ""}`);
  }
  tester.addEventListener("keydown", e => { if (e.key === "Enter") test(); });

  const sp = p.scope_parsed;
  const stageRows = S.health.stages.map(s => { const st = p.stages[s.key] || {};
    return h("tr", {}, h("td", {}, h("a", { href: `#/p/${enc(p.name)}/stage/${s.key}` }, `${s.id} ${s.title}`)), h("td", {}, badge(st.status)),
      h("td", {}, st.count ?? "-"), h("td", {}, st.new ? h("span", { class: "badge new" }, "+" + st.new) : "-"),
      h("td", { title: fmtTime(st.last_run) }, ago(st.last_run)), h("td", { class: "small muted" }, st.message || "")); });

  c.replaceChildren(
    h("div", { class: "grid2" },
      h("div", { class: "card" },
        h("div", { class: "row" }, h("h2", { style: "margin:0" }, p.name), h("span", { class: "spacer" }), h("button", { class: "sm", onclick: editProjectDialog }, "Edit project")),
        h("div", { class: "kv small", style: "margin-top:10px" },
          h("span", { class: "muted" }, "Platform"), h("span", {}, p.platform || "-"),
          h("span", { class: "muted" }, "Program URL"), p.program_url && /^https?:\/\//i.test(p.program_url) ? h("a", { href: p.program_url, target: "_blank", rel: "noopener noreferrer" }, p.program_url) : h("span", {}, p.program_url || "-"),
          h("span", { class: "muted" }, "Created"), h("span", {}, fmtTime(p.created_at)),
          h("span", { class: "muted" }, "Rate limit"), h("span", {}, p.settings.rate_limit + " req/s"),
          h("span", { class: "muted" }, "Port scanning"), h("span", { class: p.settings.port_scan_allowed ? "scope-ok" : "muted" }, p.settings.port_scan_allowed ? "allowed" : "off"),
          h("span", { class: "muted" }, "Custom headers"), h("span", { class: "mono" }, Object.keys(p.settings.headers || {}).map(k => `${k}: ${"*".repeat(Math.min(8, (p.settings.headers[k] || "").length))}`).join("\n") || "-"),
          h("span", { class: "muted" }, "Project folder"), h("span", { class: "mono" }, "projects/" + p.name + "/")),
        p.description ? h("div", { style: "margin-top:10px" }, md(p.description)) : ""),
      h("div", { class: "card" }, h("h3", {}, "Scope"),
        h("div", { class: "small" },
          ...sp.in.map(r => h("div", { class: "mono" }, h("span", { class: "scope-ok" }, "IN  "), r.raw, h("span", { class: "muted" }, "  " + r.kind))),
          ...sp.out.map(r => h("div", { class: "mono" }, h("span", { class: "scope-bad" }, "OUT "), r.raw, h("span", { class: "muted" }, "  " + r.kind))),
          sp.root_as_wildcard ? h("div", { class: "muted" }, "Root domains treated as wildcards") : ""),
        h("h3", { style: "margin-top:14px" }, "Scope tester"), h("div", { class: "row" }, tester, h("button", { onclick: test }, "Test")), res)),
    h("div", { class: "card" }, h("h3", {}, "Pipeline"), h("table", {},
      h("thead", {}, h("tr", {}, ...["Stage", "Status", "Count", "New", "Last run", "Message"].map(t => h("th", {}, t)))), h("tbody", {}, stageRows))));
  S.view = { onProject: () => viewOverview(c) };
}

function editProjectDialog() {
  const p = S.project;
  const desc = h("textarea", { rows: 4, value: p.description });
  const platform = h("input", { value: p.platform }); const url = h("input", { value: p.program_url });
  const sf = scopeForm({ in_scope: p.scope.in.join("\n"), out_scope: p.scope.out.join("\n"), root: p.scope.treat_root_as_wildcard });
  const headers = h("textarea", { rows: 3, value: Object.entries(p.settings.headers || {}).map(([k, v]) => `${k}: ${v}`).join("\n") });
  const rate = h("input", { type: "number", min: 1, value: p.settings.rate_limit });
  const ports = h("input", { type: "checkbox", checked: p.settings.port_scan_allowed });
  modal(h("h2", {}, "Edit " + p.name),
    h("div", { class: "grid2" }, h("div", { class: "field" }, h("label", {}, "Platform"), platform), h("div", { class: "field" }, h("label", {}, "Program URL"), url)),
    h("div", { class: "field" }, h("label", {}, "Description"), desc), sf.el,
    h("div", { class: "field", style: "margin-top:10px" }, h("label", {}, "Custom headers"), headers),
    h("div", { class: "grid2" }, h("div", { class: "field" }, h("label", {}, "Rate limit (req/s)"), rate), h("label", { class: "row" }, ports, " Port scanning allowed")),
    h("p", { class: "muted small" }, "Scope changes apply to the next run. Existing output files are not re-filtered until you re-run the stage."),
    h("div", { class: "row" }, h("button", { class: "primary", onclick: async () => {
      try {
        S.project = await api(`/api/projects/${enc(p.name)}`, { method: "PATCH", body: {
          platform: platform.value, program_url: url.value, description: desc.value,
          scope: { in: sf.f.in_scope.value, out: sf.f.out_scope.value, treat_root_as_wildcard: sf.f.root.checked },
          settings: { headers: headers.value, rate_limit: +rate.value, port_scan_allowed: ports.checked } } });
        closeModal(); toast("Saved"); route();
      } catch (e) { toast(e.message, true); }
    } }, "Save"), h("button", { onclick: closeModal }, "Cancel")));
}

// ------------------------------------------------------------------ stage --
const STAGE_HELP = {
  subdomains: "Passive subdomain enumeration with subfinder on your *.wildcard scope rules. Results are deduplicated and scope filtered.",
  live_hosts: "httpx probes subdomains + exact in-scope domains/URLs: status, title, tech, server, length, IP, CNAME. Redirects are only followed on the same host.",
  urls: "gau (archived URLs, passive) + katana (active crawl, same host only). Static files are dropped, everything is scope filtered.",
  url_triage: "Built-in: splits all_urls.txt into small, useful lists (params, JS files, API endpoints, interesting paths, params by bug class).",
  ports: "naabu top-ports scan (connect scan unless root, CDN hosts only get 80/443). Off unless the project allows port scanning.",
  nuclei: "nuclei on live hosts, filtered by severity and tags from Settings to avoid noise.",
  content: "ffuf content discovery on ONE host you pick. Never part of Run all.",
};
const STAGE_TOOL_FLAGS = { subdomains: ["subfinder"], live_hosts: ["httpx"], urls: ["gau", "katana"], url_triage: [], ports: ["naabu"], nuclei: ["nuclei"], content: ["ffuf"] };

async function viewStage(c, key) {
  const meta = stageMeta(key); if (!meta) { c.textContent = "Unknown stage"; return; }
  const p = S.project, n = enc(p.name);
  const head = h("div"), cmdBox = h("div"), left = h("div", { class: "card" }), right = h("div", { class: "card note" });
  const ffufTarget = h("input", { placeholder: "https://target.example.com (must be in scope)", list: "liveList" });
  const liveList = h("datalist", { id: "liveList" });
  let tab = key === "live_hosts" ? "table" : key === "nuclei" ? "table" : "output";

  async function renderHead() {
    const st = S.project.stages[key] || {};
    const running = S.project.running.includes(key);
    head.replaceChildren(h("div", { class: "stagehead" },
      h("h2", { style: "margin:0" }, `${meta.id} ${meta.title}`), badge(st.status),
      st.count !== undefined ? h("span", { class: "pill" }, `${st.count} results`) : "",
      st.new ? h("span", { class: "badge new" }, `+${st.new} new since last run`) : "",
      st.filtered ? h("span", { class: "pill muted" }, `${st.filtered} filtered out`) : "",
      h("span", { class: "spacer" }),
      st.last_run ? h("span", { class: "muted small" }, `last run ${ago(st.last_run)} (${st.duration_s ?? "?"}s)`) : "",
      running ? h("button", { class: "danger", onclick: stop }, "■ Stop")
              : h("button", { class: "primary", onclick: run, disabled: S.project.run_all }, st.last_run ? "↻ Re-run" : "▶ Run")),
      h("p", { class: "muted", style: "margin:0 0 8px" }, STAGE_HELP[key]),
      st.message ? h("p", { class: st.status === "error" || st.status === "missing" ? "scope-bad" : "muted" }, st.message) : "",
      st.status === "missing" ? h("p", { class: "mono small" }, meta.tools.map(t => S.health.tools[t]?.install).join("\n")) : "");
  }
  async function renderCmd() {
    const q = key === "content" && ffufTarget.value ? `?target=${enc(ffufTarget.value)}` : "";
    const r = await api(`/api/projects/${n}/stages/${key}/command${q}`);
    const flags = STAGE_TOOL_FLAGS[key].map(tool => {
      const inp = h("input", { value: (S.project.settings.extra_flags || {})[tool] || "", placeholder: `extra ${tool} flags, e.g. ${tool === "nuclei" ? "-etags dos,fuzz" : tool === "httpx" ? "-p 8080,8443" : "-v"}` });
      return h("div", { class: "row", style: "flex-wrap:nowrap" }, h("span", { class: "mono small", style: "min-width:70px" }, tool), inp,
        h("button", { class: "sm", onclick: async () => {
          try { S.project = await api(`/api/projects/${n}`, { method: "PATCH", body: { settings: { extra_flags: { [tool]: inp.value } } } }); toast("Flags saved"); renderCmd(); }
          catch (e) { toast(e.message, true); }
        } }, "Save"));
    });
    cmdBox.replaceChildren(h("div", { class: "card" },
      key === "content" ? h("div", { class: "field" }, h("label", {}, "Target for ffuf (one host)"), h("div", { class: "row", style: "flex-wrap:nowrap" }, ffufTarget, liveList, h("button", { onclick: renderCmd }, "Preview"))) : "",
      h("label", {}, "Command preview ", h("span", { class: "muted" }, "(exact command that will run; output paths are managed by ReconHive)")),
      ...r.commands.map(cm => h("div", { class: "cmd", style: "margin-bottom:6px" }, cm)),
      flags.length ? h("details", {}, h("summary", { class: "small muted", style: "cursor:pointer" }, "Edit extra flags"), h("div", { class: "col", style: "margin-top:8px" }, flags)) : ""));
  }
  async function run() {
    try {
      const body = key === "content" ? { target: ffufTarget.value.trim() } : undefined;
      S.logs[key] = [];
      await api(`/api/projects/${n}/stages/${key}/run`, { method: "POST", body });
      S.project.running.push(key); tab = "log"; renderHead(); renderLeft(); refreshProjectSoon();
    } catch (e) { toast(e.message, true); }
  }
  async function stop() { await api(`/api/projects/${n}/stages/${key}/stop`, { method: "POST" }); toast("Stopping..."); }

  async function renderLeft() {
    const tabs = [];
    if (key === "live_hosts" || key === "nuclei") tabs.push(["table", "Table"]);
    tabs.push(["output", "Output files"], ["log", "Live log"]);
    const body = h("div");
    left.replaceChildren(h("div", { class: "tabs" }, tabs.map(([k, l]) => h("button", { class: tab === k ? "active" : "", onclick: () => { tab = k; renderLeft(); } }, l))), body);
    if (tab === "log") {
      const box = h("div", { class: "out log", "data-live": "log:" + key });
      let lines = S.logs[key];
      if (!lines || !lines.length) {
        try { const r = await api(`/api/projects/${n}/output?path=${enc(meta.folder + "/run.log")}&limit=4000`); lines = r.lines; } catch { lines = []; }
      }
      (lines.length ? lines : ["(no log yet)"]).forEach(l => box.append(h("div", { class: "ln" }, highlightLine(l))));
      body.append(box); box.scrollTop = box.scrollHeight;
    } else if (tab === "table" && key === "live_hosts") body.append(await liveHostsTable());
    else if (tab === "table" && key === "nuclei") body.append(await nucleiTable());
    else body.append(await fileViewer(meta));
  }

  S.view = { onProject: () => { renderHead(); } };
  c.replaceChildren(head, cmdBox, h("div", { class: "split" }, left, right));
  renderHead(); renderCmd(); renderLeft();
  notePanel(right, key);
  if (key === "content") {
    try { const rows = await api(`/api/projects/${n}/live_hosts`); liveList.replaceChildren(...rows.map(r => h("option", { value: r.url }))); } catch {}
    const st = S.project.stages.content || {}; if (st.target) ffufTarget.value = st.target;
  }
}

async function fileViewer(meta) {
  const n = enc(S.project.name);
  const files = (await api(`/api/projects/${n}/stages/${meta.key}/files`)).filter(f => f.name !== "run.log");
  const wrap = h("div", { class: "col" });
  if (!files.length) { wrap.append(h("div", { class: "empty" }, "No output yet. Press Run.")); return wrap; }
  const order = ["subdomains.txt", "live_hosts.txt", "all_urls.txt", "params.txt", "open_ports.txt", "nuclei_results.txt", "new_since_last.txt"];
  files.sort((a, b) => { const ia = order.indexOf(a.name), ib = order.indexOf(b.name); return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.name.localeCompare(b.name); });
  const sel = h("select", {}, files.map(f => h("option", { value: f.path }, `${f.name}  (${fmtSize(f.size)})`)));
  const filter = h("input", { placeholder: "filter lines (server side)..." });
  const onlyKw = h("input", { type: "checkbox" });
  const box = h("div", { class: "out" });
  const info = h("span", { class: "muted small" });
  let offset = 0, limit = 1000;
  const more = h("button", { class: "sm", onclick: () => { offset += limit; load(true); } }, "Load more");
  async function load(append = false) {
    if (!append) { offset = 0; box.replaceChildren(); }
    const r = await api(`/api/projects/${n}/output?path=${enc(sel.value)}&offset=${offset}&limit=${limit}&q=${enc(filter.value)}`);
    let i = offset;
    for (const l of r.lines) {
      i++;
      if (onlyKw.checked && !hasKw(l)) continue;
      box.append(h("div", { class: "ln" }, h("span", { class: "no" }, i), highlightLine(l)));
    }
    info.textContent = `${r.matched} of ${r.total} lines${filter.value ? " match" : ""}`;
    more.classList.toggle("hidden", offset + limit >= r.matched);
  }
  let t; filter.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => load(), 300); });
  sel.onchange = () => load(); onlyKw.onchange = () => load();
  wrap.append(h("div", { class: "row", style: "flex-wrap:nowrap" }, sel,
      h("a", { class: "btn sm", title: "Download raw file", onclick: () => location.href = `/api/projects/${n}/raw?path=${enc(sel.value)}` }, "⇩"),
      h("button", { class: "sm", title: "Copy file path for Claude", onclick: () => copy(`projects/${S.project.name}/${sel.value}`) }, "path")),
    h("div", { class: "row" }, filter, h("label", { class: "row small", style: "white-space:nowrap;margin:0" }, onlyKw, " highlighted only")),
    box, h("div", { class: "row" }, info, h("span", { class: "spacer" }), more));
  await load();
  return wrap;
}

async function liveHostsTable() {
  const n = enc(S.project.name);
  let rows = await api(`/api/projects/${n}/live_hosts`);
  const wrap = h("div", { class: "col" });
  if (!rows.length) { wrap.append(h("div", { class: "empty" }, "No live hosts yet.")); return wrap; }
  const filter = h("input", { placeholder: "filter (url, title, tech, status)..." });
  const untested = h("input", { type: "checkbox" }), onlyNew = h("input", { type: "checkbox" });
  let sortKey = "url", dir = 1;
  const tbody = h("tbody");
  const cols = [["tested", "✓"], ["url", "URL"], ["status", "Status"], ["title", "Title"], ["tech", "Tech"], ["length", "Length"], ["ip", "IP"]];
  function draw() {
    const q = filter.value.toLowerCase();
    let list = rows.filter(r => (!untested.checked || !r.tested) && (!onlyNew.checked || r.new) &&
      (!q || [r.url, r.title, r.server, String(r.status), (r.tech || []).join(" ")].join(" ").toLowerCase().includes(q)));
    list.sort((a, b) => { const x = a[sortKey], y = b[sortKey]; return (x > y ? 1 : x < y ? -1 : 0) * dir; });
    tbody.replaceChildren(...list.slice(0, 2000).map(r => {
      const cb = h("input", { type: "checkbox", checked: r.tested, onchange: async () => { r.tested = cb.checked; await api(`/api/projects/${n}/triage`, { method: "PATCH", body: { url: r.url, tested: cb.checked } }); } });
      return h("tr", {},
        h("td", {}, cb),
        h("td", { class: "wrap" }, /^https?:\/\//i.test(r.url) ? h("a", { href: r.url, target: "_blank", rel: "noopener noreferrer" }, highlightLine(r.url)) : r.url, r.new ? h("span", { class: "badge new", style: "margin-left:6px" }, "new") : "",
          r.cname && r.cname.length ? h("div", { class: "muted small" }, "CNAME " + r.cname.join(", ")) : ""),
        h("td", {}, String(r.status ?? "")),
        h("td", { class: "wrap" }, highlightLine(r.title || "")),
        h("td", { class: "small" }, (r.tech || []).join(", "), r.server ? h("div", { class: "muted" }, r.server) : ""),
        h("td", {}, String(r.length ?? "")), h("td", { class: "small mono" }, r.ip || ""),
        h("td", {}, h("button", { class: "sm", title: "Create finding draft", onclick: () => newFindingDialog({ host: r.url, title: "" }) }, "+F")));
    }));
    count.textContent = `${list.length} of ${rows.length} hosts, ${rows.filter(r => r.tested).length} tested`;
  }
  const count = h("span", { class: "muted small" });
  filter.oninput = draw; untested.onchange = draw; onlyNew.onchange = draw;
  const thead = h("thead", {}, h("tr", {}, ...cols.map(([k, l]) => h("th", { class: "sort", onclick: () => { dir = sortKey === k ? -dir : 1; sortKey = k; draw(); } }, l)), h("th", {}, "")));
  wrap.append(h("div", { class: "row" }, filter), h("div", { class: "row small" },
    h("label", { class: "row", style: "margin:0" }, untested, " untested only"), h("label", { class: "row", style: "margin:0" }, onlyNew, " new only"), h("span", { class: "spacer" }), count),
    h("div", { style: "max-height:560px;overflow:auto" }, h("table", {}, thead, tbody)));
  draw();
  return wrap;
}

async function nucleiTable() {
  const n = enc(S.project.name);
  const rows = await api(`/api/projects/${n}/nuclei`);
  if (!rows.length) return h("div", { class: "empty" }, "No nuclei findings (yet). That is normal for well-maintained targets.");
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  rows.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  return h("div", { style: "max-height:600px;overflow:auto" }, h("table", {},
    h("thead", {}, h("tr", {}, ...["Severity", "Template", "Matched at", ""].map(t => h("th", {}, t)))),
    h("tbody", {}, rows.map(r => h("tr", {},
      h("td", {}, h("span", { class: "badge sev-" + (r.severity || "unknown") }, r.severity || "?")),
      h("td", {}, h("div", {}, r.template), h("div", { class: "muted small" }, r.name)),
      h("td", { class: "wrap mono small" }, r.matched || r.host, r.extracted.length ? h("div", { class: "muted" }, r.extracted.slice(0, 5).join(", ")) : ""),
      h("td", {}, h("button", { class: "sm", onclick: () => newFindingDialog({ title: `${r.name || r.template} on ${r.host}`, host: r.matched || r.host, severity: r.severity, notes: `From nuclei template ${r.template}.\n${r.description || ""}` }) }, "Send to findings")))))));
}

// ------------------------------------------------------------- note panel --
async function notePanel(box, key) {
  const n = enc(S.project.name);
  S.noteKey = key; S.noteDirty = false;
  const ta = h("textarea", { placeholder: "Your observations, suspicious endpoints, hypotheses... (auto-saved)" });
  const saved = h("span", { class: "muted small" });
  const banner = h("div", { class: "banner hidden" }, "Note changed on disk.",
    h("button", { class: "sm", onclick: () => { S.noteDirty = false; load(); } }, "Load"),
    h("button", { class: "sm", onclick: () => banner.classList.add("hidden") }, "Keep mine"));
  const claudeBox = h("div");
  const claudeLog = h("div", { class: "out hidden", style: "height:180px", "data-live": "claude:claude:" + key });
  let note = null, t = null;
  async function load() {
    note = await api(`/api/projects/${n}/notes/${key}`);
    S.noteFile = note.path.split("/").pop();
    ta.value = note.my_notes; S.noteDirty = false; banner.classList.add("hidden");
    claudeBox.replaceChildren(md(note.claude || "_No analysis yet._"));
    saved.textContent = note.path;
  }
  async function save() {
    try { note = await api(`/api/projects/${n}/notes/${key}`, { method: "PUT", body: { my_notes: ta.value } }); S.noteDirty = false; saved.textContent = "saved " + new Date().toLocaleTimeString(); }
    catch (e) { saved.textContent = "save failed: " + e.message; }
  }
  ta.addEventListener("input", () => { S.noteDirty = true; saved.textContent = "editing..."; clearTimeout(t); t = setTimeout(save, 1000); });
  S.onNoteChanged = file => {
    if (file !== S.noteFile) return;
    if (S.noteDirty) banner.classList.remove("hidden");
    else if (note) api(`/api/projects/${n}/notes/${key}`).then(nn => {
      if (nn.raw !== note.raw && !S.noteDirty) { note = nn; ta.value = nn.my_notes; claudeBox.replaceChildren(md(nn.claude || "_No analysis yet._")); toast("Note reloaded from disk"); }
    });
  };
  const runningClaude = () => (S.project.running || []).some(k => k.startsWith("claude:"));
  const claudeBtn = S.settings.claude_run_enabled ? h("button", { onclick: async () => {
    if (runningClaude()) { await api(`/api/projects/${n}/claude-stop`, { method: "POST" }); return; }
    try { await save(); claudeLog.classList.remove("hidden"); claudeLog.replaceChildren(); await api(`/api/projects/${n}/claude/${key}`, { method: "POST" }); toast("Claude is analysing..."); refreshProjectSoon(); }
    catch (e) { toast(e.message, true); }
  } }, "Run with Claude") : null;
  box.replaceChildren(
    h("div", { class: "row" }, h("h3", { style: "margin:0" }, "AI-Assistant note"), h("span", { class: "spacer" }),
      h("button", { class: "primary sm", title: "Copy a ready prompt for Claude Code CLI", onclick: async () => { const r = await api(`/api/projects/${n}/prompt/${key}`); promptDialog(r); } }, "Copy Claude prompt"),
      claudeBtn, h("button", { class: "sm", onclick: load, title: "Reload note from disk" }, "↻")),
    banner,
    h("label", { style: "margin-top:8px" }, "My notes"), ta, saved,
    h("label", { style: "margin-top:10px" }, "Claude analysis"), claudeBox, claudeLog,
    h("p", { class: "muted small" }, "Run ", h("code", {}, "claude"), " from the ReconHive folder and paste the prompt. Claude writes under \"## Claude analysis\" and this panel refreshes by itself."));
  await load();
}
function onNoteChanged(file) { if (S.onNoteChanged) S.onNoteChanged(file); }

function promptDialog(r) {
  const ta = h("textarea", { rows: 16, value: r.prompt });
  modal(h("h2", {}, "Claude Code prompt"),
    h("p", { class: "muted small" }, "Edit if you like, then copy. Run Claude Code from the ReconHive folder: ", h("code", {}, `cd ${r.cwd} && claude`)),
    ta, h("div", { class: "row", style: "margin-top:10px" },
      h("button", { class: "primary", onclick: () => { copy(ta.value); closeModal(); } }, "Copy prompt"),
      h("button", { onclick: () => copy(`cd ${JSON.stringify(r.cwd)} && claude ${shellQuote(ta.value)}`) }, "Copy as shell command"),
      h("button", { onclick: closeModal }, "Close")));
  copy(r.prompt);
}
function shellQuote(s) { return "'" + s.replace(/'/g, "'\\''") + "'"; }

// ---------------------------------------------------------------- report ---
function viewReport(c) {
  const box = h("div", { class: "card note" });
  c.replaceChildren(h("h2", {}, "Master report"),
    h("p", { class: "muted" }, "Ask Claude to read every stage note and write top leads + a testing plan into ai_notes/master_report.md."), box);
  notePanel(box, "master");
}

// -------------------------------------------------------------- findings ---
const SEVS = ["info", "low", "medium", "high", "critical"];
const FSTAT = ["idea", "testing", "confirmed", "reported", "duplicate", "n/a", "resolved"];
function newFindingDialog(init = {}) {
  const title = h("input", { value: init.title || "", placeholder: "Short title, e.g. IDOR on /api/orders/{id}" });
  const host = h("input", { value: init.host || "" });
  const sev = h("select", {}, SEVS.map(s => h("option", { value: s, selected: s === (init.severity || "info") }, s)));
  modal(h("h2", {}, "New finding"),
    h("div", { class: "field" }, h("label", {}, "Title"), title), h("div", { class: "field" }, h("label", {}, "Asset / URL"), host),
    h("div", { class: "field" }, h("label", {}, "Severity (your estimate)"), sev),
    h("div", { class: "row" }, h("button", { class: "primary", onclick: async () => {
      try {
        const f = await api(`/api/projects/${enc(S.project.name)}/findings`, { method: "POST", body: { title: title.value, host: host.value, severity: sev.value, notes: init.notes || "" } });
        closeModal(); toast("Finding created"); location.hash = `#/p/${enc(S.project.name)}/findings/${f.id}`;
      } catch (e) { toast(e.message, true); }
    } }, "Create"), h("button", { onclick: closeModal }, "Cancel")));
  title.focus();
}

async function viewFindings(c, fid) {
  const n = enc(S.project.name);
  const list = await api(`/api/projects/${n}/findings`);
  const left = h("div", { class: "card" },
    h("div", { class: "row" }, h("h2", { style: "margin:0" }, "Findings"), h("span", { class: "spacer" }), h("button", { class: "primary sm", onclick: () => newFindingDialog() }, "+ New")),
    list.length ? h("table", { style: "margin-top:8px" }, h("tbody", {}, list.map(f => h("tr", {},
      h("td", {}, h("span", { class: "badge sev-" + f.severity }, f.severity)),
      h("td", {}, h("a", { href: `#/p/${n}/findings/${f.id}` }, `#${f.id} ${f.title}`), h("div", { class: "muted small wrap" }, f.host)),
      h("td", {}, h("span", { class: "pill" }, f.status)))))) : h("div", { class: "empty" }, "No findings yet. Use \"+F\" on live hosts or \"Send to findings\" on nuclei results."));
  const right = h("div", { class: "card" });
  c.replaceChildren(h("div", { class: "split", style: "margin-top:0" }, left, right));
  if (!fid) { right.append(h("div", { class: "empty" }, "Select a finding")); return; }
  const f = await api(`/api/projects/${n}/findings/${fid}`);
  const title = h("input", { value: f.title }), host = h("input", { value: f.host });
  const sev = h("select", {}, SEVS.map(s => h("option", { value: s, selected: s === f.severity }, s)));
  const st = h("select", {}, FSTAT.map(s => h("option", { value: s, selected: s === f.status }, s)));
  const body = h("textarea", { rows: 22, value: f.body });
  const preview = h("div");
  const file = h("input", { type: "file", class: "hidden", onchange: async e => {
    const fd = new FormData(); fd.append("file", e.target.files[0]);
    try { await api(`/api/projects/${n}/findings/${fid}/attachments`, { method: "POST", body: fd }); toast("Uploaded"); route(); } catch (err) { toast(err.message, true); }
  } });
  async function save() {
    try { await api(`/api/projects/${n}/findings/${fid}`, { method: "PATCH", body: { title: title.value, host: host.value, severity: sev.value, status: st.value, body: body.value } }); toast("Saved"); refreshProjectSoon(); }
    catch (e) { toast(e.message, true); }
  }
  body.addEventListener("keydown", e => { if ((e.ctrlKey || e.metaKey) && e.key === "s") { e.preventDefault(); save(); } });
  let showPrev = false;
  right.append(
    h("div", { class: "grid2" }, h("div", { class: "field" }, h("label", {}, "Title"), title), h("div", { class: "field" }, h("label", {}, "Asset"), host)),
    h("div", { class: "row" }, h("label", { style: "margin:0" }, "Severity"), h("div", { style: "width:130px" }, sev), h("label", { style: "margin:0" }, "Status"), h("div", { style: "width:140px" }, st)),
    h("div", { class: "row", style: "margin:10px 0 6px" }, h("b", {}, "finding.md"), h("span", { class: "muted small mono" }, f.path), h("span", { class: "spacer" }),
      h("button", { class: "sm", onclick: () => { showPrev = !showPrev; preview.replaceChildren(showPrev ? md(body.value) : ""); body.classList.toggle("hidden", showPrev); } }, "Preview"),
      h("button", { class: "sm", onclick: async () => { const r = await api(`/api/projects/${n}/prompt/finding?finding=${fid}`); promptDialog(r); } }, "Copy Claude prompt")),
    body, preview,
    h("div", { class: "row", style: "margin-top:10px" }, h("button", { class: "primary", onclick: save }, "Save (Ctrl+S)"),
      h("button", { onclick: () => file.click() }, "Attach file"), file, h("span", { class: "spacer" }),
      h("button", { class: "danger sm", onclick: async () => { if (!confirm("Delete this finding?")) return; await api(`/api/projects/${n}/findings/${fid}`, { method: "DELETE" }); location.hash = `#/p/${n}/findings`; } }, "Delete")),
    f.attachments.length ? h("div", { style: "margin-top:10px" }, h("b", {}, "Attachments"),
      ...f.attachments.map(a => h("div", {}, h("a", { href: `/api/projects/${n}/findings/${fid}/attachments/${enc(a.name)}` }, a.name), h("span", { class: "muted small" }, " " + fmtSize(a.size))))) : "");
}

// ---------------------------------------------------------------- search ---
function viewSearch(c) {
  const n = enc(S.project.name);
  const q = h("input", { placeholder: "Search every output file of this project (e.g. graphql, jenkins, token=)" });
  const out = h("div");
  async function go() {
    if (q.value.length < 2) return;
    const hits = await api(`/api/projects/${n}/search?q=${enc(q.value)}`);
    out.replaceChildren(h("p", { class: "muted" }, `${hits.length} hit(s)${hits.length >= 500 ? " (first 500)" : ""}`),
      h("div", { class: "out", style: "height:auto;max-height:70vh" }, hits.map(x => h("div", { class: "ln" }, h("span", { class: "no", style: "min-width:260px;text-align:left" }, `${x.file}:${x.line}`), highlightLine(x.text)))));
  }
  q.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  c.replaceChildren(h("div", { class: "card" }, h("h2", {}, "Search"), h("div", { class: "row", style: "flex-wrap:nowrap" }, q, h("button", { class: "primary", onclick: go }, "Search")), out));
  q.focus();
}

async function viewActivity(c) {
  const lines = await api(`/api/projects/${enc(S.project.name)}/activity`);
  c.replaceChildren(h("div", { class: "card" }, h("h2", {}, "Activity log"),
    h("p", { class: "muted small" }, "Every run with time, status and duration. Stored in logs/activity.log."),
    h("div", { class: "out", style: "height:auto;max-height:75vh" }, lines.map(l => h("div", { class: "ln" }, l)))));
}

// -------------------------------------------------------------- settings ---
async function viewSettings() {
  $("#crumb").textContent = "/ settings";
  S.settings = await api("/api/settings");
  const fields = {};
  const desc = {
    default_rate_limit: "Default requests/second for new projects", http_timeout: "Seconds (httpx, nuclei)",
    naabu_top_ports: "100 or 1000", katana_depth: "Crawl depth", nuclei_severity: "Comma separated",
    nuclei_tags: "Comma separated (empty = all templates in severity)", ffuf_wordlist: "Absolute path to a wordlist (e.g. SecLists raft-small-words.txt)",
    ffuf_match_codes: "Status codes ffuf keeps", claude_run_enabled: "Show the Run with Claude button (runs claude -p with only the tools below)",
    claude_allowed_tools: "Tools Claude may use from the button", max_import_mb: "Zip import size limit",
    export_large_file_mb: "\"Exclude large files\" threshold on export", large_file_hint_mb: "Prompts tell Claude to grep files bigger than this",
  };
  const rows = Object.entries(S.settings).map(([k, v]) => {
    const inp = typeof v === "boolean" ? h("input", { type: "checkbox", checked: v }) : h("input", { value: v, type: typeof v === "number" ? "number" : "text" });
    fields[k] = inp;
    return h("tr", {}, h("td", { class: "mono small" }, k), h("td", {}, inp), h("td", { class: "muted small" }, desc[k] || ""));
  });
  const log = h("div", { class: "out hidden", style: "height:200px", "data-live": "log:nuclei-update" });
  mount(h("div", { style: "max-width:1100px" },
    h("div", { class: "card" }, h("h2", {}, "Settings"), h("p", { class: "muted small" }, "Saved to config/settings.yaml."),
      h("table", {}, h("tbody", {}, rows)),
      h("div", { class: "row", style: "margin-top:10px" }, h("button", { class: "primary", onclick: async () => {
        const body = {}; for (const [k, inp] of Object.entries(fields)) body[k] = inp.type === "checkbox" ? inp.checked : inp.type === "number" ? +inp.value : inp.value;
        try { S.settings = await api("/api/settings", { method: "PUT", body }); toast("Settings saved"); } catch (e) { toast(e.message, true); }
      } }, "Save settings"))),
    h("div", { class: "card" }, h("div", { class: "row" }, h("h3", { style: "margin:0" }, "Maintenance"), h("span", { class: "spacer" }),
      h("button", { onclick: async () => { S.health = await api("/api/health?refresh=1"); toast("Tool check refreshed"); viewSettings(); loadMeta(); } }, "Re-check tools"),
      h("button", { onclick: async () => {
        try { connectGlobal(); log.classList.remove("hidden"); await api("/api/nuclei/update-templates", { method: "POST" }); toast("Updating nuclei templates..."); } catch (e) { toast(e.message, true); }
      } }, "Update nuclei templates")), log),
    toolsCard(false),
    h("div", { class: "card" }, h("h3", {}, "Keywords"), h("p", { class: "muted small" }, "Highlight words, URL triage words and bug-class parameter names live in config/keywords.yaml. Prompt templates live in config/prompts/."),
      h("div", { class: "mono small" }, (S.keywords.highlight || []).join("  ")))));
}
function connectGlobal() {
  if (S.esName === "_global" && S.es) return;
  if (S.es) S.es.close();
  S.esName = "_global"; S.es = new EventSource("/api/events/_global");
  S.es.onmessage = ev => { const d = JSON.parse(ev.data); if (d.type === "log") appendLive("log", d.stage, d.line); if (d.type === "status") toast("nuclei templates: " + d.status); };
}

route();
