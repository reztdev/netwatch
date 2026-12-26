"use strict";
// Live topology map: poll /api/topology every 2s, render an SVG map,
// click a node (or list row) for the detail panel.
const state = { data: null, filter: "all", search: "", selected: null, paused: false };
const $ = (id) => document.getElementById(id);
// Network data (hostnames, mDNS names, banners) is untrusted input:
// never inject it into the DOM as raw HTML.
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const token = new URLSearchParams(location.search).get("token") || "";

function visibleHosts() {
  if (!state.data) return [];
  const q = state.search.toLowerCase();
  return state.data.hosts.filter((h) => {
    if (state.filter === "online" && h.status !== "online") return false;
    if (state.filter === "offline" && h.status !== "offline") return false;
    if (state.filter === "new" && !h.is_new) return false;
    if (q && ![h.name, h.ip, h.mac, h.vendor].join(" ").toLowerCase().includes(q)) return false;
    return true;
  });
}

function fmtMbps(v) {
  return v === null || v === undefined ? "tidak terukur" : v.toFixed(2) + " Mbps";
}

function renderSummary() {
  const hosts = state.data.hosts;
  const online = hosts.filter((h) => h.status === "online").length;
  $("summary").innerHTML =
    `<b>${hosts.length}</b> host · <b>${online}</b> online · ` +
    `<b>${hosts.length - online}</b> mati · subnet ${esc(state.data.subnet)} · ` +
    `diperbarui ${new Date(state.data.generated_at).toLocaleTimeString()}`;
  $("traffic-note").textContent = state.data.traffic_measured
    ? "Bandwidth terukur dari trafik yang terlihat di mesin ini."
    : "Bandwidth per host tidak terukur dari posisi mesin ini (bukan gateway/mirror) — status, latensi, dan layanan tetap asli.";
}

function renderMap() {
  const svg = $("map");
  const hosts = visibleHosts();
  const gateway = hosts.find((h) => h.is_gateway);
  const others = hosts.filter((h) => h !== gateway);
  const cx = 400, cy = 280;
  let html = "";
  const placed = others.map((h, i) => {
    const angle = (2 * Math.PI * i) / Math.max(others.length, 1) - Math.PI / 2;
    const radius = others.length > 10 ? 235 : 205;
    return { h, x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) };
  });
  for (const p of placed) {
    const traffic = (p.h.download_mbps || 0) + (p.h.upload_mbps || 0);
    const width = 1.5 + Math.min(traffic / 6, 5);
    html += `<line class="link ${p.h.status}" x1="${cx}" y1="${cy}" x2="${p.x}" y2="${p.y}" stroke-width="${width}"/>`;
  }
  const node = (h, x, y, r, label) => {
    const color = h.status === "online" ? "#37d67a" : "#ff5252";
    const ring = h.is_new ? "#ffb020" : color;
    return `<g class="node" data-id="${h.id}">
      <circle cx="${x}" cy="${y}" r="${r}" fill="#18222d" stroke="${ring}"/>
      <text x="${x}" y="${y + 4}">${label}</text>
      <text class="sub" x="${x}" y="${y + r + 16}">${esc(h.name)}</text>
      <text class="sub" x="${x}" y="${y + r + 31}">${esc(h.ip)}</text></g>`;
  };
  for (const p of placed) html += node(p.h, p.x, p.y, 26, "●");
  if (gateway) html += node(gateway, cx, cy, 38, "ROUTER");
  if (!hosts.length) {
    html = `<text x="${cx}" y="${cy}" fill="#8fa3b5" text-anchor="middle">Tidak ada host yang cocok / belum terdeteksi</text>`;
  }
  svg.innerHTML = html;
  svg.querySelectorAll(".node").forEach((el) =>
    el.addEventListener("click", () => select(el.dataset.id)));
}

function renderList() {
  const ul = $("host-list");
  ul.innerHTML = visibleHosts().map((h) =>
    `<li data-id="${esc(h.id)}" class="${h.id === state.selected ? "selected" : ""}">
       <span><span class="dot ${h.status}"></span>${esc(h.name)}${h.is_new ? " ★" : ""}</span>
       <span class="ip">${esc(h.ip)}</span></li>`).join("");
  ul.querySelectorAll("li").forEach((el) =>
    el.addEventListener("click", () => select(el.dataset.id)));
}

function select(id) {
  state.selected = id;
  renderList();
  const h = state.data.hosts.find((x) => x.id === id);
  if (!h) return;
  const rows = [
    ["Status", `<span class="badge ${h.status}">${h.status}</span>` +
      (h.is_new ? ' <span class="badge new">baru</span>' : "")],
    ["IP", esc(h.ip)], ["MAC", esc(h.mac || "—")], ["Vendor", esc(h.vendor || "—")],
    ["Koneksi", esc(h.connection || "—")],
    ["Latensi", h.latency_ms === null ? "—" : h.latency_ms + " ms"],
    ["Download", fmtMbps(h.download_mbps)],
    ["Upload", fmtMbps(h.upload_mbps)],
    ["Port terbuka", h.ports.length
      ? h.ports.map((p) => `${p.port}/${esc(p.service)}`).join(", ") : "belum di-scan"],
    ["Layanan", h.services.length ? esc(h.services.join(", ")) : "—"],
    ["Pertama terlihat", esc(h.first_seen.replace("T", " "))],
    ["Terakhir terlihat", esc(h.last_seen.replace("T", " "))],
  ];
  $("detail").innerHTML = `<h2>${esc(h.name)}</h2><table>` +
    rows.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join("") +
    `</table><p><button id="copy-ip">Salin IP</button></p>`;
  $("copy-ip").addEventListener("click", async (ev) => {
    try { await navigator.clipboard.writeText(h.ip); ev.target.textContent = "IP tersalin ✓"; }
    catch { ev.target.textContent = h.ip; }
  });
}

async function refresh() {
  if (state.paused) return;
  try {
    const resp = await fetch("/api/topology" + (token ? "?token=" + encodeURIComponent(token) : ""));
    state.data = await resp.json();
    renderSummary(); renderMap(); renderList();
    if (state.selected) select(state.selected);
  } catch (err) {
    $("summary").textContent = "Gagal mengambil data: " + err;
  }
}

document.querySelectorAll(".filters button").forEach((btn) =>
  btn.addEventListener("click", () => {
    document.querySelectorAll(".filters button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.filter = btn.dataset.filter;
    renderMap(); renderList();
  }));
$("search").addEventListener("input", (ev) => {
  state.search = ev.target.value; renderMap(); renderList();
});
$("pause").addEventListener("click", (ev) => {
  state.paused = !state.paused;
  ev.target.textContent = state.paused ? "Lanjutkan" : "Jeda";
});

refresh();
setInterval(refresh, 2000);
