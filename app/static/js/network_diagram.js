/* Network Diagram tab: topology drawing (phase 1, FMG config).
 *
 * The server builds the graph (app/network_diagram.py); this file lays it out
 * and draws plain SVG: firewalls side by side, each with an interface stem,
 * VLANs on sub-stems, links between pills, stubs for tunnels that leave the
 * ADOM and a generic cloud between firewalls with no shared link.
 *
 * Every string from the server goes into the page through textContent or an
 * attribute set by setAttribute, never through innerHTML.
 */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const CFG = window._ndConfig || {};

  // Layout constants (SVG user units).
  const COL_W = 420;
  const MARGIN = 40;
  const CLOUD_Y = 18;
  const CARD_Y = 96;
  const CARD_W = 300;
  const CARD_H = 76;
  const STEM_DX = 26;
  const PILL_DX = 56;
  const CHILD_DX = 92;
  const PILL_W = 250;
  const CHILD_W = 214;
  const LINE_H = 15;
  const PAD = 7;
  const GAP = 10;
  const BAND_HEAD = 26;

  const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

  // Live mode: what a card says when its firewall is drawn from config instead.
  const LIVE_CHIPS = {
    offline: "offline · config view",
    unreachable: "no live data · config view",
    partial: "tunnels from config",
  };
  const LIVE_WORDS = { up: "link up", down: "link down", "admin-down": "admin down" };

  const state = {
    adom: "",
    devices: [],
    picked: [],
    mode: "config", // "config" | "live"
    graph: null,
    hideIps: false,
    showUnaddressed: false,
    expanded: new Set(),
    focus: null, // {kind: "fw"|"pill", fw, iface}
    cards: new Map(), // firewall name -> details card read this drawing
    cardOpen: null, // firewall name whose details card is showing
    view: null, // {x, y, w, h}
    bounds: null,
  };

  const $ = (id) => document.getElementById(id);

  // ── Text helpers ──────────────────────────────────────────────────────────

  function mask(text) {
    if (text === null || text === undefined) return "";
    const s = String(text);
    return state.hideIps ? s.replace(IPV4, "x.x.x.x") : s;
  }

  function clip(text, max) {
    const s = String(text || "");
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function el(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function html(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function setStatus(text, isError) {
    const s = $("ndStatus");
    s.textContent = text;
    s.classList.toggle("nd-status-error", !!isError);
  }

  async function getJson(url, options) {
    const resp = await fetch(url, options);
    let body = null;
    try {
      body = await resp.json();
    } catch (_) {
      body = null;
    }
    if (!resp.ok) {
      const msg = (body && body.error) || `Request failed (${resp.status})`;
      throw new Error(msg);
    }
    return body;
  }

  // ── ADOM and firewall picker ──────────────────────────────────────────────

  async function loadAdoms() {
    const select = $("ndAdom");
    try {
      const adoms = await getJson("/api/diagram/adoms");
      select.textContent = "";
      select.appendChild(new Option("Choose an ADOM…", ""));
      for (const a of adoms) select.appendChild(new Option(a.name, a.name));
      if (adoms.length === 1) {
        select.value = adoms[0].name;
        await loadDevices();
      }
    } catch (err) {
      select.textContent = "";
      select.appendChild(new Option("Couldn't load ADOMs", ""));
      setStatus(`Couldn't load ADOMs: ${err.message}`, true);
    }
  }

  async function loadDevices() {
    state.adom = $("ndAdom").value;
    state.cards.clear();
    state.devices = [];
    state.picked = [];
    renderPicker();
    if (!state.adom) return;
    setStatus("Loading firewalls…");
    try {
      state.devices = await getJson(
        `/api/diagram/adoms/${encodeURIComponent(state.adom)}/devices`
      );
      setStatus(
        state.devices.length
          ? "Pick one or more firewalls, then Draw."
          : "No firewalls in this ADOM."
      );
    } catch (err) {
      setStatus(`Couldn't load firewalls: ${err.message}`, true);
    }
    renderPicker();
  }

  function renderPicker() {
    const list = $("ndPickerList");
    const q = $("ndPickerSearch").value.trim().toLowerCase();
    list.textContent = "";
    const max = CFG.maxSelected || 12;
    for (const d of state.devices) {
      if (q && !d.name.toLowerCase().includes(q)) continue;
      const row = html("label", "nd-picker-row");
      const box = document.createElement("input");
      box.type = "checkbox";
      box.value = d.name;
      box.checked = state.picked.includes(d.name);
      box.disabled = !box.checked && state.picked.length >= max;
      box.addEventListener("change", () => {
        if (box.checked) state.picked.push(d.name);
        else state.picked = state.picked.filter((n) => n !== d.name);
        renderPicker();
      });
      row.appendChild(box);
      row.appendChild(html("span", "nd-picker-name", d.name));
      const meta = [d.model, d.version, d.ha ? `HA ${d.ha}` : ""]
        .filter(Boolean)
        .join(" · ");
      row.appendChild(html("span", "nd-picker-meta", meta));
      list.appendChild(row);
    }
    if (!list.childElementCount) {
      list.appendChild(
        html("div", "nd-picker-note", state.adom ? "No match." : "Choose an ADOM first.")
      );
    }
    $("ndPickedCount").textContent = state.picked.length
      ? String(state.picked.length)
      : "none";
    $("ndDraw").disabled = !state.picked.length;
  }

  function togglePicker(open) {
    const panel = $("ndPickerPanel");
    const show = open === undefined ? panel.hidden : open;
    panel.hidden = !show;
    $("ndPickerBtn").setAttribute("aria-expanded", String(show));
    if (show) $("ndPickerSearch").focus();
  }

  // ── Build ─────────────────────────────────────────────────────────────────

  async function draw() {
    if (!state.adom || !state.picked.length) return;
    togglePicker(false);
    closeCard();
    $("ndDraw").disabled = true;
    const live = state.mode === "live";
    setStatus(
      live
        ? "Reading the config, then live link and tunnel state through FortiManager…"
        : "Reading FortiManager's config for the selected firewalls and their peers…"
    );
    try {
      state.graph = await getJson(
        `/api/diagram/adoms/${encodeURIComponent(state.adom)}/build`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ devices: state.picked, mode: state.mode }),
        }
      );
      state.focus = null;
      state.cards.clear();
      state.expanded.clear();
      state.view = null;
      render();
      const peers = state.graph.firewalls.filter((f) => f.peer).length;
      let text =
        `${state.graph.firewalls.length - peers} selected` +
        (peers ? `, ${peers} peer${peers > 1 ? "s" : ""} pulled in` : "") +
        `, ${state.graph.links.length} link${state.graph.links.length === 1 ? "" : "s"}.`;
      if (state.graph.mode === "live") {
        const down = state.graph.links.filter((l) => l.status === "down").length;
        const stale = state.graph.firewalls.filter((f) => f.live && !["ok", "partial"].includes(f.live.state)).length;
        text += ` Live: ${down} link${down === 1 ? "" : "s"} down`;
        text += stale ? `, ${stale} firewall${stale === 1 ? "" : "s"} shown from config.` : ".";
      }
      setStatus(text);
    } catch (err) {
      setStatus(`Couldn't draw the diagram: ${err.message}`, true);
    } finally {
      $("ndDraw").disabled = !state.picked.length;
    }
  }

  function setMode(mode) {
    if (state.mode === mode) return;
    state.mode = mode;
    for (const [id, m] of [
      ["ndModeConfig", "config"],
      ["ndModeLive", "live"],
    ]) {
      $(id).classList.toggle("active", m === mode);
      $(id).setAttribute("aria-pressed", String(m === mode));
    }
    document.body.classList.toggle("nd-mode-live", mode === "live");
    if (state.graph && state.picked.length) draw();
  }

  // ── Layout ────────────────────────────────────────────────────────────────

  function typeLabel(p) {
    if (p.summary) return "";
    if (p.type === "vlan" && p.vlan_id) return `vlan ${p.vlan_id}`;
    return p.type === "physical" ? "" : p.type;
  }

  function pillLines(p) {
    if (p.summary) return [{ cls: "nd-pill-name", text: `vlan × ${p.count}` }];
    const head = clip(p.alias ? `${p.name} (${p.alias})` : p.name, 30);
    const lines = [{ cls: "nd-pill-name", text: head, chip: typeLabel(p) }];
    if (p.ip) {
      lines.push({ cls: "nd-pill-ip", text: p.ip });
      lines.push({ cls: "nd-pill-net", text: `net ${p.network}` });
    } else if (p.mode === "dhcp" || p.mode === "pppoe") {
      lines.push({ cls: "nd-pill-net", text: `address by ${p.mode.toUpperCase()}` });
    }
    for (const s of p.secondary || []) {
      lines.push({ cls: "nd-pill-net", text: `+ ${s.ip}` });
    }
    if (p.members && p.members.length) {
      lines.push({ cls: "nd-pill-net", text: clip(`members ${p.members.join(", ")}`, 36) });
    }
    return lines;
  }

  function visible(p) {
    return state.showUnaddressed || p.addressed;
  }

  function layout(graph) {
    const columns = [];
    const pillAt = new Map();
    graph.firewalls.forEach((fw, i) => {
      const x = MARGIN + i * COL_W;
      const col = { fw, x, pills: [], bands: [], empty: false };
      let y = CARD_Y + CARD_H + 22;
      const multi = fw.vdoms.length > 1;
      for (const vdom of fw.vdoms) {
        const band = multi ? { vdom, y0: y, y1: y } : null;
        if (band) y += BAND_HEAD;
        for (const p of vdom.interfaces.filter(visible)) {
          const lines = pillLines(p);
          const pill = { p, fw: fw.id, x: x + PILL_DX, y, w: PILL_W, lines, depth: 0 };
          pill.h = PAD * 2 + LINE_H * lines.length;
          col.pills.push(pill);
          pillAt.set(`${fw.id}|${p.name}`, pill);
          y += pill.h + GAP;
          const kids = (p.children || []).filter(visible);
          if (!kids.length) continue;
          const key = `${fw.id}|${p.name}`;
          const shown =
            fw.collapse_vlans && !state.expanded.has(key)
              ? [{ summary: true, count: kids.length, name: p.name, key, addressed: true }]
              : kids;
          for (const c of shown) {
            const clines = pillLines(c);
            const child = {
              p: c,
              fw: fw.id,
              x: x + CHILD_DX,
              y,
              w: CHILD_W,
              lines: clines,
              depth: 1,
              parent: pill,
            };
            child.h = PAD * 2 + LINE_H * clines.length;
            col.pills.push(child);
            if (!c.summary) pillAt.set(`${fw.id}|${c.name}`, child);
            else for (const k of kids) pillAt.set(`${fw.id}|${k.name}`, child);
            y += child.h + GAP;
          }
        }
        if (band) {
          band.y1 = y;
          col.bands.push(band);
          y += 12;
        }
      }
      if (!col.pills.length) {
        col.empty = true;
        y += 30;
      }
      col.bottom = y;
      columns.push(col);
    });
    const width = MARGIN * 2 + Math.max(1, columns.length) * COL_W;
    const height = Math.max(...columns.map((c) => c.bottom), CARD_Y + CARD_H + 60) + 50;
    return { columns, pillAt, width, height };
  }

  // ── Drawing ───────────────────────────────────────────────────────────────

  function render() {
    const svg = $("ndSvg");
    svg.textContent = "";
    const graph = state.graph;
    renderWarnings();
    if (!graph) return;
    $("ndGenerated").textContent = graph.generated
      ? `${graph.mode === "live" ? "Live state read" : "FortiManager config read"} ${new Date(
          graph.generated
        ).toLocaleString()}`
      : "";
    const L = layout(graph);
    state.bounds = { x: 0, y: 0, w: L.width, h: L.height };
    $("ndExport").disabled = false;
    $("ndExport").title = "Download HTML, save as PDF or print";
    if (!state.view) state.view = { ...state.bounds };

    const gBands = el("g", { class: "nd-bands" });
    const gStems = el("g", { class: "nd-stems" });
    const gLinks = el("g", { class: "nd-links" });
    const gPills = el("g", { class: "nd-pills" });
    const gCards = el("g", { class: "nd-cards" });
    const gClouds = el("g", { class: "nd-clouds" });
    svg.append(gBands, gStems, gLinks, gPills, gCards, gClouds);

    const cardOf = new Map();
    for (const col of L.columns) {
      cardOf.set(col.fw.id, { x: col.x, y: CARD_Y, w: CARD_W, h: CARD_H });
      drawColumn(col, gBands, gStems, gPills, gCards);
    }
    drawZones(L, gStems);
    drawLinks(graph, L, cardOf, gLinks);
    drawStubs(graph, L, cardOf, gLinks);
    drawClouds(graph, cardOf, gClouds);

    // Footer inside the drawing too, so a later export carries it.
    svg.appendChild(
      el("text", { x: MARGIN, y: L.height - 16, class: "nd-svg-footer" }, CFG.footer || "")
    );
    applyView();
    applyFocus();
  }

  function renderWarnings() {
    const ul = $("ndWarnings");
    ul.textContent = "";
    const warnings = (state.graph && state.graph.warnings) || [];
    for (const w of warnings) ul.appendChild(html("li", "", mask(w)));
    ul.hidden = !warnings.length;
  }

  function chip(parent, x, y, text, cls) {
    const w = 8 + text.length * 6.4;
    const g = el("g", { class: `nd-chip ${cls || ""}` });
    g.appendChild(el("rect", { x, y: y - 11, width: w, height: 15, rx: 7 }));
    g.appendChild(el("text", { x: x + 4, y: y }, text));
    parent.appendChild(g);
    return w;
  }

  function drawColumn(col, gBands, gStems, gPills, gCards) {
    const fw = col.fw;
    for (const band of col.bands) {
      const g = el("g", { class: "nd-band", "data-fw": fw.id });
      g.appendChild(
        el("rect", {
          x: col.x + 8,
          y: band.y0 - 6,
          width: CARD_W + 70,
          height: band.y1 - band.y0 + 2,
          rx: 8,
        })
      );
      g.appendChild(
        el(
          "text",
          { x: col.x + 18, y: band.y0 + 12, class: "nd-band-head" },
          `VDOM ${band.vdom.name}${band.vdom.mgmt ? "  ·  mgmt" : ""}`
        )
      );
      gBands.appendChild(g);
    }

    // Card.
    const card = el("g", {
      class: `nd-card${fw.peer ? " nd-peer" : ""}`,
      "data-fw": fw.id,
      tabindex: 0,
      role: "button",
      "aria-label": `Firewall ${fw.id}`,
    });
    card.appendChild(el("rect", { x: col.x, y: CARD_Y, width: CARD_W, height: CARD_H, rx: 10 }));
    card.appendChild(el("text", { x: col.x + 14, y: CARD_Y + 24, class: "nd-card-name" }, clip(fw.id, 30)));
    card.appendChild(
      el(
        "text",
        { x: col.x + 14, y: CARD_Y + 43, class: "nd-card-meta" },
        [fw.model, fw.version].filter(Boolean).join(" · ") || "model unknown"
      )
    );
    let cx = col.x + 14;
    const cy = CARD_Y + 64;
    if (fw.ha && fw.ha.mode) cx += chip(card, cx, cy, `HA ${fw.ha.mode}`, "nd-chip-ha") + 5;
    if (fw.peer) cx += chip(card, cx, cy, "peer", "nd-chip-peer") + 5;
    if (fw.in_sync === false) cx += chip(card, cx, cy, "config may differ from device", "nd-chip-warn") + 5;
    if (fw.source === "device") cx += chip(card, cx, cy, "read from device", "nd-chip-muted") + 5;
    if (fw.error) cx += chip(card, cx, cy, "couldn't read", "nd-chip-warn") + 5;
    const liveChip = LIVE_CHIPS[fw.live && fw.live.state];
    if (liveChip) chip(card, cx, cy, liveChip, "nd-chip-offline");
    card.addEventListener("click", (ev) => {
      ev.stopPropagation();
      setFocus({ kind: "fw", fw: fw.id });
    });
    card.addEventListener("dblclick", (ev) => {
      ev.stopPropagation();
      openCard(fw.id);
    });
    card.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        setFocus({ kind: "fw", fw: fw.id });
      }
    });
    gCards.appendChild(card);

    // Stem from the card down to the last top-level pill.
    const top = col.pills.filter((p) => p.depth === 0);
    const stemX = col.x + STEM_DX;
    if (top.length) {
      const last = top[top.length - 1];
      gStems.appendChild(
        el("line", {
          x1: stemX,
          y1: CARD_Y + CARD_H,
          x2: stemX,
          y2: last.y + last.h / 2,
          class: "nd-stem",
          "data-fw": fw.id,
        })
      );
    } else if (col.empty) {
      gStems.appendChild(
        el(
          "text",
          { x: col.x + 14, y: CARD_Y + CARD_H + 34, class: "nd-card-meta" },
          fw.error ? "Interfaces couldn't be read." : "No addressed interfaces."
        )
      );
    }

    for (const pill of col.pills) {
      const midY = pill.y + pill.h / 2;
      if (pill.depth === 0) {
        gStems.appendChild(
          el("line", { x1: stemX, y1: midY, x2: pill.x, y2: midY, class: "nd-stem", "data-fw": fw.id })
        );
      } else {
        const subX = pill.parent.x + 18;
        gStems.appendChild(
          el("path", {
            d: `M${subX},${pill.parent.y + pill.parent.h} V${midY} H${pill.x}`,
            class: "nd-stem nd-substem",
            "data-fw": fw.id,
          })
        );
      }
      drawPill(pill, gPills);
    }
  }

  function drawPill(pill, gPills) {
    const p = pill.p;
    const cls = ["nd-pill"];
    if (p.status === "down") cls.push("nd-down");
    if (p.live) cls.push(`nd-live-${p.live}`);
    if (p.type === "loopback") cls.push("nd-loopback");
    if (p.summary) cls.push("nd-summary");
    if (!p.ip && !p.summary) cls.push("nd-unaddressed");
    const g = el("g", {
      class: cls.join(" "),
      "data-fw": pill.fw,
      "data-iface": p.summary ? "" : p.name,
      tabindex: 0,
      role: "button",
      "aria-label": p.summary ? `${p.count} VLANs, click to expand` : `Interface ${p.name}`,
    });
    g.appendChild(el("rect", { x: pill.x, y: pill.y, width: pill.w, height: pill.h, rx: 8 }));
    if (p.live) {
      const dot = el("circle", { cx: pill.x + pill.w - 2, cy: pill.y + 2, r: 4.5, class: "nd-live-dot" });
      dot.appendChild(el("title", {}, LIVE_WORDS[p.live] || p.live));
      g.appendChild(dot);
    }
    pill.lines.forEach((line, i) => {
      const ty = pill.y + PAD + LINE_H * (i + 1) - 3;
      const text = el("text", { x: pill.x + 10, y: ty, class: line.cls }, mask(line.text));
      g.appendChild(text);
      if (line.chip) {
        g.appendChild(
          el("text", { x: pill.x + pill.w - 8, y: ty, class: "nd-pill-type", "text-anchor": "end" }, line.chip)
        );
      }
    });
    const tags = [];
    if (p.v6) tags.push("v6");
    if (p.status === "down") tags.push("down");
    if (tags.length && pill.lines.length > 1) {
      g.appendChild(
        el(
          "text",
          { x: pill.x + pill.w - 8, y: pill.y + PAD + LINE_H * 2 - 3, class: "nd-pill-type", "text-anchor": "end" },
          tags.join(" · ")
        )
      );
    }
    const activate = (ev) => {
      ev.stopPropagation();
      if (p.summary) {
        state.expanded.add(p.key);
        render();
        return;
      }
      setFocus({ kind: "pill", fw: pill.fw, iface: p.name });
    };
    g.addEventListener("click", activate);
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        activate(ev);
      }
    });
    gPills.appendChild(g);
  }

  function drawZones(L, gStems) {
    // SD-WAN zone: a bracket on the right of consecutive member pills.
    for (const col of L.columns) {
      let run = [];
      const flush = () => {
        if (!run.length) return;
        const first = run[0];
        const last = run[run.length - 1];
        const x = first.x + first.w + 8;
        const y0 = first.y + 3;
        const y1 = last.y + last.h - 3;
        gStems.appendChild(
          el("path", { d: `M${x - 4},${y0} H${x} V${y1} H${x - 4}`, class: "nd-zone", "data-fw": col.fw.id })
        );
        const ty = (y0 + y1) / 2;
        gStems.appendChild(
          el(
            "text",
            { x: x + 12, y: ty, class: "nd-zone-label", transform: `rotate(90 ${x + 12} ${ty})`, "text-anchor": "middle" },
            clip(`SD-WAN ${first.p.zone}`, 28)
          )
        );
        run = [];
      };
      for (const pill of col.pills) {
        const zone = pill.depth === 0 ? pill.p.zone : null;
        if (zone && run.length && run[0].p.zone === zone) run.push(pill);
        else {
          flush();
          if (zone) run.push(pill);
        }
      }
      flush();
    }
  }

  function anchor(end, L, cardOf, side) {
    const pill = L.pillAt.get(`${end.fw}|${end.iface}`);
    if (pill) {
      return { x: side === "left" ? pill.x : pill.x + pill.w, y: pill.y + pill.h / 2, pill };
    }
    const card = cardOf.get(end.fw);
    if (!card) return null;
    return { x: side === "left" ? card.x : card.x + card.w, y: card.y + card.h / 2 };
  }

  function drawLinks(graph, L, cardOf, gLinks) {
    const colIndex = new Map(L.columns.map((c, i) => [c.fw.id, i]));
    for (const link of graph.links) {
      const ends = link.ends;
      for (let i = 1; i < ends.length; i++) {
        const a = ends[0];
        const b = ends[i];
        const ia = colIndex.get(a.fw);
        const ib = colIndex.get(b.fw);
        if (ia === undefined || ib === undefined) continue;
        let d;
        let labelAt;
        if (ia === ib) {
          const pa = anchor(a, L, cardOf, "right");
          const pb = anchor(b, L, cardOf, "right");
          if (!pa || !pb) continue;
          const bulge = Math.max(pa.x, pb.x) + 34;
          d = `M${pa.x},${pa.y} C${bulge},${pa.y} ${bulge},${pb.y} ${pb.x},${pb.y}`;
          labelAt = { x: bulge - 6, y: (pa.y + pb.y) / 2 };
        } else {
          const [l, r] = ia < ib ? [a, b] : [b, a];
          const pa = anchor(l, L, cardOf, "right");
          const pb = anchor(r, L, cardOf, "left");
          if (!pa || !pb) continue;
          const dx = Math.max(60, (pb.x - pa.x) / 2);
          d = `M${pa.x},${pa.y} C${pa.x + dx},${pa.y} ${pb.x - dx},${pb.y} ${pb.x},${pb.y}`;
          labelAt = { x: (pa.x + pb.x) / 2, y: (pa.y + pb.y) / 2 - 6 };
        }
        const cls =
          link.kind === "ipsec" ? "nd-link-ipsec" : link.kind === "vdom-link" ? "nd-link-vdom" : "nd-link-subnet";
        const g = el("g", {
          class: "nd-link",
          "data-ends": ends.map((e) => `${e.fw}|${e.iface}`).join(" "),
        });
        const live = link.status ? ` nd-status-${link.status}` : "";
        g.appendChild(el("path", { d, class: cls + live }));
        let label = link.kind === "subnet" ? link.network : link.name;
        if (link.status === "down") label += " · down";
        g.appendChild(
          el("text", { x: labelAt.x, y: labelAt.y, class: "nd-link-label", "text-anchor": "middle" }, mask(label))
        );
        gLinks.appendChild(g);
      }
    }
  }

  function drawStubs(graph, L, cardOf, gLinks) {
    const perPill = new Map();
    for (const stub of graph.stubs || []) {
      const a = anchor({ fw: stub.fw, iface: stub.iface }, L, cardOf, "right");
      if (!a) continue;
      const key = `${stub.fw}|${stub.iface}`;
      const n = perPill.get(key) || 0;
      perPill.set(key, n + 1);
      const y = a.y + n * 22 - 8;
      const x2 = a.x + 36;
      const g = el("g", { class: "nd-link nd-stub", "data-ends": key });
      const live = stub.status ? ` nd-status-${stub.status}` : "";
      g.appendChild(
        el("path", { d: `M${a.x},${a.y} C${a.x + 18},${a.y} ${a.x + 18},${y} ${x2},${y}`, class: "nd-stub-line" + live })
      );
      let text = `${stub.name} → ${stub.label}`;
      if (stub.dialup && stub.status === "up") text = `${stub.name} · ${stub.clients} connected`;
      else if (stub.status === "idle") text = `${stub.name} · no clients`;
      else if (stub.status === "down") text = `${stub.name} · down`;
      const label = clip(text, 24);
      g.appendChild(el("rect", { x: x2, y: y - 9, width: 8 + label.length * 6, height: 17, rx: 8, class: "nd-stub-box" + live }));
      g.appendChild(el("text", { x: x2 + 5, y: y + 4, class: "nd-stub-text" }, mask(label)));
      gLinks.appendChild(g);
    }
  }

  function drawClouds(graph, cardOf, gClouds) {
    for (const cloud of graph.clouds || []) {
      const a = cardOf.get(cloud.between[0]);
      const b = cardOf.get(cloud.between[1]);
      if (!a || !b) continue;
      const ax = a.x + a.w / 2;
      const bx = b.x + b.w / 2;
      const cx = (ax + bx) / 2;
      const cy = CLOUD_Y + 30;
      const g = el("g", { class: "nd-cloud" });
      g.appendChild(el("path", { d: `M${ax},${CARD_Y} Q${ax},${cy} ${cx - 70},${cy}`, class: "nd-cloud-line" }));
      g.appendChild(el("path", { d: `M${bx},${CARD_Y} Q${bx},${cy} ${cx + 70},${cy}`, class: "nd-cloud-line" }));
      g.appendChild(
        el("path", {
          d:
            `M${cx - 70},${cy + 18} a18,18 0 0 1 4,-34 a26,26 0 0 1 46,-12 ` +
            `a24,24 0 0 1 42,6 a20,20 0 0 1 20,38 z`,
          class: "nd-cloud-shape",
        })
      );
      g.appendChild(el("text", { x: cx, y: cy + 6, class: "nd-cloud-text", "text-anchor": "middle" }, cloud.label));
      gClouds.appendChild(g);
    }
  }

  // ── Focus and details ─────────────────────────────────────────────────────

  function setFocus(focus) {
    state.focus = focus;
    applyFocus();
  }

  function applyFocus() {
    const svg = $("ndSvg");
    const f = state.focus;
    svg.classList.toggle("nd-has-focus", !!f);
    svg.querySelectorAll(".nd-focus").forEach((n) => n.classList.remove("nd-focus"));
    if (f) {
      svg.querySelectorAll("[data-fw]").forEach((n) => {
        if (n.getAttribute("data-fw") === f.fw) n.classList.add("nd-focus");
      });
      svg.querySelectorAll(".nd-link").forEach((n) => {
        const ends = (n.getAttribute("data-ends") || "").split(" ");
        const hit = ends.some((e) =>
          f.kind === "fw" ? e.split("|")[0] === f.fw : e === `${f.fw}|${f.iface}`
        );
        if (hit) n.classList.add("nd-focus");
      });
      if (f.kind === "pill") {
        svg.querySelectorAll(".nd-pill").forEach((n) => {
          if (n.getAttribute("data-fw") === f.fw && n.getAttribute("data-iface") === f.iface) {
            n.classList.add("nd-selected");
          } else n.classList.remove("nd-selected");
        });
      } else svg.querySelectorAll(".nd-selected").forEach((n) => n.classList.remove("nd-selected"));
    } else svg.querySelectorAll(".nd-selected").forEach((n) => n.classList.remove("nd-selected"));
    renderDetails();
  }

  function findFw(id) {
    return state.graph && state.graph.firewalls.find((f) => f.id === id);
  }

  function findIface(fw, name) {
    for (const v of fw.vdoms) {
      for (const p of v.interfaces) {
        if (p.name === name) return p;
        for (const c of p.children || []) if (c.name === name) return c;
      }
    }
    return null;
  }

  function row(dl, label, value) {
    if (value === null || value === undefined || value === "") return;
    dl.appendChild(html("dt", "", label));
    dl.appendChild(html("dd", "", mask(value)));
  }

  function renderDetails() {
    const box = $("ndDetails");
    box.textContent = "";
    const f = state.focus;
    const fw = f && findFw(f.fw);
    if (!fw) {
      box.appendChild(html("div", "nd-details-empty", "Click a firewall or an interface for details."));
      return;
    }
    if (f.kind === "pill") {
      const p = findIface(fw, f.iface);
      if (p) {
        box.appendChild(html("h3", "", p.name));
        box.appendChild(html("div", "nd-details-sub", `${fw.id} · VDOM ${p.vdom}`));
        const dl = html("dl", "nd-dl");
        row(dl, "Type", p.vlan_id ? `vlan ${p.vlan_id}` : p.type);
        row(dl, "Alias", p.alias);
        row(dl, "Description", p.description);
        row(dl, "Role", p.role);
        row(dl, "Status", p.status === "down" ? "admin down" : "up");
        if (state.graph.mode === "live") row(dl, "Live", p.live ? LIVE_WORDS[p.live] : "not reported");
        row(dl, "Address", p.ip || (p.mode ? `by ${p.mode}` : "none"));
        row(dl, "Network", p.network);
        for (const s of p.secondary || []) row(dl, "Secondary", s.ip);
        row(dl, "IPv6", p.v6 ? "configured" : "");
        row(dl, "Parent", p.parent);
        row(dl, "Members", (p.members || []).join(", "));
        row(dl, "SD-WAN zone", p.zone);
        row(dl, "Admin access", (p.allowaccess || []).join(", "));
        box.appendChild(dl);
        appendInterfaceLinks(box, fw.id, p.name);
        return;
      }
    }
    box.appendChild(html("h3", "", fw.id));
    box.appendChild(
      html("div", "nd-details-sub", fw.peer ? "Peer (not selected), linked ports only" : "Selected firewall")
    );
    const dl = html("dl", "nd-dl");
    row(dl, "Model", fw.model);
    row(dl, "Firmware", fw.version);
    row(dl, "HA", fw.ha && fw.ha.mode ? `${fw.ha.mode} (${(fw.ha.members || []).join(", ")})` : "standalone");
    row(dl, "VDOMs", fw.vdoms.map((v) => v.name).join(", "));
    row(dl, "Management VDOM", fw.mgmt_vdom);
    row(
      dl,
      "FMG sync",
      fw.in_sync === true ? "in sync" : fw.in_sync === false ? "out of sync, config may differ" : "unknown"
    );
    row(dl, "Interfaces", String(fw.counts.interfaces));
    row(dl, "Addressed", String(fw.counts.addressed));
    row(dl, "VLANs", String(fw.counts.vlans));
    row(dl, "IPsec tunnels", String(fw.counts.tunnels));
    row(dl, "Read from", fw.source === "device" ? "the device, through FortiManager" : "FortiManager's device database");
    if (state.graph.mode === "live") {
      const words = {
        ok: "link and tunnel state read now",
        partial: "ports live, tunnels from config",
        offline: "FortiManager shows it offline, drawn from config",
        unreachable: "didn't answer, drawn from config",
      };
      row(dl, "Live", words[fw.live && fw.live.state] || "not read");
    }
    box.appendChild(dl);
    const more = html("button", "btn btn-secondary btn-sm nd-details-more", "Full details");
    more.type = "button";
    more.id = "ndFullDetails";
    more.addEventListener("click", () => openCard(fw.id));
    box.appendChild(more);
    box.appendChild(
      html(
        "div",
        "nd-details-note",
        "Full details reads health, HA, license, tunnels and routing for this firewall " +
          "through FortiManager. Double-clicking the firewall opens it too."
      )
    );
  }

  function appendInterfaceLinks(box, fwId, iface) {
    const g = state.graph;
    const items = [];
    for (const link of g.links) {
      if (!link.ends.some((e) => e.fw === fwId && e.iface === iface)) continue;
      const others = link.ends
        .filter((e) => !(e.fw === fwId && e.iface === iface))
        .map((e) => `${e.fw} ${e.iface}`)
        .join(", ");
      const what = link.kind === "subnet" ? `Shares ${link.network} with` : link.kind === "ipsec" ? `IPsec ${link.name} to` : `VDOM link to`;
      items.push(`${what} ${others}${link.status ? ` (${link.status})` : ""}`);
    }
    for (const stub of g.stubs || []) {
      if (stub.fw === fwId && stub.iface === iface) {
        let t = stub.dialup ? `IPsec ${stub.name}: dial-up` : `IPsec ${stub.name} to ${stub.label} (not in this ADOM)`;
        if (stub.status === "up" && stub.dialup) t += `, ${stub.clients} connected`;
        else if (stub.status) t += `, ${stub.status === "idle" ? "no clients connected" : stub.status}`;
        items.push(t);
      }
    }
    if (!items.length) return;
    box.appendChild(html("h4", "", "Links"));
    const ul = html("ul", "nd-details-links");
    for (const t of items) ul.appendChild(html("li", "", mask(t)));
    box.appendChild(ul);
  }

  // ── Full details card ─────────────────────────────────────────────────────
  // One firewall's health, HA, license, tunnels and routing, read on demand
  // through FortiManager (GET .../devices/<name>/details) and kept only for
  // this drawing. Refresh reads it again.

  const HA_WORDS = { "a-p": "Active-passive", "a-a": "Active-active" };
  const LEVEL_WORDS = { green: "normal", yellow: "above warning", red: "above critical", offline: "offline", unknown: "not read" };
  const LIC_WORDS = {
    licensed: "Licensed",
    expired: "Expired",
    unregistered: "Not registered",
    offline: "Offline",
    unknown: "Unknown",
    none: "No license",
  };
  const FG_SUBS = [
    ["antivirus", "Antivirus"],
    ["ips", "IPS"],
    ["web_filtering", "Web filtering"],
    ["appctrl", "Application control"],
    ["antispam", "Anti-spam"],
    ["outbreak_prevention", "Outbreak prevention"],
    ["firmware_updates", "Firmware updates"],
    ["forticloud_sandbox", "FortiCloud sandbox"],
    ["ai_malware_detection", "AI malware detection"],
    ["blacklisted_certificates", "Blocklisted certificates"],
  ];

  function openCard(name) {
    state.cardOpen = name;
    $("ndCardModal").classList.remove("hidden");
    $("ndCardTitle").textContent = name;
    if (state.cards.has(name)) renderCard(name);
    else loadCard(name);
    $("ndCardClose").focus();
  }

  function closeCard() {
    if (!state.cardOpen) return;
    state.cardOpen = null;
    $("ndCardModal").classList.add("hidden");
    const more = $("ndFullDetails");
    if (more) more.focus();
  }

  async function loadCard(name) {
    const body = $("ndCardBody");
    const refresh = $("ndCardRefresh");
    body.textContent = "";
    body.appendChild(html("p", "nd-details-empty", `Reading ${name} through FortiManager…`));
    refresh.disabled = true;
    try {
      const card = await getJson(
        `/api/diagram/adoms/${encodeURIComponent(state.adom)}/devices/${encodeURIComponent(name)}/details`
      );
      state.cards.set(name, card);
      if (state.cardOpen === name) renderCard(name);
    } catch (err) {
      if (state.cardOpen === name) {
        body.textContent = "";
        body.appendChild(html("p", "nd-status-error", `Couldn't read ${name}: ${err.message}`));
      }
    } finally {
      refresh.disabled = false;
    }
  }

  function notRead(value, fmt) {
    return value === null || value === undefined ? "not read" : fmt(value);
  }

  function cardItem(grid, label, value, cls) {
    const item = html("div", "detail-item");
    item.appendChild(html("span", "detail-label", label));
    item.appendChild(html("span", `detail-value${cls ? " " + cls : ""}`, mask(value)));
    grid.appendChild(item);
    return item;
  }

  function cardSection(body, title) {
    body.appendChild(html("div", "section-title", title));
    const grid = html("div", "detail-grid nd-card-grid");
    body.appendChild(grid);
    return grid;
  }

  function meter(grid, label, pct, level) {
    const item = cardItem(grid, label, notRead(pct, (v) => `${Math.round(v)}%`));
    if (pct !== null && pct !== undefined) {
      const bar = html("div", `nd-meter nd-level-${level || "unknown"}`);
      const fill = html("span");
      fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
      bar.appendChild(fill);
      bar.title = LEVEL_WORDS[level] || "";
      item.appendChild(bar);
    }
  }

  function downText(part, noun) {
    if (!part) return "not read";
    let t = `${part.up} up`;
    if (part.down) {
      t += `, ${part.down} down: ${part.down_names.join(", ")}`;
      if (part.down > part.down_names.length) t += ` and ${part.down - part.down_names.length} more`;
    }
    return t + (noun || "");
  }

  function neighborText(part) {
    if (!part) return "not read";
    if (!part.total) return "none";
    let t = `${part.up} of ${part.total} up`;
    if (part.down && part.down.length) t += ` · down: ${part.down.join(", ")}`;
    return t;
  }

  function renderCard(name) {
    const card = state.cards.get(name);
    const body = $("ndCardBody");
    if (!card) return;
    body.textContent = "";

    const head = html("div", "detail-header");
    const dot = html("span", `status-dot ${card.online === false ? "offline" : card.health.status}`);
    dot.title = LEVEL_WORDS[card.online === false ? "offline" : card.health.status] || "";
    head.appendChild(dot);
    const who = html("div");
    who.appendChild(html("span", "detail-hostname", card.name));
    if (card.description) who.appendChild(html("div", "device-desc", card.description));
    head.appendChild(who);
    head.appendChild(html("span", "detail-adom-badge", card.adom));
    body.appendChild(head);

    if (card.online === false) {
      body.appendChild(
        html(
          "p",
          "nd-card-note nd-card-warn",
          "FortiManager shows this firewall disconnected, so it wasn't asked. " +
            "The inventory, HA members and policy packages below are FortiManager's."
        )
      );
    } else if (card.unread && card.unread.length) {
      body.appendChild(
        html(
          "p",
          "nd-card-note nd-card-warn",
          `Couldn't read ${card.unread.join(", ")} from the firewall. Those parts say "not read".`
        )
      );
    }

    const inv = cardSection(body, "Inventory");
    cardItem(inv, "Model", card.model || "n/a");
    cardItem(inv, "Firmware", card.firmware || "n/a");
    cardItem(inv, "Serial", card.serial || "n/a");
    cardItem(inv, "Management IP", card.mgmt_ip || "n/a");
    cardItem(
      inv,
      "FMG sync",
      card.in_sync === true ? "in sync" : card.in_sync === false ? "out of sync, config may differ" : "unknown"
    );
    cardItem(
      inv,
      "Policy package",
      card.policy_packages.length
        ? card.policy_packages
            .map((p) => (card.policy_packages.length > 1 || (p.vdom && p.vdom !== "root") ? `${p.name} (${p.vdom})` : p.name))
            .join(", ")
        : "none installed"
    );
    cardItem(
      inv,
      "VDOMs",
      card.vdoms.map((v) => (card.vdoms.length > 1 && v === card.mgmt_vdom ? `${v} (management)` : v)).join(", ")
    );

    if (card.online !== false) {
      const h = cardSection(body, "Health");
      meter(h, "CPU", card.health.cpu, card.health.cpu_level);
      meter(h, "Memory", card.health.mem, card.health.mem_level);
      cardItem(h, "Sessions", notRead(card.health.sessions, (v) => v.toLocaleString()));
      cardItem(h, "Status", LEVEL_WORDS[card.health.status] || card.health.status);
    }

    const ha = cardSection(body, "High availability");
    cardItem(ha, "Mode", card.ha.mode ? HA_WORDS[card.ha.mode] || card.ha.mode : "Standalone");
    if (card.ha.members.length) {
      const table = html("table", "data-table nd-card-table");
      const thead = html("thead");
      const hr = html("tr");
      for (const t of ["Member", "Role", "Priority", "Serial", "FMG sees it"]) hr.appendChild(html("th", "", t));
      thead.appendChild(hr);
      table.appendChild(thead);
      const tb = html("tbody");
      for (const m of card.ha.members) {
        const tr = html("tr");
        tr.appendChild(html("td", "", m.name));
        tr.appendChild(html("td", "", m.role || ""));
        tr.appendChild(html("td", "", m.priority === null || m.priority === undefined ? "" : String(m.priority)));
        tr.appendChild(html("td", "", m.serial));
        tr.appendChild(html("td", "", m.up === true ? "up" : m.up === false ? "down" : "unknown"));
        tb.appendChild(tr);
      }
      table.appendChild(tb);
      body.appendChild(table);
    }

    if (card.online !== false) {
      const st = cardSection(body, "Ports and tunnels (now)");
      let ports = downText(card.interfaces);
      if (card.interfaces && card.interfaces.unused_down) {
        ports += ` · ${card.interfaces.unused_down} unaddressed with no link`;
      }
      cardItem(st, "Ports", ports, card.interfaces && card.interfaces.down ? "nd-card-bad" : "");
      let tunnels = card.ipsec && !card.ipsec.up && !card.ipsec.down ? "none" : downText(card.ipsec);
      if (card.ipsec && card.ipsec.dialup_clients) tunnels += ` · ${card.ipsec.dialup_clients} dial-up connected`;
      cardItem(st, "IPsec tunnels", tunnels, card.ipsec && card.ipsec.down ? "nd-card-bad" : "");

      const r = cardSection(body, "Routing (now)");
      cardItem(r, "IPv4 routes", notRead(card.routing.ipv4_routes, (v) => v.toLocaleString()));
      const bgp = card.routing.bgp;
      cardItem(r, "BGP neighbors", neighborText(bgp), bgp && bgp.up < bgp.total ? "nd-card-bad" : "");
      const ospf = card.routing.ospf;
      cardItem(r, "OSPF neighbors", neighborText(ospf), ospf && ospf.up < ospf.total ? "nd-card-bad" : "");

      const lic = card.license;
      const l = cardSection(body, "License");
      cardItem(
        l,
        "FortiCare",
        lic ? `${LIC_WORDS[lic.status] || lic.status}${lic.expires ? ` · expires ${lic.expires}` : ""}` : "not read",
        lic && lic.status === "expired" ? "nd-card-bad" : ""
      );
      const subs = (lic && lic.subscriptions) || {};
      const known = FG_SUBS.filter(([k]) => subs[k] && subs[k].status && subs[k].status !== "unknown");
      if (known.length) {
        const table = html("table", "data-table nd-card-table");
        const thead = html("thead");
        const hr = html("tr");
        for (const t of ["FortiGuard", "Status", "Expires"]) hr.appendChild(html("th", "", t));
        thead.appendChild(hr);
        table.appendChild(thead);
        const tb = html("tbody");
        for (const [k, label] of known) {
          const tr = html("tr");
          tr.appendChild(html("td", "", label));
          tr.appendChild(html("td", subs[k].status === "expired" ? "nd-card-bad" : "", LIC_WORDS[subs[k].status] || subs[k].status));
          tr.appendChild(html("td", "", subs[k].expires || "—"));
          tb.appendChild(tr);
        }
        table.appendChild(tb);
        body.appendChild(table);
      }
    }

    const when = card.read_at ? new Date(card.read_at) : null;
    body.appendChild(
      html(
        "p",
        "nd-card-note",
        `Read through FortiManager${when && !isNaN(when) ? ` at ${when.toLocaleTimeString()}` : ""}. ` +
          "Not stored; Refresh reads it again."
      )
    );
  }

  // ── Export ────────────────────────────────────────────────────────────────

  // Columns per printed page; every page prints at the same scale.
  const PRINT_COLS = 3;

  function toggleExport(open) {
    const panel = $("ndExportMenu");
    const show = (open === undefined ? panel.hidden : open) && !$("ndExport").disabled;
    panel.hidden = !show;
    $("ndExport").setAttribute("aria-expanded", String(show));
  }

  // The diagram's own style rules plus the light theme's variables. Dark theme,
  // hover and focus rules are left out so an export always prints on white.
  function exportCss() {
    const out = [];
    for (const sheet of Array.from(document.styleSheets)) {
      let rules;
      try {
        rules = sheet.cssRules;
      } catch (_) {
        continue; // another origin's sheet
      }
      for (const rule of Array.from(rules || [])) {
        const sel = rule.selectorText || "";
        if (!sel) continue;
        const isRoot = /(^|,)\s*:root\b/.test(sel);
        const isDiagram = sel.includes(".nd-");
        if (!isRoot && !isDiagram) continue;
        if (/nd-has-focus|nd-selected|:hover|:focus/.test(sel)) continue;
        out.push(rule.cssText);
      }
    }
    return out.join("\n");
  }

  function exportSvg(view) {
    const svg = $("ndSvg").cloneNode(true);
    svg.removeAttribute("id");
    svg.setAttribute("class", "nd-export-svg");
    svg.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
    svg.setAttribute("preserveAspectRatio", "xMinYMin meet");
    for (const attr of ["style", "width", "height"]) svg.removeAttribute(attr);
    for (const n of svg.querySelectorAll(".nd-focus, .nd-selected")) n.classList.remove("nd-focus", "nd-selected");
    for (const n of svg.querySelectorAll("[tabindex]")) {
      n.removeAttribute("tabindex");
      n.removeAttribute("role");
    }
    return new XMLSerializer().serializeToString(svg);
  }

  function exportMeta() {
    const g = state.graph;
    return {
      adom: g.adom,
      firewalls: g.firewalls.filter((f) => !f.peer).map((f) => f.id),
      mode: g.mode,
      generated: g.generated ? new Date(g.generated).toLocaleString() : "",
      exportedAt: new Date().toLocaleString(),
      exportedBy: CFG.user || "",
      hideIps: state.hideIps,
    };
  }

  function logExport(format, meta) {
    fetch(`/api/diagram/adoms/${encodeURIComponent(meta.adom)}/export-log`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format, devices: meta.firewalls, mode: meta.mode, hide_ips: meta.hideIps }),
    }).catch(() => {});
  }

  function download(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/html;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  function printDocument(doc) {
    const old = $("ndPrintFrame");
    if (old) old.remove();
    const frame = document.createElement("iframe");
    frame.id = "ndPrintFrame";
    frame.title = "Network diagram print view";
    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    // Off screen but full size, so the browser lays it out for printing.
    frame.style.cssText = "position:fixed;left:-12000px;top:0;width:1123px;height:794px;border:0";
    frame.addEventListener(
      "load",
      () => {
        frame.contentWindow.focus();
        frame.contentWindow.print();
      },
      { once: true }
    );
    frame.srcdoc = doc;
    document.body.appendChild(frame);
  }

  function exportDiagram(format) {
    toggleExport(false);
    if (!state.graph || !state.bounds || !window.NdExport) return;
    const X = window.NdExport;
    const meta = exportMeta();
    const common = {
      css: exportCss(),
      legend: document.querySelector(".nd-legend").outerHTML,
      footer: CFG.footer || "",
      meta,
      live: state.graph.mode === "live",
    };
    logExport(format, meta);
    if (format === "html") {
      const name = X.fileName(meta.adom, new Date(), "html");
      download(name, X.buildHtml({ ...common, svg: exportSvg(state.bounds) }));
      setStatus(`Downloaded ${name}. It carries the handling footer${meta.hideIps ? " and no IP addresses" : ""}.`);
      return;
    }
    const pages = X.pageSlices(state.bounds, COL_W * PRINT_COLS).map(exportSvg);
    printDocument(X.buildPrint({ ...common, pages }));
    setStatus(
      format === "pdf"
        ? "In the print dialog, choose Save as PDF as the destination."
        : `Sent ${pages.length} page${pages.length === 1 ? "" : "s"} to the print dialog.`
    );
  }

  // ── Zoom and pan ──────────────────────────────────────────────────────────

  function applyView() {
    const v = state.view;
    if (!v) return;
    $("ndSvg").setAttribute("viewBox", `${v.x} ${v.y} ${v.w} ${v.h}`);
  }

  function zoom(factor, cx, cy) {
    const v = state.view;
    if (!v) return;
    const w = Math.min(Math.max(v.w * factor, 200), state.bounds.w * 4);
    const h = (v.h * w) / v.w;
    const px = cx === undefined ? v.x + v.w / 2 : cx;
    const py = cy === undefined ? v.y + v.h / 2 : cy;
    state.view = { x: px - ((px - v.x) * w) / v.w, y: py - ((py - v.y) * h) / v.h, w, h };
    applyView();
  }

  function fit() {
    if (!state.bounds) return;
    state.view = { ...state.bounds };
    applyView();
  }

  function svgPoint(ev) {
    const svg = $("ndSvg");
    const rect = svg.getBoundingClientRect();
    const v = state.view;
    // preserveAspectRatio xMidYMid meet: work out the drawn scale.
    const scale = Math.min(rect.width / v.w, rect.height / v.h);
    const offX = (rect.width - v.w * scale) / 2;
    const offY = (rect.height - v.h * scale) / 2;
    return { x: v.x + (ev.clientX - rect.left - offX) / scale, y: v.y + (ev.clientY - rect.top - offY) / scale, scale };
  }

  function wirePanZoom() {
    const svg = $("ndSvg");
    svg.addEventListener(
      "wheel",
      (ev) => {
        if (!state.view) return;
        ev.preventDefault();
        const p = svgPoint(ev);
        zoom(ev.deltaY > 0 ? 1.12 : 1 / 1.12, p.x, p.y);
      },
      { passive: false }
    );
    let drag = null;
    svg.addEventListener("pointerdown", (ev) => {
      if (!state.view || ev.button !== 0) return;
      drag = { x: ev.clientX, y: ev.clientY, view: { ...state.view }, moved: false, scale: svgPoint(ev).scale };
    });
    svg.addEventListener("pointermove", (ev) => {
      if (!drag) return;
      const dx = (ev.clientX - drag.x) / drag.scale;
      const dy = (ev.clientY - drag.y) / drag.scale;
      if (Math.abs(dx) + Math.abs(dy) > 3) {
        drag.moved = true;
        svg.classList.add("nd-panning");
      }
      if (drag.moved) {
        state.view = { ...drag.view, x: drag.view.x - dx, y: drag.view.y - dy };
        applyView();
      }
    });
    const end = () => {
      if (drag && drag.moved) {
        // Swallow the click that ends a pan.
        svg.addEventListener("click", (e) => e.stopPropagation(), { capture: true, once: true });
      }
      drag = null;
      svg.classList.remove("nd-panning");
    };
    svg.addEventListener("pointerup", end);
    svg.addEventListener("pointerleave", end);
    svg.addEventListener("click", () => setFocus(null));
  }

  // ── Wiring ────────────────────────────────────────────────────────────────

  function init() {
    $("ndAdom").addEventListener("change", loadDevices);
    $("ndPickerBtn").addEventListener("click", () => togglePicker());
    $("ndPickerSearch").addEventListener("input", renderPicker);
    document.addEventListener("click", (ev) => {
      if (!$("ndPicker").contains(ev.target)) togglePicker(false);
      if (!$("ndExportWrap").contains(ev.target)) toggleExport(false);
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        closeCard();
        togglePicker(false);
        toggleExport(false);
      }
    });
    $("ndExport").addEventListener("click", () => toggleExport());
    $("ndExportHtml").addEventListener("click", () => exportDiagram("html"));
    $("ndExportPdf").addEventListener("click", () => exportDiagram("pdf"));
    $("ndExportPrint").addEventListener("click", () => exportDiagram("print"));
    $("ndDraw").addEventListener("click", draw);
    for (const [id, mode] of [
      ["ndModeConfig", "config"],
      ["ndModeLive", "live"],
    ]) {
      $(id).addEventListener("click", () => setMode(mode));
    }
    $("ndHideIps").addEventListener("change", (ev) => {
      state.hideIps = ev.target.checked;
      render();
      if (state.cardOpen) renderCard(state.cardOpen);
    });
    $("ndShowUnaddressed").addEventListener("change", (ev) => {
      state.showUnaddressed = ev.target.checked;
      state.view = null;
      render();
    });
    $("ndCardClose").addEventListener("click", closeCard);
    $("ndCardRefresh").addEventListener("click", () => state.cardOpen && loadCard(state.cardOpen));
    $("ndCardModal").addEventListener("click", (ev) => {
      if (ev.target === $("ndCardModal")) closeCard();
    });
    $("ndZoomIn").addEventListener("click", () => zoom(1 / 1.25));
    $("ndZoomOut").addEventListener("click", () => zoom(1.25));
    $("ndFit").addEventListener("click", fit);
    wirePanZoom();
    renderPicker();
    loadAdoms();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
