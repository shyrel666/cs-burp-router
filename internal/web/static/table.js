import { splitTargetHostPort } from "./overrides.js";

export function matchesKeyword(rec, keyword) {
  if (!keyword) return true;
  return [
    rec.processName, rec.pid, rec.target, rec.sni, rec.httpHost, rec.reason,
    rec.protocol, rec.tlsVersion, rec.weakTLS ? "弱加密 weak" : "",
    rec.pinned ? "pinned 手动覆盖" : "", rec.action, rec.status, rec.error,
  ].filter(Boolean).join(" ").toLowerCase().includes(keyword.toLowerCase());
}

export function createTableController({ apiFetch, copyText, showToast, overridesCtrl }) {
  const state = {
    connections: [],
    bufferedSnapshot: null,
    paused: false,
    capacity: 500,
    stats: null,
    actionFilter: "ALL",
    keyword: "",
  };
  const els = {
    filterTabs: Array.from(document.querySelectorAll(".filter-tab")),
    countAll: document.getElementById("countAll"),
    countBurp: document.getElementById("countBurp"),
    countDirect: document.getElementById("countDirect"),
    countError: document.getElementById("countError"),
    keywordInput: document.getElementById("keywordInput"),
    searchSlashHint: document.getElementById("searchSlashHint"),
    pauseStreamBtn: document.getElementById("pauseStreamBtn"),
    clearBtn: document.getElementById("clearBtn"),
    capacityHint: document.getElementById("capacityHint"),
    totalSeenHint: document.getElementById("totalSeenHint"),
    connTableBody: document.getElementById("connTableBody"),
    emptyStatePanel: document.getElementById("emptyStatePanel"),
    emptyTitle: document.getElementById("emptyTitle"),
    emptyDesc: document.getElementById("emptyDesc"),
    resetFilterBtn: document.getElementById("resetFilterBtn"),
  };

  function formatTime(isoStr) {
    if (!isoStr) return "-";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    const pad = function (n, len) {
      return String(n).padStart(len || 2, "0");
    };
    return (
      pad(d.getHours()) +
      ":" +
      pad(d.getMinutes()) +
      ":" +
      pad(d.getSeconds()) +
      "." +
      pad(d.getMilliseconds(), 3)
    );
  }

  function isErrorRecord(rec) {
    return rec.status === "Error" || rec.action === "Rejected" || Boolean(rec.error);
  }

  function matchesFilter(rec) {
    if (state.actionFilter === "Burp" && rec.action !== "Burp") return false;
    if (state.actionFilter === "Direct" && rec.action !== "Direct") return false;
    if (state.actionFilter === "ERROR" && !isErrorRecord(rec)) return false;

    return matchesKeyword(rec, state.keyword);
  }

  const rowMap = new Map();
  let pendingRender = 0;

  function span(className, text) {
    const el = document.createElement("span");
    el.className = className;
    if (text) el.textContent = text;
    return el;
  }

  function targetContent(rec) {
    const { host, port } = splitTargetHostPort(rec.target);
    const name = (rec.sni || rec.httpHost || "").trim();
    const label = rec.sni ? "SNI" : "Host";
    const separate = name && name.toLowerCase() !== host.toLowerCase();
    const top = span(separate ? "target-sni-row" : "target-wrap");
    if (separate) {
      top.dataset.copy = name;
      top.title = label + " " + name + "（点击复制域名）";
      top.append(span("target-host", name), span("sni-tag", label));
      const raw = span("target-raw-sub", rec.target);
      raw.dataset.copy = rec.target;
      raw.title = rec.target + "（点击复制地址）";
      const stack = document.createElement("div");
      stack.className = "target-stack";
      stack.append(top, raw);
      return stack;
    }
    const displayHost = name || host || "-";
    top.dataset.copy = rec.target;
    top.title = rec.target + "（点击复制）";
    top.append(span("target-host", displayHost.includes(":") && port ? "[" + displayHost + "]" : displayHost));
    if (port) top.append(span("target-port", ":" + port));
    if (name) top.append(span("sni-tag", label));
    return top;
  }

  function protocolContent(rec) {
    const wrap = span("proto-wrap");
    wrap.append(span("proto-pill", rec.protocol || "-"));
    if (rec.tlsVersion) {
      const version = span("tls-ver-pill" + (rec.weakTLS ? " weak" : ""),
        rec.tlsVersion + (rec.weakTLS ? " (弱加密)" : ""));
      version.title = (rec.weakTLS ? "客户端仅声明支持旧版弱加密协议 " : "客户端声明最高版本 ") + rec.tlsVersion;
      wrap.append(version);
    }
    return wrap;
  }

  function actionContent(rec) {
    const wrap = span("action-indicator");
    const cls = rec.action === "Burp" ? "burp" : rec.action === "Direct" ? "direct" : "rejected";
    wrap.append(span("action-dot " + cls), span("", rec.action || "-"));
    if (rec.pinned) {
      const badge = span("pin-badge", "覆盖");
      badge.title = "此连接由手动目标覆盖规则决定";
      wrap.append(badge);
    }
    return wrap;
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 ** 2) return (bytes / 1024).toFixed(1) + " KiB";
    if (bytes < 1024 ** 3) return (bytes / 1024 ** 2).toFixed(1) + " MiB";
    return (bytes / 1024 ** 3).toFixed(1) + " GiB";
  }

  function updateTransfer(el, rec) {
    if (rec.status === "Active" && !rec.durationMs && !rec.bytesUp && !rec.bytesDown) {
      el.textContent = "";
      el.title = "";
      return;
    }
    const ms = rec.durationMs || 0;
    const up = rec.bytesUp || 0;
    const down = rec.bytesDown || 0;
    const duration = ms >= 1000 ? (ms / 1000).toFixed(2) + " s" : ms + " ms";
    el.textContent = duration + " · ↑" + formatBytes(up) + " ↓" + formatBytes(down);
    el.title = "耗时 " + ms + " ms，上行 " + up + " B，下行 " + down + " B";
  }

  function createRow(id) {
    const tr = document.createElement("tr");
    tr.dataset.id = id;
    for (const column of ["time", "target", "proto", "action", "status", "ops"]) {
      tr.insertCell().className = "col-" + column;
    }
    const status = span("status-label");
    const error = span("status-err-detail");
    const transfer = span("transfer-detail");
    const wrap = span("status-wrap");
    wrap.append(status, error);
    tr.cells[4].append(wrap, transfer);
    return { tr, sig: {}, status, error, transfer };
  }

  // 按单元格记录指纹，状态更新不触碰仍在使用的按钮或错误文本节点。
  function changed(sig, key, fields) {
    const value = JSON.stringify(fields);
    if (sig[key] === value) return false;
    sig[key] = value;
    return true;
  }

  function updateRow(row, rec) {
    const { tr, sig, status, error, transfer } = row;
    const cells = tr.cells;
    if (changed(sig, "time", [rec.timestamp, rec.processName, rec.pid])) {
      cells[0].textContent = formatTime(rec.timestamp);
      cells[0].title = rec.timestamp || "";
      if (rec.processName) {
        const badge = span("process-badge", rec.processName);
        badge.title = rec.processName + (rec.pid ? " · PID " + rec.pid : "");
        cells[0].append(badge);
      }
    }
    if (changed(sig, "target", [rec.target, rec.sni, rec.httpHost])) {
      cells[1].replaceChildren(targetContent(rec));
    }
    if (changed(sig, "proto", [rec.protocol, rec.tlsVersion, rec.weakTLS])) {
      cells[2].replaceChildren(protocolContent(rec));
    }
    if (changed(sig, "action", [rec.action, rec.pinned, rec.reason])) {
      cells[3].replaceChildren(actionContent(rec));
      cells[3].title = rec.reason ? "路由原因 " + rec.reason : "";
    }
    if (changed(sig, "status", rec.status)) {
      status.className = "status-label" + (rec.status === "Active" ? " active" : rec.status === "Error" ? " error" : "");
      status.textContent = rec.status || "Closed";
    }
    if (changed(sig, "error", rec.error)) {
      error.textContent = error.title = rec.error || "";
    }
    if (changed(sig, "transfer", [rec.status, rec.durationMs, rec.bytesUp, rec.bytesDown])) {
      updateTransfer(transfer, rec);
    }
    const match = overridesCtrl.findMatch(rec);
    const protectedRoute = rec.protocol === "Loopback" || rec.action === "Rejected";
    if (changed(sig, "ops", [rec.target, rec.sni, rec.httpHost, protectedRoute, match?.rule.target, match?.rule.action])) {
      cells[5].replaceChildren(overridesCtrl.createRowControls(rec, match));
    }
  }

  function renderConnections() {
    // 按下与释放之间延后插行，避免同一屏幕坐标下的操作目标发生变化。
    if (els.connTableBody.matches(":active")) {
      if (!pendingRender) {
        pendingRender = requestAnimationFrame(() => {
          pendingRender = 0;
          renderConnections();
        });
      }
      return;
    }
    const all = state.connections;
    let burpCount = 0;
    let directCount = 0;
    let errCount = 0;
    for (const rec of all) {
      if (rec.action === "Burp") burpCount++;
      else if (rec.action === "Direct") directCount++;
      if (isErrorRecord(rec)) errCount++;
    }
    els.countAll.textContent = String(all.length);
    els.countBurp.textContent = String(burpCount);
    els.countDirect.textContent = String(directCount);
    els.countError.textContent = String(errCount);
    els.capacityHint.textContent = all.length + " / " + state.capacity;
    els.totalSeenHint.textContent = "累计 " + (state.stats?.totalSeen ?? all.length);

    const filtered = all.filter(matchesFilter);
    const visible = new Set(filtered.map((rec) => rec.id));
    for (const [id, row] of rowMap) {
      if (!visible.has(id)) {
        row.tr.remove();
        rowMap.delete(id);
      }
    }

    els.emptyStatePanel.classList.toggle("hidden", filtered.length > 0);
    if (filtered.length === 0) {
      els.emptyTitle.textContent = all.length ? "未找到匹配的连接" : "暂无连接记录";
      els.emptyDesc.classList.toggle("hidden", all.length > 0);
      els.resetFilterBtn.classList.toggle("hidden", all.length === 0);
      return;
    }

    // 快照已按 ID 倒序。按游标插入新行，保留顺序未变的行和文本选区。
    let next = els.connTableBody.firstElementChild;
    for (const rec of filtered) {
      let row = rowMap.get(rec.id);
      if (!row) {
        row = createRow(rec.id);
        rowMap.set(rec.id, row);
      }
      updateRow(row, rec);
      if (row.tr !== next) els.connTableBody.insertBefore(row.tr, next);
      next = row.tr.nextElementSibling;
    }
  }

  function applySnapshot(data) {
    if (!data) return;
    if (state.paused) {
      state.bufferedSnapshot = data;
      return;
    }
    state.connections = Array.isArray(data.connections) ? data.connections : [];
    state.stats = data.stats || null;
    if (data.capacity) state.capacity = data.capacity;
    renderConnections();
  }

  els.connTableBody.addEventListener("click", async function (event) {
    const control = event.target.closest("[data-copy], [data-action]");
    if (!control || !els.connTableBody.contains(control)) return;
    const { copy, action, target } = control.dataset;
    if (copy) {
      if (await copyText(copy)) showToast("已复制 " + copy, false);
    } else if (action === "cancel") {
      await overridesCtrl.deleteOverride(target);
    } else if (action === "Direct" || action === "Burp") {
      await overridesCtrl.setOverride(target, action);
    }
  });

  // Table Filters & Search
  for (const tab of els.filterTabs) {
    tab.addEventListener("click", function () {
      state.actionFilter = tab.dataset.filter || "ALL";
      for (const t of els.filterTabs) {
        const active = t === tab;
        t.classList.toggle("active", active);
        t.setAttribute("aria-selected", String(active));
      }
      renderConnections();
    });
  }

  els.keywordInput.addEventListener("input", function () {
    state.keyword = els.keywordInput.value.trim();
    els.searchSlashHint.classList.toggle("hidden", Boolean(state.keyword));
    renderConnections();
  });

  els.resetFilterBtn.addEventListener("click", function () {
    state.actionFilter = "ALL";
    state.keyword = "";
    els.keywordInput.value = "";
    els.searchSlashHint.classList.remove("hidden");
    for (const t of els.filterTabs) {
      const isAll = t.dataset.filter === "ALL";
      t.classList.toggle("active", isAll);
      t.setAttribute("aria-selected", String(isAll));
    }
    renderConnections();
  });

  els.pauseStreamBtn.addEventListener("click", function () {
    state.paused = !state.paused;
    els.pauseStreamBtn.classList.toggle("paused", state.paused);
    els.pauseStreamBtn.textContent = state.paused ? "继续" : "暂停";
    if (!state.paused && state.bufferedSnapshot) {
      const snap = state.bufferedSnapshot;
      state.bufferedSnapshot = null;
      applySnapshot(snap);
    }
  });

  els.clearBtn.addEventListener("click", async function () {
    try {
      const resp = await apiFetch("/api/connections/clear", { method: "POST" });
      if (resp.ok) {
        state.connections = [];
        state.stats = null;
        state.bufferedSnapshot = null;
        renderConnections();
      }
    } catch (_) {}
  });


  return { applySnapshot, renderConnections };
}
