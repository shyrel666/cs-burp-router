// Per-Target Route Overrides (Pinning) ES Module

function normalizeHost(raw) {
  const h = String(raw || "").trim().toLowerCase();
  if (!h.includes(":")) {
    const name = h.replace(/\.$/, "");
    if (name.length > 253 || name.split(".").some(label =>
      !/^[a-z0-9_-]{1,63}$/.test(label) || label.startsWith("-") || label.endsWith("-")
    )) return "";
    return name;
  }
  if (!/^[0-9a-f:.]+$/.test(h)) return "";
  try {
    // The URL parser canonicalizes IPv6 locally, including zero compression.
    const ip = new URL("ipv6://[" + h + "]").hostname.slice(1, -1);
    const mapped = /^::ffff:([a-f0-9]+):([a-f0-9]+)$/.exec(ip);
    if (!mapped) return ip;
    return mapped.slice(1).flatMap(hex => {
      const word = parseInt(hex, 16);
      return [word >> 8, word & 255];
    }).join(".");
  } catch {
    return "";
  }
}

export function splitTargetHostPort(target) {
  const raw = String(target || "").trim();
  if (!raw) return { host: "", port: "" };

  // Bracketed IPv6: [::1]:443 or [::1]
  if (raw.startsWith("[")) {
    const closeIdx = raw.indexOf("]");
    if (closeIdx > 1) {
      const host = raw.slice(1, closeIdx);
      const rest = raw.slice(closeIdx + 1);
      if (host.includes(":") && rest.startsWith(":") && /^\d+$/.test(rest.slice(1))) {
        return { host, port: rest.slice(1) };
      }
      if (!rest && host.includes(":")) return { host, port: "" };
      return { host: "", port: "" };
    }
  }

  const firstColon = raw.indexOf(":");
  const lastColon = raw.lastIndexOf(":");
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = raw.slice(0, lastColon);
    const port = raw.slice(lastColon + 1);
    if (/^\d+$/.test(port)) {
      return { host, port };
    }
  }
  return { host: raw, port: "" };
}

export function normalizeTargetKey(target) {
  const { host, port } = splitTargetHostPort(target);
  const normHost = normalizeHost(host);
  if (!normHost) return "";
  if (!port) return normHost;
  if (+port < 1 || +port > 65535) return "";
  if (normHost.includes(":")) {
    return "[" + normHost + "]:" + Number(port);
  }
  return normHost + ":" + Number(port);
}

function isIP(host) {
  return host.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(host);
}

export function overrideTargets(rec) {
  const { host } = splitTargetHostPort(rec.target);
  const name = normalizeHost(rec.sni || rec.httpHost);
  return isIP(host) && name && !isIP(name) && name !== normalizeHost(host)
    ? [name, rec.target] : [rec.target];
}

export function findMatch(ruleMap, rec) {
  if (!ruleMap.size) return null;
  const { host, port } = splitTargetHostPort(rec.target);
  for (const raw of [host, rec.sni, rec.httpHost]) {
    const key = normalizeHost(raw);
    if (!key) continue;
    const exact = key.includes(":") ? "[" + key + "]:" + Number(port) : key + ":" + Number(port);
    if (port && ruleMap.has(exact)) return { rule: ruleMap.get(exact), matchType: "exact" };
    if (ruleMap.has(key)) return { rule: ruleMap.get(key), matchType: "host" };
  }
  return null;
}

export function createOverridesController({ apiFetch, showToast, onChanged }) {
  const els = {
    overridesCountBadge: document.getElementById("overridesCountBadge"),
    clearOverridesBtn: document.getElementById("clearOverridesBtn"),
    overridesChipsList: document.getElementById("overridesChipsList"),
    overridesEmptyHint: document.getElementById("overridesEmptyHint"),
  };


  let rules = [];
  let ruleMap = new Map();
  let busyTargets = new Set();

  function rebuildMap(list) {
    rules = Array.isArray(list) ? list : [];
    ruleMap = new Map();
    for (const rule of rules) {
      if (!rule || !rule.target) continue;
      ruleMap.set(normalizeTargetKey(rule.target), rule);
    }
  }

  function renderSettingsList() {
    if (!els.overridesChipsList) return;
    if (els.overridesCountBadge) {
      els.overridesCountBadge.textContent = String(rules.length);
    }
    if (els.clearOverridesBtn) {
      els.clearOverridesBtn.classList.toggle("hidden", rules.length === 0);
    }
    if (els.overridesEmptyHint) {
      els.overridesEmptyHint.classList.toggle("hidden", rules.length > 0);
    }

    const frag = document.createDocumentFragment();
    for (const rule of rules) {
      const chip = document.createElement("span");
      const actCls = rule.action === "Burp" ? "burp" : "direct";
      chip.className = "override-chip " + actCls;

      const dot = document.createElement("span");
      dot.className = "action-dot " + actCls;
      chip.appendChild(dot);

      const targetSpan = document.createElement("span");
      targetSpan.className = "override-chip-target mono";
      targetSpan.textContent = rule.target;
      targetSpan.title = rule.target;
      chip.appendChild(targetSpan);

      const actSpan = document.createElement("span");
      actSpan.className = "override-chip-action";
      actSpan.textContent = rule.action === "Burp" ? "进 Burp" : "直连";
      chip.appendChild(actSpan);

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "override-chip-rm";
      rmBtn.textContent = "×";
      rmBtn.title = "删除覆盖规则 " + rule.target;
      rmBtn.addEventListener("click", function () {
        deleteOverride(rule.target);
      });
      chip.appendChild(rmBtn);

      frag.appendChild(chip);
    }
    els.overridesChipsList.replaceChildren(frag);
  }

  function applyOverrides(list) {
    rebuildMap(list);
    renderSettingsList();
    if (typeof onChanged === "function") {
      onChanged(rules);
    }
  }

  async function fetchOverrides() {
    try {
      const resp = await apiFetch("/api/overrides");
      if (!resp.ok) return;
      const data = await resp.json();
      applyOverrides(data && data.overrides);
    } catch (_) {}
  }

  async function setOverride(target, action) {
    const key = normalizeTargetKey(target);
    if (!key || busyTargets.has(key)) return;
    busyTargets.add(key);
    try {
      const resp = await apiFetch("/api/overrides", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, action }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "设置覆盖规则失败");
      applyOverrides(data.overrides);
      const label = action === "Burp" ? "强制进 Burp" : "强制直连";
      showToast("已覆盖 " + (data.rule ? data.rule.target : target) + " → " + label, false);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      busyTargets.delete(key);
    }
  }

  async function deleteOverride(target) {
    const key = normalizeTargetKey(target);
    if (!key || busyTargets.has(key)) return;
    busyTargets.add(key);
    try {
      const resp = await apiFetch("/api/overrides?target=" + encodeURIComponent(target), {
        method: "DELETE",
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "取消覆盖失败");
      applyOverrides(data.overrides);
      showToast("已取消覆盖 " + target, false);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      busyTargets.delete(key);
    }
  }

  async function clearOverrides() {
    if (rules.length === 0) return;
    try {
      const resp = await apiFetch("/api/overrides", { method: "DELETE" });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "清空覆盖规则失败");
      applyOverrides(data.overrides);
      showToast("已清空全部覆盖规则", false);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function createRowControls(rec, matched = rec && findMatch(ruleMap, rec)) {
    const wrap = document.createElement("div");
    wrap.className = "ops-wrap";

    if (!rec || !rec.target) {
      const empty = document.createElement("span");
      empty.className = "ops-muted";
      empty.textContent = "-";
      wrap.appendChild(empty);
      return wrap;
    }

    if (rec.protocol === "Loopback" || rec.action === "Rejected") {
      const protectedTag = document.createElement("span");
      protectedTag.className = "ops-muted";
      protectedTag.textContent = "回环保护";
      wrap.appendChild(protectedTag);
      return wrap;
    }

    if (matched) {
      const rule = matched.rule;
      const isBurp = rule.action === "Burp";
      const tag = document.createElement("span");
      tag.className = "override-tag " + (isBurp ? "burp" : "direct");
      tag.textContent = isBurp ? "已强制进 Burp" : "已强制直连";
      tag.title = "命中规则: " + rule.target + " → " + rule.action;

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "op-btn clear";
      cancelBtn.textContent = "取消覆盖";
      cancelBtn.title = "移除覆盖规则 " + rule.target;
      cancelBtn.dataset.action = "cancel";
      cancelBtn.dataset.target = rule.target;

      wrap.classList.add("ops-stack");
      const key = document.createElement("span");
      key.className = "ops-key mono";
      key.textContent = key.title = rule.target;
      const row = document.createElement("div");
      row.className = "ops-wrap";
      row.append(tag, cancelBtn);
      wrap.append(key, row);
      return wrap;
    }

    const targets = overrideTargets(rec);
    const dual = targets.length > 1;
    if (dual) wrap.classList.add("ops-stack");
    targets.forEach((target, i) => {
      const row = document.createElement("div");
      row.className = "ops-wrap";
      if (dual) {
        const label = document.createElement("span");
        label.className = "ops-muted";
        label.textContent = i ? "IP:端口" : "域名";
        label.title = target;
        row.append(label);
      }
      for (const [action, text] of [["Direct", "直连"], ["Burp", "进 Burp"]]) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "op-btn " + action.toLowerCase();
        btn.textContent = (dual ? "" : "强制") + text;
        btn.title = "将 " + target + " 设为强制" + text;
        btn.setAttribute("aria-label", btn.title);
        btn.dataset.action = action;
        btn.dataset.target = target;
        row.append(btn);
      }
      wrap.append(row);
    });
    return wrap;
  }

  if (els.clearOverridesBtn) {
    els.clearOverridesBtn.addEventListener("click", clearOverrides);
  }

  return {
    applyOverrides,
    fetchOverrides,
    setOverride,
    deleteOverride,
    clearOverrides,
    findMatch: rec => findMatch(ruleMap, rec),
    createRowControls,
    renderSettingsList,
    getRules: function () {
      return rules.slice();
    },
  };
}
