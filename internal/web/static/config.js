const DEFAULT_DIRECT_PORTS = [21, 22, 25, 1433, 1521, 3306, 5432, 6379, 27017];

const KNOWN_PORT_LABELS = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  110: "POP3",
  143: "IMAP",
  389: "LDAP",
  445: "SMB",
  1433: "MSSQL",
  1521: "Oracle",
  2181: "ZK",
  3306: "MySQL",
  3389: "RDP",
  5432: "PG",
  5672: "AMQP",
  6379: "Redis",
  9092: "Kafka",
  9200: "ES",
  27017: "Mongo",
};

export function normalizePorts(ports) {
  const seen = new Set();
  const out = [];
  for (const p of ports) {
    const n = Number(p);
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && !seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  out.sort(function (a, b) { return a - b; });
  return out;
}

export function parsePortsString(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const parts = trimmed.split(/[\s,，;；]+/).filter(Boolean);
  const nums = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      throw new Error("无效端口号: " + part);
    }
    const num = Number(part);
    if (num < 1 || num > 65535) {
      throw new Error("端口超出范围 (1-65535): " + part);
    }
    nums.push(num);
  }
  return normalizePorts(nums);
}

export function createConfigController({
  apiFetch, showSheetFeedback, showToast, copyText, showSessionError,
  fetchCertStatus, fetchBridgeStatus, restoreBridge, overridesCtrl,
}) {
  const state = {
    bypassAll: false,
    savedBurpAddr: "",
    savedPortsKey: "",
    portsList: [],
    rawPortsMode: false,
    targetDomainsEdited: false,
    targetDomains: "*",
    activeSheet: null, // "settings" | "logs" | null
  };
  const els = {
    socksAddrDisplay: document.getElementById("socksAddrDisplay"),
    emptySocksCode: document.getElementById("emptySocksCode"),
    copySocksBtn: document.getElementById("copySocksBtn"),
    copySocksHint: document.getElementById("copySocksHint"),
    modeSmartBtn: document.getElementById("modeSmartBtn"),
    modeBypassBtn: document.getElementById("modeBypassBtn"),
    openSettingsBtn: document.getElementById("openSettingsBtn"),
    dirtyDot: document.getElementById("dirtyDot"),
    openLogsBtn: document.getElementById("openLogsBtn"),
    bypassBanner: document.getElementById("bypassBanner"),
    restoreSmartBtn: document.getElementById("restoreSmartBtn"),
    summaryConfigBtn: document.getElementById("summaryConfigBtn"),
    burpAddrTopDisplay: document.getElementById("burpAddrTopDisplay"),
    portsCountSummary: document.getElementById("portsCountSummary"),
    drawerBackdrop: document.getElementById("drawerBackdrop"),
    settingsDrawer: document.getElementById("settingsDrawer"),
    closeSettingsBtn: document.getElementById("closeSettingsBtn"),
    cancelSettingsBtn: document.getElementById("cancelSettingsBtn"),
    configForm: document.getElementById("configForm"),
    burpAddrInput: document.getElementById("burpAddrInput"),
    portChipsEditor: document.getElementById("portChipsEditor"),
    portChipsList: document.getElementById("portChipsList"),
    portAddInput: document.getElementById("portAddInput"),
    rawPortsEditor: document.getElementById("rawPortsEditor"),
    directPortsInput: document.getElementById("directPortsInput"),
    toggleRawPortsBtn: document.getElementById("toggleRawPortsBtn"),
    resetDefaultPortsBtn: document.getElementById("resetDefaultPortsBtn"),
    radioCards: Array.from(document.querySelectorAll(".radio-card")),
    targetDomainsSelect: document.getElementById("targetDomainsSelect"),
    logsDrawer: document.getElementById("logsDrawer"),
    closeLogsBtn: document.getElementById("closeLogsBtn"),
  };

  function openSheet(which) {
    state.activeSheet = which;
    const isSettings = which === "settings";
    const isLogs = which === "logs";
    els.drawerBackdrop.classList.toggle("hidden", !which);
    els.settingsDrawer.classList.toggle("hidden", !isSettings);
    els.logsDrawer.classList.toggle("hidden", !isLogs);
    if (isSettings) {
      fetchCertStatus();
      overridesCtrl.fetchOverrides();
    }
    if (isLogs) {
      fetchBridgeStatus();
    }
  }

  function closeSheets() {
    openSheet(null);
  }
  function portsKey() {
    if (state.rawPortsMode) {
      try {
        return parsePortsString(els.directPortsInput.value).join(",");
      } catch (_) {
        return "__invalid__";
      }
    }
    return state.portsList.join(",");
  }

  function updateDirtyIndicator() {
    const curBurp = els.burpAddrInput.value.trim();
    const dirty =
      (state.savedBurpAddr !== "" && curBurp !== state.savedBurpAddr) ||
      portsKey() !== state.savedPortsKey;
    els.dirtyDot.classList.toggle("hidden", !dirty);
  }

  function syncPortsUI() {
    els.directPortsInput.value = state.portsList.join(", ");
    const frag = document.createDocumentFragment();
    for (const port of state.portsList) {
      const chip = document.createElement("span");
      chip.className = "chip-pill";

      const num = document.createElement("span");
      num.textContent = String(port);
      chip.appendChild(num);

      const label = KNOWN_PORT_LABELS[port];
      if (label) {
        const sub = document.createElement("span");
        sub.className = "chip-sub";
        sub.textContent = label;
        chip.appendChild(sub);
      }

      const rm = document.createElement("button");
      rm.type = "button";
      rm.textContent = "×";
      rm.title = "移除端口 " + port;
      rm.addEventListener("click", function () {
        state.portsList = state.portsList.filter(function (p) { return p !== port; });
        syncPortsUI();
      });
      chip.appendChild(rm);
      frag.appendChild(chip);
    }
    els.portChipsList.replaceChildren(frag);
    updateDirtyIndicator();
  }

  function addPortsFromEntry(rawText) {
    if (!rawText.trim()) return true;
    try {
      const added = parsePortsString(rawText);
      state.portsList = normalizePorts(state.portsList.concat(added));
      els.portAddInput.value = "";
      syncPortsUI();
      return true;
    } catch (err) {
      showSheetFeedback(err.message, true);
      return false;
    }
  }

  function applyHealth(status) {
    const dot = document.getElementById("burpHealth");
    if (status) {
      if (status.burpAddr !== state.savedBurpAddr) return;
      dot.className = "burp-health " + (status.reachable ? "online" : "offline");
      dot.title = status.reachable ? "Burp 端口可连接" : "无法连接 Burp，请检查监听地址";
    } else {
      dot.className = "burp-health";
      dot.title = "等待 Burp 连接状态";
    }
    dot.setAttribute("aria-label", dot.title);
  }

  async function fetchHealth() {
    try {
      const resp = await apiFetch("/api/health");
      if (resp.ok) applyHealth(await resp.json());
    } catch (_) {}
  }

  function applyConfigToUI(cfg, saved = false) {
    if (!cfg) return;
    if (cfg.bridge?.processes?.length) restoreBridge(cfg.bridge);
    const socks = cfg.socksListenAddr || "127.0.0.1:10808";
    els.socksAddrDisplay.textContent = socks;
    if (els.emptySocksCode) els.emptySocksCode.textContent = socks;

    const burp = cfg.burpAddr || "";
    const oldBurp = state.savedBurpAddr;
    // Preserve unsaved drafts when a different tab changes a rule or mode.
    if (saved || !oldBurp || els.burpAddrInput.value.trim() === oldBurp) {
      els.burpAddrInput.value = burp;
    }
    els.burpAddrTopDisplay.textContent = burp || "-";
    if (burp !== oldBurp) {
      state.savedBurpAddr = burp;
      applyHealth(null);
      fetchCertStatus();
    }

    const ports = Array.isArray(cfg.directPorts) ? normalizePorts(cfg.directPorts) : [];
    const restorePorts = saved || !oldBurp ||
      (portsKey() === state.savedPortsKey && state.savedPortsKey !== ports.join(","));
    state.savedPortsKey = ports.join(",");
    els.portsCountSummary.textContent = ports.length + " 端口直连";

    if (restorePorts) {
      state.portsList = ports;
      syncPortsUI();
    } else {
      updateDirtyIndicator();
    }

    state.bypassAll = Boolean(cfg.bypassAll);
    els.modeSmartBtn.classList.toggle("active", !state.bypassAll);
    els.modeBypassBtn.classList.toggle("active", state.bypassAll);
    els.bypassBanner.classList.toggle("hidden", !state.bypassAll);
  }

  async function loadConfig() {
    try {
      const resp = await apiFetch("/api/config");
      if (resp.status === 401) {
        showSessionError();
        return false;
      }
      if (!resp.ok) throw new Error("配置读取失败 (" + resp.status + ")");
      applyConfigToUI(await resp.json());
      return true;
    } catch (err) {
      showToast(err.message, true);
      return false;
    }
  }

  async function updateConfig(payload, msg, fromSheet) {
    try {
      const resp = await apiFetch("/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "保存失败");
      applyConfigToUI(data, fromSheet);
      if (fromSheet) {
        showSheetFeedback(msg || "更改已保存并生效", false);
      } else {
        showToast(msg || "模式已更新", false);
      }
    } catch (err) {
      if (fromSheet) {
        showSheetFeedback(err.message, true);
      } else {
        showToast(err.message, true);
      }
    }
  }

  function restoreDomains(val) {
    if (state.targetDomains === val) state.targetDomainsEdited = false;
    if (!state.targetDomainsEdited && typeof val === "string") setTargetDomainStrategy(val);
  }

  function setTargetDomainStrategy(val) {
    state.targetDomains = val;
    els.targetDomainsSelect.value = val;
    for (const card of els.radioCards) {
      card.classList.toggle("active", card.dataset.domain === val);
    }
  }

  els.openSettingsBtn.addEventListener("click", function () { openSheet("settings"); });
  els.summaryConfigBtn.addEventListener("click", function () { openSheet("settings"); });
  els.closeSettingsBtn.addEventListener("click", closeSheets);
  els.cancelSettingsBtn.addEventListener("click", closeSheets);

  els.openLogsBtn.addEventListener("click", function () { openSheet("logs"); });
  els.closeLogsBtn.addEventListener("click", closeSheets);
  els.drawerBackdrop.addEventListener("click", closeSheets);

  els.copySocksBtn.addEventListener("click", async function () {
    const addr = els.socksAddrDisplay.textContent.trim();
    if (await copyText(addr)) {
      els.copySocksHint.textContent = "已复制";
      window.setTimeout(function () {
        els.copySocksHint.textContent = "复制";
      }, 1200);
    }
  });

  function switchMode(nextBypass) {
    if (nextBypass === state.bypassAll) return;
    updateConfig(
      { bypassAll: nextBypass },
      nextBypass ? "已切换为全局直连" : "已恢复智能分流",
      false
    );
  }

  els.modeSmartBtn.addEventListener("click", function () { switchMode(false); });
  els.modeBypassBtn.addEventListener("click", function () { switchMode(true); });
  els.restoreSmartBtn.addEventListener("click", function () { switchMode(false); });

  // Settings Sheet Events
  els.burpAddrInput.addEventListener("input", updateDirtyIndicator);
  els.directPortsInput.addEventListener("input", updateDirtyIndicator);

  els.portChipsEditor.addEventListener("click", function (ev) {
    if (ev.target === els.portChipsEditor || ev.target === els.portChipsList) {
      els.portAddInput.focus();
    }
  });

  els.portAddInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter" || ev.key === ",") {
      ev.preventDefault();
      if (els.portAddInput.value.trim()) {
        addPortsFromEntry(els.portAddInput.value);
      } else if (ev.key === "Enter") {
        els.configForm.requestSubmit();
      }
    } else if (
      ev.key === "Backspace" &&
      !els.portAddInput.value &&
      state.portsList.length > 0
    ) {
      state.portsList = state.portsList.slice(0, -1);
      syncPortsUI();
    }
  });

  els.portAddInput.addEventListener("paste", function (ev) {
    const text = (ev.clipboardData || window.clipboardData).getData("text");
    if (text && /[\s,，;；]/.test(text)) {
      ev.preventDefault();
      addPortsFromEntry(text);
    }
  });

  els.portAddInput.addEventListener("blur", function () {
    if (els.portAddInput.value.trim()) {
      addPortsFromEntry(els.portAddInput.value);
    }
  });

  els.toggleRawPortsBtn.addEventListener("click", function () {
    if (!state.rawPortsMode) {
      state.rawPortsMode = true;
      els.directPortsInput.value = state.portsList.join(", ");
      els.portChipsEditor.classList.add("hidden");
      els.rawPortsEditor.classList.remove("hidden");
      els.toggleRawPortsBtn.textContent = "标签模式";
      els.directPortsInput.focus();
    } else {
      try {
        state.portsList = parsePortsString(els.directPortsInput.value);
        state.rawPortsMode = false;
        syncPortsUI();
        els.rawPortsEditor.classList.add("hidden");
        els.portChipsEditor.classList.remove("hidden");
        els.toggleRawPortsBtn.textContent = "文本模式";
      } catch (err) {
        showSheetFeedback(err.message, true);
      }
    }
  });

  els.resetDefaultPortsBtn.addEventListener("click", function () {
    state.portsList = DEFAULT_DIRECT_PORTS.slice();
    syncPortsUI();
    showSheetFeedback("已载入默认端口列表，点击保存生效", false);
  });

  for (const card of els.radioCards) {
    card.addEventListener("click", function () {
      state.targetDomainsEdited = true;
      setTargetDomainStrategy(card.dataset.domain || "");
    });
  }

  els.configForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    try {
      if (!state.rawPortsMode && !addPortsFromEntry(els.portAddInput.value)) {
        return;
      }
      const burpAddr = els.burpAddrInput.value.trim();
      const directPorts = state.rawPortsMode
        ? parsePortsString(els.directPortsInput.value)
        : state.portsList.slice();
      state.portsList = directPorts;
      syncPortsUI();
      updateConfig(
        { burpAddr: burpAddr, directPorts: directPorts },
        "设置已保存并立即生效",
        true
      );
    } catch (err) {
      showSheetFeedback(err.message, true);
    }
  });


  return { loadConfig, applyConfigToUI, fetchHealth, applyHealth, openSheet, closeSheets, restoreDomains,
    getBurpAddr: () => state.savedBurpAddr,
    getDomains: () => state.targetDomains,
    isOpen: () => Boolean(state.activeSheet) };
}
