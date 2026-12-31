export function createBridgeController({ apiFetch, showToast, copyText, processCtrl, getDomains, restoreDomains }) {
  const state = {
    bridgeState: "Stopped",
    bridgePID: 0,
    bridgeIsAdmin: null,
    bridgeRequestPending: false,
    bridgeHydrated: false,
    lastLogsText: "",
  };
  const els = {
    logsCountBadge: document.getElementById("logsCountBadge"),
    nonAdminWarning: document.getElementById("nonAdminWarning"),
    bridgeStatePill: document.getElementById("bridgeStatePill"),
    bridgeDot: document.getElementById("bridgeDot"),
    bridgeStateText: document.getElementById("bridgeStateText"),
    procAddInput: document.getElementById("procAddInput"),
    procPickerDrawer: document.getElementById("procPickerDrawer"),
    bridgeStartBtn: document.getElementById("bridgeStartBtn"),
    bridgeStopBtn: document.getElementById("bridgeStopBtn"),
    bridgeErrorBar: document.getElementById("bridgeErrorBar"),
    bridgeBinDisplay: document.getElementById("bridgeBinDisplay"),
    copyLogsBtn: document.getElementById("copyLogsBtn"),
    refreshLogsBtn: document.getElementById("refreshLogsBtn"),
    engineLogsPre: document.getElementById("engineLogsPre"),
  };

  function renderLogs(logs) {
    const joined = logs.join("\n");
    if (joined === state.lastLogsText && els.engineLogsPre.childNodes.length > 0) {
      return;
    }
    state.lastLogsText = joined;
    els.copyLogsBtn.classList.toggle("hidden", logs.length === 0);

    const frag = document.createDocumentFragment();
    if (logs.length === 0) {
      const empty = document.createElement("div");
      empty.className = "log-empty";
      empty.textContent = "暂无引擎诊断日志输出";
      frag.appendChild(empty);
    } else {
      for (let i = 0; i < logs.length; i++) {
        const line = logs[i];
        const row = document.createElement("div");
        const lower = line.toLowerCase();
        const isErr = lower.includes("error") || lower.includes("fail") || lower.includes("denied");
        row.className = "log-row" + (isErr ? " is-err" : "");

        const ln = document.createElement("span");
        ln.className = "log-ln";
        ln.textContent = String(i + 1);

        const txt = document.createElement("span");
        txt.className = "log-txt";
        txt.textContent = line;

        row.appendChild(ln);
        row.appendChild(txt);
        frag.appendChild(row);
      }
    }
    els.engineLogsPre.replaceChildren(frag);
  }

  function syncBridgeButtons() {
    const canStop = state.bridgeState === "Running" || (state.bridgeState === "Error" && state.bridgePID > 0);
    els.bridgeStartBtn.disabled =
      state.bridgeRequestPending || state.bridgeState === "Starting" || state.bridgeIsAdmin === false;
    els.bridgeStopBtn.disabled = state.bridgeRequestPending || !canStop;
    els.bridgeStopBtn.classList.toggle("hidden", !canStop);
  }

  function applyBridgeStatus(st) {
    if (!st) return;
    state.bridgeState = st.state || "Stopped";
    state.bridgePID = Number(st.pid) || 0;
    if (typeof st.is_admin === "boolean") state.bridgeIsAdmin = st.is_admin;

    if (els.nonAdminWarning) {
      els.nonAdminWarning.classList.toggle("hidden", state.bridgeIsAdmin !== false);
    }

    if (st.state === "Running") {
      els.bridgeStatePill.className = "bridge-status running";
      els.bridgeDot.className = "dot running";
      els.bridgeStateText.textContent = "接管中 · PID " + st.pid;
      els.bridgeStartBtn.textContent = "更新重启";
    } else if (st.state === "Starting") {
      els.bridgeStatePill.className = "bridge-status";
      els.bridgeDot.className = "dot warn";
      els.bridgeStateText.textContent = "正在启动接管";
      els.bridgeStartBtn.textContent = "启动中…";
    } else if (st.state === "Error") {
      els.bridgeStatePill.className = "bridge-status error";
      els.bridgeDot.className = "dot error";
      els.bridgeStateText.textContent = "运行异常";
      els.bridgeStartBtn.textContent = "启动接管";
    } else {
      els.bridgeStatePill.className = "bridge-status";
      els.bridgeDot.className = "dot stopped";
      els.bridgeStateText.textContent = "未接管";
      els.bridgeStartBtn.textContent = "启动接管";
    }
    syncBridgeButtons();

    restoreBridge(st);

    if (st.lastError) {
      els.bridgeErrorBar.textContent = st.lastError;
      els.bridgeErrorBar.classList.remove("hidden");
    } else {
      els.bridgeErrorBar.textContent = "";
      els.bridgeErrorBar.classList.add("hidden");
    }

    els.bridgeBinDisplay.textContent = st.binaryPath || "";
    const logs = Array.isArray(st.logs) ? st.logs : [];
    els.logsCountBadge.textContent = String(logs.length);
    renderLogs(logs);
  }

  async function fetchBridgeStatus() {
    try {
      const resp = await apiFetch("/api/bridge/status");
      if (!resp.ok) return;
      applyBridgeStatus(await resp.json());
    } catch (_) {}
  }

  async function startBridge() {
    if (els.procAddInput.value.trim()) {
      processCtrl.addProcsFromText(els.procAddInput.value);
    }
    if (processCtrl.selected().length === 0) {
      showToast("请先输入或选择至少一个目标进程", true);
      els.procAddInput.focus();
      return;
    }
    state.bridgeHydrated = true;
    els.procPickerDrawer.classList.add("hidden");
    state.bridgeRequestPending = true;
    syncBridgeButtons();
    try {
      const resp = await apiFetch("/api/bridge/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          processes: processCtrl.selected(),
          target_domains: getDomains(),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "启动失败");
      applyBridgeStatus(data);
      showToast("进程接管已启动", false);
    } catch (err) {
      showToast(err.message, true);
      fetchBridgeStatus();
    } finally {
      state.bridgeRequestPending = false;
      syncBridgeButtons();
    }
  }

  async function stopBridge() {
    state.bridgeRequestPending = true;
    syncBridgeButtons();
    try {
      const resp = await apiFetch("/api/bridge/stop", { method: "POST" });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "停止失败");
      applyBridgeStatus(data);
      showToast("进程接管已停止", false);
    } catch (err) {
      showToast(err.message, true);
      fetchBridgeStatus();
    } finally {
      state.bridgeRequestPending = false;
      syncBridgeButtons();
    }
  }

  // Process Intercept Bar Events (picker & chips events handled in processes.js)
  els.bridgeStartBtn.addEventListener("click", startBridge);
  els.bridgeStopBtn.addEventListener("click", stopBridge);

  // Logs Sheet Actions
  els.refreshLogsBtn.addEventListener("click", fetchBridgeStatus);
  els.copyLogsBtn.addEventListener("click", async function () {
    if (await copyText(state.lastLogsText)) {
      showToast("日志已复制", false);
    }
  });


  function restoreBridge(st) {
    if (state.bridgeHydrated) return;
    if (st.processes?.length) processCtrl.restore(st.processes);
    restoreDomains(st.targetDomains);
    state.bridgeHydrated = Boolean(st.processes?.length || st.state === "Running");
  }

  return { fetchBridgeStatus, restoreBridge };
}
