import { createAPI } from "./api.js";
import { createBridgeController } from "./bridge.js";
import { createCertController } from "./cert.js";
import { createConfigController } from "./config.js";
import { createOverridesController } from "./overrides.js";
import { createProcessController } from "./processes.js";
import { createStreamController } from "./stream.js";
import { createTableController } from "./table.js";

const api = createAPI();
const processCtrl = createProcessController(api);
const overridesCtrl = createOverridesController({
  ...api,
  onChanged: () => table.renderConnections(),
});
const table = createTableController({ ...api, overridesCtrl });
const bridge = createBridgeController({
  ...api, processCtrl,
  getDomains: () => config.getDomains(),
  restoreDomains: value => config.restoreDomains(value),
});
const cert = createCertController({
  ...api,
  getBurpAddr: () => config.getBurpAddr(),
  openSheet: name => config.openSheet(name),
});
const config = createConfigController({
  ...api, overridesCtrl,
  fetchCertStatus: cert.fetchCertStatus,
  fetchBridgeStatus: bridge.fetchBridgeStatus,
  restoreBridge: bridge.restoreBridge,
});
const stream = createStreamController({
  ...api,
  applySnapshot: table.applySnapshot,
  applyBridgeStatus: bridge.applyBridgeStatus,
  applyHealth: config.applyHealth,
  applyPolicy(snapshot) {
    config.applyConfigToUI(snapshot);
    overridesCtrl.applyOverrides(snapshot.overrides);
  },
  async alignOnce() {
    if (!await config.loadConfig()) return;
    bridge.fetchBridgeStatus();
    overridesCtrl.fetchOverrides();
    config.fetchHealth();
    try {
      const resp = await api.apiFetch("/api/connections");
      if (resp.ok) table.applySnapshot(await resp.json());
    } catch (_) {}
  },
});

const els = {
  themeToggleBtn: document.getElementById("themeToggleBtn"),
  procPickerDrawer: document.getElementById("procPickerDrawer"),
  keywordInput: document.getElementById("keywordInput"),
};

function initTheme() {
  try {
    const saved = window.localStorage.getItem("cs_burp_minimal_theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (_) {}
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "light";
  const next = cur === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  try {
    window.localStorage.setItem("cs_burp_minimal_theme", next);
  } catch (_) {}
}
els.themeToggleBtn.addEventListener("click", toggleTheme);

// Keyboard shortcuts: '/' for search, 'Escape' to close sheets/popovers
document.addEventListener("keydown", function (ev) {
  if (ev.key === "Escape") {
    if (config.isOpen()) {
      config.closeSheets();
    } else if (!els.procPickerDrawer.classList.contains("hidden")) {
      els.procPickerDrawer.classList.add("hidden");
    }
    return;
  }
  if (
    ev.key === "/" &&
    !config.isOpen() &&
    document.activeElement &&
    !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)
  ) {
    ev.preventDefault();
    els.keywordInput.focus();
  }
});

initTheme();
if (!api.hasSession) {
  api.showSessionError();
} else if (await config.loadConfig()) {
  processCtrl.refreshProcessMetaQuietly();
  // Replacing the stream takes one fresh baseline, even after a suspended tab.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") stream.connectStream();
  });
  stream.connectStream();
}
