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
const stream = createStreamController({ ...api, applySnapshot: table.applySnapshot });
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
  bridge.fetchBridgeStatus();
  cert.fetchCertStatus();
  overridesCtrl.fetchOverrides();
  processCtrl.refreshProcessMetaQuietly();
  window.setInterval(bridge.fetchBridgeStatus, 2000);
  window.setInterval(config.fetchHealth, 5000);
  stream.connectStream();
}
