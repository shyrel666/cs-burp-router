export function createAPI() {
  const els = {
    syncDot: document.getElementById("syncDot"),
    syncText: document.getElementById("syncText"),
    bridgeErrorBar: document.getElementById("bridgeErrorBar"),
    bridgeFeedback: document.getElementById("bridgeFeedback"),
    configFeedback: document.getElementById("configFeedback"),
  };

  const SESSION_STORAGE_KEY = "cs_burp_router_session";

  function loadSessionToken() {
    const launchToken = new URLSearchParams(window.location.hash.slice(1)).get("session");
    if (launchToken) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    try {
      if (launchToken) window.sessionStorage.setItem(SESSION_STORAGE_KEY, launchToken);
      return launchToken || window.sessionStorage.getItem(SESSION_STORAGE_KEY) || "";
    } catch (_) {
      return launchToken || "";
    }
  }

  function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers);
    headers.set("Authorization", "Bearer " + sessionToken);
    return fetch(path, { ...options, headers, cache: "no-store", mode: "same-origin" });
  }
  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {}
    document.body.removeChild(ta);
    return ok;
  }

  function showToast(text, isError) {
    if (!text) return;
    els.bridgeFeedback.textContent = text;
    els.bridgeFeedback.classList.toggle("error", Boolean(isError));
    els.bridgeFeedback.classList.remove("hidden");
    window.clearTimeout(els.bridgeFeedback._timer);
    els.bridgeFeedback._timer = window.setTimeout(function () {
      els.bridgeFeedback.classList.add("hidden");
    }, 2800);
  }

  function showSheetFeedback(text, isError, isWarning = false) {
    els.configFeedback.textContent = text || "";
    els.configFeedback.classList.toggle("error", Boolean(isError));
    els.configFeedback.classList.toggle("warning", isWarning && !isError);
    window.clearTimeout(els.configFeedback._timer);
    if (text) {
      els.configFeedback._timer = window.setTimeout(function () {
        els.configFeedback.textContent = "";
      }, 3200);
    }
  }

  function showSessionError() {
    els.syncDot.className = "dot stopped";
    els.syncText.textContent = "控制台会话不可用";
    els.bridgeErrorBar.textContent = "控制台会话缺失或已过期。请在程序终端按 Enter 重新打开控制台，或输入 link 后按 Enter 获取链接。使用 -no-browser 启动时，终端会直接输出链接。";
    els.bridgeErrorBar.classList.remove("hidden");
  }

  const sessionToken = loadSessionToken();
  return { apiFetch, copyText, showToast, showSheetFeedback, showSessionError, hasSession: Boolean(sessionToken) };
}
