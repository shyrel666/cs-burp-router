export function createCertController({ apiFetch, showToast, showSheetFeedback, getBurpAddr, openSheet }) {
  const state = {
    certStatus: null,
    certBusy: false,
  };
  const els = {
    certQuickBtn: document.getElementById("certQuickBtn"),
    certQuickDot: document.getElementById("certQuickDot"),
    certQuickText: document.getElementById("certQuickText"),
    burpAddrInput: document.getElementById("burpAddrInput"),
    certStatusBadge: document.getElementById("certStatusBadge"),
    certMetaText: document.getElementById("certMetaText"),
    installCertBtn: document.getElementById("installCertBtn"),
    downloadCertBtn: document.getElementById("downloadCertBtn"),
    uninstallCertBtn: document.getElementById("uninstallCertBtn"),
  };

  function shortFingerprint(fp) {
    if (!fp || fp.length < 12) return fp || "";
    return fp.slice(0, 8) + "..." + fp.slice(-6);
  }

  function formatScopeLabel(scope) {
    if (!scope) return "";
    const parts = [];
    if (scope.includes("LocalMachine")) parts.push("系统级");
    if (scope.includes("CurrentUser")) parts.push("当前用户");
    return parts.join(" + ") || scope;
  }

  function applyCertStatus(st) {
    if (!st) return;
    state.certStatus = st;

    const hasAnyInstalled = Boolean(st.installed) || Number(st.legacyCount || 0) > 0;
    els.uninstallCertBtn.classList.toggle("hidden", !hasAnyInstalled);

    if (st.installed) {
      els.certQuickDot.className = "dot online";
      els.certQuickText.textContent = "证书已装";
      els.certQuickBtn.title = "当前 Burp 根证书已信任（点击查看详情或撤场清理）";

      const scopeText = formatScopeLabel(st.installedScope);
      els.certStatusBadge.className = "cert-badge installed";
      els.certStatusBadge.textContent = scopeText ? "已信任 · " + scopeText : "已信任";
      els.installCertBtn.textContent = "重新安装";
      els.certMetaText.textContent =
        (st.commonName || "PortSwigger CA") +
        " · SHA-256 " +
        shortFingerprint(st.fingerprintSHA256) +
        (st.notAfter ? " · 有效期至 " + st.notAfter : "");
      return;
    }

    if (st.storeError) {
      els.certQuickDot.className = "dot warn";
      els.certQuickText.textContent = "证书状态";
      els.certQuickBtn.title = "无法读取系统信任库，点击查看详情";
      els.certStatusBadge.className = "cert-badge";
      els.certStatusBadge.textContent = "信任状态未知";
      els.installCertBtn.textContent = "安装证书";
      els.certMetaText.textContent = "无法读取系统信任库：" + st.storeError;
      return;
    }

    if (st.burpReachable) {
      els.certQuickDot.className = "dot warn";
      els.certQuickText.textContent = "安装证书";
      els.certQuickBtn.title = "检测到 Burp 在线但本机尚未信任该根证书，点击一键安装";

      els.certStatusBadge.className = "cert-badge missing";
      els.certStatusBadge.textContent = "未安装";
      els.installCertBtn.textContent = "一键安装证书";
      els.certMetaText.textContent =
        "已连接 Burp (" +
        (st.burpAddr || "-") +
        ")，待导入 " +
        (st.commonName || "PortSwigger CA") +
        "（SHA-256 " +
        shortFingerprint(st.fingerprintSHA256) +
        "）。";
      return;
    }

    els.certQuickDot.className = "dot stopped";
    els.certQuickText.textContent = "安装证书";
    els.certQuickBtn.title = "请先启动 Burp 后点击一键安装根证书";

    els.certStatusBadge.className = "cert-badge";
    els.certStatusBadge.textContent =
      st.legacyCount > 0 ? "含历史证书 (" + st.legacyCount + ")" : "待连接 Burp";
    els.installCertBtn.textContent = "一键安装证书";
    els.certMetaText.textContent =
      "暂未连通 Burp (" +
      (st.burpAddr || "-") +
      ")，请先启动 Burp Listener 后再点击一键安装" +
      (st.legacyCount > 0 ? "；检测到本机已有 " + st.legacyCount + " 张历史 PortSwigger 证书，可随时点击卸载清理。" : "。");
  }

  async function fetchCertStatus() {
    try {
      const resp = await apiFetch("/api/cert/status");
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.burpAddr === getBurpAddr()) applyCertStatus(data);
    } catch (_) {}
  }

  function applyCertActionStatus(data) {
    if (data.burpAddr && data.burpAddr === getBurpAddr()) {
      applyCertStatus(data);
    } else {
      fetchCertStatus();
    }
  }

  async function installBurpCert(fromSheet) {
    if (state.certBusy) return;
    state.certBusy = true;
    els.installCertBtn.disabled = true;
    els.certQuickBtn.disabled = true;

    try {
      const statusResp = await apiFetch("/api/cert/status");
      const current = await statusResp.json();
      if (!statusResp.ok) throw new Error(current.error || "证书状态读取失败");
      applyCertStatus(current);
      if (fromSheet && els.burpAddrInput.value.trim() !== current.burpAddr) {
        throw new Error("请先保存要使用的 Burp 地址");
      }
      if (!current.burpReachable || !current.fingerprintSHA256) {
        throw new Error(current.reachError || "无法读取当前 Burp CA 证书");
      }
      const scope = current.isAdmin ? "系统级信任库（可能对所有用户生效）" : "当前用户信任库";
      const confirmation =
        "Burp 地址：" + current.burpAddr +
        "\n证书：" + (current.subject || current.commonName) +
        "\nSHA-256：" + current.fingerprintSHA256 +
        "\n\n请与 Burp 中导出证书的指纹核对。确认将此证书添加到" + scope + "？";
      if (!window.confirm(confirmation)) return;
      const resp = await apiFetch("/api/cert/install", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          burpAddr: current.burpAddr,
          fingerprintSHA256: current.fingerprintSHA256,
        }),
      });
      const data = await resp.json();
      if (data.burpAddr) applyCertActionStatus(data);
      if (!resp.ok) throw new Error(data.error || "证书安装失败");
      const scopeDesc = formatScopeLabel(data.actionScope || data.installedScope);
      const okMsg = "已安装 " + data.burpAddr + " 的 Burp 根证书" + (scopeDesc ? "（" + scopeDesc + "）" : "");
      if (data.warning) {
        if (fromSheet) showSheetFeedback(okMsg + "。" + data.warning, false, true);
        else showToast(okMsg + "。" + data.warning, true);
      } else if (fromSheet) {
        showSheetFeedback(okMsg, false);
      } else {
        showToast(okMsg, false);
      }
    } catch (err) {
      if (fromSheet) {
        showSheetFeedback(err.message, true);
      } else {
        showToast(err.message, true);
      }
      fetchCertStatus();
    } finally {
      state.certBusy = false;
      els.installCertBtn.disabled = false;
      els.certQuickBtn.disabled = false;
    }
  }

  async function downloadBurpCert() {
    try {
      const resp = await apiFetch("/api/cert/download");
      if (!resp.ok) {
        const data = await resp.json();
        throw new Error(data.error || "证书下载失败");
      }
      const url = URL.createObjectURL(await resp.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = "burp-cacert.der";
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    } catch (err) {
      showSheetFeedback(err.message, true);
    }
  }

  async function uninstallBurpCert() {
    if (state.certBusy) return;
    state.certBusy = true;
    els.uninstallCertBtn.disabled = true;
    try {
      const resp = await apiFetch("/api/cert/uninstall", { method: "POST" });
      const data = await resp.json();
      applyCertActionStatus(data);
      const removed = data.removedCount > 0
        ? "已从系统根证书库移除 " + data.removedCount + " 张 Burp 证书"
        : "";
      const incomplete = resp.status === 409;
      const warning = data.warning || (incomplete ? data.error || "证书清理未完成" : "");
      const error = !resp.ok && !incomplete ? data.error || "卸载证书失败" : "";
      const message = [removed, error, warning].filter(Boolean).join("。");
      showSheetFeedback(message || "未发现需要移除的 Burp 根证书", Boolean(error), Boolean(warning));
    } catch (err) {
      showSheetFeedback(err.message, true);
      fetchCertStatus();
    } finally {
      state.certBusy = false;
      els.uninstallCertBtn.disabled = false;
    }
  }

  els.certQuickBtn.addEventListener("click", function () {
    if (state.certStatus && (state.certStatus.installed || state.certStatus.storeError)) {
      openSheet("settings");
      return;
    }
    installBurpCert(false);
  });
  els.installCertBtn.addEventListener("click", function () {
    installBurpCert(true);
  });
  els.downloadCertBtn.addEventListener("click", downloadBurpCert);
  els.uninstallCertBtn.addEventListener("click", uninstallBurpCert);


  return { fetchCertStatus };
}
