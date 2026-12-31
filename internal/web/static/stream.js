export function parseConnectionEvent(frame) {
  let type = "";
  const data = [];
  for (const line of frame.split(/\r?\n/)) {
    if (line.startsWith("event:")) type = line.slice(6).trim();
    if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
  }
  if (type !== "connections" || !data.length) return null;
  try {
    const snapshot = JSON.parse(data.join("\n"));
    return Array.isArray(snapshot?.connections) ? snapshot : null;
  } catch (_) {
    return null;
  }
}

export function createFrameParser() {
  let buffer = "";
  return chunk => {
    buffer += chunk;
    const snapshots = [];
    let boundary;
    while ((boundary = /\r?\n\r?\n/.exec(buffer)) !== null) {
      const snapshot = parseConnectionEvent(buffer.slice(0, boundary.index));
      buffer = buffer.slice(boundary.index + boundary[0].length);
      if (snapshot) snapshots.push(snapshot);
    }
    return snapshots;
  };
}

export function createStreamController({ apiFetch, showSessionError, applySnapshot }) {
  const state = {
    pollTimer: null,
  };
  const els = {
    syncDot: document.getElementById("syncDot"),
    syncText: document.getElementById("syncText"),
  };

  async function fetchConnectionsOnce() {
    try {
      const resp = await apiFetch("/api/connections");
      if (!resp.ok) return;
      applySnapshot(await resp.json());
    } catch (_) {}
  }

  function startFallbackPolling() {
    if (state.pollTimer) return;
    els.syncDot.className = "dot polling";
    els.syncText.textContent = "轮询同步中";
    fetchConnectionsOnce();
    state.pollTimer = window.setInterval(fetchConnectionsOnce, 1000);
  }

  function stopFallbackPolling() {
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  async function connectStream() {
    if (typeof window.ReadableStream === "undefined" || typeof window.TextDecoder === "undefined") {
      startFallbackPolling();
      return;
    }
    try {
      const resp = await apiFetch("/api/connections/stream");
      if (resp.status === 401) {
        stopFallbackPolling();
        showSessionError();
        return;
      }
      if (!resp.ok || !resp.body) throw new Error("连接流不可用");
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      const consume = createFrameParser();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          for (const snapshot of consume(decoder.decode(value, { stream: true }))) {
            applySnapshot(snapshot);
            stopFallbackPolling();
            els.syncDot.className = "dot online";
            els.syncText.textContent = "SSE 实时连接";
          }
        }
      } finally {
        await reader.cancel();
      }
    } catch (_) {}
    startFallbackPolling();
    window.setTimeout(connectStream, 2000);
  }


  return { connectStream };
}
