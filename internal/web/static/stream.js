export function parseStreamEvent(frame) {
  let type = "";
  const data = [];
  for (const line of frame.split(/\r?\n/)) {
    if (line.startsWith("event:")) type = line.slice(6).trim();
    if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
  }
  if (!data.length) return null;
  try {
    const value = JSON.parse(data.join("\n"));
    switch (type) {
      case "connections": if (!Array.isArray(value?.connections)) return null; break;
      case "bridge": if (!value?.state || !Array.isArray(value.logs)) return null; break;
      case "policy": if (!value?.burpAddr || !Array.isArray(value.overrides)) return null; break;
      case "health": if (!value?.burpAddr || typeof value.reachable !== "boolean") return null; break;
      default: return null;
    }
    return { type, value };
  } catch (_) {
    return null;
  }
}

export function parseConnectionEvent(frame) {
  const event = parseStreamEvent(frame);
  return event?.type === "connections" ? event.value : null;
}

export function createFrameParser(parse = parseConnectionEvent) {
  let buffer = "";
  return chunk => {
    buffer += chunk;
    const frames = [];
    let boundary;
    while ((boundary = /\r?\n\r?\n/.exec(buffer)) !== null) {
      const event = parse(buffer.slice(0, boundary.index));
      buffer = buffer.slice(boundary.index + boundary[0].length);
      if (event) frames.push(event);
    }
    return frames;
  };
}

// The first bridge frame is a full window. Later frames contain only new
// lines, plus the size of the current window (including after a ring wrap).
export function mergeBridgeLogs(previous, { logs, logCount }) {
  if (!Number.isInteger(logCount) || logCount <= logs.length) return logs;
  return previous.slice(logs.length - logCount).concat(logs);
}

export function createStreamController({
  apiFetch, showSessionError, applySnapshot, applyBridgeStatus, applyPolicy, applyHealth, alignOnce,
}) {
  const dot = document.getElementById("syncDot");
  const label = document.getElementById("syncText");
  let active;
  let retry;
  let delay = 1000;
  let expired = false;

  async function connectStream() {
    if (expired) return;
    window.clearTimeout(retry);
    active?.abort();
    if (!window.ReadableStream || !window.TextDecoder || !window.AbortController) {
      dot.className = "dot stopped";
      label.textContent = "仅切回前台时同步";
      await alignOnce();
      return;
    }

    active = new AbortController();
    const { signal } = active;
    try {
      const resp = await apiFetch("/api/connections/stream?initial=all", { signal });
      if (signal.aborted) return;
      if (resp.status === 401) {
        expired = true;
        showSessionError();
        return;
      }
      if (!resp.ok || !resp.body) throw new Error("连接流不可用");
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      const consume = createFrameParser(parseStreamEvent);
      let logs = [];
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done || signal.aborted) break;
          for (const event of consume(decoder.decode(value, { stream: true }))) {
            const data = event.value;
            switch (event.type) {
              case "connections":
                applySnapshot(data);
                delay = 1000;
                dot.className = "dot online";
                label.textContent = "SSE 实时连接";
                break;
              case "bridge":
                logs = mergeBridgeLogs(logs, data);
                applyBridgeStatus({ ...data, logs });
                break;
              case "policy": applyPolicy(data); break;
              case "health": applyHealth(data); break;
            }
          }
        }
      } finally {
        await reader.cancel();
      }
    } catch (_) {
      // A visibility refresh aborts its predecessor. Only the current
      // stream may schedule a reconnect, and only after a real disconnect.
    }
    if (signal.aborted) return;
    active = null;
    dot.className = "dot polling";
    label.textContent = "等待重连";
    if (!document.hidden) {
      retry = window.setTimeout(connectStream, delay);
      delay = Math.min(delay * 2, 30000);
    }
  }

  return { connectStream };
}
