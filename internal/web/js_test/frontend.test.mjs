import test from "node:test";
import assert from "node:assert/strict";
import { parsePortsString, normalizePorts } from "../static/config.js";
import { splitTargetHostPort, normalizeTargetKey, findMatch, overrideTargets } from "../static/overrides.js";
import { createFrameParser, parseConnectionEvent, parseStreamEvent, mergeBridgeLogs, createStreamController } from "../static/stream.js";
import { normalizeProcs } from "../static/processes.js";
import { matchesKeyword } from "../static/table.js";

test("connection search includes process, PID and existing fields", () => {
  const rec = { processName: "Client.EXE", pid: 321, httpHost: "App.local" };
  for (const kw of ["client.exe", "CLIENT", "321", "app.local"]) assert.ok(matchesKeyword(rec, kw));
  assert.equal(matchesKeyword({ target: "a:80" }, "client"), false);
  assert.equal(matchesKeyword({}, ""), true);
});

test("ports deduplicate, sort and validate boundaries", () => {
  assert.deepEqual(parsePortsString("443, 80；22 22，65535"), [22, 80, 443, 65535]);
  assert.deepEqual(parsePortsString(" "), []);
  assert.deepEqual(normalizePorts([0, 65536, 1, 1]), [1]);
  for (const raw of ["0", "65536", "443.0", "+5", "0x16"]) assert.throws(() => parsePortsString(raw));
});

test("IPv6 and DNS keys match Go normalization", () => {
  assert.deepEqual(splitTargetHostPort("[::1]:443"), { host: "::1", port: "443" });
  assert.deepEqual(splitTargetHostPort("2001:db8::80"), { host: "2001:db8::80", port: "" });
  assert.equal(normalizeTargetKey("[2001:0DB8:0:0:0:0:0:1]:0443"), "[2001:db8::1]:443");
  assert.equal(normalizeTargetKey("[0:0::1]"), "::1");
  assert.equal(normalizeTargetKey("::ffff:127.0.0.1"), "127.0.0.1");
  assert.equal(normalizeTargetKey("Example.Com.:80"), "example.com:80");
  for (const bad of ["[::1]x", "bogus:65536", "fe80::1%2", "a..", "a/b"]) assert.equal(normalizeTargetKey(bad), "");
});

test("split CRLF and multiline data, ignore heartbeat and malformed frames", () => {
  const feed = createFrameParser();
  assert.deepEqual(feed(":ping\n\nevent: connections\r\ndata: {\"connections\":\r\ndata: []}\r\n\r"), []);
  assert.deepEqual(feed("\nevent: connections\ndata:{\"connections\":[1]}\n\n"), [{connections: []}, {connections: [1]}]);
  assert.equal(parseConnectionEvent("event: connections\ndata: invalid"), null);
  assert.equal(parseConnectionEvent("event: other\ndata: {}"), null);
});

test("multiplexed SSE tolerates split frames and preserves log windows", () => {
  const parse = createFrameParser(parseStreamEvent);
  const frames = [
    ["connections", { connections: [], stats: { active: 0 } }],
    ["bridge", { state: "Running", logs: ["一", "二"], logCount: 2 }],
    ["policy", { burpAddr: "localhost:8080", overrides: [], bypassAll: true }],
    ["health", { burpAddr: "localhost:8080", reachable: false }],
  ];
  const raw = frames.map(([type, value]) => "event: " + type + "\r\ndata: " + JSON.stringify(value) + "\r\n\r\n").join(": keepalive\n\n");
  assert.deepEqual([...raw].flatMap(parse), frames.map(([type, value]) => ({ type, value })));
  assert.deepEqual(parse("event: policy\ndata: {}\n\nevent: bridge\ndata: invalid\n\n"), []);
  const logs = mergeBridgeLogs([], frames[1][1]);
  assert.deepEqual(mergeBridgeLogs(logs, { logs: [], logCount: 2 }), ["一", "二"]);
  assert.deepEqual(mergeBridgeLogs(logs, { logs: ["三"], logCount: 2 }), ["二", "三"]);
  assert.deepEqual(mergeBridgeLogs(logs, { logs: ["四", "五"], logCount: 2 }), ["四", "五"]);
  assert.deepEqual(mergeBridgeLogs(logs, { logs: [], logCount: 0 }), []);
});

test("one active stream, no polling, no stale reconnect after refresh or 401", async t => {
  const calls = [];
  const timers = new Map();
  const put = (key, value) => {
    const old = Object.getOwnPropertyDescriptor(globalThis, key);
    globalThis[key] = value;
    t.after(() => old ? Object.defineProperty(globalThis, key, old) : delete globalThis[key]);
  };
  put("document", { hidden: false, getElementById: () => ({}) });
  put("window", {
    ReadableStream, AbortController, TextDecoder,
    setTimeout(fn, ms) { timers.set(fn, ms); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
  });
  let expired = false;
  let stream;
  const ctrl = createStreamController({
    apiFetch(path, { signal }) {
      calls.push(path);
      if (calls.length === 3) return { status: 401 };
      return { ok: true, body: new ReadableStream({
        start(controller) {
          stream = controller;
          signal.addEventListener("abort", () => controller.close());
        },
      }) };
    },
    showSessionError() { expired = true; },
  });
  const first = ctrl.connectStream();
  const next = ctrl.connectStream();
  await first;
  assert.equal(timers.size, 0);
  stream.close();
  await next;
  assert.equal(timers.size, 1);
  await ctrl.connectStream();
  assert.ok(expired);
  await ctrl.connectStream();
  assert.equal(timers.size, 0);
  assert.deepEqual(calls, Array(3).fill("/api/connections/stream?initial=all"));
});

test("target before logical host, port before host, SNI before Host", () => {
  const rec = { target: "[2001:0db8::1]:443", sni: "A.Example.", httpHost: "b.example" };
  assert.deepEqual(overrideTargets(rec), ["a.example", rec.target]);
  const keys = ["[2001:db8::1]:443", "2001:db8::1", "a.example:443", "a.example", "b.example:443", "b.example"];
  const rules = new Map(keys.map(target => [target, { target }]));
  for (const key of keys) {
    assert.equal(findMatch(rules, rec).rule.target, key);
    rules.delete(key);
  }
  assert.equal(findMatch(rules, rec), null);
  assert.deepEqual(overrideTargets({target:"10.0.0.2:80", httpHost:"a.example"}), ["a.example", "10.0.0.2:80"]);
  assert.deepEqual(overrideTargets({target:"10.0.0.2:80", httpHost:"10.0.0.2"}), ["10.0.0.2:80"]);
  assert.deepEqual(overrideTargets({target:"example:80", sni:"other"}), ["example:80"]);
});

test("process names retain first spelling", () => {
  assert.deepEqual(normalizeProcs(["app", "APP.exe", " other.exe "]), ["app.exe", "other.exe"]);
});
