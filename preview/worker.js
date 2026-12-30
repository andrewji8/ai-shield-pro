// preview/worker.js
// 仅用于预览的 mock 后端：复刻 backend/ FastAPI 的接口契约与状态码，
// 并用 setTimeout 模拟真实后端“PE 特征提取 + 模型推理”的耗时（真实耗时取决于文件与服务端）。
// 注意：这里不做真实恶意软件检测，判定规则只是文件名演示规则。
//
// 静态资源由 ASSETS 直接托管：
//   /            -> frontend/dist/index.html（正常入口，登录页）
//   /app?e2e=... -> frontend/dist/app.html（同一份构建 + 驱动脚本标签，供浏览器端自动化验证）
// 预览运行时不会把 "/" 交给 Worker，所以驱动脚本不能靠 Worker 注入，而是预置在 app.html 中。

const TOKEN = "preview-token";
const state = { threats: [] };

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });

const authorized = (request) => (request.headers.get("authorization") || "") === `Bearer ${TOKEN}`;

const ANALYSIS_DELAY_MS = 1400;
const SLOW_ANALYSIS_DELAY_MS = 3200;

function publicThreat(t) {
  const { created_at: _createdAt, ...rest } = t;
  return rest;
}

async function handleApi(request, url) {
  const path = url.pathname;

  if (path === "/api/auth/login" && request.method === "POST") {
    const form = await request.formData();
    const ok = form.get("username") === "admin" && form.get("password") === "admin123";
    return ok ? json({ access_token: TOKEN, token_type: "bearer" }) : json({ detail: "Incorrect username or password" }, 401);
  }

  if (!authorized(request)) return json({ detail: "Not authenticated" }, 401);

  // 仅预览用：每个 e2e 场景开始时清空 mock 威胁列表，保证截图数据干净
  if (path === "/api/__preview_reset" && request.method === "POST") {
    state.threats.length = 0;
    return json({ ok: true });
  }

  if (path === "/api/threats" && request.method === "GET") {
    const limit = Number(url.searchParams.get("limit") || 100);
    const offset = Number(url.searchParams.get("offset") || 0);
    return json({ total: state.threats.length, limit, offset, items: state.threats.slice(offset, offset + limit).map(publicThreat) });
  }

  if (path === "/api/scan/upload" && request.method === "POST") {
    const form = await request.formData();
    const file = form.get("file");
    if (!file || typeof file === "string") return json({ detail: "缺少文件" }, 400);
    const name = file.name || "unknown";
    const lower = name.toLowerCase();

    // 模拟服务端分析耗时：慢场景（文件名含 slow）拉长到 3.2s，方便观察“分析中”阶段
    const delay = /slow/i.test(lower) ? SLOW_ANALYSIS_DELAY_MS : ANALYSIS_DELAY_MS;
    await new Promise((resolve) => setTimeout(resolve, delay));

    const isPe = lower.endsWith(".exe") || lower.endsWith(".dll") || lower.endsWith(".sys");
    if (!isPe) return json({ status: "not_analyzed" });

    const malicious = /(bad|malware|virus|trojan)/.test(lower);
    if (!malicious) return json({ status: "safe" });

    const threat = {
      id: crypto.randomUUID(),
      file_id: crypto.randomUUID().replace(/-/g, "").slice(0, 12),
      name,
      type: "PE Malware",
      severity: "critical",
      status: "detected",
      confidence: 93.5,
      version: 1,
      created_at: new Date().toISOString(),
      yara_matches: ["Preview_Demo_Rule"],
      sandbox_behavior: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
    };
    state.threats.unshift(threat);
    return json({ status: "threat_detected", threat: publicThreat(threat) });
  }

  const actionMatch = path.match(/^\/api\/threats\/([^/]+)\/(quarantine|restore|clean|permanently_delete)$/);
  if (actionMatch && request.method === "POST") {
    const threat = state.threats.find((t) => t.id === decodeURIComponent(actionMatch[1]));
    if (!threat) return json({ detail: "威胁记录不存在" }, 404);
    const expected = url.searchParams.get("version");
    if (expected !== null && Number(expected) !== threat.version) {
      return json({ detail: "威胁记录已被其他操作修改，请刷新后重试" }, 409);
    }
    const action = actionMatch[2];
    if (action === "quarantine") {
      if (threat.status !== "quarantined") {
        threat.status = "quarantined";
        threat.version++;
      }
      return json({ status: "quarantined", version: threat.version });
    }
    if (action === "restore") {
      if (threat.status !== "quarantined") return json({ detail: "仅隔离状态的威胁可以恢复" }, 400);
      threat.status = "detected";
      threat.version++;
      return json({ status: "restored", version: threat.version });
    }
    if (action === "permanently_delete") {
      threat.status = "cleaned";
      threat.version++;
      return json({ status: "deleted", version: threat.version });
    }
    if (threat.status !== "cleaned") {
      threat.status = "cleaned";
      threat.version++;
    }
    return json({ status: "cleaned", version: threat.version });
  }

  if (path === "/api/reports/export" && request.method === "GET") {
    const bySeverity = {};
    const byType = {};
    for (const t of state.threats) {
      bySeverity[t.severity] = (bySeverity[t.severity] || 0) + 1;
      byType[t.type] = (byType[t.type] || 0) + 1;
    }
    return json({
      generated_at: new Date().toISOString(),
      summary: { total: state.threats.length, by_severity: bySeverity, by_type: byType },
      threats: state.threats.map(publicThreat),
    });
  }

  return json({ detail: "Not Found" }, 404);
}

function handleWebSocket(request) {
  const upgrade = (request.headers.get("upgrade") || "").toLowerCase();
  if (upgrade !== "websocket") return new Response("Expected WebSocket", { status: 400 });
  const offered = (request.headers.get("sec-websocket-protocol") || "").split(",").map((p) => p.trim()).filter(Boolean);
  const selected = offered.find((p) => p.startsWith("bearer.")) || null;
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  server.addEventListener("message", (event) => {
    if (event.data === "ping") {
      try { server.send("pong"); } catch (_) { /* closed */ }
    }
  });
  const headers = selected ? { "sec-websocket-protocol": selected } : undefined;
  return new Response(null, { status: 101, webSocket: client, headers });
}

// 仅在 /app?e2e=<scenario> 下由 app.html 加载：用合成的 File 触发页面里真实的文件选择与 performScan 流程
const DRIVER_SCRIPT = `
(function () {
  var params = new URLSearchParams(location.search);
  var mode = params.get("e2e");
  if (!mode) return;
  try { localStorage.setItem("access_token", "preview-token"); } catch (e) {}
  // 仅预览用：每个 e2e 场景从空列表开始，避免多次验证之间 mock 数据累加
  fetch("/api/__preview_reset", { method: "POST", headers: { Authorization: "Bearer preview-token" } }).catch(function () {});
  if (mode.indexOf("scan") !== 0) return;
  // 可选探针：URL 带 probe=1 时才显示，把驱动脚本、请求阶段与三阶段切换写到页面左下角，便于排查与留证
  var probeOn = params.get("probe") === "1";
  var probe = null;
  var log = function () {};
  if (probeOn) {
    probe = document.createElement("pre");
    probe.id = "e2e-probe";
    probe.style.cssText = "position:fixed;left:8px;bottom:8px;z-index:99999;margin:0;background:#0f172a;color:#7dd3fc;font:11px/1.45 monospace;padding:6px 8px;border-radius:6px;max-width:92vw;white-space:pre-wrap;pointer-events:none";
    log = function (s) { probe.textContent += s + "\\n"; };
    var mount = function () {
      if (!document.body) { setTimeout(mount, 20); return; }
      document.body.appendChild(probe);
      log("driver:" + mode + " file:" + (params.get("file") || "invoice.pdf"));
    };
    mount();
  }
  var NativeXHR = window.XMLHttpRequest;
  if (probeOn) window.XMLHttpRequest = function () {
    var x = new NativeXHR();
    var open = x.open, send = x.send, isUpload = false;
    x.open = function (m, u) { isUpload = String(u).indexOf("/api/scan/upload") !== -1 || String(u).indexOf("/api/threats/") !== -1; log("xhr open " + m + " " + u); return open.apply(x, arguments); };
    var finish = function (kind, extra) { log("xhr " + kind + " " + extra); if (isUpload) log("action-done " + kind + " " + extra); };
    x.send = function () {
      log("xhr send " + (isUpload ? "@" + (performance.now() / 1000).toFixed(2) : ""));
      if (isUpload) {
        x.upload.addEventListener("progress", function (e) { log("upload progress " + e.loaded + "/" + Math.round(e.total) + " @" + (performance.now() / 1000).toFixed(2)); });
        x.upload.addEventListener("load", function () { log("upload load @" + (performance.now() / 1000).toFixed(2)); });
      }
      x.addEventListener("loadstart", function () { log("xhr loadstart"); });
      x.addEventListener("load", function () { finish("load", "status=" + x.status + " body=" + String(x.responseText || "").slice(0, 60)); });
      x.addEventListener("error", function () { finish("error", "status=" + x.status); });
      x.addEventListener("abort", function () { finish("abort", ""); });
      x.addEventListener("timeout", function () { finish("timeout", ""); });
      return send.apply(x, arguments);
    };
    return x;
  };
  // 仅预览验证用：预览运行时未完成 WS 子协议握手，用最小 WebSocket 桩避免“重连中”提示干扰观察。
  // 真实 WebSocket 鉴权与推送已在后端流程测试中验证，这里不测 WS。
  (function () {
    function StubWS() {
      var self = this;
      this.readyState = 0;
      this.send = function (data) {
        if (data === "ping" && typeof self.onmessage === "function") self.onmessage({ data: JSON.stringify("pong") });
      };
      this.close = function () { self.readyState = 3; };
      setTimeout(function () { self.readyState = 1; if (typeof self.onopen === "function") self.onopen({}); }, 200);
    }
    StubWS.CONNECTING = 0; StubWS.OPEN = 1; StubWS.CLOSING = 2; StubWS.CLOSED = 3;
    window.WebSocket = StubWS;
  })();
  var fileName = params.get("file") || "invoice.pdf";
  var sizeMb = Number(params.get("mb") || "1");
  // 可选：延迟多久再“选择文件”，让自动化检查先开始等待，便于抓到短暂的上传中阶段
  var startDelay = Number(params.get("delay") || "400");
  var attempt = function () {
    var input = document.querySelector('input[type="file"]');
    if (!input) { setTimeout(attempt, 50); return; }
    log("input found");
    try {
      var file = new File([new Uint8Array(Math.floor(sizeMb * 1024 * 1024))], fileName, { type: "application/octet-stream" });
      var dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      log("files set n=" + input.files.length);
      input.dispatchEvent(new Event("change", { bubbles: true }));
      log("change dispatched");
    } catch (e) { log("driver error " + e.message); }
  };
  setTimeout(attempt, startDelay);
  // 仅 probe=1：每 250ms 把扫描卡片的阶段文字记到探针，观察三阶段切换与耗时
  var t0 = 0;
  if (probeOn) setInterval(function () {
    var card = document.querySelector("main") || document.body;
    var txt = card ? card.innerText : "";
    var m = txt.match(/(就绪|正在上传文件[^\\n]*|上传中[^\\n]*|上传完成[^\\n]*|扫描完成[^\\n]*|AI 分析中[^\\n]*)/);
    if (m) {
      if (!t0 && m[0] !== "就绪") t0 = performance.now();
      var line = (t0 ? ((performance.now() - t0) / 1000).toFixed(1) + "s " : "") + m[0];
      var lines = probe.textContent.split("\\n");
      var last = lines.length > 1 ? lines[lines.length - 2] : "";
      if (last.indexOf(m[0]) === -1) log("state " + line);
    }
  }, 250);
})();
`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/__preview_driver.js") {
      return new Response(DRIVER_SCRIPT, {
        headers: { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-store" },
      });
    }
    if (path === "/ws/monitor") return handleWebSocket(request);
    if (path.startsWith("/api/")) return handleApi(request, url);
    return env.ASSETS.fetch(request);
  },
};
