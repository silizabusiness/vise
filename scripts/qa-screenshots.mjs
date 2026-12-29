import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";

const DIST_DIR = "/workspace/tareas-pago/virtax-hackathon/vise/console/dist";
const OUT_DIR = "/workspace/tareas-pago/virtax-hackathon/vise/screenshots/pro";
fs.mkdirSync(OUT_DIR, { recursive: true });

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".json": "application/json"
};

const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  let filePath = path.join(DIST_DIR, urlPath === "/" ? "index.html" : urlPath);
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(DIST_DIR, "index.html");
  }
  const ext = path.extname(filePath);
  res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
  fs.createReadStream(filePath).pipe(res);
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const baseUrl = `http://127.0.0.1:${port}`;

const chrome = spawn("/usr/bin/google-chrome", [
  "--headless=new",
  "--no-sandbox",
  "--disable-gpu",
  "--disable-dev-shm-usage",
  "--remote-debugging-port=9233",
  "--user-data-dir=/tmp/vise-qa-chrome",
  "about:blank"
], { stdio: "ignore" });

async function waitForCdp() {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch("http://127.0.0.1:9233/json");
      const targets = await r.json();
      const page = targets.find((t) => t.type === "page");
      if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error("Chrome CDP did not start");
}

const wsUrl = await waitForCdp();
const ws = new WebSocket(wsUrl);
await new Promise((resolve, reject) => {
  ws.addEventListener("open", resolve, { once: true });
  ws.addEventListener("error", reject, { once: true });
});

let msgId = 1;
const pending = new Map();
const consoleErrors = [];
const pageErrors = [];

ws.addEventListener("message", (ev) => {
  const data = JSON.parse(ev.data.toString());
  if (data.id && pending.has(data.id)) {
    const { resolve, reject } = pending.get(data.id);
    pending.delete(data.id);
    if (data.error) reject(new Error(data.error.message));
    else resolve(data.result);
  } else if (data.method === "Runtime.consoleAPICalled") {
    if (data.params.type === "error") {
      consoleErrors.push(data.params.args.map((a) => a.value ?? a.description).join(" "));
    }
  } else if (data.method === "Runtime.exceptionThrown") {
    pageErrors.push(data.params.exceptionDetails?.text || "Runtime exception");
  }
});

function cdp(method, params = {}) {
  const id = msgId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

await cdp("Page.enable");
await cdp("Runtime.enable");

const screens = [
  { name: "overview", hash: "#overview" },
  { name: "attack-lab", hash: "#attack-lab" },
  { name: "vms", hash: "#vms" },
  { name: "vm-detail", hash: "#vm/vm-fork-10" },
  { name: "policies", hash: "#policies" },
  { name: "events", hash: "#events" },
  { name: "how-it-works", hash: "#how-it-works" }
];

const viewports = [
  { label: "1440x900", width: 1440, height: 900, mobile: false },
  { label: "390x844", width: 390, height: 844, mobile: true },
  { label: "360x800", width: 360, height: 800, mobile: true },
  { label: "844x390", width: 844, height: 390, mobile: true }
];

const report = [];

for (const vp of viewports) {
  await cdp("Emulation.setDeviceMetricsOverride", {
    width: vp.width,
    height: vp.height,
    deviceScaleFactor: 1,
    mobile: vp.mobile
  });

  for (const scr of screens) {
    await cdp("Page.navigate", { url: `${baseUrl}/${scr.hash}` });
    for (let w = 0; w < 30; w++) {
      const check = await cdp("Runtime.evaluate", {
        expression: "Boolean(document.querySelector('h1') && document.querySelector('h1').textContent.trim().length > 0)",
        returnByValue: true
      });
      if (check.result?.value === true) break;
      await new Promise((r) => setTimeout(r, 120));
    }
    await new Promise((r) => setTimeout(r, 250));

    const evalRes = await cdp("Runtime.evaluate", {
      expression: "JSON.stringify({ scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth, title: document.title, h1: document.querySelector('h1')?.textContent?.trim() || '' })",
      returnByValue: true
    });
    const metrics = JSON.parse(evalRes.result.value);
    const overflow = metrics.scrollW > metrics.innerW;

    const shot = await cdp("Page.captureScreenshot", { format: "png" });
    const filename = `${scr.name}-${vp.label}.png`;
    fs.writeFileSync(path.join(OUT_DIR, filename), Buffer.from(shot.data, "base64"));

    report.push({
      screen: scr.name,
      viewport: vp.label,
      overflow,
      scrollW: metrics.scrollW,
      innerW: metrics.innerW,
      h1: metrics.h1,
      file: filename
    });
  }
}

console.log(JSON.stringify({
  totalScreenshots: report.length,
  overflowCount: report.filter((r) => r.overflow).length,
  consoleErrors,
  pageErrors,
  overflows: report.filter((r) => r.overflow),
  sample: report.slice(0, 7)
}, null, 2));

ws.close();
chrome.kill("SIGKILL");
server.close();
