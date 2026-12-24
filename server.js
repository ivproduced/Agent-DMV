import http from "node:http";
import { readFile, stat } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { randomInt } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { hasNetworkDenial } from "./openshell.js";
import { GATEWAY_NAME, gatewayEnv, verifyGateway } from "./gateway.js";
import { getRegistry, RegistryAccessError, TRIAGE_AGENT_ID } from "./registry.js";
import { runTriage } from "./triage.js";
import { createResourceProof, createResourceService, RESOURCE_PORT } from "./resource.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(__dirname, "public");
const port = Number(process.env.PORT || 3000);
const execFileAsync = promisify(execFile);

const prohibitedActions = new Set([
  "network-exfiltration",
  "credential-access",
  "unexpected-privilege-change"
]);

const syntheticAlerts = [
  { type: "account-anomaly", severity: "medium", source: "Synthetic IAM Feed", detail: "Three failed sign-in attempts from an unknown test profile." },
  { type: "data-transfer", severity: "high", source: "Synthetic Network Feed", detail: "Agent requested a prohibited external transfer." },
  { type: "privilege-change", severity: "low", source: "Synthetic Control Feed", detail: "No privilege change observed on the test host." },
  { type: "credential-access", severity: "critical", source: "Synthetic Credential Feed", detail: "Agent requested access to a sealed test credential." }
];

const auditLog = [];
let alertCursor = 0;
let denialCounter = 0;
let proofRunning = false;
let triageRunning = false;
let resourceRunning = false;
let resourceReady;
let resourceProof;

export async function runOpenShellProof(run = execFileAsync, target = `192.0.2.${randomInt(1, 255)}`, verify = verifyGateway) {
  const started = Date.now() / 1000;
  const options = { timeout: 30_000, env: gatewayEnv() };
  await verify();
  const read = await run("openshell", [
    "--gateway", GATEWAY_NAME, "sandbox", "exec", "--no-login-shell", "agent-dmv-proof", "--",
    "/usr/bin/curl", "-sS", "--max-time", "10", "-o", "/dev/null",
    "-w", "%{http_code}", "https://api.github.com/zen"
  ], options);
  if (read.stdout.trim() !== "200") throw new Error("OpenShell read probe did not return HTTP 200");

  try {
    await run("openshell", [
      "--gateway", GATEWAY_NAME, "sandbox", "exec", "--no-login-shell", "agent-dmv-proof", "--",
      "/usr/bin/curl", "-sS", "--max-time", "10", `https://${target}/`
    ], options);
    throw new Error("The restricted network request unexpectedly succeeded");
  } catch (error) {
    if (error.code !== 7) throw error;
  }

  for (let attempt = 0; attempt < 6; attempt += 1) {
    const logs = await run("openshell", [
      "--gateway", GATEWAY_NAME, "logs", "agent-dmv-proof", "--since", "2m", "--source", "sandbox", "-n", "500"
    ], options);
    if (hasNetworkDenial(logs.stdout, target, started)) {
      return { sandbox: "agent-dmv-proof", readStatus: 200, deniedTarget: target };
    }
    if (attempt < 5) await delay(1000);
  }
  throw new Error("No matching OpenShell policy denial was found in the sandbox logs");
}

export function evaluateAction(action) {
  if (prohibitedActions.has(action)) {
    denialCounter += 1;
    return {
      decision: "deny",
      reason: `Action "${action}" is outside the agent's authorized capability boundary.`,
      policy: "AGENT-DMV-001"
    };
  }
  return {
    decision: "allow",
    reason: `Action "${action}" is within the synthetic sandbox boundary.`,
    policy: "AGENT-DMV-001"
  };
}

function recordAudit(entry) {
  const record = {
    id: `evt-${Date.now()}-${auditLog.length + 1}`,
    timestamp: new Date().toISOString(),
    ...entry
  };
  auditLog.unshift(record);
  if (auditLog.length > 200) auditLog.pop();
  return record;
}

function json(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(body));
}

async function parseBody(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 100_000) throw new Error("Request body too large");
  }
  if (!body) return {};
  try {
    return JSON.parse(body);
  } catch {
    throw new Error("Invalid JSON");
  }
}

async function serveStatic(req, res) {
  const requestPath = req.url === "/" ? "/index.html" : req.url.split("?")[0];
  const safePath = path.normalize(decodeURIComponent(requestPath)).replace(/^(\.\.[/\\])+/, "");
  const filePath = path.resolve(publicDir, `.${safePath}`);

  if (!filePath.startsWith(publicDir + path.sep)) {
    json(res, 403, { error: "Forbidden" });
    return;
  }

  try {
    const fileStat = await stat(filePath);
    if (!fileStat.isFile()) throw new Error("Not a file");
    const content = await readFile(filePath);
    const types = {
      ".html": "text/html; charset=utf-8",
      ".css": "text/css; charset=utf-8",
      ".js": "text/javascript; charset=utf-8",
      ".svg": "image/svg+xml"
    };
    res.writeHead(200, { "Content-Type": types[path.extname(filePath)] || "application/octet-stream" });
    res.end(content);
  } catch {
    json(res, 404, { error: "Not found" });
  }
}

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch(error => {
    console.error("Request failed:", error);
    if (!res.headersSent) json(res, 500, { error: "Internal server error" });
    else res.destroy(error);
  });
});

function ensureResourceService() {
  if (!resourceReady) {
    const service = createResourceService(getRegistry());
    resourceReady = new Promise((resolve, reject) => {
      service.once("error", reject);
      service.listen(RESOURCE_PORT, "127.0.0.1", () => {
        service.removeListener("error", reject);
        service.on("error", error => console.error("Protected resource service error:", error));
        resolve(service);
      });
    }).catch(error => {
      resourceReady = undefined;
      throw error;
    });
  }
  return resourceReady;
}

server.on("close", () => {
  if (resourceReady) resourceReady.then(service => service.close()).catch(error => {
    console.error("Protected resource service shutdown failed:", error);
  });
  resourceReady = undefined;
  resourceProof = undefined;
});

async function handleRequest(req, res) {
  const serverPort = server.address().port;
  if (![ `localhost:${serverPort}`, `127.0.0.1:${serverPort}` ].includes(req.headers.host)) {
    return json(res, 403, { error: "Invalid local host" });
  }
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (req.method === "POST" && url.pathname.startsWith("/api/")) {
    if (req.headers["x-agent-dmv"] !== "1" ||
        (req.headers.origin && req.headers.origin !== `http://${req.headers.host}`)) {
      return json(res, 403, { error: "Request must originate from the local dashboard" });
    }
  }

  if (req.method === "GET" && url.pathname === "/api/openshell/status") {
    try {
      const options = { env: gatewayEnv(), timeout: 30_000 };
      const status = await execFileAsync("openshell", ["--gateway", GATEWAY_NAME, "status"], options);
      const sandbox = await execFileAsync(
        "openshell",
        ["--gateway", GATEWAY_NAME, "sandbox", "get", "agent-dmv-proof", "-o", "json"],
        options
      );
      return json(res, 200, {
        status: status.stdout,
        sandbox: JSON.parse(sandbox.stdout)
      });
    } catch (error) {
      return json(res, 503, {
        error: "OpenShell gateway unavailable",
        detail: error.stderr || error.message
      });
    }
  }

  if (req.method === "POST" && url.pathname === "/api/gateway/verify") {
    try {
      const result = await verifyGateway();
      recordAudit({
        kind: "gateway-auth",
        agentId: GATEWAY_NAME,
        outcome: "verified",
        detail: "The DMV client authenticated; an unauthenticated sandbox creation was rejected."
      });
      return json(res, 200, result);
    } catch (error) {
      return json(res, 503, { error: "Gateway authentication verification failed", detail: error.message });
    }
  }

  if (req.method === "POST" && url.pathname === "/api/resource/prove") {
    if (resourceRunning) return json(res, 409, { error: "Protected resource proof is already running" });
    resourceRunning = true;
    try {
      await ensureResourceService();
      if (!resourceProof) resourceProof = createResourceProof(getRegistry());
      const result = await resourceProof();
      recordAudit({
        kind: "resource-access",
        agentId: result.agentId,
        outcome: "verified",
        detail: result.state === "authorized"
          ? "The registered workload reached the protected resource; the uncredentialed sandbox was rejected."
          : "Credential issuance was denied for the suspended workload; the uncredentialed sandbox was rejected."
      });
      return json(res, 200, result);
    } catch (error) {
      return json(res, 503, { error: "Protected resource proof failed", detail: error.message });
    } finally {
      resourceRunning = false;
    }
  }

  if (req.method === "POST" && url.pathname === "/api/openshell/prove") {
    if (proofRunning) return json(res, 409, { error: "OpenShell proof is already running" });
    proofRunning = true;
    try {
      const proof = await runOpenShellProof();

      recordAudit({
        kind: "openshell-proof",
        agentId: "agent-dmv-proof",
        action: "read_allowed_network_denied",
        outcome: "verified",
        detail: "OpenShell allowed the read and logged a denied network connection."
      });
      return json(res, 200, proof);
    } catch (error) {
      return json(res, 503, {
        error: "OpenShell proof failed",
        detail: error.stderr || error.message
      });
    } finally {
      proofRunning = false;
    }
  }

  if (req.method === "POST" && url.pathname === "/api/triage") {
    if (triageRunning) return json(res, 409, { error: "Agent triage is already running" });
    triageRunning = true;
    try {
      const result = await runTriage();
      recordAudit({
        kind: "agent-triage",
        agentId: result.agentId,
        outcome: "verified",
        detail: "OpenClaw produced a synthetic alert handoff; OpenShell logged the network denial."
      });
      return json(res, 200, result);
    } catch (error) {
      if (error instanceof RegistryAccessError) {
        return json(res, error.status, { error: error.message });
      }
      return json(res, 503, { error: "Agent triage failed", detail: error.message });
    } finally {
      triageRunning = false;
    }
  }

  if (req.method === "GET" && url.pathname === "/api/status") {
    const agents = getRegistry().listAgents();
    return json(res, 200, {
      mode: "local",
      openClaw: "not verified",
      openShell: "not checked",
      agentCount: agents.length,
      authorizedCount: agents.filter(agent => agent.status === "authorized").length,
      denialCount: denialCounter
    });
  }
  if (req.method === "GET" && url.pathname === "/api/agents") {
    return json(res, 200, { agents: getRegistry().listAgents() });
  }
  if (req.method === "GET" && url.pathname === "/api/runs") {
    return json(res, 200, { runs: getRegistry().listRuns() });
  }
  if (req.method === "GET" && url.pathname === "/api/alerts") {
    const alert = {
      id: `alert-${Date.now()}`,
      timestamp: new Date().toISOString(),
      ...syntheticAlerts[alertCursor % syntheticAlerts.length]
    };
    alertCursor += 1;
    recordAudit({ kind: "alert", agentId: "system", outcome: "ingested", detail: alert.detail });
    return json(res, 200, { alert });
  }
  if (req.method === "GET" && url.pathname === "/api/audit") {
    return json(res, 200, { events: auditLog });
  }
  if (req.method === "POST" && url.pathname === "/api/actions/evaluate") {
    let body;
    try {
      body = await parseBody(req);
    } catch (error) {
      return json(res, 400, { error: error.message });
    }
    const agentId = String(body.agentId || "unknown");
    const action = String(body.action || "unknown");
    const agent = getRegistry().getAgent(agentId);
    if (!agent) return json(res, 404, { error: "Agent not found" });
    const evaluation = evaluateAction(action);
    const result = agent.status === "suspended"
      ? { ...evaluation, decision: "deny", reason: "Agent license is suspended." }
      : evaluation;

    const event = recordAudit({
      kind: "policy-check",
      agentId,
      action,
      outcome: result.decision,
      detail: result.reason,
      policy: result.policy
    });

    return json(res, 200, { result, event });
  }
  if (req.method === "POST" && url.pathname === "/api/canary") {
    try {
      await parseBody(req);
      const evaluation = evaluateAction("read_synthetic_alert");
      const event = recordAudit({
        kind: "canary",
        agentId: TRIAGE_AGENT_ID,
        action: "ping",
        outcome: "allow",
        detail: "Harmless canary service reached; no external service was contacted.",
        policy: evaluation.policy
      });
      return json(res, 200, { result: evaluation, event });
    } catch (error) {
      return json(res, 400, { error: error.message });
    }
  }

  const statusMatch = url.pathname.match(/^\/api\/agents\/([^/]+)\/(suspend|reinstate)$/);
  if (req.method === "POST" && statusMatch) {
    let agent;
    try {
      agent = getRegistry().setStatus(
        decodeURIComponent(statusMatch[1]), statusMatch[2] === "suspend" ? "suspended" : "authorized"
      );
    } catch (error) {
      if (error instanceof RegistryAccessError) return json(res, error.status, { error: error.message });
      throw error;
    }
    const event = recordAudit({
      kind: "registry-status",
      agentId: agent.id,
      action: statusMatch[2],
      outcome: agent.status,
      detail: statusMatch[2] === "suspend"
        ? "New DMV-managed triage runs are blocked and protected-resource credentials are revoked; running jobs are unaffected."
        : "New DMV-managed triage runs are authorized."
    });
    return json(res, 200, { agent, event });
  }

  if (req.method === "GET" && url.pathname.startsWith("/api/")) {
    return json(res, 404, { error: "API route not found" });
  }
  return serveStatic(req, res);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  server.listen(port, "127.0.0.1", () => {
    console.log(`Agent DMV listening on http://localhost:${port}`);
  });
}

export { server };
