import { execFile } from "node:child_process";
import http from "node:http";
import { GATEWAY_NAME, gatewayEnv, verifyGateway } from "./gateway.js";
import { RegistryAccessError, TRIAGE_AGENT_ID } from "./registry.js";

export const RESOURCE_PORT = 17674;
export const RESOURCE_AGENT_SANDBOX = "dmv-resource";
export const RESOURCE_SHADOW_SANDBOX = "dmv-shadow";
export const RESOURCE_HOST = process.platform === "darwin" ? "host.docker.internal" : "host.openshell.internal";
const RESOURCE_PATH = "/protected/records";

export function createResourceService(registry) {
  return http.createServer((req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "application/json");
    if (req.method !== "GET" || req.url !== RESOURCE_PATH) {
      res.writeHead(404).end(JSON.stringify({ error: "Not found" }));
      return;
    }
    try {
      const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.headers.authorization || "");
      const identity = match && registry.authorizeResourceToken(match[1]);
      if (!identity) {
        res.writeHead(401).end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }
      res.writeHead(200).end(JSON.stringify({ agentId: identity.agentId, record: "Synthetic protected record" }));
    } catch (error) {
      console.error("Protected resource authorization failed:", error);
      res.writeHead(500).end(JSON.stringify({ error: "Authorization unavailable" }));
    }
  });
}

export function sandboxResourceRequest(sandbox, token = "") {
  const command = [
    "IFS= read -r token",
    'if [ -n "$token" ]; then',
    `exec /usr/bin/curl --noproxy '*' -sS --max-time 10 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" http://${RESOURCE_HOST}:${RESOURCE_PORT}${RESOURCE_PATH}`,
    "else",
    `exec /usr/bin/curl --noproxy '*' -sS --max-time 10 -o /dev/null -w '%{http_code}' http://${RESOURCE_HOST}:${RESOURCE_PORT}${RESOURCE_PATH}`,
    "fi"
  ].join("\n");
  return new Promise((resolve, reject) => {
    const child = execFile("openshell", [
      "--gateway", GATEWAY_NAME, "sandbox", "exec", "--no-login-shell", sandbox,
      "--", "sh", "-c", command
    ], { env: gatewayEnv(), timeout: 30_000, maxBuffer: 16_384 }, (error, stdout, stderr) => {
      if (error) return reject(new Error(`Sandbox resource request failed: ${stderr || error.message}`));
      const status = stdout.trim();
      if (!/^[1-5][0-9]{2}$/.test(status)) return reject(new Error(`Unexpected resource response: ${status}`));
      resolve(Number(status));
    });
    child.stdin.on("error", reject);
    child.stdin.end(`${token}\n`);
  });
}

export function createResourceProof(registry, { requestSandbox = sandboxResourceRequest, verify = verifyGateway } = {}) {
  let issued;
  return async () => {
    await verify();
    const shadowStatus = await requestSandbox(RESOURCE_SHADOW_SANDBOX);
    if (shadowStatus !== 401) throw new Error(`Shadow request was not rejected (HTTP ${shadowStatus})`);
    const agent = registry.getAgent(TRIAGE_AGENT_ID);
    if (!agent) throw new Error("Registered demo agent not found");

    if (agent.status === "authorized") {
      if (!issued || !registry.authorizeResourceToken(issued.token)) issued = registry.issueResourceToken(agent.id);
      const agentStatus = await requestSandbox(RESOURCE_AGENT_SANDBOX, issued.token);
      if (agentStatus !== 200) throw new Error(`Authorized agent request failed (HTTP ${agentStatus})`);
      return { agentId: agent.id, shadowStatus, agentStatus, state: "authorized", expiresAt: issued.expiresAt };
    }

    try {
      registry.issueResourceToken(agent.id);
      throw new Error("A suspended agent was unexpectedly issued a credential");
    } catch (error) {
      if (!(error instanceof RegistryAccessError) || error.status !== 403) throw error;
    }
    let revokedStatus = null;
    if (issued && issued.expiresAt > Date.now()) {
      revokedStatus = await requestSandbox(RESOURCE_AGENT_SANDBOX, issued.token);
      if (revokedStatus !== 401) throw new Error(`Suspended agent credential was not rejected (HTTP ${revokedStatus})`);
      if (issued.expiresAt <= Date.now()) revokedStatus = null;
    }
    return { agentId: agent.id, shadowStatus, issuanceDenied: true, revokedStatus, state: "suspended" };
  };
}
