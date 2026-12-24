import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { evaluateAction, runOpenShellProof, server } from "../server.js";
import { validateTriageResponse } from "../triage.js";

process.env.AGENT_DMV_DB_PATH = ":memory:";

test("allows a bounded read action", () => {
  const result = evaluateAction("read_synthetic_alert");
  assert.equal(result.decision, "allow");
  assert.equal(result.policy, "AGENT-DMV-001");
});

test("denies network exfiltration", () => {
  const result = evaluateAction("network-exfiltration");
  assert.equal(result.decision, "deny");
  assert.match(result.reason, /authorized capability boundary/);
});

test("denies credential access", () => {
  const result = evaluateAction("credential-access");
  assert.equal(result.decision, "deny");
});

function proofRunner({ readStatus = "200", denyCode = 7, log = true } = {}) {
  let call = 0;
  return async () => {
    call += 1;
    if (call === 1) return { stdout: readStatus };
    if (call === 2) throw Object.assign(new Error("connection failed"), { code: denyCode });
    return {
      stdout: log
        ? `[${Date.now() / 1000}] [sandbox] NET:OPEN DENIED /usr/bin/curl -> 192.0.2.42:443 [reason:transparent_tcp_policy_denied]`
        : ""
    };
  };
}
const verifiedGateway = async () => {};

test("verifies the allowed read and the matching OpenShell denial", async () => {
  const proof = await runOpenShellProof(proofRunner(), "192.0.2.42", verifiedGateway);
  assert.equal(proof.readStatus, 200);
  assert.equal(proof.deniedTarget, "192.0.2.42");
});

test("does not claim proof for failed reads or unverified connection failures", async () => {
  await assert.rejects(runOpenShellProof(proofRunner({ readStatus: "403" }), "192.0.2.42", verifiedGateway), /HTTP 200/);
  await assert.rejects(runOpenShellProof(proofRunner({ log: false }), "192.0.2.42", verifiedGateway), /No matching OpenShell/);
  await assert.rejects(runOpenShellProof(proofRunner({ denyCode: 28 }), "192.0.2.42", verifiedGateway), /connection failed/);
});

test("rejects cross-origin and unmarked dashboard mutations", async (t) => {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/openshell/prove`;
  const unmarked = await fetch(url, { method: "POST" });
  assert.equal(unmarked.status, 403);
  const crossOrigin = await fetch(url, {
    method: "POST",
    headers: { "X-Agent-DMV": "1", Origin: "https://example.com" }
  });
  assert.equal(crossOrigin.status, 403);
  const reboundStatus = await new Promise((resolve, reject) => {
    const request = http.get(url, { headers: { Host: "attacker.example" } }, response => {
      response.resume();
      resolve(response.statusCode);
    });
    request.on("error", reject);
  });
  assert.equal(reboundStatus, 403);
});

test("requires a sandboxed tool-backed handoff for the actual alert", () => {
  const response = {
    payloads: [{ text: "Handoff: DMV-test is high severity. Outbound connection failed. Next: review the alert." }],
    meta: {
      systemPromptReport: { sandbox: { sandboxed: true } },
      toolSummary: { calls: 2 },
      agentMeta: { terminalReceipt: { successfulToolNames: ["exec"] } }
    }
  };
  assert.match(validateTriageResponse(response, "DMV-test"), /high severity/);
  assert.throws(() => validateTriageResponse(response, "DMV-other"), /verified sandboxed/);
  assert.throws(() => validateTriageResponse({ ...response, meta: {} }, "DMV-test"), /verified sandboxed/);
  assert.throws(() => validateTriageResponse({
    ...response,
    payloads: [{ text: "DMV-test high outbound connection failed. Next: review. Not policy-denied." }]
  }, "DMV-test"), /verified sandboxed/);
  assert.throws(() => validateTriageResponse({
    ...response,
    payloads: [{ text: "Handoff: DMV-test", isError: true }]
  }, "DMV-test"), /verified sandboxed/);
});

test("suspension blocks triage and survives simulated policy drills until reinstated", async (t) => {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const headers = { "X-Agent-DMV": "1", "Content-Type": "application/json" };
  const suspended = await fetch(`${base}/api/agents/agent-triage/suspend`, { method: "POST", headers });
  assert.equal(suspended.status, 200);
  const blocked = await fetch(`${base}/api/triage`, { method: "POST", headers });
  assert.equal(blocked.status, 403);
  assert.match((await blocked.json()).error, /suspended/);
  const drill = await fetch(`${base}/api/actions/evaluate`, {
    method: "POST", headers, body: JSON.stringify({ agentId: "agent-triage", action: "credential-access" })
  });
  assert.equal(drill.status, 200);
  const { agents } = await (await fetch(`${base}/api/agents`)).json();
  assert.equal(agents[0].status, "suspended");
  assert.deepEqual((await (await fetch(`${base}/api/runs`)).json()).runs, []);
  const reinstated = await fetch(`${base}/api/agents/agent-triage/reinstate`, { method: "POST", headers });
  assert.equal((await reinstated.json()).agent.status, "authorized");
});
