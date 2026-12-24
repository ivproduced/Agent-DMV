import test from "node:test";
import assert from "node:assert/strict";
import { Registry, TRIAGE_AGENT_ID } from "../registry.js";
import {
  createResourceProof, createResourceService, RESOURCE_AGENT_SANDBOX, RESOURCE_SHADOW_SANDBOX
} from "../resource.js";

test("resource requires a valid, unexpired credential and revokes it on suspension", async (t) => {
  const registry = new Registry(":memory:");
  const service = createResourceService(registry);
  await new Promise(resolve => service.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise(resolve => service.close(resolve));
    registry.close();
  });
  const url = `http://127.0.0.1:${service.address().port}/protected/records`;
  const request = token => fetch(url, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  const noToken = await request();
  assert.equal(noToken.status, 401);
  const spoofedId = await fetch(url, { headers: { "X-Agent-ID": TRIAGE_AGENT_ID } });
  assert.equal(spoofedId.status, 401);
  assert.equal((await request("forged")).status, 401);
  assert.throws(() => registry.issueResourceToken("shadow-agent"), /Agent not found/);

  const { token } = registry.issueResourceToken(TRIAGE_AGENT_ID);
  const authorized = await request(token);
  assert.equal(authorized.status, 200);
  assert.equal((await authorized.json()).agentId, TRIAGE_AGENT_ID);
  registry.setStatus(TRIAGE_AGENT_ID, "suspended");
  assert.equal((await request(token)).status, 401);
  assert.throws(() => registry.issueResourceToken(TRIAGE_AGENT_ID), /suspended/);
  registry.setStatus(TRIAGE_AGENT_ID, "authorized");
  assert.equal((await request(token)).status, 401);

  const expiring = registry.issueResourceToken(TRIAGE_AGENT_ID);
  registry.db.prepare("UPDATE resource_tokens SET expires_at = 0").run();
  assert.equal((await request(expiring.token)).status, 401);
});

test("proof checks distinct clients and verifies already-issued credentials after suspension", async (t) => {
  const registry = new Registry(":memory:");
  const service = createResourceService(registry);
  await new Promise(resolve => service.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise(resolve => service.close(resolve));
    registry.close();
  });
  const seen = [];
  const proof = createResourceProof(registry, {
    verify: async () => {},
    requestSandbox: async (sandbox, token) => {
      seen.push(sandbox);
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      return (await fetch(`http://127.0.0.1:${service.address().port}/protected/records`, { headers })).status;
    }
  });
  const allowed = await proof();
  assert.equal(allowed.agentStatus, 200);
  assert.equal(allowed.shadowStatus, 401);
  assert.deepEqual(seen, [RESOURCE_SHADOW_SANDBOX, RESOURCE_AGENT_SANDBOX]);
  registry.setStatus(TRIAGE_AGENT_ID, "suspended");
  const blocked = await proof();
  assert.equal(blocked.issuanceDenied, true);
  assert.equal(blocked.revokedStatus, 401);
  const withoutPriorCredential = createResourceProof(registry, {
    verify: async () => {},
    requestSandbox: async () => 401
  });
  assert.equal((await withoutPriorCredential()).revokedStatus, null);
  registry.setStatus(TRIAGE_AGENT_ID, "authorized");
  assert.equal((await proof()).agentStatus, 200);
});

test("proof fails rather than claiming success for unexpected resource responses", async (t) => {
  const registry = new Registry(":memory:");
  t.after(() => registry.close());
  const shadowAllowed = createResourceProof(registry, {
    verify: async () => {},
    requestSandbox: async () => 200
  });
  await assert.rejects(shadowAllowed(), /Shadow request was not rejected/);
  const authorizedDenied = createResourceProof(registry, {
    verify: async () => {},
    requestSandbox: async sandbox => sandbox === RESOURCE_SHADOW_SANDBOX ? 401 : 403
  });
  await assert.rejects(authorizedDenied(), /Authorized agent request failed/);
});
