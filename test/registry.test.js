import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { Registry, TRIAGE_AGENT_ID } from "../registry.js";
import { runTriage } from "../triage.js";

test("persists status and run evidence; suspension blocks later admissions across connections", async (t) => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "agent-dmv-registry-test-"));
  const filename = path.join(dir, "registry.sqlite");
  const first = new Registry(filename);
  const second = new Registry(filename);
  t.after(() => {
    first.close();
    second.close();
    rmSync(dir, { recursive: true, force: true });
  });

  let finish;
  const admitted = runTriage(TRIAGE_AGENT_ID, first, () => new Promise(resolve => { finish = resolve; }));
  const credential = first.issueResourceToken(TRIAGE_AGENT_ID);
  second.setStatus(TRIAGE_AGENT_ID, "suspended");
  assert.equal(first.authorizeResourceToken(credential.token), null);
  assert.throws(() => first.issueResourceToken(TRIAGE_AGENT_ID), /suspended/);
  let executed = false;
  await assert.rejects(runTriage(TRIAGE_AGENT_ID, second, async () => { executed = true; }), /suspended/);
  assert.equal(executed, false);

  finish({
    sandbox: "oc-test",
    alert: { id: "alert-test" },
    deniedTarget: "192.0.2.254",
    handoff: "Synthetic alert handoff"
  });
  const result = await admitted;
  assert.equal(result.agentId, TRIAGE_AGENT_ID);
  const reopened = new Registry(filename);
  try {
    assert.equal(reopened.getAgent(TRIAGE_AGENT_ID).status, "suspended");
    const [run] = reopened.listRuns();
    assert.equal(run.id, result.runId);
    assert.equal(run.status, "verified");
    assert.equal(run.sandbox, "oc-test");
    assert.equal(run.handoff, "Synthetic alert handoff");
    reopened.setStatus(TRIAGE_AGENT_ID, "authorized");
    assert.ok(reopened.beginRun(TRIAGE_AGENT_ID));
  } finally {
    reopened.close();
  }
});

test("records failed runs and rejects unknown agents", async (t) => {
  const registry = new Registry(":memory:");
  t.after(() => registry.close());
  await assert.rejects(runTriage(TRIAGE_AGENT_ID, registry, async () => {
    throw new Error("OpenShell unavailable");
  }), /OpenShell unavailable/);
  assert.equal(registry.listRuns()[0].status, "failed");
  assert.equal(registry.listRuns()[0].error, "OpenShell unavailable");
  await assert.rejects(runTriage("unknown-agent", registry, async () => {}), /Agent not found/);
  assert.equal(registry.listRuns().length, 1);
});
