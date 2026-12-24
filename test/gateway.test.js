import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { gatewayEnv, verifyGateway, verifyUnauthenticatedCreate } from "../gateway.js";

function mockConnection(httpStatus, initialStatus, trailerStatus) {
  return () => {
    const client = new EventEmitter();
    client.destroy = () => {};
    client.request = () => {
      const request = new EventEmitter();
      request.end = () => queueMicrotask(() => {
        request.emit("response", { ":status": httpStatus, "grpc-status": initialStatus });
        if (trailerStatus !== undefined) request.emit("trailers", { "grpc-status": trailerStatus });
        request.emit("end");
      });
      return request;
    };
    return client;
  };
}

test("requires an unauthenticated gRPC rejection, not an arbitrary failure", async () => {
  await verifyUnauthenticatedCreate("https://unused", "", mockConnection(200, "16"));
  await verifyUnauthenticatedCreate("https://unused", "", mockConnection(200, undefined, "16"));
  await assert.rejects(verifyUnauthenticatedCreate("https://unused", "", mockConnection(200, "3")), /not rejected/);
  await assert.rejects(verifyUnauthenticatedCreate("https://unused", "", mockConnection(200)), /not rejected/);
  await assert.rejects(verifyUnauthenticatedCreate("https://unused", "", mockConnection(404, "16")), /not rejected/);
});

test("rejects unexpected gateway metadata and ignores inherited OpenShell overrides", async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "agent-dmv-gateway-test-"));
  const oldDir = process.env.AGENT_DMV_GATEWAY_DIR;
  const oldEndpoint = process.env.OPENSHELL_GATEWAY_ENDPOINT;
  t.after(async () => {
    if (oldDir === undefined) delete process.env.AGENT_DMV_GATEWAY_DIR;
    else process.env.AGENT_DMV_GATEWAY_DIR = oldDir;
    if (oldEndpoint === undefined) delete process.env.OPENSHELL_GATEWAY_ENDPOINT;
    else process.env.OPENSHELL_GATEWAY_ENDPOINT = oldEndpoint;
    await rm(dir, { recursive: true, force: true });
  });
  process.env.AGENT_DMV_GATEWAY_DIR = dir;
  process.env.OPENSHELL_GATEWAY_ENDPOINT = "http://localhost:17670";
  assert.equal(gatewayEnv().OPENSHELL_GATEWAY_ENDPOINT, undefined);
  const profile = path.join(dir, "home", ".config", "openshell", "gateways", "agent-dmv-secure");
  await mkdir(profile, { recursive: true });
  for (const metadata of [
    { gateway_endpoint: "http://localhost:17670", auth_mode: "mtls" },
    { gateway_endpoint: "https://127.0.0.1:17672", auth_mode: "none" }
  ]) {
    await writeFile(path.join(profile, "metadata.json"), JSON.stringify(metadata));
    await assert.rejects(verifyGateway(), /expected mTLS endpoint/);
  }
});
