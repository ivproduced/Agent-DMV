import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { connect } from "node:http2";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const root = path.dirname(fileURLToPath(import.meta.url));
const exec = promisify(execFile);
export const GATEWAY_NAME = "agent-dmv-secure";
export const GATEWAY_ENDPOINT = "https://127.0.0.1:17672";

export function gatewayPaths() {
  const dir = process.env.AGENT_DMV_GATEWAY_DIR || path.join(root, "data", "secure-gateway");
  return { dir, home: path.join(dir, "home"), tls: path.join(dir, "tls") };
}

export function gatewayEnv() {
  return {
    PATH: process.env.PATH,
    HOME: gatewayPaths().home,
    TMPDIR: process.env.TMPDIR,
    OPENSHELL_WORKSPACE: "default"
  };
}

export async function verifyUnauthenticatedCreate(endpoint, ca, createConnection = connect) {
  return new Promise((resolve, reject) => {
    const client = createConnection(endpoint, { ca, rejectUnauthorized: true });
    const request = client.request({
      ":method": "POST",
      ":path": "/openshell.v1.OpenShell/CreateSandbox",
      "content-type": "application/grpc",
      te: "trailers"
    });
    let httpStatus;
    let grpcStatus;
    let settled = false;
    const timeout = setTimeout(() => finish(new Error("Gateway authentication check timed out")), 10_000);
    function finish(error) {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      client.destroy();
      if (error) reject(error);
      else if (httpStatus !== 200 || grpcStatus !== "16") {
        reject(new Error(`Unauthenticated create was not rejected as expected (HTTP ${httpStatus}, gRPC ${grpcStatus})`));
      } else resolve();
    }
    client.on("error", finish);
    request.on("error", finish);
    request.on("response", headers => {
      httpStatus = headers[":status"];
      grpcStatus = headers["grpc-status"];
    });
    request.on("trailers", headers => { grpcStatus = headers["grpc-status"] ?? grpcStatus; });
    request.on("data", () => {});
    request.on("end", () => finish());
    request.end(Buffer.alloc(5));
  });
}

export async function verifyGateway() {
  const metadataPath = path.join(gatewayPaths().home, ".config", "openshell", "gateways", GATEWAY_NAME, "metadata.json");
  const metadata = JSON.parse(await readFile(metadataPath, "utf8"));
  if (metadata.gateway_endpoint !== GATEWAY_ENDPOINT || metadata.auth_mode !== "mtls") {
    throw new Error("The DMV gateway profile does not point to the expected mTLS endpoint");
  }
  const identity = await exec("openshell", ["--gateway", GATEWAY_NAME, "whoami", "-o", "json"], {
    env: gatewayEnv(), timeout: 30_000
  });
  const principal = JSON.parse(identity.stdout);
  if (principal.identity_provider !== "mtls" || !principal.subject) {
    throw new Error("OpenShell did not authenticate the DMV client with mTLS");
  }
  const ca = await readFile(path.join(gatewayPaths().tls, "ca.crt"));
  await verifyUnauthenticatedCreate(GATEWAY_ENDPOINT, ca);
  return { gateway: GATEWAY_NAME, principal: principal.subject, unauthorizedCreate: "rejected" };
}
