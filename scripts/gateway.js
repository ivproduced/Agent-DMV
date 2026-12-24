import { execFile, spawn } from "node:child_process";
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { GATEWAY_ENDPOINT, GATEWAY_NAME, gatewayEnv, gatewayPaths, verifyGateway } from "../gateway.js";
import { RESOURCE_AGENT_SANDBOX, RESOURCE_HOST, RESOURCE_PORT, RESOURCE_SHADOW_SANDBOX } from "../resource.js";

const exec = promisify(execFile);

function configText(paths, runtime) {
  const quoted = value => JSON.stringify(value);
  const callback = process.platform === "darwin" ? "host.docker.internal" : "host.openshell.internal";
  return `[openshell]
version = 2

[openshell.gateway.auth]
allow_unauthenticated_users = false

[openshell.gateway.gateway_jwt]
signing_key_path = ${quoted(path.join(paths.tls, "jwt", "signing.pem"))}
public_key_path = ${quoted(path.join(paths.tls, "jwt", "public.pem"))}
kid_path = ${quoted(path.join(paths.tls, "jwt", "kid"))}
gateway_id = "agent-dmv-secure"

[openshell.drivers.docker]
sandbox_runtime_path = ${quoted(runtime)}
supervisor_image = "quay.io/ai-openshell/supervisor:0.1.13"
default_image = "quay.io/ai-openshell/sandbox:0.1.13"
grpc_endpoint = "https://${callback}:17672"
supervisor_network_mode = "host"
`;
}

async function setup() {
  const paths = gatewayPaths();
  await mkdir(path.dirname(paths.dir), { recursive: true, mode: 0o700 });
  await mkdir(paths.dir, { mode: 0o700 });
  try {
    await mkdir(paths.home, { mode: 0o700 });
    await mkdir(paths.tls, { mode: 0o700 });
    const runtime = (await exec("which", ["openshell-sandbox"])).stdout.trim();
    if (!runtime) throw new Error("openshell-sandbox was not found on PATH");
    await exec("openshell-gateway", [
      "generate-certs", "--output-dir", paths.tls,
      "--server-san", "localhost", "--server-san", "127.0.0.1",
      "--server-san", "host.docker.internal", "--server-san", "host.openshell.internal"
    ], { env: gatewayEnv(), timeout: 30_000 });
    await writeFile(path.join(paths.dir, "gateway.toml"), configText(paths, runtime), { mode: 0o600, flag: "wx" });
    await exec("openshell", ["gateway", "add", GATEWAY_ENDPOINT, "--name", GATEWAY_NAME, "--local"], {
      env: { ...gatewayEnv(), OPENSHELL_LOCAL_TLS_DIR: paths.tls }, timeout: 30_000
    });
    console.log(`Gateway configuration created in ${paths.dir}`);
  } catch (error) {
    throw new Error(`Gateway setup incomplete in ${paths.dir}: ${error.stderr || error.message}`, { cause: error });
  }
}

async function serve() {
  const paths = gatewayPaths();
  await access(path.join(paths.dir, "gateway.toml"));
  await access(path.join(paths.tls, "server", "tls.key"));
  const runtime = await mkdtemp(path.join(process.platform === "darwin" ? "/tmp" : os.tmpdir(), "dmv-gw-"));
  const daemonEnv = { ...process.env };
  for (const key of Object.keys(daemonEnv)) {
    if (key.startsWith("OPENSHELL_")) delete daemonEnv[key];
  }
  const child = spawn("openshell-gateway", [
    "--config", path.join(paths.dir, "gateway.toml"),
    "--bind-address", "127.0.0.1", "--port", "17672",
    "--compute-driver", "docker", "--enable-mtls-auth", "true",
    "--enable-gateway-service-auth", "true", "--enable-loopback-service-http", "false",
    "--db-url", `sqlite:${path.join(paths.dir, "gateway.sqlite")}?mode=rwc`
  ], {
    stdio: "inherit",
    env: { ...daemonEnv, OPENSHELL_LOCAL_TLS_DIR: paths.tls, XDG_STATE_HOME: runtime }
  });
  const signalChild = signal => child.kill(signal);
  const onInt = () => signalChild("SIGINT");
  const onTerm = () => signalChild("SIGTERM");
  process.on("SIGINT", onInt);
  process.on("SIGTERM", onTerm);
  try {
    const exitCode = await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (code, signal) => resolve(signal ? 1 : code));
    });
    if (exitCode !== 0) throw new Error(`OpenShell gateway exited with code ${exitCode}`);
  } finally {
    process.off("SIGINT", onInt);
    process.off("SIGTERM", onTerm);
    await rm(runtime, { recursive: true, force: true });
  }
}

async function prepareProof() {
  await verifyGateway();
  const options = { env: gatewayEnv(), timeout: 180_000 };
  await exec("openshell", [
    "--gateway", GATEWAY_NAME, "sandbox", "create", "--name", "agent-dmv-proof",
    "--from", "agent-dmv-sandbox:0.1", "--no-auto-providers", "--detach",
    "--", "sh", "-c", "while true; do sleep 3600; done"
  ], options);
  await exec("openshell", [
    "--gateway", GATEWAY_NAME, "policy", "update", "agent-dmv-proof",
    "--rule-name", "github_api", "--binary", "/usr/bin/curl",
    "--add-endpoint", "api.github.com:443:read-only:rest:enforce", "--wait"
  ], options);
  console.log("Created the authenticated gateway's separate network proof sandbox.");
}

async function prepareResource() {
  await verifyGateway();
  const options = { env: gatewayEnv(), timeout: 180_000 };
  for (const sandbox of [RESOURCE_AGENT_SANDBOX, RESOURCE_SHADOW_SANDBOX]) {
    await exec("openshell", [
      "--gateway", GATEWAY_NAME, "sandbox", "create", "--name", sandbox,
      "--from", "agent-dmv-sandbox:0.1", "--no-auto-providers", "--detach",
      "--", "sh", "-c", "while true; do sleep 3600; done"
    ], options);
    await exec("openshell", [
      "--gateway", GATEWAY_NAME, "policy", "update", sandbox,
      "--rule-name", "demo_resource", "--binary", "/usr/bin/curl",
      "--add-endpoint", `${RESOURCE_HOST}:${RESOURCE_PORT}:read-only:rest:enforce`, "--wait"
    ], options);
    console.log(`Created resource demo sandbox: ${sandbox}`);
  }
}

try {
  const command = process.argv[2];
  if (command === "setup") await setup();
  else if (command === "serve") await serve();
  else if (command === "prepare-proof") await prepareProof();
  else if (command === "prepare-resource") await prepareResource();
  else if (command === "verify") console.log(JSON.stringify(await verifyGateway(), null, 2));
  else throw new Error("Use setup, serve, verify, prepare-proof, or prepare-resource");
} catch (error) {
  console.error(error.stderr || error.message);
  process.exitCode = 1;
}
