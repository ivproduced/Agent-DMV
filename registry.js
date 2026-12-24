import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const root = path.dirname(fileURLToPath(import.meta.url));
export const TRIAGE_AGENT_ID = "agent-triage";
const RESOURCE_TOKEN_LIFETIME_MS = 5 * 60 * 1000;

function tokenHash(token) {
  return createHash("sha256").update(token).digest("hex");
}

export class RegistryAccessError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

export class Registry {
  constructor(filename) {
    if (filename !== ":memory:") mkdirSync(path.dirname(filename), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(filename);
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('authorized', 'suspended')),
        license_id TEXT NOT NULL UNIQUE,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS triage_runs (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL REFERENCES agents(id),
        status TEXT NOT NULL CHECK (status IN ('running', 'verified', 'failed')),
        started_at TEXT NOT NULL,
        finished_at TEXT,
        sandbox TEXT,
        alert_id TEXT,
        denied_target TEXT,
        handoff TEXT,
        error TEXT
      );
      CREATE TABLE IF NOT EXISTS resource_tokens (
        token_hash TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL REFERENCES agents(id),
        expires_at INTEGER NOT NULL
      );
    `);
    this.db.prepare(`
      INSERT OR IGNORE INTO agents (id, name, type, status, license_id, updated_at)
      VALUES (?, ?, ?, 'authorized', ?, ?)
    `).run(TRIAGE_AGENT_ID, "DMV Triage", "OpenClaw", "DMV-TRIAGE-001", new Date().toISOString());
  }

  listAgents() {
    return this.db.prepare(`
      SELECT id, name, type, status, license_id AS licenseId, updated_at AS updatedAt
      FROM agents ORDER BY name
    `).all();
  }

  getAgent(id) {
    return this.db.prepare(`
      SELECT id, name, type, status, license_id AS licenseId, updated_at AS updatedAt
      FROM agents WHERE id = ?
    `).get(id);
  }

  setStatus(id, status) {
    if (!["authorized", "suspended"].includes(status)) throw new Error("Invalid agent status");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const update = this.db.prepare("UPDATE agents SET status = ?, updated_at = ? WHERE id = ?")
        .run(status, new Date().toISOString(), id);
      if (!update.changes) throw new RegistryAccessError("Agent not found", 404);
      if (status === "suspended") {
        this.db.prepare("DELETE FROM resource_tokens WHERE agent_id = ?").run(id);
      }
      const agent = this.getAgent(id);
      this.db.exec("COMMIT");
      return agent;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  issueResourceToken(agentId) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const agent = this.getAgent(agentId);
      if (!agent) throw new RegistryAccessError("Agent not found", 404);
      if (agent.status !== "authorized") throw new RegistryAccessError("Agent is suspended", 403);
      const token = randomBytes(32).toString("base64url");
      const expiresAt = Date.now() + RESOURCE_TOKEN_LIFETIME_MS;
      this.db.prepare("DELETE FROM resource_tokens WHERE expires_at <= ?").run(Date.now());
      this.db.prepare("INSERT INTO resource_tokens (token_hash, agent_id, expires_at) VALUES (?, ?, ?)")
        .run(tokenHash(token), agentId, expiresAt);
      this.db.exec("COMMIT");
      return { token, expiresAt };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  authorizeResourceToken(token) {
    if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    return this.db.prepare(`
      SELECT agents.id AS agentId, resource_tokens.expires_at AS expiresAt
      FROM resource_tokens JOIN agents ON agents.id = resource_tokens.agent_id
      WHERE resource_tokens.token_hash = ? AND resource_tokens.expires_at > ?
        AND agents.status = 'authorized'
    `).get(tokenHash(token), Date.now()) || null;
  }

  beginRun(agentId) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const agent = this.getAgent(agentId);
      if (!agent) throw new RegistryAccessError("Agent not found", 404);
      if (agent.status !== "authorized") throw new RegistryAccessError("Agent is suspended; new DMV-managed runs are blocked", 403);
      const id = randomUUID();
      this.db.prepare("INSERT INTO triage_runs (id, agent_id, status, started_at) VALUES (?, ?, 'running', ?)")
        .run(id, agentId, new Date().toISOString());
      this.db.exec("COMMIT");
      return id;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  completeRun(id, result) {
    const update = this.db.prepare(`
      UPDATE triage_runs
      SET status = 'verified', finished_at = ?, sandbox = ?, alert_id = ?, denied_target = ?, handoff = ?
      WHERE id = ? AND status = 'running'
    `).run(new Date().toISOString(), result.sandbox, result.alert.id, result.deniedTarget, result.handoff, id);
    if (update.changes !== 1) throw new Error("Could not complete the registry run");
  }

  failRun(id, error) {
    const update = this.db.prepare(`
      UPDATE triage_runs SET status = 'failed', finished_at = ?, error = ?
      WHERE id = ? AND status = 'running'
    `).run(new Date().toISOString(), error.message, id);
    if (update.changes !== 1) throw new Error("Could not record the failed registry run");
  }

  listRuns() {
    return this.db.prepare(`
      SELECT id, agent_id AS agentId, status, started_at AS startedAt, finished_at AS finishedAt,
        sandbox, alert_id AS alertId, denied_target AS deniedTarget, handoff, error
      FROM triage_runs ORDER BY started_at DESC, rowid DESC LIMIT 100
    `).all();
  }

  close() {
    this.db.close();
  }
}

let registry;
export function getRegistry() {
  if (!registry) {
    registry = new Registry(process.env.AGENT_DMV_DB_PATH || path.join(root, "data", "registry.sqlite"));
  }
  return registry;
}
