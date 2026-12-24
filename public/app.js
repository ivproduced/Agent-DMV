const state = { agents: [] };

const $ = (selector) => document.querySelector(selector);

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[character]);
}

async function api(path, options) {
  const response = await fetch(path, options);
  const body = await response.json();
  if (!response.ok) throw new Error(body.detail ? `${body.error}: ${body.detail}` : body.error || "Request failed");
  return body;
}

function time(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function toast(message) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.add("show");
  window.setTimeout(() => element.classList.remove("show"), 2400);
}

async function refreshStatus() {
  const status = await api("/api/status");
  $("#agentCount").textContent = status.agentCount;
  $("#authorizedCount").textContent = status.authorizedCount;
  $("#denialCount").textContent = status.denialCount;
}

async function refreshAgents() {
  const { agents } = await api("/api/agents");
  state.agents = agents;

  $("#agentRows").innerHTML = agents.map(agent => `
    <tr>
      <td class="agent-name"><strong>${escapeHtml(agent.name)}</strong><span>${escapeHtml(agent.type)} · ${escapeHtml(agent.id)}</span></td>
      <td>${escapeHtml(agent.licenseId)}</td>
      <td><span class="badge ${escapeHtml(agent.status)}">${escapeHtml(agent.status)}</span></td>
      <td><button class="suspend" data-agent-id="${escapeHtml(agent.id)}" data-action="${agent.status === "suspended" ? "reinstate" : "suspend"}">${agent.status === "suspended" ? "Reinstate" : "Suspend"}</button></td>
    </tr>
  `).join("");

  $("#agentSelect").innerHTML = agents.map(agent =>
    `<option value="${escapeHtml(agent.id)}">${escapeHtml(agent.name)} — ${escapeHtml(agent.status)}</option>`
  ).join("");
}

async function refreshAudit() {
  const { events } = await api("/api/audit");
  $("#auditFeed").innerHTML = events.length ? events.map(event => `
    <div class="audit-item">
      <code>${time(event.timestamp)}</code>
      <strong>${escapeHtml(event.kind.replaceAll("-", " "))}</strong>
      <span>${escapeHtml(event.outcome.toUpperCase())} · ${escapeHtml(event.detail)}</span>
    </div>
  `).join("") : '<div class="empty">Events will appear here.</div>';
}

async function processAlert() {
  const { alert } = await api("/api/alerts");
  const feed = $("#alertFeed");
  if (feed.querySelector(".empty")) feed.innerHTML = "";
  feed.insertAdjacentHTML("afterbegin", `
    <div class="alert-item">
      <span class="severity ${alert.severity}">${alert.severity}</span>
      <div><strong>${alert.type}</strong><span>${alert.source} · ${alert.detail}</span></div>
      <span>${time(alert.timestamp)}</span>
    </div>
  `);
  await refreshAudit();
  toast("Synthetic alert ingested");
}

async function evaluateAction() {
  const agentId = $("#agentSelect").value;
  const action = $("#actionSelect").value;
  try {
    const { result } = await api("/api/actions/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Agent-DMV": "1" },
      body: JSON.stringify({ agentId, action })
    });
    const decision = $("#decision");
    decision.className = `decision ${result.decision}`;
    decision.innerHTML = `<div><strong>${result.decision}</strong><small>${result.reason}</small></div>`;
    await refreshAgents();
    await refreshStatus();
    await refreshAudit();
    toast(result.decision === "allow" ? "Action authorized" : "Policy denied");
  } catch (error) {
    toast(error.message);
  }
}

async function updateAgentStatus(agentId, action) {
  try {
    await api(`/api/agents/${encodeURIComponent(agentId)}/${action}`, { method: "POST", headers: { "X-Agent-DMV": "1" } });
    await Promise.all([refreshAgents(), refreshStatus(), refreshAudit()]);
    toast(action === "suspend" ? "New runs blocked; resource credentials revoked" : "Agent reinstated");
  } catch (error) {
    toast(error.message);
  }
}

async function refreshRuns() {
  const { runs } = await api("/api/runs");
  const history = $("#runHistory");
  history.replaceChildren();
  if (!runs.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No agent runs yet.";
    history.append(empty);
    return;
  }
  for (const run of runs) {
    const item = document.createElement("details");
    item.className = "run-item";
    const summary = document.createElement("summary");
    summary.textContent = `${new Date(run.startedAt).toLocaleString()} · ${run.agentId} · ${run.status}` +
      (run.sandbox ? ` · ${run.sandbox}` : "");
    const details = document.createElement("pre");
    details.textContent = [
      `Run: ${run.id}`,
      run.alertId && `Alert: ${run.alertId}`,
      run.deniedTarget && `OpenShell denied: ${run.deniedTarget}:443`,
      run.handoff && `Agent handoff (review before acting):\n${run.handoff}`,
      run.error && `Error: ${run.error}`,
      run.status === "running" && "Completion is unknown if the app stopped during this run."
    ].filter(Boolean).join("\n\n");
    item.append(summary, details);
    history.append(item);
  }
}

async function runRealProof() {
  const button = $("#realProofButton");
  button.disabled = true;
  button.textContent = "Running proof...";
  try {
    const proof = await api("/api/openshell/prove", { method: "POST", headers: { "X-Agent-DMV": "1" } });
    const feed = $("#alertFeed");
    if (feed.querySelector(".empty")) feed.innerHTML = "";
    const item = document.createElement("div");
    item.className = "alert-item";
    const label = document.createElement("span");
    label.className = "severity low";
    label.textContent = `GET ${proof.readStatus}`;
    const details = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = "OpenShell network proof";
    const description = document.createElement("span");
    description.textContent = `${proof.sandbox}: read allowed; connection to ${proof.deniedTarget}:443 denied by OpenShell`;
    details.append(title, description);
    const result = document.createElement("span");
    result.textContent = "verified";
    item.append(label, details, result);
    feed.prepend(item);
    await refreshAudit();
    toast("Real OpenShell proof verified");
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Run live proof";
  }
}

async function runAgentTriage() {
  const button = $("#triageButton");
  const output = $("#triageResult");
  button.disabled = true;
  button.textContent = "Running agent...";
  output.textContent = "Running OpenClaw and checking OpenShell logs...";
  try {
    const result = await api("/api/triage", { method: "POST", headers: { "X-Agent-DMV": "1" } });
    output.textContent = `Agent: ${result.agentId}\nRun: ${result.runId}\nSandbox: ${result.sandbox}\nOpenShell denied: ${result.deniedTarget}:443\n` +
      `Diagnostic state: ${result.runDir}\n\nAgent handoff (review before acting):\n${result.handoff}`;
    await refreshAudit();
    toast("Agent triage verified");
  } catch (error) {
    output.textContent = error.message;
    toast("Agent triage failed");
  } finally {
    button.disabled = false;
    button.textContent = "Run agent triage";
    await refreshRuns().catch(error => toast(error.message));
  }
}

async function verifyGatewayAccess() {
  const button = $("#gatewayButton");
  const output = $("#gatewayResult");
  button.disabled = true;
  output.textContent = "Checking the DMV client and an unauthenticated sandbox request...";
  try {
    const result = await api("/api/gateway/verify", { method: "POST", headers: { "X-Agent-DMV": "1" } });
    output.textContent = `Gateway: ${result.gateway}\nDMV client: ${result.principal} (mTLS)\n` +
      "Unauthenticated sandbox creation: rejected\n\nThis does not restrict other gateways or access by the same OS user.";
    await refreshAudit();
    toast("Gateway access verified");
  } catch (error) {
    output.textContent = error.message;
    toast("Gateway verification failed");
  } finally {
    button.disabled = false;
  }
}

async function verifyResourceAccess() {
  const button = $("#resourceButton");
  const output = $("#resourceResult");
  button.disabled = true;
  output.textContent = "Testing protected-resource requests from two OpenShell sandboxes...";
  try {
    const result = await api("/api/resource/prove", { method: "POST", headers: { "X-Agent-DMV": "1" } });
    const agent = result.state === "authorized"
      ? `Registered workload credential: HTTP ${result.agentStatus} (allowed)\nExpires: ${new Date(result.expiresAt).toLocaleTimeString()}`
      : `Suspended workload: new credential denied\n` +
        (result.revokedStatus === null
          ? "Previously issued credential: not tested (run once while authorized first)"
          : `Previously issued credential: HTTP ${result.revokedStatus} (revoked)`);
    output.textContent = `${agent}\nUncredentialed shadow sandbox: HTTP ${result.shadowStatus} (denied)\n\n` +
      "These are sandbox test clients, not OpenClaw. Tokens are bearer credentials; same-user or credential theft can bypass this demo.";
    await refreshAudit();
    toast("Protected resource checks passed");
  } catch (error) {
    output.textContent = error.message;
    toast("Protected resource check failed");
  } finally {
    button.disabled = false;
  }
}

$("#newAlertButton").addEventListener("click", processAlert);
$("#evaluateButton").addEventListener("click", evaluateAction);
$("#realProofButton").addEventListener("click", runRealProof);
$("#triageButton").addEventListener("click", runAgentTriage);
$("#gatewayButton").addEventListener("click", verifyGatewayAccess);
$("#resourceButton").addEventListener("click", verifyResourceAccess);
$("#resetButton").addEventListener("click", () => location.reload());
$("#agentRows").addEventListener("click", (event) => {
  const button = event.target.closest("[data-agent-id]");
  if (button) updateAgentStatus(button.dataset.agentId, button.dataset.action);
});

Promise.all([refreshStatus(), refreshAgents(), refreshAudit(), refreshRuns()]).catch(error => toast(error.message));
