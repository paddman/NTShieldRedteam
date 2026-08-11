"use strict";

const state = {
  profiles: [],
  selectedLevel: 1,
  lastResult: null,
  connected: false,
};

const $ = (id) => document.getElementById(id);
const elements = {
  apiKey: $("apiKey"),
  tenantId: $("tenantId"),
  operatorId: $("operatorId"),
  targetIp: $("targetIp"),
  authorizationRef: $("authorizationRef"),
  purpose: $("purpose"),
  customPorts: $("customPorts"),
  dryRun: $("dryRun"),
  approvalCode: $("approvalCode"),
  level5Ack: $("level5Ack"),
  profileGrid: $("profileGrid"),
  profileStatus: $("profileStatus"),
  operationStatus: $("operationStatus"),
  resultPanel: $("result-panel"),
  historyPanel: $("history-panel"),
  toast: $("toast"),
};

function apiHeaders() {
  return {
    "Content-Type": "application/json",
    "X-API-Key": elements.apiKey.value.trim(),
  };
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...apiHeaders(), ...(options.headers || {}) },
  });
  let payload;
  try {
    payload = await response.json();
  } catch {
    payload = { detail: `HTTP ${response.status}` };
  }
  if (!response.ok) {
    const detail = typeof payload.detail === "string" ? payload.detail : JSON.stringify(payload.detail || payload);
    throw new Error(detail);
  }
  return payload;
}

function setBusy(message, busy = true) {
  elements.operationStatus.textContent = message;
  elements.operationStatus.className = `operation-status${busy ? " busy" : ""}`;
  [$("connectButton"), $("previewButton"), $("runButton"), $("loadHistoryButton")]
    .forEach((button) => { button.disabled = busy; });
}

function setError(message) {
  elements.operationStatus.textContent = message;
  elements.operationStatus.className = "operation-status error";
  [$("connectButton"), $("previewButton"), $("runButton"), $("loadHistoryButton")]
    .forEach((button) => { button.disabled = false; });
}

function setReady(message = "พร้อมทำงาน") {
  elements.operationStatus.textContent = message;
  elements.operationStatus.className = "operation-status";
  [$("connectButton"), $("previewButton"), $("runButton"), $("loadHistoryButton")]
    .forEach((button) => { button.disabled = false; });
}

function toast(message, error = false) {
  elements.toast.textContent = message;
  elements.toast.className = `toast visible${error ? " error" : ""}`;
  window.clearTimeout(toast.timer);
  toast.timer = window.setTimeout(() => { elements.toast.className = "toast"; }, 3500);
}

async function connect() {
  if (!elements.apiKey.value.trim()) {
    setError("ต้องใส่ API key");
    return;
  }
  setBusy("กำลังตรวจสอบ control plane...");
  try {
    const [health, safety, profiles] = await Promise.all([
      fetch("/health").then((response) => response.json()),
      api("/v1/safety"),
      api("/v1/scan-profiles"),
    ]);
    state.profiles = profiles;
    state.connected = true;
    sessionStorage.setItem("ntshield-api-key", elements.apiKey.value.trim());
    renderProfiles();
    renderSafety(health, safety);
    $("connectionDot").className = "status-dot online";
    $("connectionText").textContent = `เชื่อมต่อ v${health.version}`;
    elements.profileStatus.textContent = `${profiles.length} profiles • max enabled L${safety.max_scan_level}`;
    setReady("เชื่อมต่อสำเร็จ");
    toast("Control plane พร้อมใช้งาน");
  } catch (error) {
    state.connected = false;
    $("connectionDot").className = "status-dot error";
    $("connectionText").textContent = "เชื่อมต่อไม่สำเร็จ";
    setError(`เชื่อมต่อไม่สำเร็จ: ${error.message}`);
    toast(error.message, true);
  }
}

function renderSafety(health, safety) {
  const kill = $("killSwitchBadge");
  kill.textContent = `Kill switch: ${safety.kill_switch ? "ACTIVE" : "OFF"}`;
  kill.className = `badge ${safety.kill_switch ? "bad" : "good"}`;
  const environment = $("environmentBadge");
  environment.textContent = `Environment: ${health.environment}`;
  environment.className = `badge ${health.environment === "lab" ? "good" : "bad"}`;
}

function renderProfiles() {
  elements.profileGrid.replaceChildren();
  for (const profile of state.profiles) {
    const card = document.createElement("article");
    card.className = `profile-card${profile.level === state.selectedLevel ? " selected" : ""}${profile.enabled_by_default ? "" : " disabled"}`;
    card.tabIndex = 0;
    card.setAttribute("role", "button");
    card.setAttribute("aria-label", profile.name);

    const stateLabel = document.createElement("span");
    stateLabel.className = "profile-state";
    stateLabel.textContent = profile.enabled_by_default ? "ENABLED" : "LOCKED";
    const level = document.createElement("div");
    level.className = "profile-level";
    level.textContent = `L${profile.level}`;
    const title = document.createElement("h3");
    title.textContent = profile.name.replace(/^Level \d+ — /, "");
    const description = document.createElement("p");
    description.textContent = profile.description;
    const meta = document.createElement("div");
    meta.className = "profile-meta";
    const ports = document.createElement("span");
    ports.textContent = `${profile.port_count.toLocaleString()} ports`;
    const risk = document.createElement("span");
    risk.className = `profile-risk ${profile.risk}`;
    risk.textContent = profile.risk;
    meta.append(ports, risk);
    card.append(stateLabel, level, title, description, meta);

    const choose = () => {
      state.selectedLevel = profile.level;
      renderProfiles();
      syncLevelControls();
    };
    card.addEventListener("click", choose);
    card.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        choose();
      }
    });
    elements.profileGrid.append(card);
  }
  syncLevelControls();
}

function syncLevelControls() {
  const level = state.selectedLevel;
  $("level5Ack").closest("label").style.opacity = level === 5 ? "1" : "0.45";
  $("level5Ack").disabled = level !== 5;
  if (level !== 5) $("level5Ack").checked = false;
}

function parsePorts(value) {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const ports = new Set();
  for (const token of trimmed.split(",")) {
    const part = token.trim();
    if (!part) continue;
    if (part.includes("-")) {
      const [rawStart, rawEnd] = part.split("-", 2);
      const start = Number(rawStart);
      const end = Number(rawEnd);
      if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end > 65535 || start > end) {
        throw new Error(`ช่วงพอร์ตไม่ถูกต้อง: ${part}`);
      }
      if (end - start > 10000) throw new Error("ช่วง custom ports ต่อรายการต้องไม่เกิน 10,001 พอร์ต");
      for (let port = start; port <= end; port += 1) ports.add(port);
    } else {
      const port = Number(part);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`พอร์ตไม่ถูกต้อง: ${part}`);
      ports.add(port);
    }
    if (ports.size > 65535) throw new Error("จำนวนพอร์ตเกินขีดจำกัด");
  }
  return Array.from(ports).sort((a, b) => a - b);
}

function buildPayload() {
  const payload = {
    tenant_id: elements.tenantId.value.trim(),
    operator_id: elements.operatorId.value.trim(),
    target_ip: elements.targetIp.value.trim(),
    level: state.selectedLevel,
    dry_run: elements.dryRun.checked,
  };
  const authorizationRef = elements.authorizationRef.value.trim();
  const purpose = elements.purpose.value.trim();
  const approvalCode = elements.approvalCode.value;
  const ports = parsePorts(elements.customPorts.value);
  if (authorizationRef) payload.authorization_ref = authorizationRef;
  if (purpose) payload.purpose = purpose;
  if (approvalCode) payload.approval_code = approvalCode;
  if (ports) payload.ports = ports;
  if (state.selectedLevel === 5 && elements.level5Ack.checked) {
    payload.level5_acknowledgement = "AUTHORIZED_LAB_FULL_SCAN";
  }
  return payload;
}

async function previewScan() {
  setBusy("กำลังประเมิน policy และ budget...");
  try {
    const preview = await api("/v1/scans/plan", {
      method: "POST",
      body: JSON.stringify(buildPayload()),
    });
    renderPreview(preview);
    setReady("Preview สำเร็จ");
  } catch (error) {
    setError(error.message);
    toast(error.message, true);
  }
}

async function runScan() {
  setBusy(elements.dryRun.checked ? "กำลังสร้าง signed plan..." : "กำลังสแกนภายใต้ budget ที่กำหนด...");
  try {
    const result = await api("/v1/scans/run", {
      method: "POST",
      body: JSON.stringify(buildPayload()),
    });
    state.lastResult = result;
    elements.approvalCode.value = "";
    renderResult(result);
    setReady(`เสร็จสิ้น: ${result.execution.status}`);
    toast(`Scan ${result.scan_id} ${result.execution.status}`);
  } catch (error) {
    setError(error.message);
    toast(error.message, true);
  }
}

function renderPreview(preview) {
  const pseudoResult = {
    scan_id: "preview",
    target_ip: preview.target_ip,
    plan: preview.plan,
    policy: preview.policy,
    dry_run: true,
    operator_summary: `Profile ${preview.plan.profile_name}: ${preview.plan.port_count.toLocaleString()} ports, concurrency ${preview.plan.max_concurrency}, duration cap ${preview.plan.max_duration_seconds}s, request budget ${preview.plan.request_budget}.`,
    execution: {
      status: "planned",
      scanned_port_count: 0,
      open_ports: [],
      findings: [],
      duration_ms: 0,
    },
    summary: {
      risk_score: 0,
      open_port_count: 0,
      finding_count: 0,
      severity_counts: {},
    },
  };
  renderResult(pseudoResult, true);
}

function renderResult(result, isPreview = false) {
  elements.resultPanel.classList.remove("hidden");
  $("resultTitle").textContent = isPreview ? `Preview: ${result.plan.profile_name}` : `${result.scan_id} • ${result.target_ip}`;
  const policy = $("policyBanner");
  policy.className = `policy-banner ${result.policy.allowed ? "allowed" : "blocked"}`;
  policy.textContent = `${result.policy.allowed ? "ALLOWED" : "BLOCKED"} • ${result.policy.code} • ${result.policy.reason}`;

  $("riskScore").textContent = result.summary.risk_score ?? 0;
  $("portsScanned").textContent = (result.execution.scanned_port_count ?? 0).toLocaleString();
  $("openPortCount").textContent = result.summary.open_port_count ?? 0;
  $("findingCount").textContent = result.summary.finding_count ?? 0;
  $("duration").textContent = (result.execution.duration_ms ?? 0).toLocaleString();
  $("operatorSummary").textContent = result.operator_summary || "ไม่มี summary";

  const ports = $("openPorts");
  ports.replaceChildren();
  if (!result.execution.open_ports?.length) {
    const empty = document.createElement("span");
    empty.className = "empty";
    empty.textContent = isPreview ? "Preview ไม่มี network activity" : "ไม่พบพอร์ตเปิดในขอบเขตที่ตรวจ";
    ports.append(empty);
  } else {
    for (const port of result.execution.open_ports) {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = `TCP/${port}`;
      ports.append(chip);
    }
  }

  const counts = result.summary.severity_counts || {};
  $("severitySummary").textContent = ["critical", "high", "medium", "low", "info"]
    .map((severity) => `${severity} ${counts[severity] || 0}`).join(" • ");

  const body = $("findingsBody");
  body.replaceChildren();
  const findings = result.execution.findings || [];
  if (!findings.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "empty";
    cell.textContent = isPreview ? "ยังไม่มี finding เพราะเป็น plan preview" : "ไม่มี finding จาก checks ที่ทำงาน";
    row.append(cell);
    body.append(row);
  } else {
    for (const finding of findings) {
      const row = document.createElement("tr");
      const severityCell = document.createElement("td");
      const severity = document.createElement("span");
      severity.className = `severity ${finding.severity}`;
      severity.textContent = finding.severity;
      severityCell.append(severity);
      const title = document.createElement("td");
      title.textContent = finding.title;
      const port = document.createElement("td");
      port.textContent = finding.port ? `${finding.protocol || "tcp"}/${finding.port}` : "-";
      const confidence = document.createElement("td");
      confidence.textContent = `${Math.round((finding.confidence || 0) * 100)}%`;
      const remediation = document.createElement("td");
      remediation.textContent = finding.remediation;
      row.append(severityCell, title, port, confidence, remediation);
      body.append(row);
    }
  }
  $("rawResult").textContent = JSON.stringify(result, null, 2);
  elements.resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function loadHistory() {
  setBusy("กำลังอ่าน scan history...");
  try {
    const tenant = encodeURIComponent(elements.tenantId.value.trim());
    const history = await api(`/v1/scans?tenant_id=${tenant}&limit=100`);
    renderHistory(history);
    setReady(`โหลด history ${history.length} รายการ`);
  } catch (error) {
    setError(error.message);
    toast(error.message, true);
  }
}

function renderHistory(history) {
  elements.historyPanel.classList.remove("hidden");
  const body = $("historyBody");
  body.replaceChildren();
  if (!history.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 8;
    cell.className = "empty";
    cell.textContent = "ยังไม่มี scan result ใน tenant นี้";
    row.append(cell);
    body.append(row);
  }
  for (const item of history) {
    const row = document.createElement("tr");
    for (const value of [
      item.scan_id,
      item.target_ip,
      `L${item.level}`,
      item.status,
      item.risk_score,
      item.open_port_count,
      item.finding_count,
      new Date(item.completed_at).toLocaleString(),
    ]) {
      const cell = document.createElement("td");
      cell.textContent = String(value);
      row.append(cell);
    }
    row.addEventListener("click", () => openStoredScan(item.scan_id));
    body.append(row);
  }
  elements.historyPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function openStoredScan(scanId) {
  setBusy(`กำลังโหลด ${scanId}...`);
  try {
    const result = await api(`/v1/scans/${encodeURIComponent(scanId)}`);
    state.lastResult = result;
    renderResult(result);
    setReady(`โหลด ${scanId} สำเร็จ`);
  } catch (error) {
    setError(error.message);
    toast(error.message, true);
  }
}

async function verifyAudit() {
  setBusy("กำลังตรวจ HMAC audit chain...");
  try {
    const result = await api("/v1/audit/verify");
    setReady(`Audit ${result.valid ? "valid" : "invalid"} • ${result.record_count} records`);
    toast(result.valid ? `Audit chain valid (${result.record_count} records)` : `Audit invalid at line ${result.error_line}`, !result.valid);
  } catch (error) {
    setError(error.message);
    toast(error.message, true);
  }
}

function exportResult() {
  if (!state.lastResult) {
    toast("ยังไม่มี scan result สำหรับ export", true);
    return;
  }
  const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `${state.lastResult.scan_id || "ntshield-preview"}.json`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function bindEvents() {
  $("connectButton").addEventListener("click", connect);
  $("previewButton").addEventListener("click", previewScan);
  $("runButton").addEventListener("click", runScan);
  $("loadHistoryButton").addEventListener("click", loadHistory);
  $("refreshHistoryButton").addEventListener("click", loadHistory);
  $("exportButton").addEventListener("click", exportResult);
  document.querySelectorAll("[data-scroll]").forEach((button) => {
    button.addEventListener("click", () => $(button.dataset.scroll)?.scrollIntoView({ behavior: "smooth" }));
  });
  document.querySelectorAll("[data-action='history']").forEach((button) => button.addEventListener("click", loadHistory));
  document.querySelectorAll("[data-action='audit']").forEach((button) => button.addEventListener("click", verifyAudit));
  elements.dryRun.addEventListener("change", () => {
    elements.approvalCode.disabled = elements.dryRun.checked;
    if (elements.dryRun.checked) elements.approvalCode.value = "";
  });
}

function bootstrap() {
  bindEvents();
  elements.approvalCode.disabled = true;
  const storedKey = sessionStorage.getItem("ntshield-api-key");
  if (storedKey) elements.apiKey.value = storedKey;
}

bootstrap();
