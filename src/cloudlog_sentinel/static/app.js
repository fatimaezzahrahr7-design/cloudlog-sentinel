"use strict";

(() => {
  const MAX_REQUEST_BYTES = 1_048_576;
  const editor = document.querySelector("#log-input");
  const fileInput = document.querySelector("#file-input");
  const analyzeButton = document.querySelector("#analyze-button");
  const clearButton = document.querySelector("#clear-button");
  const exportButton = document.querySelector("#export-button");
  const inputError = document.querySelector("#input-error");
  const sizeIndicator = document.querySelector("#size-indicator");
  const lineCount = document.querySelector("#line-count");
  const fileLabel = document.querySelector("#file-label");
  const dropZone = document.querySelector("#drop-zone");
  const results = document.querySelector("#results-content");
  const serviceState = document.querySelector("#service-state");
  let latestReport = null;

  const node = (tag, className, text) => {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = String(text);
    return element;
  };

  const requestBody = () => JSON.stringify({ log_text: editor.value });
  const requestBytes = () => new TextEncoder().encode(requestBody()).byteLength;
  const humanBytes = (amount) => amount < 1024 ? `${amount} B` : `${(amount / 1024).toFixed(1)} KiB`;

  function updateEditorMeta() {
    const bytes = requestBytes();
    sizeIndicator.textContent = `${humanBytes(bytes)} / 1 MiB`;
    sizeIndicator.classList.toggle("is-over-limit", bytes > MAX_REQUEST_BYTES);
    lineCount.textContent = editor.value ? String(editor.value.split("\n").length) : "0";
    analyzeButton.disabled = bytes > MAX_REQUEST_BYTES;
    if (bytes > MAX_REQUEST_BYTES) {
      showInputError("This request exceeds the 1 MiB service limit. Remove some content before analyzing.", "size");
    } else if (inputError.dataset.kind === "size") {
      hideInputError();
    }
  }

  function showInputError(message, kind = "input") {
    inputError.textContent = message;
    inputError.hidden = false;
    inputError.dataset.kind = kind;
  }

  function hideInputError() {
    inputError.textContent = "";
    inputError.hidden = true;
    delete inputError.dataset.kind;
  }

  function setLoading(isLoading) {
    analyzeButton.disabled = isLoading || requestBytes() > MAX_REQUEST_BYTES;
    analyzeButton.querySelector(".button-label").textContent = isLoading ? "Analyzing…" : "Analyze logs";
    analyzeButton.setAttribute("aria-busy", String(isLoading));
  }

  function resetResults() {
    latestReport = null;
    exportButton.hidden = true;
    results.replaceChildren();
    const empty = node("div", "empty-state");
    empty.append(node("span", "empty-index", "A / 01"));
    const copy = node("div");
    copy.append(node("h3", "", "Nothing under review."));
    copy.append(node("p", "", "Your findings will take shape here after an analysis."));
    empty.append(copy, node("span", "empty-mark", "↘"));
    results.append(empty);
  }

  function appendSummary(report) {
    const summary = report.summary;
    const wrapper = node("div", "report-summary");
    [
      [summary.total_events, "EVENTS PARSED"],
      [summary.incident_count, "INCIDENTS"],
      [summary.skipped_lines, "LINES SKIPPED"],
    ].forEach(([value, label]) => {
      const cell = node("div", "summary-cell");
      cell.append(node("span", "summary-value", value), node("span", "summary-label", label));
      wrapper.append(cell);
    });
    results.append(wrapper);
    if (summary.time_range) {
      results.append(node("p", "analysis-note", `Observed ${summary.time_range.start} — ${summary.time_range.end}`));
    }
  }

  function severityClass(severity) {
    const allowed = ["critical", "high", "medium", "low"];
    const normalized = String(severity || "").toLowerCase();
    return allowed.includes(normalized) ? `severity--${normalized}` : "severity--low";
  }

  function renderIncidentDetail(incident, host) {
    host.replaceChildren();
    const top = node("div", "detail-topline");
    top.append(node("span", "detail-id", incident.id));
    top.append(node("span", `severity-badge ${severityClass(incident.severity)}`, incident.severity));
    top.append(node("span", "detail-rule", incident.rule));
    host.append(top);
    host.append(node("h3", "", incident.title));
    host.append(node("p", "detail-description", incident.description));

    const facts = node("dl", "detail-facts");
    [
      ["FIRST SEEN", incident.first_seen],
      ["LAST SEEN", incident.last_seen],
      ["DURATION", `${incident.duration_seconds} s`],
      ["EVENTS", incident.event_count],
      ["SOURCES", Array.isArray(incident.sources) ? incident.sources.join(", ") : ""],
    ].forEach(([label, value]) => {
      const item = node("div");
      item.append(node("dt", "", label), node("dd", "", value));
      facts.append(item);
    });
    host.append(facts);

    const evidenceHeading = node("p", "evidence-heading");
    evidenceHeading.append(node("span", "", "EVIDENCE"));
    evidenceHeading.append(node("span", "evidence-count", `${incident.evidence.length} SHOWN`));
    host.append(evidenceHeading);
    const evidence = node("ul", "evidence-list");
    incident.evidence.forEach((entry) => {
      const row = node("li", "evidence-row");
      const meta = node("div", "evidence-meta");
      meta.append(node("span", "", entry.timestamp), node("span", "evidence-level", entry.level), node("span", "", entry.location));
      row.append(meta, node("p", "evidence-message", entry.message));
      evidence.append(row);
    });
    host.append(evidence);

    const recommendation = node("div", "recommendation");
    recommendation.append(node("div", "recommendation-label", "RECOMMENDED ACTION"));
    recommendation.append(node("p", "", incident.recommendation));
    host.append(recommendation);
  }

  function renderIncidents(report) {
    results.replaceChildren();
    appendSummary(report);
    const incidents = Array.isArray(report.incidents) ? report.incidents : [];
    if (!incidents.length) {
      const clean = node("div", "clean-result");
      clean.append(node("span", "clean-mark", "✓"));
      const copy = node("div");
      copy.append(node("h3", "", "No incidents detected."));
      copy.append(node("p", "", "The submitted events did not meet any configured detection rule."));
      clean.append(copy);
      results.append(clean);
      return;
    }

    const layout = node("div", "incident-layout");
    const list = node("div", "incident-list");
    list.setAttribute("role", "group");
    list.setAttribute("aria-label", "Detected incidents");
    const detail = node("article", "incident-detail");
    detail.setAttribute("aria-label", "Selected incident details");

    incidents.forEach((incident, index) => {
      const button = node("button", "incident-item");
      button.type = "button";
      button.setAttribute("aria-pressed", String(index === 0));
      const stripe = node("span", `incident-stripe ${severityClass(incident.severity)}`);
      stripe.setAttribute("aria-hidden", "true");
      const copy = node("span", "incident-item-copy");
      const top = node("span", "incident-item-top");
      top.append(node("span", "incident-id", incident.id));
      top.append(node("span", `severity-badge ${severityClass(incident.severity)}`, incident.severity));
      copy.append(top, node("span", "incident-item-title", incident.title));
      copy.append(node("span", "incident-item-meta", `${incident.event_count} events · ${incident.rule}`));
      button.append(stripe, copy);
      button.addEventListener("click", () => {
        list.querySelectorAll(".incident-item").forEach((item) => item.setAttribute("aria-pressed", "false"));
        button.setAttribute("aria-pressed", "true");
        renderIncidentDetail(incident, detail);
      });
      list.append(button);
    });
    renderIncidentDetail(incidents[0], detail);
    layout.append(list, detail);
    results.append(layout);
  }

  async function analyze() {
    hideInputError();
    if (!editor.value.trim()) {
      showInputError("Add log text or choose a .log or .txt file to begin.");
      editor.focus();
      return;
    }
    const body = requestBody();
    if (new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
      showInputError("This request exceeds the 1 MiB service limit. Remove some content before analyzing.", "size");
      return;
    }

    const submittedLog = editor.value;
    setLoading(true);
    results.replaceChildren();
    const loading = node("div", "loading-state");
    loading.setAttribute("role", "status");
    loading.append(node("span", "loading-line"), node("span", "", "Reading events and applying detection rules…"));
    results.append(loading);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body,
      });
      const data = await response.json();
      if (!response.ok) {
        const detail = typeof data.detail === "string" ? data.detail : "The analysis request could not be completed.";
        throw new Error(detail);
      }
      if (!data || !data.summary || !Array.isArray(data.incidents)) {
        throw new Error("The analysis service returned an unrecognized report.");
      }
      if (editor.value !== submittedLog) return;
      latestReport = data;
      renderIncidents(data);
      exportButton.hidden = false;
      document.querySelector("#results-title").focus({ preventScroll: true });
    } catch (error) {
      results.replaceChildren();
      const failure = node("div", "clean-result error-result");
      failure.append(node("span", "clean-mark", "!"));
      const copy = node("div");
      copy.append(node("h3", "", "Analysis could not be completed."));
      copy.append(node("p", "", error instanceof Error ? error.message : "Check the service and try again."));
      failure.append(copy);
      results.append(failure);
      exportButton.hidden = true;
    } finally {
      setLoading(false);
    }
  }

  async function loadFile(file) {
    hideInputError();
    if (!file) return;
    if (!/\.(log|txt)$/i.test(file.name)) {
      showInputError("Choose a .log or .txt file.");
      fileInput.value = "";
      return;
    }
    if (file.size > MAX_REQUEST_BYTES) {
      showInputError("This file exceeds the 1 MiB request limit.", "size");
      fileInput.value = "";
      return;
    }
    try {
      editor.value = await file.text();
      fileLabel.textContent = file.name;
      fileInput.value = "";
      updateEditorMeta();
      resetResults();
      editor.focus();
    } catch (_error) {
      showInputError("This file could not be read. Try choosing it again.");
    }
  }

  function exportReport() {
    if (!latestReport) return;
    const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "cloudlog-sentinel-report.json";
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  editor.addEventListener("input", () => {
    if (fileLabel.textContent !== "untitled.log") fileLabel.textContent = "edited.log";
    hideInputError();
    updateEditorMeta();
    resetResults();
  });
  fileInput.addEventListener("change", () => loadFile(fileInput.files[0]));
  analyzeButton.addEventListener("click", analyze);
  exportButton.addEventListener("click", exportReport);
  clearButton.addEventListener("click", () => {
    editor.value = "";
    fileInput.value = "";
    fileLabel.textContent = "untitled.log";
    hideInputError();
    updateEditorMeta();
    resetResults();
    editor.focus();
  });

  ["dragenter", "dragover"].forEach((eventName) => dropZone.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropZone.classList.add("is-dragging");
  }));
  ["dragleave", "drop"].forEach((eventName) => dropZone.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropZone.classList.remove("is-dragging");
  }));
  dropZone.addEventListener("drop", (event) => loadFile(event.dataTransfer.files[0]));

  fetch("/api/health", { headers: { Accept: "application/json" } })
    .then((response) => response.ok ? response.json() : Promise.reject(new Error("offline")))
    .then((data) => {
      serviceState.classList.add(data.status === "ok" ? "is-online" : "is-offline");
      serviceState.querySelector("strong").textContent = data.status === "ok" ? "Service ready" : "Service issue";
    })
    .catch(() => {
      serviceState.classList.add("is-offline");
      serviceState.querySelector("strong").textContent = "Service unavailable";
    });

  updateEditorMeta();
})();
