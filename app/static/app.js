// Quantum-Safe Banking demo page. Plain JavaScript, no framework, no network calls except to this server.
"use strict";

const CHECKS = ["conventional", "lenient", "strict"];

const ALG_NAMES = { "ecdsa-p384": "ECDSA P-384", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87" };
const algName = (id) => ALG_NAMES[id] || id;
const KINDS = {}; // filled from GET /api/policy
const kindOf = (id) => KINDS[id] || (id.startsWith("ecdsa") ? "conventional" : "post-quantum");
let policyState = null; // the last GET /api/policy answer

const CASES = {
  genuine: { title: "Genuine payment", text: "The customer signed with both keys and sent it through the encrypted channel." },
  alter: { title: "Alter", text: "The attacker changed the amount on the genuine payment to ₹50 lakh and kept its signatures." },
  forge: { title: "Forge", text: "The attacker wrote a new ₹50 lakh payment to their own account, signed it with the stolen conventional key, and attached the old post-quantum signature." },
  strip: { title: "Strip a signature", text: "The same forgery, but the attacker removed the post-quantum signature they cannot make." },
  replay: { title: "Replay", text: "The attacker sent the genuine payment again, byte for byte." },
};

// A plain sentence for every reason code.
function explainReason(reason) {
  const [code, alg] = reason.split(":");
  const kind = alg ? kindOf(alg) : "";
  switch (code) {
    case "DECRYPT_FAILED": return "The bank could not decrypt the message: it was damaged or not encrypted to this bank.";
    case "MALFORMED": return "The decrypted message is not a valid payment.";
    case "POLICY_INVALID": return "The bank's policy file is missing or invalid, so every payment is refused.";
    case "MISSING_SIGNATURE": return `The ${kind} signature is missing.`;
    case "UNKNOWN_KEY": return `The bank has no registered ${kind} key for this account.`;
    case "BAD_SIGNATURE": return `The ${kind} signature does not match this payment.`;
    case "REPLAY": return "This payment was already processed: its one-time number has been used.";
    case "INTERNAL_ERROR": return "The bank hit an internal error and refused the payment to stay safe.";
    default: return "The payment was refused.";
  }
}

function explainAccept(check, attack, kase) {
  if (!attack) {
    return {
      conventional: "The conventional signature is valid.",
      lenient: "Every signature present is valid.",
      strict: "Every required signature is present and valid, and the payment is new.",
    }[check];
  }
  if (kase === "replay") return "Accepted again: this check looks at signatures only, so it cannot spot a replay.";
  if (check === "conventional") return "The attacker's payment was accepted: the conventional signature is valid because the attacker has the key.";
  if (check === "lenient") return "The attacker's payment was accepted: every signature present is valid, and nothing noticed the missing one.";
  return "The attacker's payment was accepted.";
}

// Amounts stay strings; format with Indian digit grouping without converting to a float.
function formatINR(amount) {
  const [whole, paise = "00"] = String(amount).split(".");
  const last3 = whole.slice(-3);
  const rest = whole.slice(0, -3).replace(/\B(?=(\d{2})+(?!\d))/g, ",");
  return "₹" + (rest ? rest + "," : "") + last3 + "." + paise;
}

const timeOf = (iso) => (iso ? iso.slice(11, 19) : "");

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  return node;
}

async function api(method, path, body) {
  const response = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join("; ") : data.detail;
    throw new Error(detail || `Request failed (${response.status})`);
  }
  return data;
}

function showError(message) {
  const box = document.getElementById("error");
  box.textContent = message || "";
  box.hidden = !message;
}

function setAttacksEnabled(enabled) {
  document.querySelectorAll("[data-attack]").forEach((b) => { b.disabled = !enabled; });
}

// ---------------------------------------------------------------- rendering

function renderCase(result) {
  const info = CASES[result.case];
  const t = result.txn || {};
  const box = document.getElementById("case");
  box.replaceChildren(
    el("span", { class: "case-tag" + (result.case === "genuine" ? "" : " attack-case") }, info.title),
    el("span", { class: "case-meta" }, `${t.id || "—"}  ·  ${t.from || ""} → ${t.to || ""}  ·  ${t.amount ? formatINR(t.amount) : ""}`),
    el("span", { class: "case-text" }, info.text),
  );
}

function renderVerdicts(result) {
  const attack = result.case !== "genuine";
  for (const check of CHECKS) {
    const v = result.verdicts[check];
    const column = document.querySelector(`.column[data-check="${check}"]`);
    const good = attack ? !v.accepted : v.accepted;
    const word = v.accepted ? (attack ? "Fooled" : "Accepted") : "Rejected";
    column.classList.remove("good", "bad");
    column.classList.add(good ? "good" : "bad");

    column.querySelector(".scope")?.remove();
    if (result.case === "replay" && check !== "strict") {
      column.querySelector(".sub").after(el("p", { class: "scope" }, "Signature check only"));
    }
    const verdict = column.querySelector(".verdict");
    verdict.textContent = word;
    verdict.className = "verdict " + (good ? "good" : "bad");
    column.querySelector(".code").textContent = v.reason || "";
    column.querySelector(".explain").textContent = v.accepted ? explainAccept(check, attack, result.case) : explainReason(v.reason);
  }
}

function stepLabel(name) {
  if (name.startsWith("Verify ")) {
    const alg = name.slice(7);
    return { num: kindOf(alg) === "conventional" ? "6" : "7", text: `Verify ${algName(alg)}` };
  }
  return {
    "Decrypt": { num: "4", text: "Decrypt envelope" },
    "Parse": { num: "4", text: "Read payment" },
    "Policy": { num: "5", text: "Load bank policy" },
    "Signatures present": { num: "5", text: "All required signatures present" },
    "Keys registered": { num: "6–7", text: "Sender's keys registered" },
    "Nonce unused": { num: "8", text: "Nonce unused (no replay)" },
  }[name] || { num: "", text: name };
}

// Each item carries its real outcome in data-outcome ("ok" or "fail"); the replay reveals it.
function stepItems(result) {
  const items = result.steps.map((step) => {
    const label = stepLabel(step.name);
    return el("li", { class: "pending", "data-outcome": step.ok ? "ok" : "fail" },
      el("span", { class: "num" }, label.num), el("span", { class: "label" }, label.text),
      el("span", { class: "mark" }, step.ok ? "" : "Stopped here"));
  });
  const strict = result.verdicts.strict;
  items.push(el("li", { class: "final pending", "data-outcome": strict.accepted ? "ok" : "fail" },
    el("span", { class: "num" }, "→"),
    el("span", { class: "label" }, strict.accepted ? "Written to the ledger" : "Reason logged"),
    el("span", { class: "mark" }, strict.accepted ? "Accepted" : "Rejected")));
  return items;
}

const revealStep = (item) => { item.classList.remove("pending", "checking"); item.classList.add(item.dataset.outcome); };

function renderSteps(result) {
  const items = stepItems(result);
  items.forEach(revealStep);
  document.getElementById("steps").replaceChildren(...items);
}

async function refreshRecords() {
  const [ledger, rejections] = await Promise.all([api("GET", "/api/ledger"), api("GET", "/api/rejections")]);

  const ledgerRows = ledger.map((row) => {
    let txn = {};
    try { txn = JSON.parse(row.body).txn || {}; } catch { /* show what we can */ }
    return el("tr", {}, el("td", {}, row.id), el("td", { class: "id" }, row.txn_id),
      el("td", { class: "id" }, `${txn.from} → ${txn.to}`),
      el("td", { class: "num" }, formatINR(txn.amount)), el("td", { class: "id" }, timeOf(row.accepted_at)));
  });
  document.getElementById("ledger").replaceChildren(
    ...(ledgerRows.length ? ledgerRows : [el("tr", {}, el("td", { class: "empty", colspan: "5" }, "No accepted payments yet."))]));

  const rejectionRows = rejections.map((row) =>
    el("tr", {}, el("td", {}, row.id), el("td", { class: "id" }, row.txn_id || "—"),
      el("td", {}, el("span", { class: "reason-code" }, row.reason), el("br"), explainReason(row.reason)),
      el("td", { class: "id" }, timeOf(row.received_at))));
  document.getElementById("rejections").replaceChildren(
    ...(rejectionRows.length ? rejectionRows : [el("tr", {}, el("td", { class: "empty", colspan: "4" }, "No rejections yet."))]));
  document.getElementById("records-count").textContent =
    `· ${ledger.length} accepted · ${rejections.length} rejected`;
}

// ---------------------------------------------------------------- live cryptography (real bytes from the server)

const short = (hex, n = 16) => (hex ? hex.slice(0, n) : "");

function renderEvidence(result) {
  const ev = result.evidence;
  if (!ev) return clearEvidence();
  const attack = result.case !== "genuine";
  document.getElementById("evidence-intro").replaceChildren(
    "Real bytes from this ", el("strong", {}, attack ? "attacker's message" : "payment"),
    `, produced and checked live by cryptography ${ev.library.cryptography} on ${ev.library.openssl}. ` +
    "They change on every click.");
  document.getElementById("ev-signed").textContent = ev.signed_text;
  document.getElementById("ev-digest").textContent = ev.signed_sha256;

  const sigRows = ev.signatures.map((s) => el("tr", {},
    el("td", {}, algName(s.alg), el("span", { class: "fingerprint" }, s.kind)),
    el("td", { class: "num" }, bytes(s.bytes)),
    el("td", {}, el("span", { class: "hex", title: `first ${s.head.length / 2} and last ${s.tail.length / 2} bytes` },
      `${s.head.slice(0, 16)}…${s.tail.slice(-8)}`)),
    el("td", {}, s.public_key_sha256
      ? el("span", {}, `${bytes(s.public_key_bytes)}`, el("span", { class: "fingerprint" }, `SHA-256 ${short(s.public_key_sha256, 24)}…`))
      : "none registered"),
    el("td", {}, el("span", { class: "chip " + (s.verifies ? "yes" : "no") }, s.verifies ? "Verifies" : "Does not verify")),
  ));
  const policy = policyState && policyState.valid ? policyState.required : [];
  for (const alg of policy) {
    if (!ev.signatures.some((s) => s.alg === alg)) {
      sigRows.push(el("tr", {}, el("td", {}, algName(alg), el("span", { class: "fingerprint" }, kindOf(alg))),
        el("td", { class: "num" }, "—"), el("td", {}, "missing: the attacker removed it"), el("td", {}, ""),
        el("td", {}, el("span", { class: "chip no" }, "Missing"))));
    }
  }
  document.getElementById("ev-sigs").replaceChildren(...sigRows);

  const env = ev.envelope;
  const parts = [
    ["ML-KEM-768 ciphertext", env.kem_ct_bytes, env.kem_ct],
    ["X25519 one-time public key", env.eph_pub_bytes, env.eph_pub],
    ["AES-256-GCM nonce", env.iv_bytes, env.iv],
    ["Encrypted payment (AES-256-GCM)", env.body_bytes, env.body],
    ["Whole envelope", env.bytes, ""],
  ];
  document.getElementById("ev-envelope").replaceChildren(...parts.map(([name, size, excerpt]) => el("tr", {},
    el("td", {}, name), el("td", { class: "num" }, size == null ? "—" : bytes(size)),
    el("td", {}, el("span", { class: "hex" }, excerpt ? excerpt + "…" : "")))));
  document.getElementById("ev-plaintext").replaceChildren(
    "Amount, accounts or nonce readable in the envelope? ",
    el("span", { class: "chip " + (env.plaintext_visible ? "no" : "yes") }, env.plaintext_visible ? "Yes" : "No"));
  document.getElementById("evidence-body").hidden = false;
}

function clearEvidence() {
  document.getElementById("evidence-intro").textContent = "Send a payment to see the real bytes it produces.";
  document.getElementById("evidence-body").hidden = true;
}

// ---------------------------------------------------------------- tabs

const TABS = [...document.querySelectorAll('[role="tab"]')];

function selectTab(tab) {
  for (const t of TABS) {
    const on = t === tab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
  }
}

TABS.forEach((tab, i) => {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const next = TABS[(i + step + TABS.length) % TABS.length];
    selectTab(next);
    next.focus();
  });
});

// ---------------------------------------------------------------- sizes and timings (measured by the server)

const bytes = (n) => Number(n).toLocaleString("en-IN") + " bytes";
const ms = (n) => (n < 10 ? n.toFixed(2) : n.toFixed(1)) + " ms";

function renderMeasured(result) {
  const sizes = result.sizes || { signatures: {} };
  const t = result.timings_ms || {};
  const sign = t.sign || {};
  const verify = t.verify || {};
  const attack = result.case !== "genuine";
  const rank = (alg) => (kindOf(alg) === "conventional" ? 0 : 1);
  const algs = Object.keys(sizes.signatures).sort((a, b) => rank(a) - rank(b));

  const rows = algs.map((alg) => el("tr", {},
    el("td", {}, `${algName(alg)} signature (${kindOf(alg)})`),
    el("td", { class: "num" }, bytes(sizes.signatures[alg])),
    el("td", {}, alg in sign ? `${ms(sign[alg])} to sign` : (attack ? "made or copied by the attacker" : "—")),
    el("td", {}, alg in verify ? `${ms(verify[alg])} to verify` : "not verified: stopped earlier"),
  ));
  rows.push(el("tr", {},
    el("td", {}, "Encrypted envelope (the whole payment)"),
    el("td", { class: "num" }, bytes(sizes.envelope)),
    el("td", {}, "encrypt" in t ? `${ms(t.encrypt)} to encrypt` : (attack ? "made by the attacker" : "—")),
    el("td", {}, "decrypt" in t ? `${ms(t.decrypt)} to decrypt` : "—"),
  ));
  document.getElementById("measured-rows").replaceChildren(...rows);

  const conv = algs.find((a) => kindOf(a) === "conventional");
  const pq = algs.find((a) => kindOf(a) === "post-quantum");
  const summary = document.getElementById("measured-summary");
  if (conv && pq) {
    const times = Math.round(sizes.signatures[pq] / sizes.signatures[conv]);
    summary.textContent = `The ${algName(pq)} signature is about ${times} times the size of the ${algName(conv)} signature.`;
  } else {
    summary.textContent = pq || conv ? `Only the ${algName(pq || conv)} signature was sent.` : "";
  }
}

function clearMeasured() {
  document.getElementById("measured-rows").replaceChildren(
    el("tr", {}, el("td", { class: "empty", colspan: "4" }, "Send a payment to measure it.")));
  document.getElementById("measured-summary").textContent = "";
}

// ---------------------------------------------------------------- the bank's policy (algorithm swap)

function policyNote(text, kind = "") {
  const note = document.getElementById("policy-note");
  note.textContent = text;
  note.className = "policy-note " + kind;
}

function renderPolicy(view) {
  policyState = view;
  for (const alg of view.algorithms) KINDS[alg.id] = alg.kind;
  const groups = ["conventional", "post-quantum"].map((kind) => view.algorithms.filter((a) => a.kind === kind));
  const chosen = groups.map((group) => (view.valid ? group.find((a) => view.required.includes(a.id)) : group[0]));

  const children = [];
  groups.forEach((group, i) => {
    if (i > 0) children.push(el("span", { class: "plus", "aria-hidden": "true" }, "+"));
    for (const alg of group) {
      const pressed = view.valid && chosen[i] && chosen[i].id === alg.id;
      const button = el("button", { class: "choice", type: "button", "aria-pressed": String(pressed),
        title: `${algName(alg.id)} (${alg.kind})`, "aria-label": `${algName(alg.id)}, ${alg.kind}` }, algName(alg.id));
      if (group.length === 1 && pressed) button.disabled = true; // nothing to swap to
      button.addEventListener("click", () => {
        const required = chosen.map((c, j) => (j === i ? alg.id : c && c.id));
        run(() => swapPolicy(required));
      });
      children.push(button);
    }
  });
  document.getElementById("policy-choices").replaceChildren(...children);

  document.getElementById("signs-with").textContent = view.valid
    ? view.required.map(algName).join(" and ")
    : "every algorithm in the bank's policy";
  if (!view.valid) {
    policyNote("The policy file is invalid, so every payment is refused. Choose an algorithm to repair it.", "warn");
  } else if (document.getElementById("policy-note").classList.contains("warn")) {
    policyNote("");
  }
}

async function refreshPolicy() {
  renderPolicy(await api("GET", "/api/policy"));
}

async function swapPolicy(required) {
  const before = policyState && policyState.valid ? policyState.required : null;
  const view = await api("PUT", "/api/policy", { required });
  renderPolicy(view);
  const changed = before && before.join() !== view.required.join();
  policyNote(changed
    ? `Policy is now ${view.required.map(algName).join(" + ")}. The next payment uses it, with no restart. ` +
      "Messages signed under the old policy are now rejected."
    : `Policy is ${view.required.map(algName).join(" + ")}.`, "done");
}

function render(result) {
  lastResult = result;
  renderCase(result);
  renderVerdicts(result);
  renderSteps(result);
  renderMeasured(result);
  renderEvidence(result);
}

// ---------------------------------------------------------------- step-by-step replay
// The real work takes a few milliseconds (see Size & time). After the server answers, the
// page replays the gateway's steps slowly so the audience can follow them; the page says so.

const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)");
const STEP_MS = 260;
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, REDUCED_MOTION.matches ? 0 : ms));
let lastResult = null;

function showChecking(caseName) {
  const info = CASES[caseName];
  document.getElementById("case").replaceChildren(
    el("span", { class: "case-tag" + (caseName === "genuine" ? "" : " attack-case") }, info.title),
    el("span", { class: "case-meta" }, "Sending to the bank…"),
    el("span", { class: "case-text" }, info.text));
  for (const check of CHECKS) {
    const column = document.querySelector(`.column[data-check="${check}"]`);
    column.classList.remove("good", "bad");
    column.querySelector(".scope")?.remove();
    const verdict = column.querySelector(".verdict");
    verdict.textContent = "Checking…";
    verdict.className = "verdict pending";
    column.querySelector(".code").textContent = "";
    column.querySelector(".explain").textContent = "";
  }
  document.getElementById("steps").replaceChildren(
    el("li", { class: "empty checking" }, el("span", { class: "mark" }), "Waiting for the gateway…"));
}

async function replay(result) {
  lastResult = result;
  renderCase(result);
  renderMeasured(result);
  renderEvidence(result);
  const items = stepItems(result);
  document.getElementById("steps").replaceChildren(...items);
  for (const item of items) {
    item.classList.remove("pending");
    item.classList.add("checking");
    await pause(STEP_MS);
    revealStep(item);
  }
  await pause(STEP_MS / 2);
  renderVerdicts(result);
}

function clearResults() {
  document.getElementById("case").replaceChildren(el("p", { class: "case-empty" }, "Send a genuine payment to begin."));
  for (const check of CHECKS) {
    const column = document.querySelector(`.column[data-check="${check}"]`);
    column.classList.remove("good", "bad");
    column.querySelector(".scope")?.remove();
    column.querySelector(".verdict").textContent = "Awaiting payment";
    column.querySelector(".verdict").className = "verdict";
    column.querySelector(".code").textContent = "";
    column.querySelector(".explain").textContent = "";
  }
  document.getElementById("steps").replaceChildren(el("li", { class: "empty" }, "No payment checked yet."));
  clearMeasured();
  clearEvidence();
}

// ---------------------------------------------------------------- actions

let busy = false;

async function run(action) {
  if (busy) return; // one action at a time, including its replay
  busy = true;
  showError("");
  document.body.classList.add("busy");
  try {
    await action();
  } catch (error) {
    showError(error.message);
    if (lastResult) render(lastResult); else clearResults();
  } finally {
    busy = false;
    document.body.classList.remove("busy");
    refreshRecords().catch((error) => showError(error.message));
    refreshPolicy().catch((error) => showError(error.message));
  }
}

document.getElementById("pay-form").addEventListener("submit", (event) => {
  event.preventDefault();
  run(async () => {
    showChecking("genuine");
    const result = await api("POST", "/api/pay", {
      to: document.getElementById("to").value,
      amount: document.getElementById("amount").value,
    });
    setAttacksEnabled(true);
    await replay(result);
  });
});

document.querySelectorAll("[data-attack]").forEach((button) => {
  button.addEventListener("click", () => run(async () => {
    showChecking(button.dataset.attack);
    await replay(await api("POST", `/api/attack/${button.dataset.attack}`));
  }));
});

document.getElementById("reset").addEventListener("click", () => run(async () => {
  await api("POST", "/api/reset");
  lastResult = null;
  clearResults();
  setAttacksEnabled(false);
  policyNote("Demo reset: default policy restored.", "done");
}));

refreshRecords().catch((error) => showError(error.message));
refreshPolicy().catch((error) => showError(error.message));
