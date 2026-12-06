// CKKS-HAL-SSO Live 3-Zone Step-by-Step Zero-Trust Clinical Context Risk Simulator
// Strict DOM construction (textContent / createElement); zero innerHTML interpolation.

const state = {
  probeScenario: "normal_shift",
  useCustomSignals: false,
  customSignals: [],
  signalMeta: [],
  status: null,
  lastResult: null,
  currentStep: 1, // 1..5
  maxStep: 5,     // stops early at 2 (DPoP fail) or 4 (HAL fail)
  autoPlayTimer: null,
  sliderDebounce: null,
  runSeq: 0,
  activeInspectorTab: "tab-sso",
};

const $ = (id) => document.getElementById(id);

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

async function fetchJsonSafe(url, opts) {
  const resp = await fetch(url, opts);
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.detail || `Request failed (HTTP ${resp.status})`);
  return data;
}

function stopAutoPlay() {
  if (state.autoPlayTimer) {
    clearInterval(state.autoPlayTimer);
    state.autoPlayTimer = null;
    $("btn-wt-play").textContent = "Auto-play";
  }
}

function getActiveUser() {
  if (!state.status) return null;
  const uid = $("sel-user").value || "dr.chen";
  return state.status.users.find((u) => u.user_id === uid) || state.status.users[0] || null;
}

/* ---- Tangible 5-Signal Policy-Weighted Clinical Context Sliders ---- */
function renderSignalSliders(baseline, current) {
  const grid = $("signals-grid");
  const meta = state.signalMeta || [];
  const count = Math.min(baseline.length, current.length);

  // Build slider DOM once, then update values smoothly so dragging never loses focus
  if (grid.childElementCount !== count) {
    clearNode(grid);
    for (let i = 0; i < count; i++) {
      const m = meta[i] || { key: `s${i}`, label: `Signal ${i + 1}`, weight: 0.2, low_hint: "Low", high_hint: "High" };
      const wPct = m.weight ? `${Math.round(m.weight * 100)}%` : "";
      const row = el("div", "sig-row");
      const top = el("div", "sig-top");
      const name = el("span", "sig-name", wPct ? `${m.label} (${wPct})` : m.label);
      name.title = `${m.label}${wPct ? ` [policy weight ${wPct}]` : ""}: 0% (${m.low_hint}) to 100% (${m.high_hint})`;
      const val = el("span", "sig-val", `${Math.round(current[i] * 100)}%`);
      val.id = `sig-val-${i}`;
      top.appendChild(name);
      top.appendChild(val);

      const wrap = el("div", "sig-slider-wrap");
      const tick = el("div", "sig-base-tick");
      tick.id = `sig-tick-${i}`;
      tick.style.left = `${Math.round(baseline[i] * 100)}%`;

      const inp = document.createElement("input");
      inp.type = "range";
      inp.min = "0";
      inp.max = "100";
      inp.step = "1";
      inp.className = "sig-range";
      inp.id = `sig-range-${i}`;
      inp.value = String(Math.round(current[i] * 100));
      inp.setAttribute("aria-label", m.label);

      inp.addEventListener("input", () => {
        const pct = parseInt(inp.value, 10);
        const norm = pct / 100;
        state.useCustomSignals = true;
        state.customSignals[i] = norm;
        updateSingleSliderVisual(i, baseline[i], norm);
        // Clear preset highlight when user drags custom values
        $("probe-seg").querySelectorAll(".seg-opt").forEach((b) => {
          b.classList.remove("active");
          b.setAttribute("aria-pressed", "false");
        });
        $("signals-legend").textContent = "Custom live sliders (white tick = baseline)";
        clearTimeout(state.sliderDebounce);
        state.sliderDebounce = setTimeout(() => {
          runLive(state.currentStep);
        }, 120);
      });

      wrap.appendChild(tick);
      wrap.appendChild(inp);
      row.appendChild(top);
      row.appendChild(wrap);
      grid.appendChild(row);
    }
  }

  for (let i = 0; i < count; i++) {
    const inp = $(`sig-range-${i}`);
    const tick = $(`sig-tick-${i}`);
    if (tick) tick.style.left = `${Math.round(baseline[i] * 100)}%`;
    if (inp && document.activeElement !== inp) {
      inp.value = String(Math.round(current[i] * 100));
    }
    updateSingleSliderVisual(i, baseline[i], current[i]);
  }
}

function updateSingleSliderVisual(i, baseVal, curVal) {
  const valEl = $(`sig-val-${i}`);
  if (!valEl) return;
  const pct = Math.round(curVal * 100);
  const diff = Math.abs(curVal - baseVal);
  valEl.textContent = `${pct}%`;
  valEl.className = "sig-val";
  if (diff >= 0.45) valEl.classList.add("drift-high");
  else if (diff >= 0.2) valEl.classList.add("drift-warn");
}

/* ---- Status & 128-Bit HE Standard Proof Table ---- */
function renderStatus(data) {
  state.status = data;
  state.signalMeta = data.context_signals || [];
  const eng = data.engine;
  const isQuantum = eng.security_level === "HEStd_128_quantum";

  $("btn-sec-quantum").classList.toggle("active", isQuantum);
  $("btn-sec-quantum").setAttribute("aria-pressed", String(isQuantum));
  $("btn-sec-classic").classList.toggle("active", !isQuantum);
  $("btn-sec-classic").setAttribute("aria-pressed", String(!isQuantum));

  const userSel = $("sel-user");
  const prevUser = userSel.value;
  clearNode(userSel);
  for (const u of data.users) {
    const opt = el("option", null, u.display_name);
    opt.value = u.user_id;
    userSel.appendChild(opt);
  }
  if (prevUser && data.users.some((u) => u.user_id === prevUser)) {
    userSel.value = prevUser;
  }

  const rpSel = $("sel-rp");
  if (!rpSel.options.length) {
    for (const [rpId, rpInfo] of Object.entries(data.relying_parties)) {
      const opt = el("option", null, rpInfo.name);
      opt.value = rpId;
      rpSel.appendChild(opt);
    }
  }

  renderHeTable(eng);
  renderAuditLog(data.audit_log || []);
}

function renderHeTable(eng) {
  const wrap = $("he-table-wrap");
  clearNode(wrap);
  const tbl = el("table", "ed-table");
  const thead = el("thead");
  const hr = el("tr");
  for (const h of ["Parameter", "Active OpenFHE value", "Standard & healthcare ceiling", "Status"]) {
    hr.appendChild(el("th", null, h));
  }
  thead.appendChild(hr);
  tbl.appendChild(thead);

  const limbStr = eng.rns_limbs.map((l) => `q${l.limb} (${Math.round(l.bits)}b)`).join(" × ");
  const rows = [
    ["Library & scheme", `OpenFHE ${eng.openfhe_version} (${eng.scheme}, ${eng.scaling_technique})`, "Standard RLWE CKKS (BSD-2-Clause, commercial friendly)", "Pass", "st-pass"],
    ["Ring dimension", `N = ${eng.ring_dimension.toLocaleString()}`, "Power-of-two cyclotomic ring", "Pass", "st-pass"],
    ["Ciphertext modulus", `${eng.total_log2_q.toFixed(0)} bits (${limbStr})`, `<= ${eng.he_std_max_log2_q_classic} bits classical / <= ${eng.he_std_max_log2_q_quantum} bits quantum`, eng.meets_he_std_128_quantum ? "Pass (128-bit quantum)" : "Pass (128-bit classical)", "st-pass"],
    ["HAL CF13 integrity", `${eng.hal_soundness_bits.toFixed(0)}-bit soundness (t = ${eng.hal_parallel_reps} keys)`, ">= 128-bit forgery bound + Verify-Before-Decrypt", "Pass (128-bit PQ)", "st-pass"],
    ["Outer JWS / DPoP / SD-JWT", "Dual-stack ES256 + NIST FIPS 204 ML-DSA-65", "RFC 9449 DPoP + RFC 9901 SD-JWT + OS Keychain AES-256-GCM custody", "Pass (FIPS 204 PQ)", "st-pass"],
    ["HIPAA & Zero-Trust SSO", "Encrypted 5-signal context + binary CKWB (-25%)", "45 CFR 164.312(d) authentication + DEA EPCS auto-tier / zero staff surveillance", "Aligned", "st-pass"],
  ];

  const tbody = el("tbody");
  for (const [k, v, ref, st, cls] of rows) {
    const tr = el("tr");
    tr.appendChild(el("td", null, k));
    const tdV = el("td");
    tdV.appendChild(el("code", null, v));
    tr.appendChild(tdV);
    tr.appendChild(el("td", null, ref));
    tr.appendChild(el("td", cls, st));
    tbody.appendChild(tr);
  }
  tbl.appendChild(tbody);
  wrap.appendChild(tbl);
}

function renderAuditLog(log) {
  const tbody = $("audit-tbody");
  clearNode(tbody);
  if (!log.length) {
    const tr = el("tr");
    const td = el("td", null, "No sessions recorded yet.");
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const row of log) {
    const tr = el("tr");
    tr.appendChild(el("td", null, row.user_id));
    tr.appendChild(el("td", null, row.rp_id));
    const tdSub = el("td");
    tdSub.appendChild(el("code", null, row.pairwise_sub));
    tr.appendChild(tdSub);
    tr.appendChild(el("td", null, row.tamper_mode));
    tr.appendChild(el("td", row.hal_verified ? "st-pass" : "st-fail", row.hal_verified ? "Verified" : "Blocked"));
    tr.appendChild(el("td", row.decrypt_invoked ? null : "st-fail", row.decrypt_invoked ? "Unlocked" : "Locked"));
    let cls = "st-fail";
    let label = "Blocked";
    if (row.outcome === "SSO_AUTHENTICATED") { cls = "st-pass"; label = "Signed in"; }
    else if (row.outcome === "REJECTED_HIGH_RISK") { cls = "st-warn"; label = "High risk blocked"; }
    else if (row.outcome === "BLOCKED_AT_DPOP_GATE") { cls = "st-fail"; label = "Token blocked"; }
    else if (row.outcome === "BLOCKED_AT_HAL_VERIFY") { cls = "st-fail"; label = "Tamper blocked"; }
    tr.appendChild(el("td", cls, label));
    tbody.appendChild(tr);
  }
}

/* ---- Connectors & Flame Bar ---- */
function setConnector(num, mode) {
  const cls = mode === "attack" ? "attack" : "ok";
  $(`conn-${num}`).setAttribute("class", `conn-line ${cls}`);
  $(`conn-${num}-arrow`).setAttribute("class", `conn-arrow ${cls}`);
}

function renderFlame(c, step) {
  const track = $("flame-track");
  const legend = $("flame-legend");
  clearNode(track);
  clearNode(legend);

  if (!c) {
    $("timing-total").textContent = "0.0 ms (stopped at Step 2)";
    legend.appendChild(el("span", "legend-item", "Fail-closed DPoP gate rejected request before OpenFHE ran."));
    return;
  }

  const t = c.timings_ms;
  const segs = [
    ["Encrypt", t.client_ckks_encrypt, "#34d399", 1],
    ["HAL sign", t.client_hal_auth, "#2dd4bf", 1],
    ["Blind risk", t.server_blind_eval, "#38bdf8", 3],
    ["HAL verify", t.client_hal_verify, c.hal_verified ? "#10b981" : "#f43f5e", 4],
    ["Decrypt", t.client_ckks_decrypt, c.decrypt_invoked ? "#a7f3d0" : "#f43f5e", 5],
  ];

  const activeTotal = segs.reduce((acc, [, ms, , s]) => acc + (step >= s ? ms : 0), 0);
  const denom = Math.max(t.total, 0.1);
  $("timing-total").textContent = step < 5 ? `${activeTotal.toFixed(1)} ms so far` : `${t.total.toFixed(1)} ms total`;

  for (const [name, ms, color, reqStep] of segs) {
    const shown = step >= reqStep;
    if (shown && ms > 0) {
      const seg = el("div", "flame-seg");
      seg.style.width = `${(ms / denom) * 100}%`;
      seg.style.backgroundColor = color;
      track.appendChild(seg);
    }
    const item = el("span", "legend-item");
    const dot = el("span", "legend-dot");
    dot.style.backgroundColor = shown ? color : "rgba(148, 163, 184, 0.38)";
    item.appendChild(dot);
    let valStr = "Pending";
    if (shown) {
      valStr = name === "Decrypt" && !c.decrypt_invoked ? "Locked" : `${ms.toFixed(1)} ms`;
    }
    item.appendChild(document.createTextNode(`${name} ${valStr}`));
    legend.appendChild(item);
  }
}

function getPortalDefaultThreshold(rpId, circuitMode) {
  const rpInfo = (state.status && state.status.relying_parties && state.status.relying_parties[rpId]) || null;
  if (circuitMode === "dot_product") {
    return rpInfo && typeof rpInfo.default_trust_threshold === "number" ? rpInfo.default_trust_threshold : 0.70;
  }
  return rpInfo && typeof rpInfo.default_risk_threshold === "number" ? rpInfo.default_risk_threshold : 0.15;
}

const MISSIONS = {
  normal: {
    user: "dr.chen",
    rp: "ehr.healthcenter.example",
    scenario: "normal_shift",
    attack: "none",
    circuit: "squared_diff",
    sigAlg: "ES256",
    threshold: 0.15,
    hint: "Watch all 5 green stages pass cleanly and unlock Clinical EHR with only a yes/no SD-JWT pass. Click Next step or Auto-play below.",
  },
  epcs_remote: {
    user: "dr.chen",
    rp: "epcs.healthcenter.example",
    scenario: "remote_consult",
    attack: "none",
    circuit: "squared_diff",
    sigAlg: "ES256",
    threshold: 0.10,
    hint: "Auto-tiered DEA EPCS policy (<= 0.10 vs. EHR <= 0.15): a remote consult (score 0.1055) clears Clinical EHR silently, yet triggers step-up MFA for controlled-substance prescribing.",
  },
  stolen: {
    user: "dr.chen",
    rp: "epcs.healthcenter.example",
    scenario: "stolen_account",
    attack: "none",
    circuit: "squared_diff",
    sigAlg: "ES256",
    threshold: 0.10,
    hint: "Off-campus IP + unmanaged host + expired MFA + 3 AM off-hours: watch blind cloud math stay honest (HAL passes Step 4) and policy trigger step-up MFA at Step 5.",
  },
  forge: {
    user: "dr.chen",
    rp: "epcs.healthcenter.example",
    scenario: "stolen_account",
    attack: "forge_score_zero",
    circuit: "squared_diff",
    sigAlg: "ES256",
    threshold: 0.10,
    hint: "A hacked cloud tries to fake Risk = 0.00 for a stolen account: step to Step 3 and Step 4 to watch the HAL Seal Gate slam shut before OpenFHE decrypts!",
  },
  dpop: {
    user: "dr.chen",
    rp: "ehr.healthcenter.example",
    scenario: "normal_shift",
    attack: "forged_dpop",
    circuit: "squared_diff",
    sigAlg: "ES256",
    threshold: 0.15,
    hint: "A thief copies the access token onto another laptop without the hardware key: click Next step to watch Step 2 block it before OpenFHE even starts.",
  },
  pq_mldsa: {
    user: "dr.chen",
    rp: "ehr.healthcenter.example",
    scenario: "normal_shift",
    attack: "none",
    circuit: "squared_diff",
    sigAlg: "ML-DSA-65",
    threshold: 0.15,
    hint: "Full NIST FIPS 204 ML-DSA-65 post-quantum signatures on DPoP, OAuth 2.1 access token, and RFC 9901 SD-JWT alongside 128-bit PQ OpenFHE CKKS + HAL CF13.",
  },
};

function renderLiveFlowMap(res, step) {
  const sso = res.sso;
  const c = res.crypto;
  const haltedAt2 = res.outcome === "BLOCKED_AT_DPOP_GATE";
  const haltedAt4 = res.outcome === "BLOCKED_AT_HAL_VERIFY";
  const attacked = Boolean(c && c.tamper_mode !== "none");

  const shortPortal = sso.rp_id.startsWith("epcs")
    ? "EPCS Portal"
    : sso.rp_id.startsWith("redcap")
    ? "REDCap Cohort"
    : sso.rp_id.startsWith("ops")
    ? "Operations Portal"
    : "Clinical EHR";
  $("ftitle-5").textContent = shortPortal;

  // Live data strings per node
  const encStr = c ? `5 signals · ${c.timings_ms.client_ckks_encrypt.toFixed(1)} ms` : "5 signals sealed";
  $("fdata-1").textContent = encStr;

  if (step < 2) {
    $("fdata-2").textContent = "Waiting (Step 2)";
  } else if (haltedAt2) {
    $("fdata-2").textContent = "401 BLOCKED (DPoP)";
  } else {
    $("fdata-2").textContent = `${sso.uppresso_blinded_pid_rp.slice(0, 14)}...`;
  }

  if (haltedAt2) {
    $("fdata-3").textContent = "Never called";
  } else if (step < 3) {
    $("fdata-3").textContent = "Waiting (Step 3)";
  } else if (attacked) {
    $("fdata-3").textContent = "TAMPER INJECTED!";
  } else {
    $("fdata-3").textContent = `${(c.ct_out_preview_hex || "").slice(0, 12)}...`;
  }

  if (haltedAt2) {
    $("fdata-4").textContent = "Never reached";
  } else if (step < 4) {
    $("fdata-4").textContent = "Waiting (Step 4)";
  } else if (haltedAt4) {
    $("fdata-4").textContent = "SEAL BROKEN (STOP)";
  } else {
    $("fdata-4").textContent = `PASS · ${c.timings_ms.client_hal_verify.toFixed(1)} ms`;
  }

  if (haltedAt2 || haltedAt4) {
    $("fdata-5").textContent = "DECRYPT LOCKED";
  } else if (step < 5) {
    $("fdata-5").textContent = "Locked until Step 5";
  } else if (c.auth_granted) {
    $("fdata-5").textContent = `PASS · ${c.ckks_decrypted_score.toFixed(4)}`;
  } else {
    $("fdata-5").textContent = `DENIED · ${c.ckks_decrypted_score.toFixed(3)}`;
  }

  // Node visual classes
  for (let i = 1; i <= 5; i++) {
    const node = $(`fnode-${i}`);
    let cls = "flow-node";
    if (i > state.maxStep) {
      cls += " is-locked";
    } else if (i === step) {
      if ((haltedAt2 && i === 2) || (haltedAt4 && i === 4)) cls += " is-halted";
      else if ((attacked && i === 3) || (i === 5 && c && !c.auth_granted)) cls += " is-warn";
      else cls += " is-active";
    } else if (i < step) {
      if (attacked && i === 3) cls += " is-warn";
      else cls += " is-done";
    } else {
      cls += " is-pending";
    }
    node.setAttribute("class", cls);
  }

  // Arrow visual classes (1->2, 2->3, 3->4, 4->5)
  for (let a = 1; a <= 4; a++) {
    const arr = $(`farr-${a}`);
    let cls = "flow-arrow-group";
    if (a < step) {
      if (haltedAt2 && a === 1) cls += " arr-fail";
      else if (attacked && a === 3) cls += " arr-fail";
      else if (attacked && a === 2) cls += " arr-warn";
      else cls += " arr-ok";
    }
    arr.setAttribute("class", cls);
  }
}

function setTrace(uiIn, protoCall, uiOut, tone = "") {
  const tr = $("wt-trace");
  tr.className = tone ? `wt-trace ${tone}` : "wt-trace";
  $("trace-ui-in").textContent = uiIn;
  $("trace-proto").textContent = protoCall;
  $("trace-ui-out").textContent = uiOut;
}

/* ---- Render Exact Step (1..5) of the Guided Walkthrough ---- */
function renderStep(step) {
  const res = state.lastResult;
  if (!res) return;

  const sso = res.sso;
  const c = res.crypto;
  const vecs = res.vectors;
  const clamped = Math.max(1, Math.min(step, state.maxStep));
  state.currentStep = clamped;

  const haltedAt2 = res.outcome === "BLOCKED_AT_DPOP_GATE";
  const haltedAt4 = res.outcome === "BLOCKED_AT_HAL_VERIFY";

  // Update step pills
  document.querySelectorAll(".wt-step").forEach((btn) => {
    const s = parseInt(btn.dataset.step, 10);
    btn.classList.remove("active", "done", "halted", "unreachable");
    if (s > state.maxStep) {
      btn.classList.add("unreachable");
      btn.disabled = true;
    } else {
      btn.disabled = false;
      if (s === clamped) {
        if ((haltedAt2 && s === 2) || (haltedAt4 && s === 4)) btn.classList.add("halted");
        else btn.classList.add("active");
      } else if (s < clamped) {
        btn.classList.add("done");
      }
    }
  });

  $("btn-wt-prev").disabled = clamped <= 1;
  $("btn-wt-next").disabled = clamped >= state.maxStep;
  $("btn-wt-next").textContent = clamped >= state.maxStep ? "Finished" : `Next: Step ${clamped + 1}`;

  // Spotlight the active zone
  const z1 = $("zone-device");
  const z2 = $("zone-cloud");
  const z3 = $("zone-app");
  z1.className = "sim-zone";
  z2.className = "sim-zone";
  z3.className = "sim-zone zone-app";

  const nar = $("wt-narration");
  nar.className = "wt-narration";
  const wtTitle = $("wt-title");
  const wtBody = $("wt-body");

  // Always keep Zone 1 tangible sliders synced with baseline + current vector
  if (vecs && vecs.enrolled && vecs.probe) {
    state.customSignals = [...vecs.probe];
    renderSignalSliders(vecs.enrolled, vecs.probe);
  }

  $("app-card-name").textContent = sso.rp_name;
  const activeSigAlg = sso.signature_alg || ($("sel-sig-alg") ? $("sel-sig-alg").value : "ES256");
  const sigBadge = activeSigAlg === "ML-DSA-65" ? "ML-DSA-65 (FIPS 204 PQ)" : "ES256 (ECDSA P-256)";
  if ($("fact-sig")) $("fact-sig").textContent = sigBadge;
  $("gauge-rail").classList.toggle("trust-mode", (c && c.circuit_mode === "dot_product") || $("sel-circuit").value === "dot_product");

  const sigSummary = vecs && vecs.signals && vecs.signals.length >= 5
    ? `wifi=${Math.round(vecs.signals[0].current * 100)}%, mdm=${Math.round(vecs.signals[1].current * 100)}%, mfa=${Math.round(vecs.signals[2].current * 100)}%, key=${Math.round(vecs.signals[4].current * 100)}%`
    : "5 signals";

  // Step-specific narration + explicit UI-to-Protocol trace + progressive reveal
  if (clamped === 1) {
    z1.classList.add("spotlight");
    z2.classList.add("dimmed");
    z3.classList.add("dimmed");
    setConnector(1, "ok");
    setConnector(2, "ok");

    const encMs = c ? `${c.timings_ms.client_ckks_encrypt.toFixed(1)} ms` : "pending DPoP";
    const halMs = c ? `${c.timings_ms.client_hal_auth.toFixed(1)} ms` : "pending DPoP";
    wtTitle.textContent = "Step 1 of 5: Encrypt 5 weighted local workstation signals & sign HAL tag";
    wtBody.textContent =
      `The UI collects ${sso.display_name}'s 5 local workstation signals (${sigSummary}), scales each by sqrt(w_i), encrypts them locally with OpenFHE 128-bit CKKS (${encMs}), ` +
      `and signs an algebraic HAL CF13 tag (${halMs}). Neither the cloud risk vendor nor the IdP ever sees raw ward Wi-Fi, MDM posture, MFA state, or shift hours.`;

    setTrace(
      `Zone 1 sliders [${sigSummary}, ...] -> POST /api/sso/login`,
      `OpenFHE::Encrypt(N=16,384 CKKS) + HAL.Auth(D_session) in ${encMs}`,
      `Zone 1 live sliders + white baseline ticks + Latency bar (Encrypt / HAL sign)`
    );

    $("device-foot").textContent = `Encrypted 5 weighted local signals (${encMs}) + HAL tag (${halMs}). Keys stay on workstation.`;
    $("cipher-hex").className = "cipher-hex";
    $("cipher-hex").textContent = "Waiting for Step 3 (blind cloud risk scoring)...";
    $("cipher-deg").textContent = "Standby";
    $("cloud-foot").textContent = "Cloud risk engine has not received the ciphertext yet.";

    $("lock-stage").className = "lock-stage";
    $("verdict-title").textContent = "Waiting for Steps 2 to 5";
    $("verdict-sub").textContent = "Click Next step to inspect the privacy SSO token and cloud math.";
    $("score-val").textContent = "Pending";
    $("score-sub").textContent = "Decryption happens only in Step 5 after HAL verification passes.";
    $("fact-hal").textContent = "Pending Step 4";
    $("fact-dec").textContent = "Locked until Step 5";
    $("fact-sub").textContent = "Pending Step 2";
    $("fact-claim").textContent = "Not issued yet";
  } else if (clamped === 2) {
    z1.classList.add("spotlight");
    z2.classList.add(haltedAt2 ? "spotlight-fail" : "dimmed");
    z3.classList.add("dimmed");
    setConnector(1, haltedAt2 ? "attack" : "ok");
    setConnector(2, haltedAt2 ? "attack" : "ok");

    if (haltedAt2) {
      nar.classList.add("state-fail");
      wtTitle.textContent = "Step 2 of 5 (HALTED): Stolen token blocked at OAuth 2.1 / DPoP gate";
      wtBody.textContent =
        `The attacker presented DPoP thumbprint ${sso.dpop_jkt_presented.slice(0, 14)}..., which does NOT match the token's hardware-bound key ${sso.dpop_jkt_expected.slice(0, 14)}.... ` +
        `The compute server failed closed immediately before OpenFHE ever ran.`;
      setTrace(
        `Zone 2 Attack="forged_dpop" -> sends mismatched ES256 DPoP header`,
        `verify_es256_jwt(at+jwt, dpop+jwt) -> jkt_match=false -> HTTP 401`,
        `Zone 2 red block notice + Zone 3 vault locked + Steps 3 to 5 disabled`,
        "state-fail"
      );

      $("cipher-hex").className = "cipher-hex tampered";
      $("cipher-hex").textContent = "HTTP 401: BLOCKED AT DPOP GATE (OpenFHE never called)";
      $("cipher-deg").textContent = "DPoP rejected";
      $("cloud-foot").textContent = "Request stopped before touching the homomorphic risk engine.";

      z3.classList.add("state-fail");
      $("lock-stage").className = "lock-stage locked-fail";
      $("verdict-title").textContent = "Blocked: stolen DPoP token";
      $("verdict-sub").textContent = "Sender-constrained hardware key mismatch";
      $("fact-hal").textContent = "Not reached";
      $("fact-dec").textContent = "LOCKED (never called)";
      $("fact-sub").textContent = sso.pairwise_sub;
      $("fact-claim").textContent = "Denied (no SD-JWT)";
      $("score-val").textContent = "Not run";
      $("score-sub").textContent = "Attack stopped at Step 2 before OpenFHE.";
    } else {
      wtTitle.textContent = "Step 2 of 5: Privacy-preserving SSO token bound to this portal session";
      wtBody.textContent =
        `OAuth 2.1 PKCE S256 and ${activeSigAlg} DPoP hardware-key proof passed. UPPRESSO blinded "${sso.rp_id}" into ${sso.uppresso_blinded_pid_rp} so the IdP cannot track which hospital app was opened, ` +
        `and derived pairwise ID ${sso.pairwise_sub} plus one-time dataset ID ${sso.dataset_id_session.slice(0, 14)}... to stop cross-session replay.`;
      setTrace(
        `Zone 1 Portal="${sso.rp_id}" + Clinician="${sso.user_id}" + Sig="${activeSigAlg}"`,
        `PKCE S256 + RFC 9449 ${activeSigAlg} DPoP(jkt=${sso.dpop_jkt_expected.slice(0, 10)}...) + UPPRESSO blind`,
        `Zone 3 Pairwise ID="${sso.pairwise_sub}" + Inspector tab "OIDC & DPoP"`
      );

      $("fact-sub").textContent = sso.pairwise_sub;
      $("fact-claim").textContent = "Pending Step 5";
      $("cipher-hex").className = "cipher-hex";
      $("cipher-hex").textContent = "DPoP token verified. Click Next step to run blind OpenFHE risk math.";
      $("cipher-deg").textContent = "Ready";
      $("verdict-title").textContent = "SSO token verified";
      $("verdict-sub").textContent = `Pairwise ID ${sso.pairwise_sub} bound to this session`;
      $("fact-hal").textContent = "Pending Step 4";
      $("fact-dec").textContent = "Locked until Step 5";
    }
  } else if (clamped === 3) {
    z1.classList.add("dimmed");
    const attacked = c.tamper_mode !== "none";
    z2.classList.add(attacked ? "spotlight-warn" : "spotlight");
    z3.classList.add("dimmed");
    setConnector(1, "ok");
    setConnector(2, attacked ? "attack" : "ok");

    $("cipher-hex").className = attacked ? "cipher-hex tampered" : "cipher-hex";
    $("cipher-hex").textContent = c.ct_out_preview_hex || "0000000000000000";
    $("cipher-deg").textContent = `Deg-${c.ct_out_degree} RNS · ${c.timings_ms.server_blind_eval.toFixed(1)} ms`;
    $("cloud-foot").textContent = attacked ? c.attack_description : "Evaluated encrypted risk score + HAL proof blindly.";
    $("fact-sub").textContent = sso.pairwise_sub;

    const opName = c.circuit_mode === "squared_diff" ? "EvalSub + EvalMultNoRelin (risk deviation)" : "EvalMultNoRelin (trust dot product)";
    if (attacked) {
      nar.classList.add("state-warn");
      wtTitle.textContent = "Step 3 of 5: Untrusted cloud scores risk blindly AND injects an attack";
      wtBody.textContent =
        `After computing the degree-2 encrypted polynomial (${c.timings_ms.server_blind_eval.toFixed(1)} ms), the compromised cloud server executed: ${c.attack_description}. ` +
        `Click Next step to watch the HAL gate catch it before OpenFHE touches the secret key.`;
      setTrace(
        `Zone 2 Formula="${c.circuit_mode}" + Attack="${c.tamper_mode}"`,
        `OpenFHE::${opName} + HAL.Eval + injected tamper (${c.timings_ms.server_blind_eval.toFixed(1)} ms)`,
        `Zone 2 crimson RNS hex (${(c.ct_out_preview_hex || "").slice(0, 18)}...) + red connector`,
        "state-warn"
      );
    } else {
      wtTitle.textContent = "Step 3 of 5: Untrusted cloud scores encrypted clinical context blindly";
      wtBody.textContent =
        `The cloud computed ${opName} on 16,384-degree RNS ciphertexts in ${c.timings_ms.server_blind_eval.toFixed(1)} ms along with the matching HAL proof. ` +
        `It saw only random lattice hex, never learning whether the clinician was in Cardiology or off-campus.`;
      setTrace(
        `Zone 2 Formula="${c.circuit_mode}" + Attack="none"`,
        `OpenFHE::${opName} + HAL.Eval (${c.timings_ms.server_blind_eval.toFixed(1)} ms)`,
        `Zone 2 live RNS hex (${(c.ct_out_preview_hex || "").slice(0, 18)}...) + Latency bar (Blind risk)`
      );
    }

    $("lock-stage").className = "lock-stage";
    $("verdict-title").textContent = "Encrypted risk score returned";
    $("verdict-sub").textContent = "Still locked. Click Next step to run HAL verification.";
    $("fact-hal").textContent = "Next: Step 4";
    $("fact-dec").textContent = "Locked until HAL passes";
    $("fact-claim").textContent = "Pending Step 5";
    $("score-val").textContent = "Encrypted";
    $("score-sub").textContent = "Workstation refuses to decrypt until Step 4 HAL verification passes.";
  } else if (clamped === 4) {
    z1.classList.add("dimmed");
    z2.classList.add("dimmed");
    z3.classList.add(haltedAt4 ? "spotlight-fail" : "spotlight");
    const attacked = c.tamper_mode !== "none";
    setConnector(1, "ok");
    setConnector(2, attacked ? "attack" : "ok");

    $("cipher-hex").className = attacked ? "cipher-hex tampered" : "cipher-hex";
    $("cipher-hex").textContent = c.ct_out_preview_hex || "0000000000000000";
    $("cipher-deg").textContent = `Deg-${c.ct_out_degree} RNS · ${c.timings_ms.server_blind_eval.toFixed(1)} ms`;
    $("fact-sub").textContent = sso.pairwise_sub;

    if (haltedAt4) {
      nar.classList.add("state-fail");
      z3.classList.add("state-fail");
      wtTitle.textContent = "Step 4 of 5 (HALTED): HAL caught tampering and LOCKED OpenFHE::Decrypt";
      wtBody.textContent =
        `Checking all ${c.hal_slots_per_limb.toLocaleString()} NTT slots x ${c.hal_limbs_checked} RNS limbs x ${c.hal_parallel_reps} parallel keys (${c.hal_soundness_bits.toFixed(0)}-bit PQ soundness) ` +
        `in constant time (${c.timings_ms.client_hal_verify.toFixed(1)} ms) detected: ${c.hal_reason}. OpenFHE::Decrypt was NEVER called, blocking both score forgery and key-leakage attacks.`;
      setTrace(
        `Returned RNS ciphertext + HAL proof -> workstation gate`,
        `HAL.Verify(${c.hal_slots_per_limb}x${c.hal_limbs_checked}x${c.hal_parallel_reps}) -> FALSE -> abort before Decrypt`,
        `Zone 3 crimson padlock + OpenFHE decrypt="LOCKED" + Step 5 disabled`,
        "state-fail"
      );

      $("lock-stage").className = "lock-stage locked-fail";
      $("verdict-title").textContent = "Attack stopped before decrypt";
      $("verdict-sub").textContent = "HAL rejected tampered risk ciphertext";
      $("fact-hal").textContent = `FAILED (${c.timings_ms.client_hal_verify.toFixed(1)} ms)`;
      $("fact-dec").textContent = "LOCKED (never called)";
      $("fact-claim").textContent = "Denied (no SD-JWT)";
      $("score-val").textContent = "LOCKED";
      $("gauge-thresh").style.left = "20%";
      $("gauge-dot").style.left = "94%";
      $("gauge-dot").style.backgroundColor = "#f43f5e";
      $("score-sub").textContent = "Verify-Before-Decrypt aborted before touching the OpenFHE secret key.";
    } else {
      wtTitle.textContent = "Step 4 of 5: HAL integrity check passed in constant time";
      wtBody.textContent =
        `The workstation verified all ${c.hal_slots_per_limb.toLocaleString()} slots across ${c.hal_limbs_checked} RNS limbs and ${c.hal_parallel_reps} parallel keys ` +
        `(${c.hal_soundness_bits.toFixed(0)}-bit post-quantum soundness) in ${c.timings_ms.client_hal_verify.toFixed(1)} ms. The encrypted risk score is authentic and safe to decrypt in Step 5.`;
      setTrace(
        `Returned RNS ciphertext + HAL proof -> workstation gate`,
        `HAL.Verify(${c.hal_slots_per_limb}x${c.hal_limbs_checked}x${c.hal_parallel_reps}) -> TRUE (${c.timings_ms.client_hal_verify.toFixed(1)} ms)`,
        `Zone 3 HAL gate="Passed" + unlocks Step 5 OpenFHE decryption`
      );

      $("lock-stage").className = "lock-stage";
      $("verdict-title").textContent = "HAL integrity verified";
      $("verdict-sub").textContent = "Safe to unlock OpenFHE decryption in Step 5";
      $("fact-hal").textContent = `Passed (${c.timings_ms.client_hal_verify.toFixed(1)} ms)`;
      $("fact-dec").textContent = "Ready in Step 5";
      $("fact-claim").textContent = "Pending Step 5";
      $("score-val").textContent = "Verified (encrypted)";
      $("score-sub").textContent = "Click Next step to decrypt the verified risk score.";
    }
  } else {
    // Step 5: Final Decryption & Portal Sign-In
    z1.classList.remove("dimmed");
    z2.classList.remove("dimmed");
    z3.classList.add(c.auth_granted ? "spotlight" : "spotlight-warn");
    z3.classList.add(c.auth_granted ? "state-pass" : "state-warn");
    setConnector(1, "ok");
    setConnector(2, "ok");

    $("cipher-hex").className = "cipher-hex";
    $("cipher-hex").textContent = c.ct_out_preview_hex || "0000000000000000";
    $("cipher-deg").textContent = `Deg-${c.ct_out_degree} RNS · ${c.timings_ms.server_blind_eval.toFixed(1)} ms`;
    $("fact-sub").textContent = sso.pairwise_sub;
    $("fact-hal").textContent = `Passed (${c.timings_ms.client_hal_verify.toFixed(1)} ms)`;

    if (c.auth_granted) {
      wtTitle.textContent = `Step 5 of 5: Decrypted low risk & unlocked ${sso.rp_name}`;
      wtBody.textContent =
        `OpenFHE decrypted score ${c.ckks_decrypted_score.toFixed(4)} in ${c.timings_ms.client_ckks_decrypt.toFixed(1)} ms (abs error ${c.ckks_abs_error.toExponential(1)} vs. plaintext ${c.expected_plaintext_score.toFixed(4)}). ` +
        `The portal receives only a minimal SD-JWT (clinical_risk_cleared: true) and pairwise ID ${sso.pairwise_sub}, with zero raw location or shift history.`;
      setTrace(
        `Zone 2 Policy threshold=${c.threshold} compared with decrypted score`,
        `OpenFHE::Decrypt (${c.timings_ms.client_ckks_decrypt.toFixed(1)} ms) -> sign SD-JWT (clinical_risk_cleared: true)`,
        `Zone 3 unlocked padlock + green risk needle + Inspector tab "SD-JWT claim"`
      );

      $("lock-stage").className = "lock-stage unlocked";
      $("verdict-title").textContent = "Signed in privately";
      $("verdict-sub").textContent = "Low risk cleared · SD-JWT issued";
      $("fact-dec").textContent = `Unlocked (${c.timings_ms.client_ckks_decrypt.toFixed(1)} ms)`;
      $("fact-claim").textContent = "clinical_risk_cleared: true";
    } else {
      nar.classList.add("state-warn");
      wtTitle.textContent = `Step 5 of 5: Elevated risk detected, step-up MFA required for ${sso.rp_name}`;
      wtBody.textContent =
        `Cloud math was honest (HAL passed), and OpenFHE decrypted weighted score ${c.ckks_decrypted_score.toFixed(4)} vs. silent-SSO threshold ${c.threshold}. ` +
        `Because workstation drift exceeded policy (e.g., unmanaged MDM, off-campus IP, expired MFA, or missing hardware key), silent SSO paused and step-up MFA is required.`;
      setTrace(
        `Zone 2 Policy threshold=${c.threshold} vs. decrypted score ${c.ckks_decrypted_score.toFixed(4)}`,
        `OpenFHE::Decrypt (${c.timings_ms.client_ckks_decrypt.toFixed(1)} ms) -> threshold exceeded -> step-up MFA`,
        `Zone 3 amber warning + needle past threshold + audit row "Step-up MFA"`,
        "state-warn"
      );

      $("lock-stage").className = "lock-stage warn";
      $("verdict-title").textContent = "Step-up MFA required";
      $("verdict-sub").textContent = "Weighted context drift exceeded silent-SSO threshold";
      $("fact-dec").textContent = `Decrypted (${c.timings_ms.client_ckks_decrypt.toFixed(1)} ms)`;
      $("fact-claim").textContent = "Denied (step-up required)";
    }

    $("score-val").textContent = `${c.ckks_decrypted_score.toFixed(4)} (err ${c.ckks_abs_error.toExponential(1)})`;
    const threshEl = $("gauge-thresh");
    const dotEl = $("gauge-dot");
    if (c.circuit_mode === "squared_diff") {
      const maxS = Math.max(c.threshold * 3, c.ckks_decrypted_score * 1.15, 0.5);
      threshEl.style.left = `${Math.min(90, (c.threshold / maxS) * 100)}%`;
      dotEl.style.left = `${Math.min(96, Math.max(3, (c.ckks_decrypted_score / maxS) * 100))}%`;
      $("score-sub").textContent = `Risk deviation <= ${c.threshold} required (exact plaintext: ${c.expected_plaintext_score.toFixed(4)}).`;
    } else {
      threshEl.style.left = `${Math.min(95, Math.max(5, c.threshold * 100))}%`;
      dotEl.style.left = `${Math.min(96, Math.max(3, Math.max(0, c.ckks_decrypted_score) * 100))}%`;
      $("score-sub").textContent = `Trust score >= ${c.threshold} required (exact plaintext: ${c.expected_plaintext_score.toFixed(4)}).`;
    }
    dotEl.style.backgroundColor = c.auth_granted ? "#34d399" : "#f59e0b";
  }

  renderLiveFlowMap(res, clamped);
  renderFlame(c, clamped);
}

/* ---- Execution Actions ---- */
async function postLogin(payload) {
  return fetchJsonSafe("/api/sso/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

async function runLive(startAtStep = null) {
  stopAutoPlay();
  const seq = ++state.runSeq;
  const btn = $("btn-run");
  btn.disabled = true;
  btn.textContent = "Encrypting & verifying...";
  try {
    const thresh = parseFloat($("inp-threshold").value);
    if (!Number.isFinite(thresh)) throw new Error("Enter a valid number for Policy threshold.");

    const tamperMode = $("sel-attack").value;
    let probeScenario = state.probeScenario;
    let customPayload = state.useCustomSignals && state.customSignals.length ? state.customSignals : null;

    if ((tamperMode === "forge_score_zero" || tamperMode === "replay_session") && !state.useCustomSignals) {
      probeScenario = "stolen_account";
    }

    const body = {
      user_id: $("sel-user").value || "dr.chen",
      rp_id: $("sel-rp").value || "ehr.healthcenter.example",
      probe_scenario: probeScenario,
      circuit_mode: $("sel-circuit").value,
      tamper_mode: tamperMode,
      threshold: thresh,
      signature_alg: $("sel-sig-alg") ? $("sel-sig-alg").value : "ES256",
    };
    if (customPayload) body.context_signals = customPayload;

    const res = await postLogin(body);
    if (seq !== state.runSeq) return;

    state.lastResult = res;
    if (res.outcome === "BLOCKED_AT_DPOP_GATE") state.maxStep = 2;
    else if (res.outcome === "BLOCKED_AT_HAL_VERIFY") state.maxStep = 4;
    else state.maxStep = 5;

    $("json-sso").textContent = JSON.stringify(res.sso, null, 2);
    $("json-crypto").textContent = JSON.stringify(res.crypto || { blocked_before_openfhe: true }, null, 2);
    $("json-sdjwt").textContent = JSON.stringify(
      res.sd_jwt || { issued: false, reason: "SD-JWT is issued only when DPoP, HAL verify, and clinical risk policy all pass." },
      null,
      2
    );
    if (res.audit_log) renderAuditLog(res.audit_log);

    const targetStep = startAtStep !== null ? Math.min(startAtStep, state.maxStep) : state.maxStep;
    renderStep(targetStep);
  } catch (err) {
    if (seq !== state.runSeq) return;
    $("wt-narration").className = "wt-narration state-fail";
    $("wt-title").textContent = "Execution error";
    $("wt-body").textContent = err.message;
  } finally {
    if (seq === state.runSeq) {
      btn.disabled = false;
      btn.textContent = "Restart Step 1 walkthrough";
    }
  }
}

async function startAutoPlay() {
  if (state.autoPlayTimer) {
    stopAutoPlay();
    return;
  }
  await runLive(1);
  if (!state.lastResult) return;
  $("btn-wt-play").textContent = "Pause";
  state.autoPlayTimer = setInterval(() => {
    if (state.currentStep < state.maxStep) {
      renderStep(state.currentStep + 1);
    } else {
      stopAutoPlay();
    }
  }, 2400);
}

async function runCrossAppPrivacyCompare() {
  stopAutoPlay();
  $("sel-attack").value = "none";
  state.useCustomSignals = false;
  state.probeScenario = "normal_shift";
  $("probe-seg").querySelectorAll(".seg-opt").forEach((b) => {
    const isNormal = b.dataset.probe === "normal_shift";
    b.classList.toggle("active", isNormal);
    b.setAttribute("aria-pressed", String(isNormal));
  });
  $("signals-legend").textContent = "White tick = normal baseline";
  const seq = ++state.runSeq;
  const btn = $("btn-compare");
  btn.disabled = true;
  btn.textContent = "Running both portals...";
  try {
    const uid = $("sel-user").value || "dr.chen";
    const sigAlg = $("sel-sig-alg") ? $("sel-sig-alg").value : "ES256";
    const resEhr = await postLogin({
      user_id: uid,
      rp_id: "ehr.healthcenter.example",
      probe_scenario: "normal_shift",
      circuit_mode: "squared_diff",
      tamper_mode: "none",
      threshold: 0.15,
      signature_alg: sigAlg,
    });
    const resOps = await postLogin({
      user_id: uid,
      rp_id: "ops.healthcenter.example",
      probe_scenario: "normal_shift",
      circuit_mode: "squared_diff",
      tamper_mode: "none",
      threshold: 0.20,
      signature_alg: sigAlg,
    });
    if (seq !== state.runSeq) return;

    const actor = resEhr.sso.display_name || uid;
    $("privacy-lead").textContent =
      `${actor} signed into both Clinical EHR and Faculty & Institutional Operations with encrypted context risk SSO. Neither portal can link sessions, and the IdP saw only blinded RP tokens.`;
    $("cmp-app-a").textContent = resEhr.sso.rp_name;
    $("cmp-sub-a").textContent = resEhr.sso.pairwise_sub;
    $("cmp-pid-a").textContent = resEhr.sso.uppresso_blinded_pid_rp;
    $("cmp-app-b").textContent = resOps.sso.rp_name;
    $("cmp-sub-b").textContent = resOps.sso.pairwise_sub;
    $("cmp-pid-b").textContent = resOps.sso.uppresso_blinded_pid_rp;
    $("privacy-drawer").classList.remove("hidden");

    state.lastResult = resOps;
    state.maxStep = 5;
    $("json-sso").textContent = JSON.stringify(resOps.sso, null, 2);
    $("json-crypto").textContent = JSON.stringify(resOps.crypto, null, 2);
    $("json-sdjwt").textContent = JSON.stringify(resOps.sd_jwt, null, 2);
    if (resOps.audit_log) renderAuditLog(resOps.audit_log);
    renderStep(5);
  } catch (err) {
    if (seq !== state.runSeq) return;
    $("wt-title").textContent = "Comparison failed";
    $("wt-body").textContent = err.message;
  } finally {
    if (seq === state.runSeq) {
      btn.disabled = false;
      btn.textContent = "Compare EHR vs. Operations privacy";
    }
  }
}

async function switchSecurity(quantum) {
  stopAutoPlay();
  $("wt-title").textContent = "Re-initializing OpenFHE CryptoContext...";
  try {
    const data = await fetchJsonSafe("/api/reinit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ quantum_security: quantum }),
    });
    if (data.ok) {
      renderStatus(data.full_status);
      state.useCustomSignals = false;
      await runLive(5);
    }
  } catch (err) {
    $("wt-title").textContent = "Security switch failed";
    $("wt-body").textContent = err.message;
  }
}

async function enrollNewUser() {
  const uid = $("inp-new-uid").value.trim();
  const name = $("inp-new-name").value.trim() || uid;
  if (!uid) {
    $("enroll-feedback").textContent = "Enter a clinician ID first.";
    return;
  }
  // Generate realistic 5-signal normal shift baseline in [0.82, 0.98]
  const vec = Array.from({ length: 5 }, () => Number((0.82 + Math.random() * 0.16).toFixed(2)));
  $("enroll-feedback").textContent = "Generating OpenFHE CKKS keypair and HAL tag...";
  try {
    const data = await fetchJsonSafe("/api/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: uid, display_name: name, embedding: vec }),
    });
    const t = data.enrolled.telemetry;
    $("enroll-feedback").textContent = `Enrolled ${uid} (KeyGen ${t.keygen_ms.toFixed(1)} ms, CKKS ${t.encrypt_ms.toFixed(1)} ms, HAL ${t.hal_auth_ms.toFixed(1)} ms).`;
    const st = await fetchJsonSafe("/api/status");
    renderStatus(st);
    $("sel-user").value = data.enrolled.user_id;
    state.useCustomSignals = false;
    await runLive(1);
  } catch (err) {
    $("enroll-feedback").textContent = `Error: ${err.message}`;
  }
}

/* ---- Day / Night Theme Switcher ---- */
function applyTheme(mode) {
  const theme = mode === "night" ? "night" : "day";
  document.documentElement.setAttribute("data-theme", theme);
  try { localStorage.setItem("ckks-theme", theme); } catch {}
  const btnDay = $("btn-theme-day");
  const btnNight = $("btn-theme-night");
  if (btnDay && btnNight) {
    btnDay.classList.toggle("active", theme === "day");
    btnDay.setAttribute("aria-pressed", String(theme === "day"));
    btnNight.classList.toggle("active", theme === "night");
    btnNight.setAttribute("aria-pressed", String(theme === "night"));
  }
}

/* ---- Boot & Listeners ---- */
document.addEventListener("DOMContentLoaded", async () => {
  applyTheme(document.documentElement.getAttribute("data-theme") || "day");
  $("btn-theme-day").addEventListener("click", () => applyTheme("day"));
  $("btn-theme-night").addEventListener("click", () => applyTheme("night"));

  window.addEventListener("scroll", () => {
    $("site-header").classList.toggle("scrolled", window.scrollY > 18);
  }, { passive: true });

  try {
    const st = await fetchJsonSafe("/api/status");
    renderStatus(st);
  } catch (err) {
    $("wt-title").textContent = "Backend unreachable";
    $("wt-body").textContent = err.message;
    return;
  }

  // Guided 1-click missions
  function launchMission(key) {
    const m = MISSIONS[key];
    if (!m) return;
    stopAutoPlay();
    document.querySelectorAll(".mission-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.mission === key);
    });
    $("mission-hint").textContent = m.hint;
    $("sel-user").value = m.user;
    $("sel-rp").value = m.rp;
    $("sel-attack").value = m.attack;
    $("sel-circuit").value = m.circuit;
    if ($("sel-sig-alg") && m.sigAlg) $("sel-sig-alg").value = m.sigAlg;
    $("inp-threshold").value = m.threshold.toFixed(2);
    state.probeScenario = m.scenario;
    state.useCustomSignals = false;
    $("probe-seg").querySelectorAll(".seg-opt").forEach((b) => {
      const active = b.dataset.probe === m.scenario;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    $("signals-legend").textContent = "White tick = normal baseline";
    runLive(1);
  }

  $("missions-strip").addEventListener("click", (e) => {
    const btn = e.target.closest(".mission-btn");
    if (!btn) return;
    launchMission(btn.dataset.mission);
  });

  // Clicking any of the 5 SVG flow nodes jumps straight to that step
  $("live-flow-svg").addEventListener("click", (e) => {
    const node = e.target.closest(".flow-node");
    if (!node) return;
    const s = parseInt(node.dataset.step, 10);
    if (s <= state.maxStep) {
      stopAutoPlay();
      renderStep(s);
    }
  });
  $("live-flow-svg").addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const node = e.target.closest(".flow-node");
    if (!node) return;
    e.preventDefault();
    const s = parseInt(node.dataset.step, 10);
    if (s <= state.maxStep) {
      stopAutoPlay();
      renderStep(s);
    }
  });

  // Walkthrough controls
  $("wt-steps").addEventListener("click", (e) => {
    const btn = e.target.closest(".wt-step");
    if (!btn || btn.disabled) return;
    stopAutoPlay();
    renderStep(parseInt(btn.dataset.step, 10));
  });
  $("btn-wt-prev").addEventListener("click", () => {
    stopAutoPlay();
    renderStep(state.currentStep - 1);
  });
  $("btn-wt-next").addEventListener("click", () => {
    stopAutoPlay();
    renderStep(state.currentStep + 1);
  });
  $("btn-wt-play").addEventListener("click", startAutoPlay);

  $("probe-seg").addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-opt");
    if (!btn) return;
    $("probe-seg").querySelectorAll(".seg-opt").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-pressed", "false");
    });
    btn.classList.add("active");
    btn.setAttribute("aria-pressed", "true");
    state.probeScenario = btn.dataset.probe;
    state.useCustomSignals = false;
    $("signals-legend").textContent = "White tick = normal baseline";
    runLive(null);
  });

  $("sel-user").addEventListener("change", () => {
    state.useCustomSignals = false;
    runLive(null);
  });
  $("sel-rp").addEventListener("change", () => {
    const defT = getPortalDefaultThreshold($("sel-rp").value, $("sel-circuit").value);
    $("inp-threshold").value = defT.toFixed(2);
    runLive(null);
  });
  $("sel-attack").addEventListener("change", () => runLive(null));
  if ($("sel-sig-alg")) {
    $("sel-sig-alg").addEventListener("change", () => runLive(null));
  }
  $("sel-circuit").addEventListener("change", (e) => {
    const defT = getPortalDefaultThreshold($("sel-rp").value, e.target.value);
    $("inp-threshold").value = defT.toFixed(2);
    runLive(null);
  });
  $("inp-threshold").addEventListener("change", () => runLive(null));

  $("btn-run").addEventListener("click", () => runLive(1));
  $("btn-compare").addEventListener("click", runCrossAppPrivacyCompare);
  $("btn-close-privacy").addEventListener("click", () => $("privacy-drawer").classList.add("hidden"));
  $("btn-sec-quantum").addEventListener("click", () => switchSecurity(true));
  $("btn-sec-classic").addEventListener("click", () => switchSecurity(false));
  $("btn-do-enroll").addEventListener("click", enrollNewUser);

  document.querySelectorAll(".insp-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".insp-tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".insp-pane").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      state.activeInspectorTab = btn.dataset.tab;
      $(btn.dataset.tab).classList.add("active");
      $("btn-copy-json").classList.toggle("hidden", state.activeInspectorTab === "tab-audit");
    });
  });

  $("btn-copy-json").addEventListener("click", async () => {
    const pre = $(state.activeInspectorTab).querySelector("pre");
    if (!pre) return;
    try {
      await navigator.clipboard.writeText(pre.textContent);
      $("btn-copy-json").textContent = "Copied";
      setTimeout(() => { $("btn-copy-json").textContent = "Copy JSON"; }, 1200);
    } catch {
      $("btn-copy-json").textContent = "Copy unavailable";
    }
  });

  // Start at Step 1 so the user can immediately trace Step 1 -> 2 -> 3 -> 4 -> 5!
  await runLive(1);
});
