/* PhishGuard front end.
 * Security note: every piece of server data is inserted with textContent, never
 * innerHTML, so a malicious URL or email can never run script in the dashboard.
 * The CSP (script-src 'self') is a second layer of defence.
 */
(() => {
  "use strict";
  const $ = (sel, root = document) => root.querySelector(sel);
  const csrf = $('meta[name="csrf-token"]').content;
  const LEVEL = { low: "Low risk", medium: "Medium risk", high: "High risk" };
  let history = [];

  /** Build an element safely: props are attributes, kids are nodes or text. */
  function el(tag, props = {}, kids = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else node.setAttribute(k, v);
    }
    for (const kid of [].concat(kids)) node.append(kid);
    return node;
  }

  async function api(method, path, body) {
    const opts = { method, headers: { "X-CSRF-Token": csrf } };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    let res;
    try { res = await fetch(path, opts); }
    catch { throw new Error("Cannot reach the PhishGuard server. Check that it is running."); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error((data.error && data.error.message) || "Request failed (" + res.status + ").");
    return data;
  }

  function showAlert(message) {
    const box = $("#alert");
    box.textContent = message;
    box.hidden = !message;
  }

  /* ---------------- gauge ---------------- */
  function gauge(score, level) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 220 125");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Risk score " + score + " out of 100");
    const mk = (name, attrs) => {
      const n = document.createElementNS(NS, name);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
      return n;
    };
    const d = "M20 110 A90 90 0 0 1 200 110";
    svg.append(mk("path", { d, class: "track", pathLength: "100" }));
    const value = mk("path", { d, class: "value", pathLength: "100", "stroke-dasharray": "0 100", "stroke-linecap": "butt" });
    svg.append(value);
    svg.append(mk("line", { x1: "63", y1: "45.3", x2: "51.2", y2: "29.1", class: "cut" }));   // 30 = Medium starts
    svg.append(mk("line", { x1: "134.7", y1: "33.9", x2: "140.9", y2: "14.9", class: "cut" })); // 60 = High starts
    requestAnimationFrame(() => value.setAttribute("stroke-dasharray", score + " 100"));
    const wrap = el("div", { class: "gauge lvl-" + level }, [svg,
      el("div", { class: "gauge-num" }, [el("strong", { text: String(score) }), el("span", { text: "out of 100" })])]);
    return wrap;
  }

  function indicatorList(indicators) {
    const ul = el("ul", { class: "indicators" });
    for (const i of indicators) {
      ul.append(el("li", { class: "ind sev-" + i.severity }, [
        el("div", { class: "ind-head" }, [el("span", { text: i.title }),
          el("span", { class: "pts", text: i.points > 0 ? "+" + i.points : "info" })]),
        el("p", { text: i.detail }),
      ]));
    }
    return ul;
  }

  function renderResult(container, r) {
    container.replaceChildren();
    const top = el("div", { class: "result-top lvl-" + r.risk_level }, [
      gauge(r.risk_score, r.risk_level),
      el("div", { class: "verdict" }, [
        el("span", { class: "badge", text: r.risk_label }),
        el("div", { class: "target", text: r.target }),
        el("p", { class: "summary", text: r.summary }),
      ]),
    ]);
    container.append(top);
    container.append(el("h3", { text: "Why this score" }), indicatorList(r.indicators));
    if (r.links && r.links.length) {
      const ul = el("ul", { class: "links" });
      for (const l of r.links) {
        ul.append(el("li", { class: "lvl-" + l.risk_level }, [
          el("div", {}, [el("div", { class: "url", text: l.target }),
            el("div", { class: "hint", text: l.reasons.length ? l.reasons.join(", ") : "No suspicious patterns" })]),
          el("span", { class: "mini", text: l.risk_score + " · " + LEVEL[l.risk_level] }),
        ]));
      }
      container.append(el("h3", { text: "Links found (" + r.links.length + ")" }), ul);
    }
    const recs = el("ul", { class: "recs" });
    for (const t of r.recommendations) recs.append(el("li", { text: t }));
    container.append(el("h3", { text: "What to do" }), recs);
  }

  const setLoading = (container) => {
    container.replaceChildren(el("div", { class: "loading", text: "Analysing…" }));
  };

  /* ---------------- stats & history ---------------- */
  function renderStats(s) {
    for (const k of ["total", "low", "medium", "high"]) $("#stat-" + k).textContent = s[k] ?? 0;
  }

  async function loadHistory() {
    const data = await api("GET", "/api/history?limit=100");
    history = data.scans;
    renderStats(data.stats);
    renderHistory();
  }

  function renderHistory() {
    const level = $("#hist-filter").value;
    const q = $("#hist-search").value.trim().toLowerCase();
    const list = $("#history-list");
    list.replaceChildren();
    const rows = history.filter((s) => (level === "all" || s.risk_level === level) &&
      (!q || s.target.toLowerCase().includes(q)));
    if (!rows.length) {
      list.append(el("li", { class: "empty" }, [el("h2", { text: history.length ? "No matching scans" : "No scans yet" }),
        el("p", { text: history.length ? "Change the filter or search to see more." : "Analyse a link or email and it will appear here." })]));
      return;
    }
    for (const s of rows) {
      const btn = el("button", { type: "button", class: "lvl-" + s.risk_level }, [
        el("span", { class: "h-type", text: s.scan_type === "url" ? "URL" : "Email" }),
        el("span", { class: "h-target", text: s.target }),
        el("span", { class: "h-score" }, [document.createTextNode(s.risk_score + " · " + LEVEL[s.risk_level]),
          el("span", { class: "h-time", text: new Date(s.created_at).toLocaleString() })]),
      ]);
      btn.addEventListener("click", () => openDetail(s));
      list.append(el("li", {}, [btn]));
    }
  }

  function openDetail(s) {
    const body = $("#detail-body");
    body.replaceChildren(
      el("div", { class: "result-top lvl-" + s.risk_level }, [
        el("div", { class: "verdict" }, [el("span", { class: "badge", text: LEVEL[s.risk_level] + " · " + s.risk_score + "/100" }),
          el("div", { class: "target", text: s.target })]),
      ]),
      el("h3", { text: "Why this score" }),
      indicatorList(s.explanations),
    );
    $("#detail-dialog").showModal();
  }

  /* ---------------- scanners ---------------- */
  async function runScan(kind, payload, container, button) {
    showAlert("");
    button.disabled = true;
    setLoading(container);
    try {
      const result = await api("POST", "/api/scan/" + kind, payload);
      renderResult(container, result);
      await loadHistory();
    } catch (err) {
      container.replaceChildren(el("div", { class: "empty" }, [el("h2", { text: "Could not analyse" }), el("p", { text: err.message })]));
      showAlert(err.message);
    } finally {
      button.disabled = false;
    }
  }

  $("#form-url").addEventListener("submit", (e) => {
    e.preventDefault();
    runScan("url", { url: $("#url-input").value }, $("#result-url"), $("#form-url .primary"));
  });
  $("#form-email").addEventListener("submit", (e) => {
    e.preventDefault();
    runScan("email", { subject: $("#email-subject").value, body: $("#email-body").value },
      $("#result-email"), $("#form-email .primary"));
  });

  const emptyResult = (id, text) => $(id).replaceChildren(el("div", { class: "empty" }, [el("h2", { text: "No result yet" }), el("p", { text })]));
  $("#reset-url").addEventListener("click", () => {
    $("#url-input").value = ""; showAlert(""); emptyResult("#result-url", "Analyse a link to see its risk score and the reasons behind it.");
  });
  $("#reset-email").addEventListener("click", () => {
    $("#email-subject").value = ""; $("#email-body").value = ""; $("#body-counter").textContent = "0 / " + $("#email-body").maxLength;
    showAlert(""); emptyResult("#result-email", "Analyse an email to see its risk score, suspicious wording and every link found.");
  });
  $("#email-body").addEventListener("input", (e) => {
    $("#body-counter").textContent = e.target.value.length + " / " + e.target.maxLength;
  });

  async function loadSamples() {
    try {
      const data = await api("GET", "/api/samples");
      for (const s of data.urls) {
        const b = el("button", { type: "button", class: "chip " + s.expected, text: s.label });
        b.addEventListener("click", () => { $("#url-input").value = s.url; $("#form-url").requestSubmit(); });
        $("#chips-url").append(b);
      }
      for (const s of data.emails) {
        const b = el("button", { type: "button", class: "chip " + s.expected, text: s.label });
        b.addEventListener("click", () => {
          $("#email-subject").value = s.subject; $("#email-body").value = s.body;
          $("#email-body").dispatchEvent(new Event("input")); $("#form-email").requestSubmit();
        });
        $("#chips-email").append(b);
      }
    } catch { /* samples are optional */ }
  }

  /* ---------------- tabs ---------------- */
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  function selectTab(tab) {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      $("#" + t.getAttribute("aria-controls")).hidden = !on;
    }
    if (tab.dataset.view === "history") loadHistory().catch((e) => showAlert(e.message));
  }
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => selectTab(t));
    t.addEventListener("keydown", (e) => {
      const next = { ArrowRight: i + 1, ArrowLeft: i - 1 }[e.key];
      if (next === undefined) return;
      const target = tabs[(next + tabs.length) % tabs.length];
      target.focus(); selectTab(target);
    });
  });

  /* ---------------- dialogs & history controls ---------------- */
  $("#detail-close").addEventListener("click", () => $("#detail-dialog").close());
  $("#hist-filter").addEventListener("change", renderHistory);
  $("#hist-search").addEventListener("input", renderHistory);
  $("#clear-history").addEventListener("click", () => $("#confirm-dialog").showModal());
  $("#confirm-no").addEventListener("click", () => $("#confirm-dialog").close());
  $("#confirm-yes").addEventListener("click", async () => {
    $("#confirm-dialog").close();
    try { await api("DELETE", "/api/history"); await loadHistory(); }
    catch (err) { showAlert(err.message); }
  });

  loadSamples();
  loadHistory().catch((e) => showAlert(e.message));
})();
