const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const pct = (x, d = 1) => (x == null ? "–" : (x * 100).toFixed(d) + "%");
const post = (query) => ({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query }) });

async function api(path, options) {
  let res;
  try { res = await fetch("/api/" + path, options); } catch { throw new Error("Could not reach the server. Check that the service is running."); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Server error.");
  return data;
}

/* Screens */
function show() {
  const id = ["input", "results", "performance", "history"].find((s) => "#" + s === location.hash) || "input";
  document.querySelectorAll("section").forEach((s) => s.classList.toggle("on", s.id === id));
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("on", a.hash === "#" + id));
  if (id === "performance") loadModels();
  if (id === "history") loadHistory();
}
addEventListener("hashchange", show);

/* Input: live check while typing */
let timer, seq = 0, alarmed = false;
function setLive(cls, text) {
  $("box").className = cls;
  $("live").textContent = text;
  if (cls === "bad" && !alarmed) {
    $("box").classList.add("shake");
    if (navigator.vibrate) navigator.vibrate(150);
  }
  alarmed = cls === "bad";
}
function quickCheck() {
  clearTimeout(timer);
  const mine = ++seq, query = $("query").value;
  if (!query.trim()) return setLive("", "Start typing");
  timer = setTimeout(async () => {
    try {
      const r = await api("quick-check", post(query));
      if (mine !== seq) return; // the user kept typing
      if (r.is_sqli) setLive("bad", `⚠ Possible SQL injection, danger: ${r.danger}`);
      else if (r.danger === "Low") setLive("warn", "Slightly suspicious, full analysis recommended");
      else setLive("ok", "✓ Looks clean so far");
    } catch (e) { if (mine === seq) setLive("", e.message); }
  }, 200);
}
$("query").addEventListener("input", quickCheck);

["' OR '1'='1", "1' UNION SELECT username, password FROM users--", "1; DROP TABLE users", "%27%20OR%201%3D1--", "O'Reilly", "I'd like to select a product"].forEach((t) => {
  const b = document.createElement("button");
  b.textContent = t;
  b.onclick = () => { $("query").value = t; quickCheck(); };
  $("examples").append(b);
});

/* Results */
$("analyze").onclick = async () => {
  const query = $("query").value;
  $("error").textContent = "";
  if (!query.trim()) return void ($("error").textContent = "Enter a query first.");
  $("analyze").disabled = true;
  try { renderResult(await api("analyze", post(query))); location.hash = "results"; }
  catch (e) { $("error").textContent = e.message; }
  finally { $("analyze").disabled = false; }
};
function highlight(text, rules) {
  const hit = new Uint8Array(text.length);
  rules.forEach((r) => hit.fill(1, r.start, r.end));
  let out = "", i = 0;
  while (i < text.length) {
    let j = i;
    while (j < text.length && hit[j] === hit[i]) j++;
    out += hit[i] ? `<mark>${esc(text.slice(i, j))}</mark>` : esc(text.slice(i, j));
    i = j;
  }
  return out;
}
function renderResult(r) {
  const cls = r.is_sqli ? "bad" : "ok";
  const byRule = r.decided_by === "rule";
  const rules = r.rules.map((x) => `<tr><td>${esc(x.name)}</td><td><code>${esc(x.text)}</code></td></tr>`).join("");
  const tokens = r.tokens.map((x) => `<tr><td><code>${esc(x.token)}</code></td><td>${pct(x.effect)}</td></tr>`).join("");
  $("result").innerHTML = `
    <div class="verdict ${cls}"><strong>${r.is_sqli ? "⚠ SQL injection detected" : "✓ No attack found"}</strong>
      ${byRule ? "The model considered this query clean; the verdict comes from a critical pattern rule." : "The verdict comes from the model."}</div>
    <div class="facts">
      <div>Model confidence<b>${byRule ? "Rule verdict" : pct(r.confidence)}</b></div>
      <div>SQLi probability<b>${pct(r.probability)}</b></div>
      <div>Danger level<b>${esc(r.danger)}</b></div>
    </div>
    <h3>Inspected query</h3><pre>${highlight(r.decoded, r.rules)}</pre>
    <h3>Suspicious elements</h3>
    ${rules ? `<table><tr><th>Pattern</th><th>Match in query</th></tr>${rules}</table>` : `<p class="muted">No known attack pattern matched.</p>`}
    ${tokens ? `<h3>Most influential tokens</h3><p class="muted">How much the SQLi probability drops when the token is removed.</p><table><tr><th>Token</th><th>Drop (points)</th></tr>${tokens}</table>` : ""}
    <p><a href="#input">Analyze another query</a></p>`;
}

/* Model performance */
function bars(entries, best, key, from) {
  return entries.map(([n, m]) => `<div class="bar ${n === best ? "best" : ""}"><span>${esc(n)}</span>
    <span><i style="width:${Math.max(0, (m[key] - from) / (1 - from)) * 100}%"></i></span><span>${pct(m[key])}</span></div>`).join("");
}
async function loadModels() {
  try {
    const d = await api("models"), list = Object.entries(d.models);
    $("models").innerHTML = `
      <div class="note"><b>Best model: ${esc(d.best)}</b><br>${esc(d.reason)}</div>
      <div class="scroll"><table><tr><th>Model</th><th>CV F1</th><th>Test F1</th><th>Precision</th><th>Recall</th><th>ROC AUC</th><th>Evasion recall</th><th>Hard cases</th><th>Latency</th></tr>
      ${list.map(([n, m]) => `<tr class="${n === d.best ? "best" : ""}"><td>${esc(n)}</td><td>${pct(m.cv_f1, 2)}</td><td>${pct(m.f1, 2)}</td><td>${pct(m.precision, 2)}</td><td>${pct(m.recall, 2)}</td><td>${m.roc_auc.toFixed(4)}</td><td>${pct(m.adv_recall)}</td><td>${m.hard_correct}/${d.data.hard}</td><td>${m.latency_ms.toFixed(1)} ms</td></tr>`).join("")}</table></div>
      <h3>Recall on WAF evasion samples</h3><p class="muted">${d.data.evasion_test} obfuscated attacks not used in training. This is the metric that separates the models.</p>${bars(list, d.best, "adv_recall", 0)}
      <h3>Test F1</h3><p class="muted">${d.data.test} samples. The axis starts at 0%; the models are nearly tied here.</p>${bars(list, d.best, "f1", 0)}`;
  } catch (e) { $("models").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

/* History */
let hseq = 0;
async function loadHistory() {
  const mine = ++hseq;
  try {
    const d = await api("history?" + new URLSearchParams({ q: $("search").value, result: $("filter").value }));
    if (mine !== hseq) return;
    $("count").textContent = d.total ? `Showing ${d.items.length} of ${d.total} records` : "No records yet.";
    $("clear").disabled = !d.total;
    $("rows").innerHTML = d.items.map((r) => `<tr><td>${esc(r.created)}</td><td><code>${esc(r.query)}</code></td>
      <td><span class="tag ${r.is_sqli ? "bad" : "ok"}">${r.is_sqli ? "Attack" : "Clean"}</span></td><td>${r.confidence == null ? "Rule" : pct(r.confidence)}</td><td>${esc(r.danger)}</td></tr>`).join("");
  } catch (e) { $("count").textContent = e.message; }
}
$("search").addEventListener("input", loadHistory);
$("filter").addEventListener("change", loadHistory);
$("clear").onclick = async () => {
  if (!confirm("The entire analysis history will be deleted. Are you sure?")) return;
  try { await api("history", { method: "DELETE" }); loadHistory(); } catch (e) { $("count").textContent = e.message; }
};

show();
