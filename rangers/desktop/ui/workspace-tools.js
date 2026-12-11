/* Workspace selection assistant and evidence timeline. */
"use strict";

let selectedQuote = null;
let selectionDraft = null;
const quoteActions = {explain: "请解释这段内容及其在当前任务中的含义。", risk: "请分析这段内容的潜在风险，区分已证实事实和待验证推测。", custom: ""};

function selectionDraftForTask() { return selectionDraft?.task === S.task ? selectionDraft : null; }
function clearSelectionDraft() { selectionDraft = null; document.getElementById("selection-draft")?.remove(); }

async function sendHttpToAI(tid) {
  const task = S.task;
  if (!task || !tid) return;
  try {
    const d = await api(`/api/tasks/${enc(task)}/http/${enc(tid)}`);
    if (S.task !== task) return;
    const request = String(d.req_view ?? d.req_raw ?? "");
    const response = String(d.resp_view ?? d.resp_raw ?? "");
    const text = `请求\n${request.slice(0, 5500)}${request.length > 5500 ? "\n[请求已截取]" : ""}\n\n响应\n${response.slice(0, 5500)}${response.length > 5500 ? "\n[响应已截取]" : ""}`;
    selectionDraft = {task, text, originalLength: Math.max(text.length, request.length + response.length),
      source: {task, tab: "http", traffic_id: tid, url: d.url, label: `HTTP / ${d.method || ""} ${d.url || tid}`},
      question: "请分析这条请求与响应，结合证据说明异常和待验证的问题。"};
    if (S.tab === "chat") applySelectionDraft();
    else switchTab("chat");
  } catch (err) { toast(err.message, "err"); }
}

function applySelectionDraft() {
  const draft = selectionDraftForTask(), input = $("#chat-input");
  if (!draft || !input) return;
  document.getElementById("selection-draft")?.remove();
  const card = document.createElement("div");
  card.id = "selection-draft";
  card.className = "selection-draft";
  card.innerHTML = `<div><b>引用 · ${esc(draft.source.label)}</b><button class="btn sm" type="button" aria-label="移除引用">移除</button></div><blockquote>${esc(draft.text.slice(0, 600))}${draft.text.length > 600 ? "…" : ""}</blockquote><small>${draft.text.length} 字${draft.originalLength > draft.text.length ? `（原文 ${draft.originalLength} 字，引用前 12000 字）` : ""} · 来源随问题发送</small>`;
  card.querySelector("button").onclick = clearSelectionDraft;
  input.closest(".chat-box").before(card);
  if (!input.value) input.value = draft.question;
  input.placeholder = "针对引用内容提问…";
}

function captureSelection() {
  const selection = window.getSelection();
  const active = document.activeElement;
  const editable = active?.matches("textarea, input:not([type=password])") && active.closest("#tab-body") && active.id !== "chat-input";
  const text = (editable ? active.value.slice(active.selectionStart, active.selectionEnd) : selection?.toString() || "").trim();
  const anchor = editable ? active : selection?.anchorNode?.parentElement;
  const focus = editable ? active : selection?.focusNode?.parentElement;
  const bar = document.getElementById("selection-ai-bar");
  if (!S.task || text.length < 2 || !anchor?.closest("#tab-body") || !focus?.closest("#tab-body") || anchor.closest("#selection-draft, #chat-input, [contenteditable=true]")) {
    bar.hidden = true; return;
  }
  const entry = anchor.closest("[data-timeline-id]");
  const source = {label: TAB_META[S.tab]?.label || S.tab, tab: S.tab, task: S.task};
  if (S.tab === "reports") { source.report = S.report.name; source.label += ` / ${S.report.name || ""}`; }
  if (S.tab === "http" && S.http?.selected) { source.traffic_id = S.http.selected; source.url = S.http.detail?.url; source.label += ` / ${source.url || source.traffic_id}`; }
  if (entry) { source.timeline_id = entry.dataset.timelineId; source.label += ` / ${source.timeline_id}`; }
  selectedQuote = {task: S.task, text: text.slice(0, 12000), originalLength: text.length, source};
  const rect = editable ? active.getBoundingClientRect() : selection.getRangeAt(0).getBoundingClientRect();
  bar.hidden = false;
  bar.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - 300))}px`;
  bar.style.top = `${Math.max(8, Math.min(rect.bottom + 8, window.innerHeight - 55))}px`;
}

const selectionBar = document.createElement("div");
selectionBar.id = "selection-ai-bar";
selectionBar.className = "selection-ai-bar";
selectionBar.hidden = true;
selectionBar.setAttribute("role", "toolbar");
selectionBar.setAttribute("aria-label", "选中即问 AI");
selectionBar.innerHTML = '<button data-ask="explain">解释</button><button data-ask="risk">分析风险</button><button data-ask="custom">问 AI…</button>';
document.body.appendChild(selectionBar);
selectionBar.addEventListener("mousedown", e => e.preventDefault());
selectionBar.addEventListener("click", e => {
  const action = e.target.closest("[data-ask]")?.dataset.ask;
  if (!action || !selectedQuote || selectedQuote.task !== S.task) return;
  selectionDraft = {...selectedQuote, question: quoteActions[action]};
  selectionBar.hidden = true;
  if (S.tab === "chat") { applySelectionDraft(); $("#chat-input")?.focus(); }
  else switchTab("chat");
});
document.addEventListener("mouseup", e => { if (!e.target.closest("#selection-ai-bar")) captureSelection(); });
document.addEventListener("keyup", e => {
  if (e.key === "Escape") { selectionBar.hidden = true; return; }
  if (e.shiftKey || e.key.startsWith("Arrow")) captureSelection();
});
document.addEventListener("scroll", () => { selectionBar.hidden = true; }, true);

async function renderTimeline(root) {
  const task = S.task, body = root || $("#tab-body");
  body.innerHTML = `<section class="panel timeline-panel"><div class="p-head"><h3>证据时间线</h3><button class="btn sm" id="timeline-refresh">刷新</button></div><p class="dim timeline-note">最新记录在前 · 展开查看原始记录和关联证据</p><div id="timeline-list"></div><button class="btn" id="timeline-more">加载更早记录</button></section>`;
  const list = $("#timeline-list"), more = $("#timeline-more"), refresh = $("#timeline-refresh");
  let cursor = "", busy = false;
  async function load(reset = false) {
    if (busy) return;
    busy = true; more.disabled = refresh.disabled = true;
    try {
      const page = await api(`/api/tasks/${enc(task)}/timeline?before=${enc(reset ? "" : cursor)}`);
      if (S.task !== task || !list.isConnected) return;
      if (reset) list.replaceChildren();
      for (const item of page.items) {
        const card = document.createElement("details");
        card.className = "timeline-entry"; card.dataset.timelineId = item.id;
        card.innerHTML = `<summary><time>${esc(fmtTime(item.at * 1000))}</time><span class="timeline-kind">${esc(item.kind)}</span>${item.state ? `<span class="chip gray">${esc(item.state)}</span>` : ""}<span class="timeline-summary">${esc(item.summary || "查看详情")}</span></summary><div class="timeline-content"></div>`;
        card.addEventListener("toggle", async () => {
          if (!card.open || card.dataset.loaded === "yes" || card.dataset.loading) return;
          card.dataset.loading = "yes";
          const content = card.querySelector(".timeline-content");
          content.textContent = "加载中…";
          try {
            const detail = await api(`/api/tasks/${enc(task)}/timeline/entry/${enc(item.id)}`);
            if (!card.isConnected || S.task !== task) return;
            content.innerHTML = `<h4>记录 / 结论</h4><pre>${esc(JSON.stringify(detail.payload, null, 2))}</pre>${detail.execution ? `<h4>工具 · ${esc(detail.execution.name)}</h4><pre>${esc(JSON.stringify(detail.execution, null, 2))}</pre>` : ""}<div class="timeline-evidence"></div>`;
            const evidence = content.querySelector(".timeline-evidence");
            for (const tid of detail.traffic_ids) {
              const block = document.createElement("details");
              block.innerHTML = `<summary>请求 / 响应 · ${esc(tid)}</summary><div></div>`;
              block.addEventListener("toggle", async () => {
                if (!block.open || block.dataset.loaded) return;
                block.dataset.loaded = "yes";
                const target = block.querySelector("div");
                try {
                  const http = await api(`/api/tasks/${enc(task)}/http/${enc(tid)}`);
                  target.innerHTML = `<h4>${esc(http.method)} ${esc(http.url)}</h4><h4>请求</h4><pre>${esc(http.req_view ?? http.req_raw)}</pre><h4>响应 · ${esc(http.status)}</h4><pre>${esc(http.resp_view ?? http.resp_raw)}</pre>`;
                } catch (err) { target.textContent = err.message; delete block.dataset.loaded; }
              });
              evidence.appendChild(block);
            }
            for (const path of detail.evidence_paths) {
              const url = `/api/tasks/${enc(task)}/timeline/evidence?path=${enc(path)}`;
              const link = document.createElement("a");
              link.href = url; link.target = "_blank"; link.rel = "noopener"; link.textContent = path;
              evidence.appendChild(link);
              if (/\.(png|jpe?g|webp|gif)$/i.test(path)) {
                const img = document.createElement("img"); img.src = url; img.alt = path; img.loading = "lazy";
                evidence.appendChild(img);
              }
            }
            if (!detail.traffic_ids.length && !detail.evidence_paths.length) evidence.textContent = "此记录没有直接关联的请求或截图。";
            card.dataset.loaded = "yes";
          } catch (err) { content.textContent = err.message; }
          finally { delete card.dataset.loading; }
        });
        list.appendChild(card);
      }
      if (!list.children.length) list.innerHTML = '<div class="empty">暂无记录，执行任务后在这里回看。</div>';
      cursor = page.next; more.hidden = !cursor;
    } catch (err) { toast(err.message, "err"); }
    finally { busy = false; more.disabled = refresh.disabled = false; }
  }
  refresh.onclick = () => load(true);
  more.onclick = () => load();
  await load(true);
}
