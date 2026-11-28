"""Dependency-free operator UI for manual disk-reclamation assessment."""

from __future__ import annotations

HTML_PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Linux 磁盘回收评估</title>
  <style>
    :root { color-scheme: light dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { max-width: 1180px; margin: 0 auto; padding: 24px; line-height: 1.45; }
    h1 { margin-bottom: 4px; }
    .muted { opacity: .72; }
    .card { border: 1px solid rgba(127,127,127,.35); border-radius: 12px; padding: 18px; margin: 16px 0; }
    label { display: block; font-weight: 650; margin: 10px 0 4px; }
    input[type=text] { width: min(720px, 96%); padding: 10px; border-radius: 8px; border: 1px solid rgba(127,127,127,.5); }
    button { padding: 9px 14px; border-radius: 8px; border: 0; background: #2563eb; color: white; font-weight: 650; cursor: pointer; margin: 8px 8px 0 0; }
    button.secondary { background: #4b5563; }
    button.danger { background: #b91c1c; }
    table { border-collapse: collapse; width: 100%; margin-top: 10px; }
    th, td { border-bottom: 1px solid rgba(127,127,127,.25); padding: 8px; text-align: left; vertical-align: top; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    pre { overflow: auto; max-height: 460px; padding: 12px; border-radius: 8px; background: rgba(127,127,127,.12); }
    .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 13px; font-weight: 700; }
    .active { background: #dcfce7; color: #166534; }
    .stale { background: #fee2e2; color: #991b1b; }
    .unable_to_confirm { background: #fef9c3; color: #854d0e; }
    .zero { opacity: .75; }
  </style>
</head>
<body>
  <h1>Linux 已删日志磁盘回收评估</h1>
  <div class="muted">只读扫描 <code>/proc/&lt;pid&gt;/fd</code> 与 <code>/proc/&lt;pid&gt;/maps</code>；评估和复查不会停止进程。释放量按 <code>st_blocks × 512</code> 计算，同一 device:inode 只计一次；仅有内存映射的持有者也视为持有者。</div>

  <div class="card">
    <label for="mountpoint">挂载点</label>
    <input id="mountpoint" type="text" value="/var/log/demo" placeholder="/var/log/demo 或 /" />
    <label for="pids">拟重启 PID（逗号或空格分隔）</label>
    <input id="pids" type="text" placeholder="例如 12, 13" />
    <div>
      <button onclick="fillDemo()">从 /demo 填充</button>
      <button onclick="createAssessment()">创建评估</button>
      <button class="secondary" onclick="recheck()" id="recheckBtn" disabled>复查当前评估</button>
      <a href="/docs" target="_blank"><button class="secondary" type="button">OpenAPI</button></a>
    </div>
    <div id="formMessage" class="muted"></div>
  </div>

  <div id="summary" class="card" hidden></div>
  <div id="files" class="card" hidden></div>
  <div class="card">
    <strong>原始 JSON</strong>
    <pre id="json">尚未发起请求。</pre>
  </div>

<script>
let assessmentId = null;
let lastPayload = null;

function setMessage(text, isError) {
  const el = document.getElementById('formMessage');
  el.textContent = text || '';
  el.style.color = isError ? '#dc2626' : '';
}

function pidTextToList(value) {
  return value.split(/[\\s,]+/).filter(Boolean).map(Number).filter(Number.isInteger);
}

function fmtBytes(n) {
  if (n === null || n === undefined) return '无法确认';
  const units = ['B','KiB','MiB','GiB','TiB'];
  let v = Number(n), i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${n} 字节（${v.toFixed(2)} ${units[i]}）`;
}

async function fillDemo() {
  setMessage('正在读取 /demo ...');
  try {
    const r = await fetch('/demo');
    const d = await r.json();
    document.getElementById('mountpoint').value = d.mountpoint || '/var/log/demo';
    document.getElementById('pids').value = (d.holder_pids || []).join(', ');
    setMessage(`已发现持有者 PID：${(d.holder_pids || []).join(', ') || '无'}；演示日志：${d.log_path}`);
  } catch (e) {
    setMessage(`读取 /demo 失败：${e}`, true);
  }
}

async function createAssessment() {
  const body = {
    mountpoint: document.getElementById('mountpoint').value.trim(),
    restart_pids: pidTextToList(document.getElementById('pids').value)
  };
  setMessage('正在扫描 /proc ...');
  const r = await fetch('/assessments', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  const d = await r.json();
  lastPayload = d;
  document.getElementById('json').textContent = JSON.stringify(d, null, 2);
  if (!r.ok) {
    setMessage(d.message || d.detail || `请求失败：${r.status}`, true);
    return;
  }
  assessmentId = d.id;
  document.getElementById('recheckBtn').disabled = false;
  renderAssessment(d);
  setMessage(`评估 ${d.id} 已创建`);
}

async function recheck() {
  if (!assessmentId) return;
  setMessage('正在复查 ...');
  const r = await fetch(`/assessments/${assessmentId}/recheck`, {method:'POST'});
  const d = await r.json();
  lastPayload = d;
  document.getElementById('json').textContent = JSON.stringify(d, null, 2);
  if (!r.ok) {
    setMessage(d.message || `复查失败：${r.status}`, true);
    return;
  }
  renderRecheck(d);
  setMessage(d.message);
}

function badge(status) {
  return `<span class="badge ${status}">${status}</span>`;
}

function renderAssessment(d) {
  const summary = document.getElementById('summary');
  summary.hidden = false;
  summary.innerHTML = `
    <h2>评估摘要 ${badge(d.status)}</h2>
    <p>${d.message || ''}</p>
    <dl>
      <dt>评估 ID</dt><dd><code>${d.id}</code></dd>
      <dt>挂载点</dt><dd><code>${d.mountpoint}</code></dd>
      <dt>拟重启 PID</dt><dd><code>${JSON.stringify(d.restart_pids)}</code></dd>
      <dt>预计释放量</dt><dd><strong>${fmtBytes(d.estimated_reclaim_bytes)}</strong></dd>
      <dt>512B 块数</dt><dd>${d.estimated_reclaim_blocks_512 ?? '无法确认'}</dd>
      <dt>计入文件数 / 已删常规文件数</dt><dd>${d.releasable_file_count ?? '-'} / ${d.deleted_regular_file_count ?? '-'}</dd>
    </dl>`;
  renderFiles(d.files || []);
}

function renderRecheck(d) {
  const a = d.assessment || {};
  const summary = document.getElementById('summary');
  summary.hidden = false;
  const reasons = (d.reasons || []).concat(d.verification_errors || []);
  summary.innerHTML = `
    <h2>复查结果 ${badge(d.status)}</h2>
    <p>${d.message || ''}</p>
    <p>评估 ID：<code>${d.assessment_id}</code>；原预计释放量：<strong>${fmtBytes(d.original_estimate?.estimated_reclaim_bytes)}</strong></p>
    ${reasons.length ? `<ul>${reasons.map(x => `<li><code>${x.code}</code>${x.pid ? ` PID ${x.pid}` : ''}${x.display_path ? ` <code>${x.display_path}</code>` : ''} — ${x.message}</li>`).join('')}</ul>` : '<p>未发现变化。</p>'}
    ${(d.current_estimate?.unverifiable_allocation_files || []).length ? `<p class="muted">无法核实分配块：${d.current_estimate.unverifiable_allocation_files.map(x => `<code>${x.display_path}</code>`).join('、')}</p>` : ''}
    <h3>当前扫描预计</h3><p>${fmtBytes(d.current_estimate?.estimated_reclaim_bytes)}</p>`;
  renderFiles(d.current_estimate?.files || d.original_estimate?.files || []);
}

function renderFiles(files) {
  const el = document.getElementById('files');
  el.hidden = false;
  if (!files.length) { el.innerHTML = '<h2>文件</h2><p>没有匹配的已删常规日志/文件。</p>'; return; }
  el.innerHTML = `<h2>文件与持有者</h2><table><thead><tr>
    <th>文件</th><th>分配块/字节</th><th>持有者 PID</th><th>仅映射持有者</th><th>名单外 PID</th><th>计入估计</th><th>原因</th>
  </tr></thead><tbody>
  ${files.map(f => `<tr>
    <td><code>${f.display_path}</code><br/><span class="muted">${f.file_key}</span></td>
    <td>${f.allocation_known === false ? '无法核实' : f.allocated_blocks_512}<br/>${fmtBytes(f.allocated_bytes)}</td>
    <td>${(f.holder_pids||[]).join(', ')}</td>
    <td>${(f.mapping_only_holder_pids||[]).join(', ') || '—'}</td>
    <td>${(f.outside_restart_pids||[]).join(', ') || '—'}</td>
    <td>${f.counted_in_estimate ? '✅' : '❌'}</td>
    <td>${(f.not_counted_reasons||[]).join('<br/>') || '—'}</td>
  </tr>`).join('')}
  </tbody></table>`;
}

fillDemo();
</script>
</body>
</html>
"""
