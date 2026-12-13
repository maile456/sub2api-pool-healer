/* Sub2API Pool Healer Frontend */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

let currentFilter = 'all';
let selectedIds = new Set();
let visibleRowIds = [];
let lastCheckedId = null;
let currentRows = [];

let activeTokenData = null;
let activeLogsAccountId = null;
let activeLogsTimer = null;
let activeMaterialData = null;
let activeMaterialAccountId = '';
let materialTotpTimer = null;

let lastOverview = null;
let lastObservedActive = false;
let lastLoadedVersion = -1;
let sseReloadTimer = null;
let sse = null;
let toastTimer = null;
let reloadTimer = null;

function esc(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function toast(msg, ms = 2600) {
  const el = $('#toast');
  if (!el) return;
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, ms);
}

function toastQueued(res, startMsg) {
  const appended = res?.batch?.appended;
  toast(appended ? `已追加 ${appended} 个任务到当前队列` : startMsg);
}

async function copyText(text, okMsg = '已复制到剪贴板') {
  const val = String(text ?? '');
  if (!val) {
    toast('没有可复制的内容');
    return false;
  }
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(val);
      toast(okMsg);
      return true;
    } catch {}
  }
  const container = document.querySelector('dialog[open]') || document.body;
  const ta = document.createElement('textarea');
  ta.value = val;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;pointer-events:none;';
  container.appendChild(ta);
  ta.focus({ preventScroll: true });
  ta.select();
  ta.setSelectionRange(0, val.length);
  let ok = false;
  try { ok = document.execCommand('copy'); } catch {}
  ta.remove();
  toast(ok ? okMsg : '浏览器拦截了复制，请手动 Ctrl+C');
  return ok;
}

async function api(url, opts = {}) {
  const resp = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  if (resp.status === 401) {
    window.location.href = '/login';
    throw new Error('登录已过期，正在跳转登录页...');
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.ok === false) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

function fmtCountdown(iso) {
  if (!iso) return '';
  const ms = new Date(iso).getTime() - Date.now();
  if (Number.isNaN(ms)) return '';
  if (ms <= 0) return 'Token 已过期';
  const days = Math.floor(ms / 86400000);
  if (days >= 1) return `Token 剩 ${days} 天`;
  const hours = Math.max(1, Math.ceil(ms / 3600000));
  return `Token 剩 ${hours} 小时`;
}

function isIgnorableLine(s) {
  if (!s || s.startsWith('#')) return true;
  if ((s.startsWith('===') && s.endsWith('===')) || (s.startsWith('---') && s.endsWith('---'))) return true;
  return ['登录教程', '使用说明', '卡密内容', '注意事项', '发货内容'].some((p) => s.startsWith(p));
}

function parseImportLines(text) {
  return String(text || '').split(/\r?\n/).map((l) => l.trim()).filter((l) => !isIgnorableLine(l));
}

function updateImportCounter() {
  const lines = parseImportLines($('#importText').value);
  const valid = lines.filter((l) => {
    for (const sep of ['----', '====', '|']) {
      if (!l.includes(sep)) continue;
      const parts = l.split(sep);
      if (parts.length >= 3 && parts[0].trim().includes('@')) return true;
    }
    return false;
  });
  $('#importLiveCount').textContent = lines.length ? `已识别 ${valid.length} 行账号` : '粘贴即自动识别';
  $('#btnImport').disabled = valid.length === 0;
  $('#btnImportAndRun').disabled = valid.length === 0;
  $('#btnClearImport').hidden = !$('#importText').value.trim();
}

function setFilter(flt) {
  currentFilter = flt;
  selectedIds.clear();
  lastCheckedId = null;
  $$('[data-filter]').forEach((el) => {
    el.classList.toggle('active', el.dataset.filter === flt);
  });
  updateSelectionUI();
  loadAccounts().catch((e) => toast(e.message));
}

$$('[data-filter]').forEach((btn) => {
  btn.addEventListener('click', () => setFilter(btn.dataset.filter));
});

function updateSelectionUI() {
  const n = selectedIds.size;
  $('#btnDeleteSelected').hidden = n === 0;
  $('#btnDeleteSelected').textContent = `删除已选 (${n})`;
  if ($('#selectionToolbar')) $('#selectionToolbar').hidden = n === 0;
  if ($('#selCountBadge')) $('#selCountBadge').textContent = String(n);

  if ($('#btnRunHeal')) $('#btnRunHeal').textContent = n ? `⚡ 重登修复 (${n})` : '⚡ 重登修复 Sub2';
  if ($('#btnRunOnboardAll')) $('#btnRunOnboardAll').textContent = n ? `🌐 枚举入池 (${n})` : '🌐 枚举全空间入池';
  if ($('#btnRunLocal')) $('#btnRunLocal').textContent = n ? `🔑 仅拿 OAuth (${n})` : '🔑 仅拿 OAuth';
  if ($('#btnRunSub2')) $('#btnRunSub2').textContent = n ? `🚀 新建入池 (${n})` : '🚀 新建入池';
  if ($('#btnRunRefresh')) $('#btnRunRefresh').textContent = n ? `1s 刷 Token (${n})` : '1s 刷 Token';

  const impMode = $('#selImportMode')?.value || 'onboard_all';
  if ($('#btnImportAndRun')) {
    $('#btnImportAndRun').textContent =
      impMode === 'onboard_all'
        ? '导入并枚举全空间入池'
        : impMode === 'heal_sub2'
        ? '导入并重登修复 Sub2'
        : impMode === 'sub2'
        ? '导入并新建入池'
        : '导入并拿本地 OAuth';
  }

  if ($('#btnQuickCopyExport')) {
    const onlyUnexp = Boolean($('#chkExpOnlyUnexported')?.checked);
    const onlyOAuth = Boolean($('#chkExpOnlyOAuth')?.checked);
    const matchingRows = currentRows.filter(
      (r) => (!onlyUnexp || Number(r.export_count || 0) === 0) && (!onlyOAuth || Boolean(r.has_oauth)),
    );
    const takeLimit = Math.max(0, Number($('#expTakeLimit')?.value) || 0);
    if (n > 0) {
      $('#btnQuickCopyExport').innerHTML = `⚡ 复制已选 Sub2 JSON (<span>${n}</span>)`;
    } else if (takeLimit > 0) {
      const willCopy = Math.min(takeLimit, matchingRows.length);
      $('#btnQuickCopyExport').innerHTML = `⚡ 复制前 ${willCopy} 个 Sub2 JSON`;
    } else {
      $('#btnQuickCopyExport').innerHTML = `⚡ 复制 Sub2 JSON (<span id="btnQuickCopyCnt">${matchingRows.length}</span>)`;
    }
  }

  const labels = {
    all: '全部号池；点「🔄 同步号池」可拉取 Sub2API 全量 OAuth 账号并自动按邮箱配对本地 2FA，「⚡ 重登修复 Sub2」原地覆写凭证并测活。',
    sub2_needs_relogin: 'Sub2API 中处于 401 / Token 失效 / 不可调度异常的账号；配齐 2FA 后点「⚡ 重登修复 Sub2」直接原地恢复。',
    sub2_healthy: 'Sub2API 中当前健康可调度的 OpenAI OAuth 号池（支持点单行「测活」实时验证）。',
    missing_material: 'Sub2API 中存在该账号，但本地尚未导入对应的邮箱----密码----2FA；点「+ 导入账密2FA」补齐即可一键自愈。',
    local_unpushed: '本地已有账密 2FA，尚未在 Sub2API 中匹配的账号；点「🚀 新建入池」可协议重登创建入池。',
    sub2_rate_limited: 'Sub2API 当前处于 429 限流的账号（限流属于临时配额冷却，巡检不会重登此类账号）。',
    has_oauth: '本地已保存 Codex OAuth（含 refresh_token）的账号，支持 1 秒刷新与导出 Sub2API JSON。',
    unexported: '尚未导出过的账号（导出次数 = 0），一键复制后自动 +1 防重发。',
    phone_required: '首次走 Codex OAuth 触发 add_phone 手机验证的账号；接码验证过一次后即可直接纯协议重登。',
    failed: '上一次协议执行失败的账号，可勾选或直接点击重跑换代理重试。',
  };
  $('#stageSelectionHint').textContent = n
    ? `已勾选 ${n} 个账号：上方批量按钮与下方快捷工具栏均只作用于这 ${n} 个账号。`
    : (labels[currentFilter] || '');
}

function renderOverview(ov) {
  lastOverview = ov;
  const c = ov.counts || {};
  const b = ov.batch || {};
  const active = Boolean(b.active);

  const textMap = {
    '#cntAll': c.total ?? 0,
    '#cntWithMat': c.with_material ?? 0,
    '#cntSub2Sub': c.sub2_pushed ?? 0,
    '#cntNeedsRelogin': c.sub2_needs_relogin ?? 0,
    '#cntSub2Healthy': c.sub2_healthy ?? 0,
    '#cntPlusSub': c.plus ?? 0,
    '#cntFreeSub': c.free ?? 0,
    '#cntMissingMat': c.missing_material ?? 0,
    '#cntLocalUnpushed': c.local_unpushed ?? 0,
    '#cntRateLimited': c.sub2_rate_limited ?? 0,
    '#cntHasOAuth': c.has_oauth ?? 0,
    '#cntPhoneReq': c.phone_required ?? 0,
    '#cntFailed': c.failed ?? 0,
    '#cntUnexported': c.unexported ?? 0,
  };
  Object.entries(textMap).forEach(([sel, val]) => {
    const el = $(sel);
    if (el) el.textContent = val;
  });

  if ($('#cntHealableBadge')) {
    const healable = c.sub2_healable ?? 0;
    $('#cntHealableBadge').textContent = healable > 0 ? `可自愈 ${healable}` : '暂无可自愈';
    $('#cntHealableBadge').style.opacity = healable > 0 ? '1' : '0.55';
  }
  $('#pillFailed')?.classList.toggle('has-err', (c.failed ?? 0) > 0);
  $('#pillPhoneReq')?.classList.toggle('has-warn', (c.phone_required ?? 0) > 0);
  $('#pillRateLimited')?.classList.toggle('has-warn', (c.sub2_rate_limited ?? 0) > 0);

  const patrol = ov.patrol || {};
  const pBadgeEl = $('#patrolBadge');
  if (pBadgeEl) {
    const pOn = Boolean(patrol.enabled);
    pBadgeEl.innerHTML = `<span class="dot"></span>巡检: ${pOn ? `开 (${patrol.interval_seconds || 300}s)` : '关'}`;
    pBadgeEl.className = `pill pill-btn ${pOn ? 'good' : 'muted'}`;
  }
  if ($('#poolSyncHint')) {
    if (patrol.last_error) {
      $('#poolSyncHint').textContent = `最近巡检异常: ${patrol.last_error}`;
    } else if (patrol.last_sync_at) {
      const s = patrol.last_summary || {};
      const queued = s.auto_queued ? ` · 已自动送修 ${s.auto_queued} 个` : '';
      $('#poolSyncHint').textContent = `最近同步: ${fmtTime(patrol.last_sync_at)}${s.remote_total != null ? ` (Sub2 ${s.remote_total} 个${queued})` : ''}`;
    } else {
      $('#poolSyncHint').textContent = '';
    }
  }

  const s2 = ov.sub2api || {};
  const s2El = $('#sub2Badge');
  if (s2El) {
    s2El.innerHTML = `<span class="dot"></span>${s2.configured ? 'Sub2API 已配置' : 'Sub2API 未配置'}`;
    s2El.className = `pill ${s2.configured ? 'good' : 'muted'}`;
    s2El.title = s2.api_base || '前往「Sub2API 与代理配置」设置接口地址';
  }
  if ($('#sub2ConfigBadge')) {
    $('#sub2ConfigBadge').innerHTML = `<span class="dot"></span>${s2.configured ? esc(s2.api_base) : '未配置'}`;
    $('#sub2ConfigBadge').className = `pill ${s2.configured ? 'good' : 'muted'}`;
  }

  const pr = ov.protocol || {};
  const pEl = $('#protocolBadge');
  pEl.innerHTML = `<span class="dot"></span>${pr.available ? `协议栈: ${esc(pr.engine)}` : '协议栈不可用'}`;
  pEl.className = `pill ${pr.available ? 'good' : 'warn'}`;

  if (lastObservedActive && !active) {
    toast('批次任务已完成', 3000);
  }
  lastObservedActive = active;
  $('#btnStopAny').hidden = !active;

  const badge = $('#runnerBadge');
  const pWrap = $('#runnerProgressWrap');
  const pct = b.total ? Math.round(((b.completed || 0) / b.total) * 100) : 0;
  const modeLabel =
    b.mode === 'heal_sub2' ? '重登修复 Sub2' : b.mode === 'sub2' ? '新建入池' : b.mode === 'refresh' ? '1s 刷 Token' : '本地 OAuth';
  if (active) {
    badge.innerHTML = `<span class="dot"></span>${esc(modeLabel)} ${b.completed}/${b.total}`;
    badge.className = 'pill warn';
    pWrap.hidden = false;
    $('#runnerProgressBar').style.width = `${pct}%`;
    $('#runnerProgressText').innerHTML = `<span>[${esc(modeLabel)}] 进度 ${b.completed} / ${b.total} (${pct}%)</span><span>成功 ${b.succeeded ?? 0} · 失败 ${b.failed ?? 0}</span>`;
    document.title = `[${b.completed}/${b.total}] Sub2API Pool Healer`;
  } else if (b.total > 0 && b.status !== 'idle') {
    badge.innerHTML = `<span class="dot"></span>上次${esc(modeLabel)} ${b.succeeded}/${b.total}`;
    badge.className = `pill ${b.succeeded ? 'good' : ''}`;
    pWrap.hidden = false;
    $('#runnerProgressBar').style.width = `${pct}%`;
    $('#runnerProgressText').innerHTML = `<span>[上次${esc(modeLabel)}] 进度 ${b.completed} / ${b.total} (${pct}%)</span><span>成功 ${b.succeeded ?? 0} · 失败 ${b.failed ?? 0}</span>`;
    document.title = 'Sub2API Pool Healer · 号池同步 · 2FA 自动重登自愈';
  } else {
    badge.innerHTML = '<span class="dot"></span>空闲';
    badge.className = 'pill';
    pWrap.hidden = true;
    document.title = 'Sub2API Pool Healer · 号池同步 · 2FA 自动重登自愈';
  }

  const proxies = Array.isArray(ov.proxies) ? ov.proxies : [];
  const pBadge = $('#proxyHealthBadge');
  if (pBadge) {
    const healthy = proxies.filter((p) => p.healthy).length;
    pBadge.innerHTML = `<span class="dot"></span>${proxies.length ? `代理池 ${healthy}/${proxies.length} 健康` : '直连模式（未配代理）'}`;
    pBadge.className = `pill ${proxies.length ? (healthy ? 'good' : 'bad') : 'muted'}`;
  }
  const grid = $('#proxyNodesGrid');
  if (grid) {
    grid.innerHTML = proxies.length
      ? proxies.map((p) => `
        <div class="proxy-node">
          <div class="proxy-node-head">
            <span>${esc(p.proxy)}</span>
            <span class="pill ${p.healthy ? 'good' : 'bad'}"><span class="dot"></span>${p.healthy ? '健康' : `冷却 ${p.cooldown_remaining}s`}</span>
          </div>
          <div class="muted">成功 ${p.successes} · 失败 ${p.failures}${p.latency_ms ? ` · ${p.latency_ms}ms` : ''}${p.last_error ? ` · ${esc(p.last_error.slice(0, 48))}` : ''}</div>
        </div>
      `).join('')
      : '<div class="muted">尚未配置代理，当前直连本机网络</div>';
  }

  updateSelectionUI();
}

function statusPill(acc) {
  if (acc.status === 'pending' && acc.sub2_account_id) {
    if (acc.sub2_health === 'needs_relogin') return '<span class="pill bad"><span class="dot"></span>401 / 待重登</span>';
    if (acc.sub2_health === 'rate_limited') return '<span class="pill warn"><span class="dot"></span>429 限流</span>';
    if (acc.sub2_health === 'error') return '<span class="pill bad"><span class="dot"></span>Sub2 异常</span>';
    if (acc.sub2_health === 'healthy') return '<span class="pill good"><span class="dot"></span>Sub2 健康</span>';
    if (acc.sub2_health === 'deactivated') return '<span class="pill muted"><span class="dot"></span>Sub2 停用</span>';
  }
  const map = {
    success: ['good', acc.sub2_last_healed_at ? '已自愈回写' : acc.has_sub2 && !acc.has_oauth ? '已推 Sub2' : '已完成'],
    running: ['warn', '执行中'],
    queued: ['warn', '排队中'],
    retry_wait: ['warn', '重试等待'],
    phone_required: ['warn', '需手机验证'],
    failed: ['bad', '失败'],
    pending: ['', acc.has_material ? '待执行' : '缺 2FA 底料'],
  };
  const [cls, label] = map[acc.status] || ['', acc.status || '待执行'];
  return `<span class="pill ${cls}"><span class="dot"></span>${esc(label)}</span>`;
}

function statusSubline(acc) {
  if (acc.status === 'failed' || acc.status === 'phone_required') {
    const raw = acc.message || acc.stage || '执行失败';
    const col = acc.status === 'phone_required' ? '#fcd34d' : '#f87171';
    return `<div class="sub-msg" style="color:${col}" title="${esc(raw)}">${esc(raw.length > 44 ? `${raw.slice(0, 44)}…` : raw)}</div>`;
  }
  if (['running', 'queued', 'retry_wait'].includes(acc.status)) {
    const txt = acc.stage || acc.message || '';
    return txt ? `<div class="sub-msg" title="${esc(acc.message || txt)}">${esc(txt)}</div>` : '';
  }
  if (acc.sub2_error && (acc.sub2_health === 'needs_relogin' || acc.sub2_health === 'error' || acc.sub2_health === 'rate_limited')) {
    const col = acc.sub2_health === 'rate_limited' ? '#fcd34d' : '#fca5a5';
    return `<div class="sub-msg" style="color:${col}" title="${esc(acc.sub2_error)}">${esc(acc.sub2_error.length > 44 ? `${acc.sub2_error.slice(0, 44)}…` : acc.sub2_error)}</div>`;
  }
  const msg = acc.message || acc.stage || '';
  return msg ? `<div class="sub-msg" title="${esc(msg)}">${esc(msg.length > 42 ? `${msg.slice(0, 42)}…` : msg)}</div>` : '';
}

function sub2HealthBadge(acc) {
  if (!acc.sub2_account_id && !acc.has_sub2) return '';
  const sid = acc.sub2_account_id ? `#${esc(acc.sub2_account_id)}` : 'Sub2';
  const h = acc.sub2_health || '';
  if (h === 'needs_relogin') {
    return `<span class="mini-badge" style="background:rgba(239,68,68,.18);color:#fca5a5;border-color:rgba(239,68,68,.4)">Sub2 ${sid} · 401</span>`;
  }
  if (h === 'rate_limited') {
    return `<span class="mini-badge" style="background:rgba(245,158,11,.18);color:#fcd34d;border-color:rgba(245,158,11,.4)">Sub2 ${sid} · 429</span>`;
  }
  if (h === 'error') {
    return `<span class="mini-badge" style="background:rgba(239,68,68,.14);color:#fca5a5;border-color:rgba(239,68,68,.35)">Sub2 ${sid} · 异常</span>`;
  }
  if (h === 'healthy') {
    return `<span class="mini-badge" style="background:rgba(168,85,247,.18);color:#d8b4fe;border-color:rgba(168,85,247,.38)">Sub2 ${sid} · 健康</span>`;
  }
  return `<span class="mini-badge" style="background:rgba(168,85,247,.14);color:#d8b4fe;border-color:rgba(168,85,247,.32)">Sub2 ${sid}</span>`;
}

function renderPlanCell(acc) {
  const rawPlan = String(acc.plan_type || '').trim();
  const lp = rawPlan.toLowerCase();
  const plan = lp.includes('plus') ? 'plus' : lp.includes('pro') ? 'pro' : lp.includes('team') ? 'team' : lp.includes('free') ? 'free' : lp;
  const cd = fmtCountdown(acc.expires_at);
  let badge = '<span class="muted">—</span>';
  if (plan === 'plus') badge = `<span class="plan-pill plus" title="${esc(rawPlan)}">PLUS</span>`;
  else if (plan) badge = `<span class="plan-pill ${esc(plan)}" title="${esc(rawPlan)}">${esc(plan.toUpperCase())}</span>`;
  return `
    ${badge}
    ${cd ? `<div class="sub-msg nowrap-sub" title="${esc(fmtTime(acc.expires_at))}">${esc(cd)}</div>` : ''}
    ${acc.sub2_last_healed_at ? `<div class="sub-msg nowrap-sub" style="color:#86efac" title="最近自愈: ${esc(fmtTime(acc.sub2_last_healed_at))}">已自愈 #${esc(acc.sub2_account_id || '')}</div>` : acc.sub2_account_id ? `<div class="sub-msg nowrap-sub" style="color:#c4b5fd">Sub2 #${esc(acc.sub2_account_id)}${acc.sub2_schedulable === false ? ' · 停调' : ''}</div>` : ''}
  `;
}

async function loadAccounts() {
  const q = $('#searchInput').value.trim();
  const params = new URLSearchParams({ filter: currentFilter });
  if (q) params.set('q', q);
  const data = await api(`/api/accounts?${params.toString()}`);
  const rows = data.accounts || [];
  currentRows = rows;
  visibleRowIds = rows.map((r) => r.id);
  const tbody = $('#accountsBody');

  if (!rows.length) {
    const emptyMsg = currentFilter === 'all' ? '暂无账号，点击「+ 导入账密2FA」或「🔄 同步号池」开始。' : '当前筛选下没有匹配的账号。';
    tbody.innerHTML = `<tr><td colspan="6" class="empty">${emptyMsg}</td></tr>`;
    $('#checkAll').checked = false;
    updateSelectionUI();
    return;
  }

  tbody.innerHTML = rows.map((acc) => {
    const isRunning = ['running', 'queued', 'retry_wait'].includes(acc.status);
    const hasMat = Boolean(acc.has_material);
    const needsHeal = acc.sub2_health === 'needs_relogin' || acc.sub2_health === 'error';
    return `
      <tr class="${selectedIds.has(acc.id) ? 'row-selected' : ''}">
        <td><input type="checkbox" class="row-check" data-id="${esc(acc.id)}" ${selectedIds.has(acc.id) ? 'checked' : ''}></td>
        <td>
          <div class="email-line">
            <span class="email-link" data-logs="${esc(acc.id)}" title="${esc(acc.email)}（点击查看日志）">${esc(acc.email)}</span>
            <button class="btn ghost xs" style="flex-shrink:0" data-copy-email="${esc(acc.email)}" title="复制邮箱">复制</button>
          </div>
          ${acc.sub2_name && acc.sub2_name.toLowerCase() !== acc.email.toLowerCase() ? `<div class="sub-msg" style="color:#a5b4fc;margin-top:2px" title="Sub2 工作空间 / 名称">🏷️ ${esc(acc.sub2_name)}</div>` : ''}
          <div class="badge-strip">
            ${hasMat ? '<span class="mini-badge" style="background:rgba(56,189,248,.14);color:#7dd3fc;border-color:rgba(56,189,248,.32)">已配2FA</span>' : '<span class="mini-badge" style="background:rgba(245,158,11,.16);color:#fcd34d;border-color:rgba(245,158,11,.36)">缺2FA底料</span>'}
            ${sub2HealthBadge(acc)}
            ${acc.has_oauth ? `<span class="mini-badge" style="background:rgba(34,197,94,.16);color:#86efac;border-color:rgba(34,197,94,.35)">${acc.has_refresh_token ? 'OAuth+RT' : 'OAuth'}</span>` : ''}
            ${acc.export_count > 0 ? `<span class="mini-badge" style="background:rgba(59,130,246,.16);color:#93c5fd;border-color:rgba(59,130,246,.35)">已导 ×${acc.export_count}</span>` : ''}
            ${acc.note ? `<span class="mini-badge note-badge" data-edit-note="${esc(acc.id)}">📝 ${esc(acc.note)}</span>` : `<span class="mini-badge note-badge empty-note" data-edit-note="${esc(acc.id)}">+备注</span>`}
          </div>
        </td>
        <td>${renderPlanCell(acc)}</td>
        <td>${statusPill(acc)}${statusSubline(acc)}</td>
        <td class="muted nowrap-sub">${esc(fmtTime(acc.updated_at))}</td>
        <td>
          <div class="row-actions-nowrap">
            ${!isRunning && hasMat && acc.sub2_account_id ? `<button class="btn sm ${needsHeal ? 'primary' : ''}" data-run-heal="${esc(acc.id)}" title="重登拿新凭证并原地覆写 Sub2 #${esc(acc.sub2_account_id)} + 测活">${needsHeal ? '重登修复' : '重登覆写'}</button>` : ''}
            ${!isRunning && hasMat && !acc.sub2_account_id ? `<button class="btn sm amber" data-run-sub2="${esc(acc.id)}" title="纯协议重登后新建推入 Sub2API">入池</button>` : ''}
            ${!isRunning && hasMat ? `<button class="btn sm" data-run-local="${esc(acc.id)}" title="纯协议登录获取本地 OAuth refresh_token">${acc.has_oauth ? '重拿' : '拿OAuth'}</button>` : ''}
            ${!isRunning && acc.has_refresh_token ? `<button class="btn sm good" data-run-refresh="${esc(acc.id)}" title="用 refresh_token 1 秒刷新 access_token">1s刷新</button>` : ''}
            ${!isRunning && acc.sub2_account_id ? `<button class="btn sm" data-sub2-test="${esc(acc.id)}" title="调用 Sub2API 官方 SSE Test 测活">测活</button>` : ''}
            ${acc.has_oauth ? `<button class="btn sm primary" data-view-token="${esc(acc.id)}">Token</button>` : ''}
            ${hasMat ? `<button class="btn sm" data-material="${esc(acc.id)}" title="原始素材与实时 2FA">素材/2FA</button>` : ''}
            <button class="btn sm" data-logs="${esc(acc.id)}" title="查看实时日志">日志</button>
            <button class="btn sm ghost" data-row-menu="${esc(acc.id)}" title="更多单号操作">⋯</button>
          </div>
        </td>
      </tr>
    `;
  }).join('');

  $('#checkAll').checked = visibleRowIds.length > 0 && visibleRowIds.every((id) => selectedIds.has(id));
  updateSelectionUI();
}

function scheduleReload() {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(() => {
    api('/api/overview').then(renderOverview).catch(() => {});
    loadAccounts().catch(() => {});
  }, 160);
}

// ---------------- Import & Batch Execution ----------------

function openImportModal() {
  $('#importModal').showModal();
  setTimeout(() => $('#importText')?.focus(), 40);
}
$('#btnOpenImportModal')?.addEventListener('click', openImportModal);
$('#importModal')?.addEventListener('click', (e) => {
  if (e.target === $('#importModal')) $('#importModal').close();
});
$('#importText').addEventListener('input', updateImportCounter);
$('#btnClearImport').addEventListener('click', () => { $('#importText').value = ''; updateImportCounter(); });
$('#selImportMode')?.addEventListener('change', updateSelectionUI);

async function doImport(autoRun) {
  const text = $('#importText').value;
  const mode = $('#selImportMode')?.value || 'onboard_all';
  const importBody = mode === 'onboard_all' ? { text, pool_only: false } : { text };
  const res = await api('/api/accounts/import', { method: 'POST', body: JSON.stringify(importBody) });
  $('#importHint').textContent = `新增 ${res.inserted} · 更新 ${res.updated}${res.invalid ? ` · 无效 ${res.invalid}` : ''}`;
  $('#importText').value = '';
  updateImportCounter();
  if ($('#importModal')?.open) $('#importModal').close();

  if (autoRun && res.parsed > 0 && (res.imported_ids || []).length > 0) {
    const conc = Number($('#barConc')?.value) || 3;
    const retry = Number($('#barRetry')?.value ?? 2);
    const r = await api('/api/batch/start', {
      method: 'POST',
      body: JSON.stringify({ account_ids: res.imported_ids || [], mode, concurrency: conc, retry_limit: retry, append: true }),
    });
    toastQueued(r, `已导入 ${res.parsed} 个账号，开始执行 (${mode})`);
  } else if (res.cached_only > 0) {
    toast(`已匹配号池 ${res.updated} 个；其余 ${res.cached_only} 条 2FA 已入匹配库（仅显示中转站号池）`, 3600);
  } else {
    toast(`已导入 ${res.parsed} 个账号（新增 ${res.inserted} · 更新 ${res.updated}）`);
  }
  scheduleReload();
}
$('#btnImport').addEventListener('click', () => doImport(false).catch((e) => toast(e.message)));
$('#btnImportAndRun').addEventListener('click', () => doImport(true).catch((e) => toast(e.message)));

async function startBatch(mode, explicitIds = null) {
  const ids = explicitIds ?? (selectedIds.size ? Array.from(selectedIds) : []);
  const conc = Number($('#barConc')?.value) || 3;
  const retry = Number($('#barRetry')?.value ?? 2);
  const onlyUnfinished = Boolean($('#chkOnlyUnfinished')?.checked);
  const r = await api('/api/batch/start', {
    method: 'POST',
    body: JSON.stringify({
      account_ids: ids,
      scope: currentFilter,
      mode,
      only_unfinished: ids.length ? false : onlyUnfinished,
      concurrency: conc,
      retry_limit: retry,
      append: ids.length > 0,
    }),
  });
  const label =
    mode === 'heal_sub2' ? '重登修复 Sub2' : mode === 'sub2' ? '新建入池' : mode === 'refresh' ? '1s 刷 Token' : '拿本地 OAuth';
  toastQueued(r, `已启动${label}（${conc} 并发）`);
}

async function syncSub2Pool() {
  const btn = $('#btnSyncSub2');
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '同步中...'; }
  try {
    const res = await api('/api/sub2api/sync', { method: 'POST', body: JSON.stringify({ create_missing_shells: true }) });
    toast(
      `已同步 Sub2 ${res.remote_total} 个号：401 待重登 ${res.needs_relogin} · 缺底料 ${res.missing_material}`,
      3600,
    );
    scheduleReload();
  } catch (e) {
    toast(e.message, 3600);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function toggleAutoPatrol() {
  const cur = Boolean(lastOverview?.patrol?.enabled);
  const next = !cur;
  const interval = Number($('#cfgPatrolInterval')?.value) || lastOverview?.patrol?.interval_seconds || 300;
  try {
    const res = await api('/api/sub2api/patrol', {
      method: 'POST',
      body: JSON.stringify({ enabled: next, interval_seconds: interval }),
    });
    toast(next ? `已开启后台自动巡检（每 ${res.patrol.interval_seconds}s 检查 401 账号）` : '已关闭后台自动巡检');
    scheduleReload();
  } catch (e) {
    toast(e.message, 3600);
  }
}

async function runPatrolNow() {
  const btn = $('#btnPatrolNow');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/sub2api/patrol', { method: 'POST', body: JSON.stringify({ run_now: true }) });
    const queued = res.auto_queued || 0;
    toast(queued > 0 ? `巡检完成：已将 ${queued} 个 401/失效账号送入自愈队列` : `巡检完成：Sub2 共 ${res.remote_total ?? 0} 个号，暂无新增可自愈 401 账号`, 3500);
    scheduleReload();
  } catch (e) {
    toast(e.message, 3600);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function testAccountSub2(accountId) {
  toast('正在触发 Sub2 官方 SSE 测活...');
  try {
    const res = await api(`/api/accounts/${encodeURIComponent(accountId)}/sub2-test`, { method: 'POST', body: '{}' });
    toast(res.ok ? `✅ 测活通过：${res.message || '账号可用'}` : `❌ 测活失败：${res.error || res.message || '未知错误'}`, 3500);
    scheduleReload();
  } catch (e) {
    toast(e.message, 3600);
  }
}

$('#btnSyncSub2')?.addEventListener('click', syncSub2Pool);
$('#patrolBadge')?.addEventListener('click', toggleAutoPatrol);
$('#btnPatrolNow')?.addEventListener('click', runPatrolNow);
$('#btnRunHeal')?.addEventListener('click', () => startBatch('heal_sub2').catch((e) => toast(e.message)));
$('#btnRunOnboardAll')?.addEventListener('click', () => startBatch('onboard_all').catch((e) => toast(e.message)));
$('#btnRunLocal').addEventListener('click', () => startBatch('local').catch((e) => toast(e.message)));
$('#btnRunSub2').addEventListener('click', () => startBatch('sub2').catch((e) => toast(e.message)));
$('#btnRunRefresh').addEventListener('click', () => startBatch('refresh').catch((e) => toast(e.message)));

// ---------------- Export Controls ----------------

$('#expTakeLimit')?.addEventListener('input', updateSelectionUI);
$('#chkExpOnlyUnexported')?.addEventListener('change', updateSelectionUI);
$('#chkExpOnlyOAuth')?.addEventListener('change', updateSelectionUI);
$$('.exp-limit-preset').forEach((btn) => {
  btn.addEventListener('click', () => {
    if ($('#expTakeLimit')) $('#expTakeLimit').value = btn.dataset.limit || '0';
    updateSelectionUI();
  });
});

$('#btnQuickCopyExport').addEventListener('click', async () => {
  try {
    const ids = selectedIds.size ? Array.from(selectedIds) : [];
    const onlyUnexp = Boolean($('#chkExpOnlyUnexported')?.checked);
    const onlyOAuth = Boolean($('#chkExpOnlyOAuth')?.checked);
    const takeLimit = ids.length ? 0 : Math.max(0, Number($('#expTakeLimit')?.value) || 0);
    const note = $('#expShipNote')?.value.trim() || null;
    const res = await api('/api/export', {
      method: 'POST',
      body: JSON.stringify({
        format: 'sub2api_json',
        filter: currentFilter,
        account_ids: ids,
        only_unexported: ids.length === 0 ? onlyUnexp : false,
        only_oauth: ids.length === 0 ? onlyOAuth : false,
        limit: takeLimit,
        mark_exported: false,
        as_json: true,
      }),
    });
    if (!res.count || !String(res.text || '').trim()) {
      return toast('当前筛选下没有可导出的本地 OAuth 账号（需含 refresh_token）');
    }
    const ok = await copyText(res.text, `✅ 已复制 ${res.count} 条 Sub2API 导入 JSON（并标记已导出 +1）`);
    if (ok && res.account_ids?.length) {
      const markBody = { account_ids: res.account_ids, exported: true };
      if (note) markBody.note = note;
      await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify(markBody) });
      selectedIds.clear();
      scheduleReload();
    }
  } catch (e) { toast(e.message); }
});

$('#btnOpenExportModal').addEventListener('click', () => {
  openExportModal(
    'sub2api_json',
    Boolean($('#chkExpOnlyUnexported')?.checked),
    Boolean($('#chkExpOnlyOAuth')?.checked),
  );
});

$('#btnExportCsv').addEventListener('click', async () => {
  const resp = await fetch('/api/export', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ format: 'csv', filter: currentFilter, account_ids: Array.from(selectedIds) }),
  });
  if (!resp.ok) return toast('导出 CSV 失败');
  const blob = await resp.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'codex-oauth-ledger.csv';
  a.click();
  URL.revokeObjectURL(a.href);
  toast('已开始下载对账单 CSV');
});

// ---------------- Checked Selection Toolbar ----------------

$('#btnSelClear')?.addEventListener('click', () => {
  selectedIds.clear();
  lastCheckedId = null;
  $$('.row-check').forEach((cb) => { cb.checked = false; cb.closest('tr')?.classList.remove('row-selected'); });
  if ($('#checkAll')) $('#checkAll').checked = false;
  updateSelectionUI();
});
$('#btnSelHeal')?.addEventListener('click', () => startBatch('heal_sub2', Array.from(selectedIds)).catch((e) => toast(e.message)));
$('#btnSelLocal')?.addEventListener('click', () => startBatch('local', Array.from(selectedIds)).catch((e) => toast(e.message)));
$('#btnSelSub2')?.addEventListener('click', () => startBatch('sub2', Array.from(selectedIds)).catch((e) => toast(e.message)));
$('#btnSelRefresh')?.addEventListener('click', () => startBatch('refresh', Array.from(selectedIds)).catch((e) => toast(e.message)));
$('#btnSelMarkExp')?.addEventListener('click', async () => {
  await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify({ account_ids: Array.from(selectedIds), exported: true }) });
  toast(`已标记 ${selectedIds.size} 个为已导出`);
  scheduleReload();
});
$('#btnSelMarkUnexp')?.addEventListener('click', async () => {
  await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify({ account_ids: Array.from(selectedIds), exported: false }) });
  toast(`已重置 ${selectedIds.size} 个为未导出`);
  scheduleReload();
});
$('#btnSelExport')?.addEventListener('click', () => openExportModal('sub2api_json', false, false));

$('#btnStopAny').addEventListener('click', async () => {
  await api('/api/batch/stop', { method: 'POST' }).catch(() => {});
  toast('已发送停止指令');
});

$('#btnDeleteSelected').addEventListener('click', async () => {
  if (!selectedIds.size) return;
  if (!confirm(`确定删除选中的 ${selectedIds.size} 个账号及其日志？`)) return;
  try {
    const res = await api('/api/accounts/bulk-delete', {
      method: 'POST',
      body: JSON.stringify({ account_ids: Array.from(selectedIds) }),
    });
    selectedIds.clear();
    toast(`已删除 ${res.deleted} 个账号`);
    await loadAccounts();
  } catch (e) { toast(e.message); }
});

let searchTimer = null;
$('#searchInput').addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => loadAccounts().catch(() => {}), 220);
});

$('#checkAll').addEventListener('change', (e) => {
  const checked = e.target.checked;
  for (const id of visibleRowIds) {
    if (checked) selectedIds.add(id);
    else selectedIds.delete(id);
  }
  $$('.row-check').forEach((cb) => {
    cb.checked = checked;
    cb.closest('tr')?.classList.toggle('row-selected', checked);
  });
  updateSelectionUI();
});

async function copyAccount3Part(id) {
  const mat = await api(`/api/accounts/${encodeURIComponent(id)}/material`);
  await copyText(mat.line_3part, '已复制 账密2FA（不计导出次数）');
}

// ---------------- Row Actions & Floating Menu ----------------

$('#accountsBody').addEventListener('click', async (e) => {
  const cb = e.target.closest('.row-check');
  if (cb) {
    const id = cb.dataset.id;
    if (e.shiftKey && lastCheckedId && visibleRowIds.includes(lastCheckedId) && visibleRowIds.includes(id)) {
      const a = visibleRowIds.indexOf(lastCheckedId);
      const b = visibleRowIds.indexOf(id);
      const [lo, hi] = a < b ? [a, b] : [b, a];
      for (let i = lo; i <= hi; i += 1) {
        if (cb.checked) selectedIds.add(visibleRowIds[i]);
        else selectedIds.delete(visibleRowIds[i]);
      }
      $$('.row-check').forEach((box) => {
        const chk = selectedIds.has(box.dataset.id);
        box.checked = chk;
        box.closest('tr')?.classList.toggle('row-selected', chk);
      });
    } else {
      if (cb.checked) selectedIds.add(id);
      else selectedIds.delete(id);
      cb.closest('tr')?.classList.toggle('row-selected', cb.checked);
    }
    lastCheckedId = id;
    $('#checkAll').checked = visibleRowIds.length > 0 && visibleRowIds.every((x) => selectedIds.has(x));
    updateSelectionUI();
    return;
  }

  const copyEmail = e.target.closest('[data-copy-email]');
  if (copyEmail) { copyText(copyEmail.dataset.copyEmail, '已复制邮箱'); return; }

  const editNote = e.target.closest('[data-edit-note]');
  if (editNote) {
    const id = editNote.dataset.editNote;
    const row = currentRows.find((r) => r.id === id);
    const next = prompt('请输入出货/客户备注（留空清除）：', row?.note || '');
    if (next === null) return;
    try {
      await api(`/api/accounts/${encodeURIComponent(id)}/note`, { method: 'POST', body: JSON.stringify({ note: next.trim() }) });
      toast(next.trim() ? '出货备注已保存' : '已清除备注');
      await loadAccounts();
    } catch (err) { toast(err.message); }
    return;
  }

  const runHeal = e.target.closest('[data-run-heal]');
  if (runHeal) { startBatch('heal_sub2', [runHeal.dataset.runHeal]).catch((err) => toast(err.message)); return; }

  const runLocal = e.target.closest('[data-run-local]');
  if (runLocal) { startBatch('local', [runLocal.dataset.runLocal]).catch((err) => toast(err.message)); return; }

  const runRefresh = e.target.closest('[data-run-refresh]');
  if (runRefresh) { startBatch('refresh', [runRefresh.dataset.runRefresh]).catch((err) => toast(err.message)); return; }

  const runSub2 = e.target.closest('[data-run-sub2]');
  if (runSub2) { startBatch('sub2', [runSub2.dataset.runSub2]).catch((err) => toast(err.message)); return; }

  const sub2Test = e.target.closest('[data-sub2-test]');
  if (sub2Test) { testAccountSub2(sub2Test.dataset.sub2Test); return; }

  const viewTok = e.target.closest('[data-view-token]');
  if (viewTok) {
    try {
      activeTokenData = await api(`/api/accounts/${encodeURIComponent(viewTok.dataset.viewToken)}/token`);
      $('#tokenModalTitle').textContent = `Codex OAuth · ${activeTokenData.email}`;
      $('#tokenMetaStrip').innerHTML = `
        <div><span>套餐</span><b>${esc((activeTokenData.plan_type || '—').toUpperCase())}</b></div>
        <div><span>account_id</span><b>${esc(activeTokenData.account_id || '—')}</b></div>
        <div><span>过期时间</span><b>${esc(fmtTime(activeTokenData.expires_at))}</b></div>
        <div><span>refresh_token</span><b>${activeTokenData.refresh_token ? '已保存（可1s刷新）' : '无'}</b></div>
      `;
      $('#tokenJsonPre').textContent = JSON.stringify(activeTokenData.token_json || activeTokenData, null, 2);
      $('#tokenModal').showModal();
    } catch (err) { toast(err.message); }
    return;
  }

  const copy3PartBtn = e.target.closest('[data-copy-3part]');
  if (copy3PartBtn) { copyAccount3Part(copy3PartBtn.dataset.copy3part).catch((err) => toast(err.message)); return; }

  const matBtn = e.target.closest('[data-material]');
  if (matBtn) { openMaterialModal(matBtn.dataset.material); return; }

  const logBtn = e.target.closest('[data-logs]');
  if (logBtn) { openLogsModal(logBtn.dataset.logs); return; }

  const menuBtn = e.target.closest('[data-row-menu]');
  if (menuBtn) {
    e.stopPropagation();
    const id = menuBtn.dataset.rowMenu;
    const acc = currentRows.find((r) => r.id === id);
    if (acc) openRowMenu(acc, menuBtn);
  }
});

let activeRowMenuId = null;

function closeRowMenu() {
  activeRowMenuId = null;
  const menu = $('#rowActionMenu');
  if (menu) { menu.hidden = true; menu.innerHTML = ''; }
}

function openRowMenu(acc, anchorEl) {
  const menu = $('#rowActionMenu');
  if (!menu) return;
  if (activeRowMenuId === acc.id && !menu.hidden) { closeRowMenu(); return; }
  activeRowMenuId = acc.id;
  const isRunning = ['running', 'queued', 'retry_wait'].includes(acc.status);
  const hasMat = Boolean(acc.has_material);
  menu.innerHTML = `
    <button class="row-menu-item" data-menu-act="copy3part" ${!hasMat ? 'disabled' : ''}><span>📋 复制 账密2FA</span><small>不计次数</small></button>
    <button class="row-menu-item" data-menu-act="heal" ${!hasMat || isRunning ? 'disabled' : ''}><span>⚡ 重登修复 Sub2</span><small>apply-oauth</small></button>
    <button class="row-menu-item" data-menu-act="local" ${!hasMat || isRunning ? 'disabled' : ''}><span>🔑 仅拿本地 OAuth</span></button>
    <button class="row-menu-item" data-menu-act="sub2" ${!hasMat || isRunning ? 'disabled' : ''}><span>🚀 新建推入 Sub2</span></button>
    <button class="row-menu-item" data-menu-act="refresh" ${!acc.has_refresh_token || isRunning ? 'disabled' : ''}><span>♻️ 1s 刷 Token</span></button>
    <button class="row-menu-item" data-menu-act="sub2_test" ${!acc.sub2_account_id || isRunning ? 'disabled' : ''}><span>🩺 Sub2 官方测活</span></button>
    <div class="row-menu-sep"></div>
    <button class="row-menu-item" data-menu-act="note"><span>📝 ${acc.note ? '修改出货备注' : '添加出货备注'}</span></button>
    <button class="row-menu-item" data-menu-act="toggle_export"><span>${acc.export_count > 0 ? '↩️ 标为未导出' : '✅ 标为已导出 (+1)'}</span></button>
    <button class="row-menu-item" data-menu-act="logs"><span>📜 查看运行日志</span></button>
    <button class="row-menu-item danger" data-menu-act="del"><span>🗑️ 删除此账号</span></button>
  `;
  menu.hidden = false;
  const rect = anchorEl.getBoundingClientRect();
  const mw = menu.offsetWidth || 205;
  const mh = menu.offsetHeight || 290;
  menu.style.left = `${Math.max(8, Math.min(rect.right - mw, window.innerWidth - mw - 8))}px`;
  const openUp = rect.bottom + mh + 10 > window.innerHeight && rect.top > mh;
  menu.style.top = `${openUp ? Math.max(8, rect.top - mh - 6) : Math.min(rect.bottom + 6, window.innerHeight - mh - 8)}px`;
}

$('#rowActionMenu')?.addEventListener('click', async (e) => {
  const item = e.target.closest('[data-menu-act]');
  if (!item || item.disabled || !activeRowMenuId) return;
  const act = item.dataset.menuAct;
  const id = activeRowMenuId;
  const acc = currentRows.find((r) => r.id === id);
  closeRowMenu();

  try {
    if (act === 'copy3part') {
      await copyAccount3Part(id);
    } else if (act === 'heal') {
      await startBatch('heal_sub2', [id]);
    } else if (act === 'local') {
      await startBatch('local', [id]);
    } else if (act === 'sub2') {
      await startBatch('sub2', [id]);
    } else if (act === 'refresh') {
      await startBatch('refresh', [id]);
    } else if (act === 'sub2_test') {
      await testAccountSub2(id);
    } else if (act === 'note') {
      const next = prompt('请输入出货/客户备注（留空清除）：', acc?.note || '');
      if (next === null) return;
      await api(`/api/accounts/${encodeURIComponent(id)}/note`, { method: 'POST', body: JSON.stringify({ note: next.trim() }) });
      toast(next.trim() ? '出货备注已保存' : '已清除备注');
      await loadAccounts();
    } else if (act === 'toggle_export') {
      const makeExp = !((acc?.export_count || 0) > 0);
      await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify({ account_ids: [id], exported: makeExp }) });
      toast(makeExp ? '已标为已导出 (+1)' : '已重置为未导出');
      scheduleReload();
    } else if (act === 'logs') {
      openLogsModal(id);
    } else if (act === 'del') {
      if (confirm(`确定删除账号 ${acc?.email || ''}？`)) {
        await api(`/api/accounts/${encodeURIComponent(id)}`, { method: 'DELETE' });
        selectedIds.delete(id);
        toast('已删除');
        await loadAccounts();
      }
    }
  } catch (err) { toast(err.message); }
});

document.addEventListener('click', (e) => {
  if (!e.target.closest('#rowActionMenu') && !e.target.closest('[data-row-menu]')) closeRowMenu();
});
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeRowMenu(); });
window.addEventListener('scroll', closeRowMenu, { passive: true });
$('.table-wrap')?.addEventListener('scroll', closeRowMenu, { passive: true });

// ---------------- Export Modal ----------------

let exportPreviewIds = [];
function openExportModal(defaultFmt = 'sub2api_json', onlyUnexported = true, onlyOAuth = true) {
  $('#exportModalFormat').value = defaultFmt;
  $('#exportModalOnlyUnexported').checked = Boolean(onlyUnexported);
  if ($('#exportModalOnlyOAuth')) $('#exportModalOnlyOAuth').checked = Boolean(onlyOAuth);
  if ($('#exportModalLimit')) $('#exportModalLimit').value = $('#expTakeLimit')?.value || '0';
  if ($('#exportModalNote')) $('#exportModalNote').value = $('#expShipNote')?.value || '';
  $('#exportModal').showModal();
  refreshExportPreview().catch((e) => toast(e.message));
}

async function refreshExportPreview() {
  const fmt = $('#exportModalFormat').value;
  const onlyUnexported = $('#exportModalOnlyUnexported').checked;
  const onlyOAuth = Boolean($('#exportModalOnlyOAuth')?.checked);
  const limit = selectedIds.size ? 0 : Math.max(0, Number($('#exportModalLimit')?.value) || 0);
  const data = await api('/api/export', {
    method: 'POST',
    body: JSON.stringify({
      format: fmt,
      filter: currentFilter,
      account_ids: selectedIds.size ? Array.from(selectedIds) : [],
      only_unexported: onlyUnexported,
      only_oauth: onlyOAuth,
      limit,
      mark_exported: false,
      as_json: true,
    }),
  });
  exportPreviewIds = data.account_ids || [];
  $('#exportModalCount').textContent = `共 ${data.count || 0} 条${selectedIds.size ? ' (已选)' : limit > 0 ? ` (限前 ${limit})` : ''}`;
  $('#exportModalText').value = data.text || '';
}

$('#exportModalFormat').addEventListener('change', () => refreshExportPreview().catch((e) => toast(e.message)));
$('#exportModalOnlyUnexported').addEventListener('change', () => refreshExportPreview().catch((e) => toast(e.message)));
$('#exportModalOnlyOAuth')?.addEventListener('change', () => refreshExportPreview().catch((e) => toast(e.message)));
$('#exportModalLimit')?.addEventListener('input', () => refreshExportPreview().catch((e) => toast(e.message)));

$('#btnExportModalCopyMark').addEventListener('click', async () => {
  const txt = $('#exportModalText').value;
  if (!txt.trim()) return toast('没有可复制的内容');
  const note = $('#exportModalNote')?.value.trim() || null;
  const ok = await copyText(txt, `已复制 ${exportPreviewIds.length} 条并标记已导出 (+1)`);
  if (ok && exportPreviewIds.length) {
    const body = { account_ids: exportPreviewIds, exported: true };
    if (note) body.note = note;
    await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify(body) }).catch(() => {});
    scheduleReload();
    await refreshExportPreview().catch(() => {});
  }
});
$('#btnExportModalCopyOnly').addEventListener('click', () => {
  const txt = $('#exportModalText').value;
  if (!txt.trim()) return toast('没有可复制的内容');
  copyText(txt, `已复制 ${exportPreviewIds.length} 条（不计次数）`);
});
$('#btnExportModalDownload').addEventListener('click', async () => {
  const fmt = $('#exportModalFormat').value;
  const onlyUnexported = $('#exportModalOnlyUnexported').checked;
  const onlyOAuth = Boolean($('#exportModalOnlyOAuth')?.checked);
  const limit = selectedIds.size ? 0 : Math.max(0, Number($('#exportModalLimit')?.value) || 0);
  const note = $('#exportModalNote')?.value.trim() || null;
  const body = {
    format: fmt,
    filter: currentFilter,
    account_ids: selectedIds.size ? Array.from(selectedIds) : [],
    only_unexported: onlyUnexported,
    only_oauth: onlyOAuth,
    limit,
    mark_exported: true,
  };
  if (note) body.note = note;
  const resp = await fetch('/api/export', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!resp.ok) return toast('导出失败');
  const blob = await resp.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = fmt.includes('json') ? `${fmt}.json` : `codex-${fmt}.txt`;
  a.click();
  URL.revokeObjectURL(a.href);
  toast('已下载并标记已导出 (+1)');
  scheduleReload();
  await refreshExportPreview().catch(() => {});
});

// ---------------- Token, Material/2FA, Logs Modals ----------------

$('#btnCopyRefreshToken').addEventListener('click', () => activeTokenData && copyText(activeTokenData.refresh_token, '已复制 refresh_token'));
$('#btnCopyAccessToken').addEventListener('click', () => activeTokenData && copyText(activeTokenData.access_token, '已复制 access_token'));
$('#btnCopyTokenJson').addEventListener('click', () => activeTokenData && copyText(JSON.stringify(activeTokenData.token_json || activeTokenData, null, 2), '已复制完整 JSON'));

function renderMaterialTotp() {
  if (!activeMaterialData) return;
  const rem = 30 - (Math.floor(Date.now() / 1000) % 30);
  $('#matTotpCode').textContent = activeMaterialData.totp_code || '------';
  $('#matTotpCountdown').textContent = `剩余 ${rem}s`;
  $('#matTotpCountdown').className = `pill ${rem <= 5 ? 'bad' : rem <= 10 ? 'warn' : 'good'}`;
  $('#matTotpBar').style.width = `${Math.round((rem / 30) * 100)}%`;
  if (rem === 30 && activeMaterialAccountId && $('#materialModal').open) {
    refreshMaterialData(activeMaterialAccountId).catch(() => {});
  }
}

async function refreshMaterialData(accountId) {
  const data = await api(`/api/accounts/${encodeURIComponent(accountId)}/material`);
  activeMaterialData = data;
  $('#materialModalTitle').textContent = `原始素材 & 实时 2FA · ${data.email}`;
  $('#matRawPre').textContent = data.raw_material || data.line_3part || '';
  const urlBtn = $('#btnOpenExtraUrl');
  if (data.extra_url) { urlBtn.href = data.extra_url; urlBtn.hidden = false; }
  else { urlBtn.hidden = true; }
  renderMaterialTotp();
}

function openMaterialModal(accountId) {
  activeMaterialAccountId = accountId;
  $('#materialModal').showModal();
  refreshMaterialData(accountId).catch((e) => toast(e.message));
  clearInterval(materialTotpTimer);
  materialTotpTimer = setInterval(renderMaterialTotp, 1000);
}
function closeMaterialModal() {
  clearInterval(materialTotpTimer);
  materialTotpTimer = null;
  $('#materialModal').close();
}
$('#btnCloseMaterial').addEventListener('click', closeMaterialModal);
$('#materialModal').addEventListener('click', (e) => { if (e.target === $('#materialModal')) closeMaterialModal(); });
$('#btnCopyTotpCode').addEventListener('click', () => copyText(activeMaterialData?.totp_code || '', '已复制 6 位 2FA 验证码'));
$('#btnCopy3Part').addEventListener('click', () => copyText(activeMaterialData?.line_3part || '', '已复制 账密2FA'));
$('#btnCopyRawMat').addEventListener('click', () => copyText(activeMaterialData?.raw_material || '', '已复制原始完整素材'));
$('#btnCopyMatEmail').addEventListener('click', () => copyText(activeMaterialData?.email || '', '已复制邮箱'));
$('#btnCopyMatPass').addEventListener('click', () => copyText(activeMaterialData?.password || '', '已复制密码'));
$('#btnCopyMatSecret').addEventListener('click', () => copyText(activeMaterialData?.totp_secret || '', '已复制 2FA 密钥'));

function classifyLog(line) {
  const l = String(line || '').toLowerCase();
  if (l.includes('[error]') || l.includes('失败') || l.includes('异常')) return 'err';
  if (l.includes('[warning]') || l.includes('重试') || l.includes('timeout')) return 'warn';
  if (l.includes('成功') || l.includes('已捕获') || l.includes('入池')) return 'ok';
  return '';
}

async function fetchAccountLogs(accountId, silent = false) {
  const data = await api(`/api/accounts/${encodeURIComponent(accountId)}/logs`);
  $('#logsModalTitle').textContent = `运行日志 · ${data.email}`;
  const lines = (data.logs || []).map((l) => `[${fmtTime(l.created_at)}] [${l.level}] ${l.message}`);
  const box = $('#logsPre');
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  box.dataset.raw = lines.join('\n');
  box.innerHTML = lines.length
    ? lines.map((line) => `<span class="log-line ${classifyLog(line)}">${esc(line)}</span>`).join('')
    : '<span class="muted">暂无运行日志</span>';
  if (!silent || atBottom) box.scrollTop = box.scrollHeight;
}

function openLogsModal(accountId) {
  activeLogsAccountId = accountId;
  $('#logsModal').showModal();
  fetchAccountLogs(accountId).catch((e) => toast(e.message));
  clearInterval(activeLogsTimer);
  activeLogsTimer = setInterval(() => {
    if ($('#logsAutoFollow').checked && $('#logsModal').open && activeLogsAccountId) {
      fetchAccountLogs(activeLogsAccountId, true).catch(() => {});
    }
  }, 2000);
}
$('#btnCloseLogs').addEventListener('click', () => { clearInterval(activeLogsTimer); $('#logsModal').close(); });
$('#logsModal').addEventListener('close', () => clearInterval(activeLogsTimer));
$('#btnCopyLogs').addEventListener('click', () => copyText($('#logsPre').dataset.raw || '', '已复制全部日志'));

// ---------------- Tabs, Sub2API Settings, Proxy Chain, API Docs ----------------

$$('.tab').forEach((btn) => btn.addEventListener('click', () => {
  $$('.tab').forEach((t) => t.classList.remove('active'));
  $$('.tab-panel').forEach((p) => p.classList.remove('active'));
  btn.classList.add('active');
  $(`#tab-${btn.dataset.tab}`).classList.add('active');
  if (btn.dataset.tab === 'settings') loadSettings().catch((e) => toast(e.message));
}));

async function loadSettings() {
  const [{ settings }, { chain }] = await Promise.all([api('/api/settings'), api('/api/proxy-chain')]);
  $('#cfgSub2Base').value = settings.sub2_api_base || '';
  $('#cfgSub2Key').placeholder = settings.sub2_api_key_configured ? '已配置（留空保持不变）' : '留空不校验 Admin Key';
  $('#cfgSub2Header').value = settings.sub2_auth_header || 'x-api-key';
  $('#cfgSub2Prefix').value = settings.sub2_auth_prefix || '';
  $('#cfgSub2AuthPath').value = settings.sub2_auth_url_path || '/api/v1/admin/openai/generate-auth-url';
  $('#cfgSub2CbPath').value = settings.sub2_callback_path || '/api/v1/admin/openai/create-from-oauth';
  $('#cfgSub2PayloadMode').value = settings.sub2_payload_mode || 'create_from_oauth';
  $('#cfgSub2Conc').value = settings.sub2_concurrency || 3;
  $('#cfgSub2Priority').value = settings.sub2_priority ?? 50;
  $('#cfgSub2ProxyKey').value = settings.sub2_proxy_key || '';
  if ($('#cfgSub2GroupIds')) $('#cfgSub2GroupIds').value = settings.sub2_group_ids || '';
  if ($('#cfgVerifyAfterHeal')) $('#cfgVerifyAfterHeal').checked = settings.sub2_verify_after_heal !== false;
  if ($('#cfgSub2PoolOnly')) $('#cfgSub2PoolOnly').checked = Boolean(settings.sub2_pool_only);
  if ($('#cfgAutoPatrol')) $('#cfgAutoPatrol').checked = Boolean(settings.sub2_auto_patrol);
  if ($('#cfgPatrolInterval')) $('#cfgPatrolInterval').value = settings.sub2_patrol_interval || 300;

  $('#cfgLocale').value = settings.browser_locale || '';
  $('#cfgUA').value = settings.fingerprint_ua || '';
  $('#cfgSentinelSv').value = settings.sentinel_sv || '';
  $('#cfgPowAttempts').value = settings.sentinel_max_pow_attempts || 500000;
  $('#cfgMaxConc').value = settings.max_concurrency || 5;
  $('#cfgRetry').value = settings.default_retry_limit ?? 2;
  $('#cfgTimeout').value = settings.request_timeout || 30;
  $('#cfgProxyPool').value = settings.proxy_pool || '';
  $('#cfgApiToken').placeholder = settings.api_token_configured ? '已配置（留空保持不变）' : '留空不校验 Bearer Token';
  $('#cfgWebuiPassword').placeholder = settings.webui_password_configured ? '已配置（留空保持不变）' : '留空仅本机免密访问';
  renderChain(chain);
}

function renderChain(ch) {
  $('#chainFirstHop').value = ch.first_hop || '';
  $('#chainBasePort').value = ch.base_port || 31300;
  $('#chainUpstreams').value = (ch.upstreams || []).join('\n');
  $('#chainBadge').innerHTML = `<span class="dot"></span>${ch.running ? `运行中 · ${ch.active_count} 端口` : '未启用'}`;
  $('#chainBadge').className = `pill ${ch.running ? 'good' : 'muted'}`;
  $('#btnStopChain').hidden = !ch.running;
  $('#chainHint').textContent = ch.running && ch.local_proxies?.length
    ? `本地监听: ${ch.local_proxies[0]} ~ ${ch.local_proxies[ch.local_proxies.length - 1]}`
    : (ch.error || '');
}

async function saveAllSettings() {
  const payload = {
    sub2_api_base: $('#cfgSub2Base').value.trim(),
    sub2_auth_header: $('#cfgSub2Header').value.trim() || 'x-api-key',
    sub2_auth_prefix: $('#cfgSub2Prefix').value.trim(),
    sub2_auth_url_path: $('#cfgSub2AuthPath').value.trim(),
    sub2_callback_path: $('#cfgSub2CbPath').value.trim(),
    sub2_payload_mode: $('#cfgSub2PayloadMode').value,
    sub2_concurrency: Number($('#cfgSub2Conc').value) || 3,
    sub2_priority: Number($('#cfgSub2Priority').value ?? 50),
    sub2_proxy_key: $('#cfgSub2ProxyKey').value.trim(),
    sub2_group_ids: $('#cfgSub2GroupIds')?.value.trim() || '',
    sub2_verify_after_heal: Boolean($('#cfgVerifyAfterHeal')?.checked ?? true),
    sub2_pool_only: Boolean($('#cfgSub2PoolOnly')?.checked ?? false),
    sub2_auto_patrol: Boolean($('#cfgAutoPatrol')?.checked ?? false),
    sub2_patrol_interval: Number($('#cfgPatrolInterval')?.value) || 300,
    browser_locale: $('#cfgLocale').value,
    fingerprint_ua: $('#cfgUA').value,
    sentinel_sv: $('#cfgSentinelSv').value,
    sentinel_max_pow_attempts: Number($('#cfgPowAttempts').value) || 500000,
    max_concurrency: Number($('#cfgMaxConc').value) || 5,
    default_retry_limit: Number($('#cfgRetry').value) || 0,
    request_timeout: Number($('#cfgTimeout').value) || 30,
    proxy_pool: $('#cfgProxyPool').value,
  };
  const s2k = $('#cfgSub2Key').value.trim();
  if (s2k) payload.sub2_api_key = s2k;
  const tok = $('#cfgApiToken').value.trim();
  if (tok) payload.api_token = tok;
  const wpwd = $('#cfgWebuiPassword').value.trim();
  if (wpwd) payload.webui_password = wpwd;

  await api('/api/settings', { method: 'POST', body: JSON.stringify(payload) });
  $('#cfgSub2Key').value = '';
  $('#cfgApiToken').value = '';
  $('#cfgWebuiPassword').value = '';
  $('#settingsHint').textContent = '配置已保存';
  $('#sub2TestHint').textContent = '配置已保存';
  toast('全部配置已保存');
  api('/api/overview').then(renderOverview).catch(() => {});
}

$('#btnSaveSettings').addEventListener('click', () => saveAllSettings().catch((e) => toast(e.message)));
$('#btnSaveSettingsSub2').addEventListener('click', () => saveAllSettings().catch((e) => toast(e.message)));

$('#btnTestSub2').addEventListener('click', async () => {
  const btn = $('#btnTestSub2');
  btn.disabled = true;
  try {
    await saveAllSettings();
    const res = await api('/api/sub2api/test', { method: 'POST', body: '{}' });
    $('#sub2TestHint').textContent = res.message;
    toast(res.message);
  } catch (e) {
    $('#sub2TestHint').textContent = e.message;
    toast(e.message);
  } finally {
    btn.disabled = false;
  }
});

let cachedSub2Groups = [];
function renderSub2Groups() {
  const box = $('#sub2GroupsBox');
  const list = $('#sub2GroupsList');
  if (!box || !list) return;
  if (!cachedSub2Groups.length) {
    box.hidden = true;
    return;
  }
  const selected = new Set(
    String($('#cfgSub2GroupIds')?.value || '')
      .split(/[\s,]+/)
      .map((x) => x.trim())
      .filter(Boolean),
  );
  box.hidden = false;
  list.innerHTML = cachedSub2Groups
    .map((g) => {
      const gid = String(g.id ?? '').trim();
      const on = selected.has(gid);
      const rate = g.rate_multiplier != null ? ` ${g.rate_multiplier}x` : '';
      const plat = g.platform ? ` · ${g.platform}` : '';
      return `<button type="button" class="btn xs ${on ? 'primary' : 'ghost'}" data-pick-gid="${esc(gid)}">${on ? '✓ ' : ''}#${esc(gid)} ${esc(g.name || '未命名')}${esc(plat)}${esc(rate)}</button>`;
    })
    .join('');
}

$('#sub2GroupsList')?.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-pick-gid]');
  if (!btn) return;
  const gid = btn.getAttribute('data-pick-gid');
  const inp = $('#cfgSub2GroupIds');
  if (!gid || !inp) return;
  const cur = String(inp.value || '')
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);
  const idx = cur.indexOf(gid);
  if (idx >= 0) cur.splice(idx, 1);
  else cur.push(gid);
  inp.value = cur.join(',');
  renderSub2Groups();
});

$('#cfgSub2GroupIds')?.addEventListener('input', () => {
  if (cachedSub2Groups.length) renderSub2Groups();
});

$('#btnLoadSub2Groups')?.addEventListener('click', async () => {
  const btn = $('#btnLoadSub2Groups');
  btn.disabled = true;
  try {
    const res = await api('/api/sub2api/groups');
    cachedSub2Groups = res.groups || [];
    if (!cachedSub2Groups.length) {
      $('#sub2TestHint').textContent = '未拉取到任何分组';
      toast('未拉取到任何分组');
    } else {
      renderSub2Groups();
      $('#sub2TestHint').textContent = `已拉取 ${cachedSub2Groups.length} 个分组，点击下方标签可多选`;
      toast(`已拉取 ${cachedSub2Groups.length} 个分组`);
    }
  } catch (e) {
    $('#sub2TestHint').textContent = e.message;
    toast(e.message);
  } finally {
    btn.disabled = false;
  }
});

$('#btnProbeProxies').addEventListener('click', async () => {
  const btn = $('#btnProbeProxies');
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = '并发探活中...';
  try {
    const res = await api('/api/proxies/probe', { method: 'POST', body: '{}' });
    toast(`探活完成：${res.healthy}/${res.total} 条代理可用（CF 脏出口已自动冷却）`);
    $('#settingsHint').textContent = `探活结果：${res.healthy}/${res.total} 可用`;
    api('/api/overview').then(renderOverview).catch(() => {});
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = orig; }
});

$('#btnStartChain').addEventListener('click', async () => {
  try {
    const res = await api('/api/proxy-chain', {
      method: 'POST',
      body: JSON.stringify({
        enabled: true,
        first_hop: $('#chainFirstHop').value.trim(),
        base_port: Number($('#chainBasePort').value) || 31300,
        upstreams: $('#chainUpstreams').value,
        apply_to_pool: true,
      }),
    });
    renderChain(res.chain);
    await loadSettings();
    toast(`链式代理已启动：${res.chain.active_count} 个端口`);
  } catch (e) { toast(e.message); }
});
$('#btnStopChain').addEventListener('click', async () => {
  try {
    const res = await api('/api/proxy-chain', { method: 'POST', body: JSON.stringify({ enabled: false }) });
    renderChain(res.chain);
    toast('链式代理已停止');
  } catch (e) { toast(e.message); }
});

function initApiDocs() {
  const base = window.location.origin;
  $('#apiCurl1').textContent = `curl -X POST ${base}/api/v1/oauth \\\n  -H "Content-Type: application/json" \\\n  -d '{"mode":"heal_sub2","line":"alice@example.com----YourPassword----JBSWY3DPEHPK3PXP"}'`;
  $('#apiCurl2').textContent = `curl -X POST ${base}/api/v1/refresh \\\n  -H "Content-Type: application/json" \\\n  -d '{"email":"alice@example.com"}'`;
  $('#apiCurl3').textContent = `curl ${base}/api/v1/token/alice@example.com`;
}
$$('[data-copy-target]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const pre = document.getElementById(btn.dataset.copyTarget);
    if (pre) copyText(pre.textContent, '已复制 curl 命令');
  });
});

document.addEventListener('keydown', (e) => {
  if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) {
    e.preventDefault();
    $('#searchInput')?.focus();
  }
});

// ---------------- SSE & Boot ----------------

function connectSSE() {
  if (sse) sse.close();
  sse = new EventSource('/api/events');
  sse.addEventListener('open', () => {
    $('#sseBadge').innerHTML = '<span class="dot"></span>实时连接';
    $('#sseBadge').className = 'pill good';
  });
  sse.addEventListener('status', (e) => {
    try {
      const ov = JSON.parse(e.data);
      renderOverview(ov);
      const ver = ov.version ?? -1;
      if (ver !== lastLoadedVersion && $('#rowActionMenu')?.hidden !== false) {
        lastLoadedVersion = ver;
        clearTimeout(sseReloadTimer);
        sseReloadTimer = setTimeout(() => { loadAccounts().catch(() => {}); }, 200);
      }
    } catch {}
  });
  sse.addEventListener('error', () => {
    $('#sseBadge').innerHTML = '<span class="dot"></span>重连中';
    $('#sseBadge').className = 'pill warn';
  });
}

initApiDocs();
api('/api/overview').then(renderOverview).catch(() => {});
loadAccounts().catch(() => {});
connectSSE();
