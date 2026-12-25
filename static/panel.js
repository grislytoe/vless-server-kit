document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-copy]');
  if (!button) return;
  const input = document.getElementById(button.dataset.copy);
  try {
    await navigator.clipboard.writeText(input.value);
    document.getElementById('copy-status').textContent = 'Ссылка скопирована';
  } catch {
    input.focus(); input.select();
    document.getElementById('copy-status').textContent = 'Выделенная ссылка готова для копирования';
  }
});

function trafficSize(value) {
  let size = Number(value);
  const units = ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ'];
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++; }
  return `${size.toFixed(unit ? 2 : 0)} ${units[unit]}`;
}

const blockNumber = new Intl.NumberFormat('ru-RU');
const blockDate = seconds => new Date(seconds * 1000).toLocaleString('ru-RU');

function blockStatus(container, message, empty = false) {
  const status = container.querySelector('[data-block-status]');
  status.hidden = !message;
  status.textContent = message;
  status.classList.toggle('no-blocks', empty);
}

function showKeyBlocks(container, counts) {
  const total = container.querySelector('[data-block-total]');
  total.textContent = counts ? blockNumber.format(counts.total) : '—';
  total.classList.toggle('has-blocks', !!counts?.total);
  container.querySelector('[data-block-day]').textContent = counts ? blockNumber.format(counts.day) : '—';
  container.querySelector('[data-block-last]').textContent = counts?.last ? blockDate(counts.last) :
    counts ? 'нет' : '—';
}

function showBlockOverview(stats) {
  const box = document.getElementById('torrent-overview');
  if (!box) return;
  const rows = stats && Object.values(stats);
  const table = box.querySelector('.block-table');
  if (!rows || rows.some(row => !row.torrent)) {
    table.hidden = true;
    box.querySelectorAll('dd').forEach(cell => { cell.textContent = '—'; });
    return blockStatus(box, 'Статистика недоступна. Повторяем запрос…');
  }
  const keys = rows.filter(row => row.torrent.total > 0).sort((a, b) => b.torrent.last - a.torrent.last);
  for (const field of ['total', 'day']) {
    const total = keys.reduce((sum, row) => sum + row.torrent[field], 0);
    box.querySelector('[data-block-' + field + ']').textContent = blockNumber.format(total);
  }
  box.querySelector('[data-block-keys]').textContent = blockNumber.format(keys.length);
  blockStatus(box, keys.length ? '' : 'Блокировок пока нет', !keys.length);
  const body = document.createDocumentFragment();
  for (const {name, active, torrent} of keys) {
    const tr = document.createElement('tr');
    const cells = [name + (active ? '' : ' · Отключён'), blockNumber.format(torrent.total),
      blockNumber.format(torrent.day), blockDate(torrent.last)];
    for (const text of cells) {
      const td = document.createElement('td');
      td.textContent = text;
      tr.append(td);
    }
    body.append(tr);
  }
  box.querySelector('tbody').replaceChildren(body);
  table.hidden = !keys.length;
}

let statsTimer;
let statsGeneration = 0;
async function refreshStatistics() {
  clearTimeout(statsTimer);
  const generation = ++statsGeneration;
  const panel = document.getElementById('operation-status');
  if (!panel) return;
  try {
    if (document.hidden) return;
    const response = await fetch(panel.dataset.panel + 'statistics', {cache: 'no-store', credentials: 'same-origin'});
    if (!response.ok || !response.headers.get('content-type')?.includes('application/json')) throw new Error();
    const stats = await response.json();
    if (generation !== statsGeneration) return;
    showBlockOverview(stats);
    document.querySelectorAll('[data-stats-key]').forEach(element => {
      const value = stats[element.dataset.statsKey];
      showKeyBlocks(element, value?.torrent);
      element.querySelector('[data-stat="online"]').textContent = element.dataset.enabled === '0' ? 'Ключ отключён' :
        value?.online === true ? 'Есть соединения' : value?.online === false ? 'Нет соединений' : 'Данные недоступны';
      for (const key of ['upload', 'download', 'total']) {
        element.querySelector(`[data-stat="${key}"]`).textContent = value?.upload != null ? trafficSize(key === 'total' ? value.upload + value.download : value[key]) : '—';
      }
      element.querySelector('[data-stat="last"]').textContent = value?.last_activity ?
        new Date(value.last_activity * 1000).toLocaleString() : 'Данных пока нет';
    });
  } catch {
    if (generation !== statsGeneration) return;
    showBlockOverview(null);
    document.querySelectorAll('[data-stats-key]').forEach(element => showKeyBlocks(element, null));
    document.querySelectorAll('[data-stat]').forEach(element => { element.textContent = '—'; });
  } finally {
    if (generation === statsGeneration) statsTimer = setTimeout(refreshStatistics, 5000);
  }
}
refreshStatistics();

async function checkPort(button) {
  const status = button.nextElementSibling;
  const port = Number(button.dataset.checkPort);
  const target = new URL('/', location.origin);
  target.port = String(port);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  button.disabled = true;
  status.textContent = 'Проверяем HTTPS из этого браузера…';
  status.classList.remove('problem');
  try {
    await fetch(target, {method: 'HEAD', mode: 'no-cors', credentials: 'omit',
      cache: 'no-store', referrerPolicy: 'no-referrer', signal: controller.signal});
    status.textContent = 'HTTPS на порту ' + port + ' доступен из этого браузера. Проверьте профиль в HAPP.';
  } catch {
    status.classList.add('problem');
    status.textContent = 'Не удалось проверить HTTPS на порту ' + port + '. Проверьте доступ у хостера, сетевой экран, DNS и ограничения браузера. Панель остаётся на 443.';
  } finally {
    clearTimeout(timer);
    if (!document.querySelector('form[data-pending]')) button.disabled = false;
  }
}
document.addEventListener('click', event => {
  const button = event.target.closest('[data-check-port]');
  if (button && !button.disabled) checkPort(button);
});

// Reopening the network section resumes a persisted job without replaying POST.
async function resumeNetworkJob() {
  const status = document.getElementById('operation-status');
  if (!status?.dataset.networkJob) return;
  document.querySelectorAll('#network-settings button, #torrent-policy button, #port-settings button').forEach(button => { button.disabled = true; });
  try {
    const response = await fetch(status.dataset.panel + 'network-status/' + status.dataset.networkJob,
      {cache: 'no-store', credentials: 'same-origin'});
    if (!response.ok) throw new Error();
    const result = await response.json();
    status.textContent = result.message;
    if (result.status !== 'pending') {
      const updated = await fetch(location.pathname, {cache: 'no-store', credentials: 'same-origin'});
      if (!updated.ok) throw new Error();
      const page = new DOMParser().parseFromString(await updated.text(), 'text/html');
      const network = page.getElementById('network-settings');
      if (!network) throw new Error();
      document.getElementById('network-settings').replaceWith(network);
      document.querySelectorAll('#torrent-policy button, #port-settings button').forEach(button => { button.disabled = false; });
      delete status.dataset.networkJob;
      return;
    }
  } catch { /* Keep the persisted job pending while management reconnects. */ }
  setTimeout(resumeNetworkJob, 3000);
}
resumeNetworkJob();
function expandKey(toggle, open) {
  toggle.setAttribute('aria-expanded', String(open));
  document.getElementById(toggle.getAttribute('aria-controls')).hidden = !open;
}

document.addEventListener('click', event => {
  const overview = event.target.closest('.key-overview');
  if (!overview) return;
  const toggle = overview.querySelector('.key-toggle');
  expandKey(toggle, toggle.getAttribute('aria-expanded') !== 'true');
});

function replaceKeys(keys, form) {
  const previous = document.querySelector('.keys');
  // Match by UUID, never by position or by user-supplied (possibly duplicate) name.
  const expanded = new Map(Array.from(previous.querySelectorAll('.key-toggle[aria-expanded=true]'),
    button => [button.getAttribute('aria-controls'), button.closest('article')]));
  previous.replaceWith(keys);
  for (const toggle of keys.querySelectorAll('.key-toggle')) {
    const old = expanded.get(toggle.getAttribute('aria-controls'));
    if (!old) continue;
    expandKey(toggle, true);
    const row = toggle.closest('article');
    const backup = row.querySelector('.backup-profile');
    if (backup && old.querySelector('.backup-profile[open]')) backup.open = true;
    const draft = old.querySelector('.speed-form');
    const fresh = row.querySelector('.speed-form');
    if (draft && fresh && draft !== form) {
      fresh.elements.enabled.checked = draft.elements.enabled.checked;
      fresh.elements.limit_mbps.value = draft.elements.limit_mbps.value;
      fresh.elements.limit_mbps.disabled = draft.elements.limit_mbps.disabled;
    }
  }
  refreshStatistics();
}

document.addEventListener('change', event => {
  if (event.target.matches('[name="backup_enabled"]')) {
    const field = event.target.form.elements.backup_port;
    field.disabled = !event.target.checked;
    if (!field.disabled) field.focus();
    return;
  }
  if (!event.target.matches('.speed-check input')) return;
  const field = event.target.form.elements.limit_mbps;
  field.disabled = !event.target.checked;
  if (!field.disabled) field.focus();
});

document.addEventListener('submit', async (event) => {
  if (event.target.matches('.theme-form')) {
    event.preventDefault();
    const button = event.target.querySelector('button');
    if (button.disabled) return;
    const error = document.querySelector('.theme-error');
    error.hidden = true;
    button.disabled = true;
    const data = new FormData(event.target);
    data.set('newyear', button.value);
    try {
      const response = await fetch(event.target.action, {method: 'POST', body: data,
        credentials: 'same-origin', headers: {Accept: 'application/json'}});
      if (!response.ok) throw new Error();
      const {newyear} = await response.json();
      if (typeof newyear !== 'boolean') throw new Error();
      button.setAttribute('aria-checked', String(newyear));
      button.value = newyear ? 'off' : 'on';
      document.body.classList.toggle('newyear', newyear);
      document.querySelector('.seasonal').hidden = !newyear;
    } catch {
      error.textContent = 'Не удалось подтвердить смену темы. Обновите страницу для проверки.';
      error.hidden = false;
    } finally { button.disabled = false; }
    return;
  }
  if (event.target.matches('.port-form')) {
    const {port, backup_port: backup} = event.target.elements;
    const bad = [22, 80, 26869, 26870];
    const invalid = field => !/^[0-9]{1,5}$/.test(field.value) || bad.includes(Number(field.value));
    if (invalid(port) || (!backup.disabled && (invalid(backup) || Number(backup.value) === Number(port.value)))) {
      event.preventDefault();
      document.getElementById('operation-status').textContent = 'Укажите разные целые номера портов, кроме 22, 80, 26869 и 26870.';
      return;
    }
  }
  const message = event.target.dataset.confirm;
  if (message && !window.confirm(message)) { event.preventDefault(); return; }
  const form = event.target;
  if (!form.matches('.add, [data-confirm]')) return;
  event.preventDefault();
  const status = document.getElementById('operation-status');
  if (form.dataset.pending) return;
  form.dataset.pending = 'true';
  const id = crypto.randomUUID();
  const data = new FormData(form);
  data.set('operation_id', id);
  document.querySelectorAll('button').forEach(button => { button.disabled = true; });
  const progress = form.querySelector('[role="status"]');
  if (progress) progress.textContent = 'Применяем изменения…';
  status.textContent = 'Применяем изменения. Соединение может кратко прерваться…';
  // Send exactly once: restarting Xray can destroy this HTTP response after
  // the mutation succeeds. Poll a session-owned operation ID instead of retrying.
  fetch(form.action, {method: 'POST', body: data, credentials: 'same-origin'}).catch(() => {});
  for (let attempt = 0; attempt < 330; attempt++) {
    await new Promise(resolve => setTimeout(resolve, 1000));
    try {
      const response = await fetch(status.dataset.panel + 'operation/' + id, {cache: 'no-store', credentials: 'same-origin'});
      if (!response.ok) continue;
      const result = await response.json();
      if (result.status === 'pending') continue;
      const changedPorts = form.closest('#port-settings');
      // Keep other drafts and the page URL intact.
      const target = new URL(location.pathname, location.origin);
      target.searchParams.set('operation', id);
      const updated = await fetch(target.href, {cache: 'no-store', credentials: 'same-origin'});
      if (!updated.ok) continue;
      const documentUpdate = new DOMParser().parseFromString(await updated.text(), 'text/html');
      const keys = documentUpdate.querySelector('.keys');
      const count = documentUpdate.getElementById('client-count');
      const network = documentUpdate.getElementById('network-settings');
      const policy = documentUpdate.getElementById('torrent-policy');
      const ports = documentUpdate.getElementById('port-settings');
      if (changedPorts && ports) {
        document.getElementById('port-settings').replaceWith(ports);
      } else if (form.closest('#torrent-policy') && policy) {
        document.getElementById('torrent-policy').replaceWith(policy);
      } else if (network && document.getElementById('network-settings')) {
        document.getElementById('network-settings').replaceWith(network);
      } else if (keys && count) {
        replaceKeys(keys, form);
        document.getElementById('client-count').replaceWith(count);
      } else continue;
      status.textContent = result.message;
      if (progress) {
        const feedback = Array.from(document.querySelectorAll('.speed-form, .torrent-form')).find(f => f.action === form.action);
        if (feedback) feedback.querySelector('[role="status"]').textContent = result.message;
      }
      if (result.status === 'success' && form.matches('.add')) form.reset();
      delete form.dataset.pending;
      document.querySelectorAll('button').forEach(button => { button.disabled = false; });
      if (changedPorts && result.status === 'success') ports.querySelectorAll('[data-check-port]').forEach(checkPort);
      return;
    } catch { /* Wait for the management connection to recover. */ }
  }
  if (progress) progress.textContent = 'Не удалось подтвердить результат. Обновите страницу.';
  status.textContent = 'Не удалось подтвердить результат. Проверьте состояние операции перед повтором. При смене IP откройте раздел «Сеть» или журнал службы по SSH.';
});
