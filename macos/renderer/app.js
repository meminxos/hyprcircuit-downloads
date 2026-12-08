const appEl = document.getElementById('app');
let S = null;
let busy = false;
let error = '';
let keyDraft = '';
let tab = 'bot';
let updating = false;
let pingBusy = false;
let logsOpen = false;
let logLines = [];
let needAdmin = false;
let routeDraft = null;

const CHAIN_PROTOCOLS = new Set(['vless', 'vmess', 'trojan', 'ss', 'socks']);

const esc = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[c]);

function fmtBytes(value) {
  let n = Number(value) || 0;
  if (n < 1024) return `${Math.round(n)} Б`;
  const units = ['КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = -1;
  do {
    n /= 1024;
    i += 1;
  } while (n >= 1024 && i < units.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${units[i]}`;
}

function fmtRate(value) {
  return `${fmtBytes(value)}/с`;
}

function trafficBlock() {
  const t = (S && S.traffic) || { down: 0, up: 0, downRate: 0, upRate: 0 };
  return `
    <div class="traffic-card">
      <div class="traffic-rates">
        <span class="traffic-down" id="traffic-down">↓ ${fmtRate(t.downRate)}</span>
        <span class="traffic-up" id="traffic-up">↑ ${fmtRate(t.upRate)}</span>
      </div>
      <div class="traffic-total">
        За сеанс: <b id="traffic-total">${fmtBytes(t.down + t.up)}</b>
        <span class="traffic-split" id="traffic-split">↓ ${fmtBytes(t.down)} · ↑ ${fmtBytes(t.up)}</span>
      </div>
    </div>
  `;
}

function updateTrafficDom(t) {
  if (!t) return;
  const down = document.getElementById('traffic-down');
  const up = document.getElementById('traffic-up');
  const total = document.getElementById('traffic-total');
  const split = document.getElementById('traffic-split');
  if (down) down.textContent = `↓ ${fmtRate(t.downRate)}`;
  if (up) up.textContent = `↑ ${fmtRate(t.upRate)}`;
  if (total) total.textContent = fmtBytes(t.down + t.up);
  if (split) split.textContent = `↓ ${fmtBytes(t.down)} · ↑ ${fmtBytes(t.up)}`;
}

function isChainableNode(node) {
  return (
    !!node &&
    !node.ygg &&
    CHAIN_PROTOCOLS.has(node.protocol) &&
    !node.error
  );
}

function isYggProfileNode(node) {
  return !!node && !!node.ygg && node.protocol !== 'ygg' && !node.error;
}

function chainableNodes() {
  return (S.nodes || []).filter(isChainableNode);
}

function routeEntryNodes() {
  return (S.nodes || []).filter(
    (node) => isChainableNode(node) || isYggProfileNode(node),
  );
}

function routeNodes() {
  if (!S) return [];
  const links = Array.isArray(S.route) ? S.route : [];
  const nodes = links
    .map((link) => (S.nodes || []).find((node) => node.link === link))
    .filter(Boolean);
  if (nodes.length) return nodes;
  const selected = S.nodes[S.selected];
  return selected ? [selected] : [];
}

function routeLabel() {
  const nodes = routeNodes();
  if (!nodes.length) return 'Не выбран';
  return nodes.map((node) => node.name).join(' → ');
}

function modeCard() {
  if (!S || S.platform !== 'win32') return '';
  const tun = S.mode === 'tun';
  return `
    <div class="mode-card">
      <div class="mode-head">
        <span>Режим</span>
        <span class="mode-hint">${tun ? 'весь трафик через TUN' : 'системный прокси'}</span>
      </div>
      <div class="mode-switch">
        <button class="mode-btn ${tun ? '' : 'active'}" onclick="setMode('proxy')">Прокси</button>
        <button class="mode-btn ${tun ? 'active' : ''}" onclick="setMode('tun')">TUN</button>
      </div>
    </div>
  `;
}

function routeCard() {
  const nodes = routeNodes();
  const custom = nodes.length > 1;
  const yggTransport = nodes.length > 0 && !!nodes[0].ygg;
  const hint = custom
    ? yggTransport
      ? 'Через Yggdrasil (транспорт)'
      : 'Цепочка узлов'
    : 'Прямое подключение';
  return `
    <div class="route-card">
      <div class="route-head">
        <span>Маршрут</span>
        <button class="route-edit" type="button" onclick="openRoute()">Изменить</button>
      </div>
      <div class="route-line ${custom ? 'chain' : ''}">
        ${esc(routeLabel())}
      </div>
      <div class="route-sub">${hint}</div>
    </div>
  `;
}

function setError(e) {
  error = String(e && e.message ? e.message : e)
    .replace(/^Error invoking remote method '[^']+': Error:\s*/, '')
    .replace(/^Error:\s*/, '');
}

function badge(n) {
  if (n.protocol === 'hysteria2') return 'HY2';
  if (n.protocol === 'vless') return 'VLESS';
  if (n.protocol === 'vmess') return 'VMess';
  if (n.protocol === 'trojan') return 'TR';
  if (n.protocol === 'ss') return 'SS';
  if (n.protocol === 'socks') return 'SOCKS';
  if (n.protocol === 'direct') return 'DIRECT';
  if (n.protocol === 'ygg') return 'YGG';
  return String(n.protocol || '').toUpperCase();
}

function render() {
  if (!S) {
    appEl.innerHTML = '<div class="splash"><div class="spinner"></div></div>';
    return;
  }
  if (!S.registered) {
    renderRegistration();
  } else {
    renderDashboard();
  }
}

function renderRegistration() {
  appEl.innerHTML = `
    <div class="reg-shell">
      <div class="reg-hero">
        <div class="reg-logo">◈</div>
        <div class="reg-title">HyprCircuit</div>
        <div class="reg-sub">
          Настольный клиент Xray с подпиской из Telegram-бота.
          Ключ доступа выдаётся ботом и проверяется до загрузки конфигов.
        </div>
        <div class="reg-features">
          <div class="feature"><span class="feature-dot">1</span> VLESS · REALITY · XTLS-Vision</div>
          <div class="feature"><span class="feature-dot">2</span> XHTTP и Hysteria2</div>
          <div class="feature"><span class="feature-dot">3</span> Синхронизация подписки с ботом</div>
          <div class="feature"><span class="feature-dot">4</span> Системный прокси ОС</div>
        </div>
      </div>
      <div class="reg-panel">
        <div class="reg-card">
          <div class="card">
            <div class="field-label">КЛЮЧ ДОСТУПА</div>
            <textarea id="key" oninput="keyDraft=this.value" placeholder="Вставь ключ, который выдал бот">${esc(
              keyDraft
            )}</textarea>
            <div class="row-between" style="margin-top:8px">
              <button class="icon-btn" onclick="openScanner()">▣ Сканировать QR</button>
              <button class="icon-btn" onclick="pasteKey()">Вставить</button>
            </div>
          </div>
          ${error ? `<div class="error" style="margin-top:12px">${esc(error)}</div>` : ''}
          <button class="primary" style="margin-top:16px" ${
            busy ? 'disabled' : ''
          } onclick="doRegister()">
            ${busy ? 'Проверка…' : 'Активировать'}
          </button>
          <div class="hint">
            Ключ выдаёт бот командой <code>/appkey &lt;имя подписки&gt;</code>.<br />
            Ключ длинный (~86 символов) — вставляй целиком.<br />
            Можно вставить ключ целиком или отсканировать QR из бота.
          </div>
        </div>
      </div>
    </div>
  `;
}

function renderDashboard() {
  const selected = S.nodes[S.selected] || null;
  const connected = !!S.connected;
  const statusText = connected
    ? 'Подключено'
    : busy
      ? 'Подключение…'
      : 'Не подключено';
  const statusClass = connected ? 'on' : busy ? 'busy' : '';

  const botNodes = S.nodes
    .map((n, i) => ({ n, i }))
    .filter((x) => x.n.group !== 'local');
  const localNodes = S.nodes
    .map((n, i) => ({ n, i }))
    .filter((x) => x.n.group === 'local');
  const list = tab === 'local' ? localNodes : botNodes;

  const cards = list
    .map(({ n, i }) => {
      const isSelected = i === S.selected;
      const chips = [];
      if (n.transport) chips.push(`<span class="chip">${esc(n.transport)}</span>`);
      if (n.security && n.security !== 'none') {
        chips.push(`<span class="chip">${esc(n.security)}</span>`);
      }
      if (n.protocol === 'ygg') {
        chips.push(
          `<span class="chip ygg">Ygg peer${S.yggRunning ? ' · активен' : ''}</span>`,
        );
      } else if (n.ygg) {
        chips.push('<span class="chip ygg">Ygg</span>');
      }
      if (n.legacy) {
        chips.push(
          n.error
            ? '<span class="chip legacy">legacy · только отображение</span>'
            : '<span class="chip legacy">legacy</span>',
        );
      }
      const pingLabel =
        n.ping != null
          ? `${n.ping} мс`
          : n.protocol === 'ygg' || n.ygg
            ? 'Ygg'
            : '—';
      const pingClass =
        n.ping == null
          ? 'muted'
          : n.ping < 80
            ? 'good'
            : n.ping < 200
              ? 'ok'
              : 'bad';
      return `
        <div class="node-card ${isSelected ? 'selected' : ''}" onclick="selectNode(${i})">
          <div class="badge ${n.protocol === 'hysteria2' ? 'hy2' : ''}">${esc(badge(n))}</div>
          <div class="node-main">
            <div class="node-title">${esc(n.name)}</div>
            <div class="node-detail">${esc(n.host)}:${n.port}</div>
            <div class="chips">${chips.join('')}</div>
          </div>
          <div class="ping ${pingClass}">${pingLabel}</div>
          <div class="check ${isSelected ? 'on' : ''}"></div>
        </div>
      `;
    })
    .join('');

  appEl.innerHTML = `
    <div class="shell">
      <aside class="sidebar">
        <div class="brand">
          <div class="brand-logo">◈</div>
          <div>
            <div class="brand-title">HyprCircuit</div>
            <div class="brand-sub">PC · Xray ${esc(S.version || '')} · v${esc(S.appVersion || '')}</div>
          </div>
        </div>

        <div class="card status-card">
          <div class="status-row">
            <span class="dot ${statusClass}"></span>
            <span class="status-text ${statusClass}">${statusText}</span>
          </div>
          <div>
            <div class="selected-name">${esc(selected ? selected.name : 'Конфиг не выбран')}</div>
            <div class="selected-sub">${
              selected
                ? `${esc(selected.host)}:${selected.port}`
                : ''
            }</div>
          </div>
        </div>

        ${modeCard()}
        ${routeCard()}

        ${trafficBlock()}

        <button class="primary ${connected ? 'red' : ''}" ${busy ? 'disabled' : ''} onclick="toggleConnect()">
          ${connected ? '⏹ Отключить' : '▶ Подключить'}
        </button>

        ${error ? `<div class="error">${esc(error)}</div>` : ''}
        ${needAdmin ? `<button class="btn-secondary wide-admin" onclick="elevateApp()">Запустить от администратора</button>` : ''}

        <div class="dash-actions">
          <button id="update-btn" class="btn-secondary" onclick="doUpdate()">⤓ Обновить</button>
          <button id="ping-btn" class="btn-secondary" onclick="doPing()">Пинг</button>
          <button class="btn-secondary" onclick="openRoute()">Маршрут</button>
          <button class="btn-secondary" onclick="openSettings()">Настройки</button>
          <button class="btn-secondary" onclick="openQrModal()">QR</button>
          <button class="btn-secondary" onclick="toggleLogs()">Логи</button>
          <button class="btn-secondary" onclick="doSync()">Синхронизировать</button>
        </div>

        <button class="btn-secondary wide" onclick="doLogout()">Выйти и удалить ключ</button>
      </aside>
      ${
        logsOpen
          ? `<div class="logs-panel">
              <div class="logs-head">
                <div class="logs-title">ЛОГИ</div>
                <div class="actions">
                  <button class="btn-secondary" onclick="openLogFile()">Открыть файл</button>
                  <button class="btn-secondary" onclick="clearLogs()">Очистить</button>
                  <button class="btn-secondary" onclick="toggleLogs()">✕</button>
                </div>
              </div>
              <div class="logs-body" id="logs-body">${
                logLines.length
                  ? logLines
                      .map(
                        (l) =>
                          `<div class="log-line"><span class="log-src ${l.source}">${esc(l.source)}</span><span>${esc(l.line)}</span></div>`,
                      )
                      .join('')
                  : '<div class="logs-empty">Логов пока нет</div>'
              }</div>
            </div>`
          : ''
      }
    </div>
  `;
}

function setTab(next) {
  tab = next === 'local' ? 'local' : 'bot';
  error = '';
  render();
}

async function doRegister() {
  if (busy) return;
  const key = (keyDraft || '').trim();
  if (!key) {
    error = 'Вставь ключ';
    render();
    return;
  }
  busy = true;
  error = '';
  render();
  try {
    S = await window.api.register(key);
    keyDraft = '';
  } catch (e) {
    setError(e);
  }
  busy = false;
  render();
}

async function pasteKey() {
  try {
    keyDraft = (await window.api.readClipboard()) || '';
    error = '';
    render();
  } catch (e) {
    setError(e);
    render();
  }
}

async function toggleConnect() {
  if (busy || !S) return;
  busy = true;
  error = '';
  needAdmin = false;
  render();
  try {
    S = S.connected ? await window.api.disconnect() : await window.api.connect();
  } catch (e) {
    const message = String(e && e.message ? e.message : e);
    if (message.includes('TUN_MODE_NEEDS_ADMIN') || message.includes('TUN_ADMIN_REQUIRED')) {
      needAdmin = true;
      error = S && S.platform === 'darwin'
        ? 'Для TUN нужны права администратора macOS. Нажми кнопку ниже и подтверди запрос системы.'
        : 'Для TUN нужны права администратора. Нажми кнопку ниже и подтверди UAC.';
    } else {
      setError(e);
    }
    try {
      S = await window.api.disconnect();
    } catch (_) {}
  }
  busy = false;
  render();
}

async function setMode(mode) {
  if (busy || !S) return;
  try {
    S = await window.api.setMode(mode);
    error = '';
    needAdmin = false;
  } catch (e) {
    setError(e);
  }
  render();
}

async function connectTun() {
  if (busy || !S) return;
  try {
    if (S.connected) S = await window.api.disconnect();
    S = await window.api.setMode('tun');
    closeSettings();
    const info = document.getElementById('system-vpn-overlay');
    if (info) info.remove();
    render();
    await toggleConnect();
  } catch (e) {
    setError(e);
    render();
  }
}

function showSystemVpnInfo() {
  const existing = document.getElementById('system-vpn-overlay');
  if (existing) existing.remove();
  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  overlay.id = 'system-vpn-overlay';
  overlay.innerHTML = `
    <div class="modal">
      <div class="modal-head">
        <div class="modal-title">Системная VPN</div>
        <button class="modal-close" title="Закрыть">✕</button>
      </div>
      <p class="route-help">
        Тумблер VPN в System Settings появляется только у приложения,
        подписанного Apple, с provisioning profile и entitlement
        Network Extension. Неподписанная сборка не может сохранить такую
        конфигурацию — macOS вернёт permission denied.
      </p>
      <p class="route-help">
        <b>Что доступно сейчас</b><br>
        TUN-режим HyprCircuit — это полноценный туннель, но без записи
        в System Settings. Подключение запросит права администратора.
      </p>
      <p class="route-help">
        <b>Если нужен системный тумблер</b><br>
        • подписанная версия с Network Extension (Apple Developer Program);<br>
        • либо профиль .mobileconfig для IKEv2 / L2TP / IPSec —
        только для нативного протокола, не для Xray.
      </p>
      <div class="route-footer">
        <span></span>
        <div class="route-footer-actions">
          <button class="btn-secondary" type="button"
            onclick="window.api.openExternal('https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment')">
            Документация Apple
          </button>
          <button class="primary route-save" type="button" onclick="connectTun()">
            Подключиться в TUN
          </button>
        </div>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);
  overlay.querySelector('.modal-close').onclick = () => overlay.remove();
  overlay.addEventListener('click', (event) => {
    if (event.target === overlay) overlay.remove();
  });
}

async function elevateApp() {
  try {
    await window.api.elevate();
  } catch (e) {
    setError(e);
    render();
  }
}

async function selectNode(index) {
  if (busy) return;
  try {
    S = await window.api.select(index);
    error = '';
    render();
  } catch (e) {
    setError(e);
    render();
  }
}

async function doSync() {
  if (busy || !S || !S.registered) return;
  busy = true;
  error = '';
  render();
  try {
    S = await window.api.sync();
  } catch (e) {
    setError(e);
  }
  busy = false;
  render();
}

async function doLogout() {
  if (busy) return;
  busy = true;
  error = '';
  render();
  try {
    S = await window.api.logout();
    keyDraft = '';
  } catch (e) {
    setError(e);
  }
  busy = false;
  render();
}

async function doPing() {
  if (pingBusy || !S || !S.registered) return;
  pingBusy = true;
  const button = document.getElementById('ping-btn');
  if (button) {
    button.disabled = true;
    button.textContent = 'Пинг…';
  }
  try {
    S = await window.api.ping();
  } catch (e) {
    setError(e);
  }
  pingBusy = false;
  render();
}

async function toggleLogs() {
  logsOpen = !logsOpen;
  if (logsOpen) {
    try {
      logLines = await window.api.getLogs();
    } catch (_) {
      logLines = [];
    }
  }
  render();
  if (logsOpen) {
    const body = document.getElementById('logs-body');
    if (body) body.scrollTop = body.scrollHeight;
  }
}

function clearLogs() {
  logLines = [];
  render();
}

function openLogFile() {
  window.api.openLogFile();
}

function parseQrKey(text) {
  const raw = String(text || '').trim();
  if (raw.startsWith('hyprcircuit://key=')) {
    try {
      return decodeURIComponent(raw.slice('hyprcircuit://key='.length));
    } catch (_) {
      return raw.slice('hyprcircuit://key='.length);
    }
  }
  if (/^[A-Za-z0-9_-]{40,200}$/.test(raw)) return raw;
  return null;
}

function routeNodeLabel(link) {
  const node = (S.nodes || []).find((item) => item.link === link);
  return node ? node.name : 'не выбран';
}

function routeDraftPreview() {
  if (!routeDraft) return '';
  const links = [
    routeDraft.entry,
    ...(routeDraft.relays || []),
    routeDraft.exit,
  ].filter(Boolean);
  const unique = [...new Set(links)];
  return unique.map(routeNodeLabel).join(' → ');
}

function openRoute() {
  if (!S || !S.registered) return;
  const entries = routeEntryNodes();
  const exits = chainableNodes();
  if (!entries.length || !exits.length) {
    error = 'Нет узлов, которые можно сложить в цепочку';
    render();
    return;
  }
  const current = routeNodes().filter(
    (node) => isChainableNode(node) || isYggProfileNode(node),
  );
  let links = current.map((node) => node.link);
  if (!links.length) {
    const selected = S.nodes[S.selected];
    links =
      selected && (isChainableNode(selected) || isYggProfileNode(selected))
        ? [selected.link]
        : [entries[0].link];
  }
  let entry = links[0];
  let exit = links[links.length - 1];
  if (isYggProfileNode(S.nodes.find((node) => node.link === entry))) {
    if (!exit || exit === entry) exit = exits[0].link;
  }
  routeDraft = {
    entry,
    exit,
    relays: links.slice(1, -1).filter((link) => link !== exit),
  };
  renderRouteModal();
}

function renderRouteModal() {
  if (!routeDraft) return;
  const existing = document.getElementById('route-overlay');
  if (existing) existing.remove();

  const allNodes = (S.nodes || []).map((node, index) => ({ node, index }));
  const entryOptions = allNodes.filter(
    ({ node }) => isChainableNode(node) || isYggProfileNode(node),
  );
  const chainOptions = allNodes.filter(({ node }) => isChainableNode(node));

  const optionRow = (role, { node, index }, checked) => `
    <label class="route-option ${checked ? 'on' : ''}">
      <input type="radio" name="${role}" ${checked ? 'checked' : ''}
        onclick="pickRoute('${role}', ${index})">
      <span class="route-node-badge">${esc(badge(node))}</span>
      <span class="route-node-name">${esc(node.name)}</span>
      <span class="route-node-host">${esc(node.host)}</span>
    </label>
  `;

  const relayRow = ({ node, index }, checked) => `
    <label class="route-option ${checked ? 'on' : ''}">
      <input type="checkbox" ${checked ? 'checked' : ''}
        onclick="toggleRelay(${index})">
      <span class="route-node-badge">${esc(badge(node))}</span>
      <span class="route-node-name">${esc(node.name)}</span>
      <span class="route-node-host">${esc(node.host)}</span>
    </label>
  `;

  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  overlay.id = 'route-overlay';
  overlay.innerHTML = `
    <div class="modal route-modal">
      <div class="modal-head">
        <div class="logs-title">МАРШРУТ</div>
        <button class="icon-btn" type="button" onclick="closeRoute()">✕</button>
      </div>
      <p class="route-help">
        Вход → промежуточные → выход. Трафик пойдёт по цепочке:
        каждый следующий узел подключается через предыдущий.
        Yggdrasil выбирается во входе — это транспорт до следующего узла;
        поставить его после другого сервера нельзя.
      </p>
      <div class="route-preview">${esc(routeDraftPreview() || 'Не выбран')}</div>
      <div class="route-grid">
        <section>
          <h4>Вход / транспорт</h4>
          <div class="route-list">
            ${entryOptions
              .map((item) =>
                optionRow('entry', item, routeDraft.entry === item.node.link),
              )
              .join('')}
          </div>
        </section>
        <section>
          <h4>Промежуточные</h4>
          <div class="route-list">
            ${chainOptions
              .map((item) =>
                relayRow(
                  item,
                  (routeDraft.relays || []).includes(item.node.link),
                ),
              )
              .join('')}
            ${chainOptions.length ? '' : '<div class="route-empty">Нет узлов</div>'}
          </div>
        </section>
        <section>
          <h4>Конечная точка</h4>
          <div class="route-list">
            ${chainOptions
              .map((item) =>
                optionRow('exit', item, routeDraft.exit === item.node.link),
              )
              .join('')}
          </div>
        </section>
      </div>
      <div class="route-footer">
        <button class="btn-secondary" type="button" onclick="resetRouteDraft()">Один узел</button>
        <div class="route-footer-actions">
          <button class="btn-secondary" type="button" onclick="closeRoute()">Отмена</button>
          <button class="primary route-save" type="button" onclick="saveRoute()">Сохранить</button>
        </div>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);
}

function pickRoute(role, index) {
  const node = S.nodes[index];
  if (!node || !routeDraft) return;
  if (role === 'entry') {
    routeDraft.entry = node.link;
    if (!routeDraft.exit || routeDraft.exit === node.link) {
      const firstExit = chainableNodes()[0];
      routeDraft.exit = firstExit ? firstExit.link : node.link;
    }
  } else {
    routeDraft.exit = node.link;
    if (!routeDraft.entry) routeDraft.entry = node.link;
  }
  routeDraft.relays = (routeDraft.relays || []).filter(
    (link) => link !== node.link,
  );
  renderRouteModal();
}

function toggleRelay(index) {
  const node = S.nodes[index];
  if (!node || !routeDraft) return;
  const relays = routeDraft.relays || [];
  if (relays.includes(node.link)) {
    routeDraft.relays = relays.filter((link) => link !== node.link);
  } else {
    routeDraft.relays = [...relays, node.link];
  }
  renderRouteModal();
}

function resetRouteDraft() {
  if (!S || !routeDraft) return;
  const exits = chainableNodes();
  const selected = S.nodes[S.selected];
  if (selected && isYggProfileNode(selected)) {
    routeDraft = {
      entry: selected.link,
      exit: exits[0] ? exits[0].link : selected.link,
      relays: [],
    };
  } else {
    const link =
      selected && isChainableNode(selected)
        ? selected.link
        : exits[0] && exits[0].link;
    routeDraft = { entry: link, exit: link, relays: [] };
  }
  renderRouteModal();
}

function closeRoute() {
  const overlay = document.getElementById('route-overlay');
  if (overlay) overlay.remove();
  routeDraft = null;
}

async function saveRoute() {
  if (!routeDraft) return;
  const relays = [...(routeDraft.relays || [])];
  let exit = routeDraft.exit;
  if (exit === routeDraft.entry && relays.length) {
    exit = relays.pop();
  }
  const unique = [...new Set([routeDraft.entry, ...relays, exit].filter(Boolean))];
  try {
    S = await window.api.setRoute(unique);
    error = '';
    needAdmin = false;
    closeRoute();
  } catch (e) {
    setError(e);
    closeRoute();
  }
  render();
}

function openSettings() {
  if (!S) return;
  const existing = document.getElementById('settings-overlay');
  if (existing) existing.remove();
  const domains = (S.bypassDomains || []).join('\n');
  const ips = (S.bypassIps || []).join('\n');
  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  overlay.id = 'settings-overlay';
  overlay.innerHTML = `
    <div class="modal settings-modal">
      <div class="modal-head">
        <div class="logs-title">НАСТРОЙКИ</div>
        <button class="icon-btn" type="button" onclick="closeSettings()">✕</button>
      </div>
      <p class="route-help">
        Раздельное туннелирование: перечисленные домены и IP идут напрямую,
        мимо VPN. Локальная сеть всегда напрямую.
      </p>
      ${
        S.platform === 'darwin'
          ? `<div class="settings-note">
              <b>Системная VPN</b><br>
              Тумблер в System Settings → VPN требует подписи Apple и
              Network Extension. В этой сборке доступен TUN-режим: он
              работает как VPN, но без системного тумблера.
            </div>
            <div class="route-footer-actions" style="margin:4px 0 12px;justify-content:flex-start">
              <button class="btn-secondary" type="button" onclick="showSystemVpnInfo()">Подробнее</button>
              <button class="btn-secondary" type="button" onclick="connectTun()">Подключиться в TUN</button>
            </div>`
          : ''
      }
      <label class="settings-label">Домены — по одному в строке</label>
      <textarea id="settings-domains" class="settings-textarea" spellcheck="false"
        placeholder="gosuslugi.ru&#10;mos.ru&#10;sberbank.ru">${esc(domains)}</textarea>
      <label class="settings-label" style="margin-top:12px">IP / CIDR — по одному в строке</label>
      <textarea id="settings-ips" class="settings-textarea" spellcheck="false"
        placeholder="10.0.0.0/8&#10;192.168.0.0/16">${esc(ips)}</textarea>
      <div class="settings-note">
        Изменения применятся после переподключения.
      </div>
      <div class="route-footer">
        <span></span>
        <div class="route-footer-actions">
          <button class="btn-secondary" type="button" onclick="closeSettings()">Отмена</button>
          <button class="primary route-save" type="button" onclick="saveSettings()">Сохранить</button>
        </div>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);
}

function closeSettings() {
  const overlay = document.getElementById('settings-overlay');
  if (overlay) overlay.remove();
}

async function saveSettings() {
  const domainsEl = document.getElementById('settings-domains');
  const ipsEl = document.getElementById('settings-ips');
  const lines = (value) =>
    String(value || '')
      .split(/\r?\n/)
      .map((item) => item.trim())
      .filter(Boolean);
  try {
    S = await window.api.setBypass(
      lines(domainsEl && domainsEl.value),
      lines(ipsEl && ipsEl.value),
    );
    error = '';
    closeSettings();
  } catch (e) {
    setError(e);
    closeSettings();
  }
  render();
}

function openQrModal() {
  if (!S || !S.registered) return;
  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  overlay.innerHTML = `
    <div class="modal">
      <div class="modal-head">
        <div class="modal-title">QR-код</div>
        <button class="modal-close" title="Закрыть">✕</button>
      </div>
      <div class="actions" style="justify-content:flex-start">
        <button class="btn-secondary" id="qr-sub">Подписка</button>
        <button class="btn-secondary" id="qr-config">Текущий конфиг</button>
      </div>
      <img id="qr-img" class="qr-img" alt="QR" />
      <div class="qr-caption" id="qr-caption"></div>
      <div class="actions" style="justify-content:center;margin-top:12px">
        <button class="btn-secondary" id="qr-copy">Скопировать</button>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);
  const close = () => overlay.remove();
  overlay.querySelector('.modal-close').onclick = close;
  overlay.addEventListener('click', (event) => {
    if (event.target === overlay) close();
  });
  const img = overlay.querySelector('#qr-img');
  const caption = overlay.querySelector('#qr-caption');
  let current = S.url || '';
  const show = async (text) => {
    current = text || '';
    caption.textContent = current;
    try {
      img.src = await window.api.qr(current);
    } catch (e) {
      caption.textContent = String(e);
    }
  };
  overlay.querySelector('#qr-sub').onclick = () => show(S.url || '');
  overlay.querySelector('#qr-config').onclick = () =>
    show(S.nodes[S.selected] ? S.nodes[S.selected].link : '');
  overlay.querySelector('#qr-copy').onclick = () => {
    window.api.writeClipboard(current);
  };
  show(S.url || '');
}

function openScanner() {
  const overlay = document.createElement('div');
  overlay.className = 'overlay';
  overlay.innerHTML = `
    <div class="modal">
      <div class="modal-head">
        <div class="modal-title">Сканировать QR</div>
        <button class="modal-close" title="Закрыть">✕</button>
      </div>
      <video id="qr-video" autoplay muted playsinline></video>
      <div class="scanner-status" id="qr-status">Наведи камеру на QR-код…</div>
      <label class="file-btn btn-secondary">
        Загрузить изображение
        <input id="qr-file" type="file" accept="image/*" style="display:none" />
      </label>
    </div>
  `;
  document.body.appendChild(overlay);
  const video = overlay.querySelector('#qr-video');
  const status = overlay.querySelector('#qr-status');
  let stream = null;
  let stopped = false;
  const close = () => {
    stopped = true;
    if (stream) {
      stream.getTracks().forEach((track) => track.stop());
      stream = null;
    }
    overlay.remove();
  };
  overlay.querySelector('.modal-close').onclick = close;
  overlay.addEventListener('click', (event) => {
    if (event.target === overlay) close();
  });

  const finish = (text) => {
    const key = parseQrKey(text);
    if (!key) {
      status.textContent = 'QR не содержит ключ доступа';
      return;
    }
    close();
    keyDraft = key;
    render();
    doRegister();
  };

  const decodeImage = (source) => {
    const image = new Image();
    image.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = image.width;
      canvas.height = image.height;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(image, 0, 0);
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
      if (typeof jsQR !== 'function') {
        status.textContent = 'Декодер QR не загрузился';
        return;
      }
      const code = jsQR(data.data, data.width, data.height);
      if (code && code.data) {
        finish(code.data);
      } else {
        status.textContent = 'QR не распознан';
      }
    };
    image.onerror = () => {
      status.textContent = 'Не удалось открыть изображение';
    };
    image.src = source;
  };

  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
    navigator.mediaDevices
      .getUserMedia({ video: { facingMode: 'environment' } })
      .then((mediaStream) => {
        if (stopped) {
          mediaStream.getTracks().forEach((track) => track.stop());
          return;
        }
        stream = mediaStream;
        video.srcObject = mediaStream;
        video.play();
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        const tick = () => {
          if (stopped || !overlay.isConnected) return;
          if (video.readyState === video.HAVE_ENOUGH_DATA) {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
            if (typeof jsQR === 'function') {
              const code = jsQR(data.data, data.width, data.height);
              if (code && code.data) {
                finish(code.data);
                return;
              }
            }
          }
          requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
      })
      .catch(() => {
        status.textContent = 'Камера недоступна — загрузите изображение QR.';
      });
  } else {
    status.textContent = 'Камера недоступна — загрузите изображение QR.';
  }

  overlay.querySelector('#qr-file').onchange = (event) => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => decodeImage(reader.result);
    reader.readAsDataURL(file);
  };
}

async function doUpdate() {
  if (updating) return;
  updating = true;
  error = '';
  const button = document.getElementById('update-btn');
  if (button) {
    button.disabled = true;
    button.textContent = 'Проверка…';
  }
  let result = null;
  try {
    result = await window.api.update();
  } catch (e) {
    setError(e);
  } finally {
    updating = false;
  }
  if (!result) {
    render();
    return;
  }
  if (result.status === 'error') {
    error = result.message || 'Ошибка обновления';
    render();
    return;
  }
  if (result.status === 'latest') {
    const current = document.getElementById('update-btn');
    if (current) {
      current.disabled = false;
      current.textContent = '✓ Актуально';
    }
    setTimeout(() => {
      const again = document.getElementById('update-btn');
      if (again) again.textContent = '⤓ Обновить';
    }, 3000);
  }
  // status === 'updating': the app will restart itself.
}

function openLog() {
  window.api.openLog();
}

function checkIp() {
  window.api.openExternal('https://ifconfig.me');
}

async function boot() {
  try {
    S = await window.api.state();
  } catch (e) {
    setError(e);
  }
  if (window.api.onUpdateStatus) {
    window.api.onUpdateStatus((status) => {
      if (!status) return;
      const button = document.getElementById('update-btn');
      if (button) {
        if (status.phase === 'check') {
          button.disabled = true;
          button.textContent = 'Проверка…';
        } else if (status.phase === 'download') {
          button.disabled = true;
          button.textContent = `Обновление ${status.percent ?? 0}%`;
        } else if (status.phase === 'apply') {
          button.disabled = true;
          button.textContent = 'Установка…';
        } else if (status.phase === 'latest') {
          button.disabled = false;
          button.textContent = '✓ Актуально';
          setTimeout(() => {
            const again = document.getElementById('update-btn');
            if (again && !updating) again.textContent = '⤓ Обновить';
          }, 3000);
        } else if (status.phase === 'error') {
          button.disabled = false;
          button.textContent = '⤓ Обновить';
          error = status.message || 'Ошибка обновления';
          render();
        }
      } else if (status.phase === 'error') {
        error = status.message || 'Ошибка обновления';
        render();
      }
    });
  }
  if (window.api.onLogLine) {
    window.api.onLogLine((data) => {
      if (!data || !data.line) return;
      logLines.push(data);
      if (logLines.length > 500) logLines.shift();
      if (logsOpen) {
        const body = document.getElementById('logs-body');
        if (!body) return;
        if (body.querySelector('.logs-empty')) body.innerHTML = '';
        const line = document.createElement('div');
        line.className = 'log-line';
        line.innerHTML = `<span class="log-src ${esc(data.source)}">${esc(data.source)}</span><span>${esc(data.line)}</span>`;
        body.appendChild(line);
        body.scrollTop = body.scrollHeight;
      }
    });
  }
  render();
  setInterval(async () => {
    if (!S || !S.registered || busy) return;
    try {
      const next = await window.api.state();
      const pingSig = (nodes) =>
        nodes.map((n) => `${n.name}:${n.ping ?? ''}`).join('|');
      const changed =
        next.connected !== S.connected ||
        next.yggRunning !== S.yggRunning ||
        next.selected !== S.selected ||
        next.nodes.length !== S.nodes.length ||
        next.url !== S.url ||
        next.version !== S.version ||
        pingSig(next.nodes) !== pingSig(S.nodes);
      S = next;
      if (changed) render();
      else updateTrafficDom(next.traffic);
    } catch (_) {}
  }, 1000);
}

boot();
