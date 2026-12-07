(() => {
  const pending = new Map();
  const logListeners = [];
  const updateListeners = [];
  let seq = 0;

  const hasWebView2 = !!window.chrome?.webview?.postMessage;
  const hasWebKit = !!window.webkit?.messageHandlers?.api;

  function dispatch(data) {
    if (!data || typeof data !== 'object') return;
    if (data.type === 'resolve') {
      const item = pending.get(data.id);
      if (!item) return;
      pending.delete(data.id);
      if (data.ok) item.resolve(data.value);
      else item.reject(new Error(data.error || 'Ошибка'));
      return;
    }
    if (data.type === 'log-line') {
      for (const cb of logListeners) cb(data.data);
      return;
    }
    if (data.type === 'update-status') {
      for (const cb of updateListeners) cb(data.data);
    }
  }

  if (hasWebView2) {
    window.chrome.webview.addEventListener('message', (event) => {
      dispatch(event.data);
    });
  }
  // WebKit (macOS/Linux) calls these from the native host.
  window.__hyprResolve = dispatch;
  window.__hyprEvent = dispatch;

  function post(message) {
    if (hasWebView2) {
      window.chrome.webview.postMessage(message);
      return;
    }
    if (hasWebKit) {
      window.webkit.messageHandlers.api.postMessage(message);
      return;
    }
    throw new Error('Мост с приложением недоступен');
  }

  function invoke(method, ...args) {
    return new Promise((resolve, reject) => {
      const id = ++seq;
      pending.set(id, { resolve, reject });
      try {
        post({ id, method, args });
      } catch (error) {
        pending.delete(id);
        reject(error);
      }
    });
  }

  function makeQr(text) {
    if (typeof qrcode !== 'function') return Promise.reject(new Error('QR недоступен'));
    const qr = qrcode(0, 'M');
    qr.addData(String(text));
    qr.make();
    return Promise.resolve(qr.createDataURL(6, 12));
  }

  window.api = {
    state: () => invoke('state'),
    register: (key) => invoke('register', key),
    sync: () => invoke('sync'),
    select: (index) => invoke('select', index),
    setRoute: (links) => invoke('setRoute', links),
    setMode: (mode) => invoke('setMode', mode),
    setBypass: (domains, ips) => invoke('setBypass', domains, ips),
    elevate: () => invoke('elevate'),
    connect: () => invoke('connect'),
    disconnect: () => invoke('disconnect'),
    logout: () => invoke('logout'),
    openLog: () => invoke('openLog'),
    openExternal: (url) => invoke('openExternal', url),
    readClipboard: () => invoke('readClipboard'),
    writeClipboard: (text) => invoke('writeClipboard', text),
    update: () => invoke('update'),
    onUpdateStatus: (callback) => {
      updateListeners.push(callback);
    },
    ping: () => invoke('ping'),
    qr: (text) => makeQr(text),
    getLogs: () => invoke('getLogs'),
    openLogFile: () => invoke('openLogFile'),
    onLogLine: (callback) => {
      logListeners.push(callback);
    },
  };
})();
