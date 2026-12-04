// Bridge between the Rawline panel page and the extension: runs only on the panel this copy was downloaded from.
(() => {
  if (location.origin !== RAWLINE_PANEL_ORIGIN || window.__rawlineLogin) return;
  window.__rawlineLogin = true;
  const version = chrome.runtime.getManifest().version;
  const post = msg => window.postMessage(Object.assign({source: 'rawline-ext'}, msg), location.origin);
  window.addEventListener('message', event => {
    const msg = event.data;
    if (event.source !== window || event.origin !== location.origin || !msg || msg.source !== 'rawline-panel') return;
    if (msg.type === 'ping') post({type: 'pong', version});
    if (msg.type === 'login') {
      chrome.runtime.sendMessage({op: 'login', provider: msg.provider, nonce: msg.nonce})
        .then(reply => post(reply && reply.error ? {type: 'result', nonce: msg.nonce, error: reply.error} : {type: 'opened', nonce: msg.nonce}))
        .catch(err => post({type: 'result', nonce: msg.nonce, error: 'Расширение не ответило: ' + (err && err.message || err) + '. Обновите страницу.'}));
    }
    if (msg.type === 'cancel') chrome.runtime.sendMessage({op: 'cancel', nonce: msg.nonce}).catch(() => {});
  });
  chrome.runtime.onMessage.addListener(msg => { if (msg && msg.type === 'result') post(msg); });
  post({type: 'pong', version});
})();
