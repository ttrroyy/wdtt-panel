// wdtt-panel: opens the real VK and MAX sign-in windows for the panel this copy was downloaded from,
// as the MRTT app opens its WebView, and hands the account back to that panel only.
importScripts('config.js');

// As the phone app, which signs in fine: vk.ru domains and no revoke parameter. With revoke
// VK ID shows «Продолжить как …», and that button ends on oauth.vk.ru with HTTP 405.
const VK_URL = 'https://oauth.vk.ru/authorize?client_id=6287487&display=mobile&redirect_uri=' +
  encodeURIComponent('https://oauth.vk.ru/blank.html') + '&response_type=token&scope=messages&state=mrtt&v=5.199';
const MAX_URL = 'https://web.max.ru/';
// The MRTT app's VK scheme: VK ID answers «Unknown method passed» when sign-in starts in client 6287487's
// OAuth window, so the window signs in on m.vk.ru first (the next route after that error) and then asks for access.
const VK_ROUTES = ['https://m.vk.ru/login', 'https://m.vk.ru/', 'https://vk.ru/login'];
const VK_SIGNED_IN = /^\/(feed|im|al_feed\.php|id\d+)(\/|$)/;

// The worker sleeps between events, so the open sign-in windows live in session storage, keyed by their tab.
async function logins() { return (await chrome.storage.session.get('logins')).logins || {}; }
async function saveLogins(all) { await chrome.storage.session.set({logins: all}); }

async function finish(tabId, result, closeAfter) {
  const all = await logins();
  const login = all[tabId];
  if (!login) return null;
  delete all[tabId];
  await saveLogins(all);
  chrome.tabs.sendMessage(login.panelTab, Object.assign({type: 'result', nonce: login.nonce, provider: login.provider}, result),
    {frameId: login.panelFrame}).catch(() => {});
  setTimeout(async () => {
    await chrome.windows.remove(login.windowId).catch(() => {});
    // The MAX session now belongs to the server, as in the MRTT app: the browser forgets it without signing out,
    // so a later «Выйти» on web.max.ru cannot end the session the panel uses.
    if (login.provider === 'max' && result.record) {
      chrome.browsingData.remove({origins: ['https://web.max.ru']},
        {cookies: true, localStorage: true, indexedDB: true, cacheStorage: true, serviceWorkers: true, fileSystems: true}).catch(() => {});
    }
  }, closeAfter);
  return login;
}

async function open(provider, nonce, sender) {
  const all = await logins();
  // One sign-in at a time: a new one replaces the window left open before.
  for (const [tabId, login] of Object.entries(all)) {
    delete all[tabId];
    chrome.windows.remove(login.windowId).catch(() => {});
  }
  const win = await chrome.windows.create({url: provider === 'vk' ? VK_ROUTES[0] : MAX_URL, type: 'popup', width: 520, height: 820, focused: true});
  all[win.tabs[0].id] = {provider, nonce, panelTab: sender.tab.id, panelFrame: sender.frameId, windowId: win.id};
  await saveLogins(all);
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    if (msg.op === 'login' || msg.op === 'cancel') {
      // Only the panel this copy was made for may ask for an account.
      if (sender.origin !== WDTT_PANEL_ORIGIN) return reply({error: 'чужая страница'});
      if (msg.op === 'cancel') {
        const all = await logins();
        for (const [tabId, login] of Object.entries(all)) {
          if (login.nonce === msg.nonce) {
            delete all[tabId];
            chrome.windows.remove(login.windowId).catch(() => {});
          }
        }
        await saveLogins(all);
        return reply({ok: true});
      }
      if (msg.provider !== 'vk' && msg.provider !== 'max') return reply({error: 'неизвестный сервис'});
      await open(msg.provider, String(msg.nonce), sender);
      return reply({ok: true});
    }
    const login = sender.tab && (await logins())[sender.tab.id];
    if (msg.op === 'max-hello') return reply({login: !!(login && login.provider === 'max')});
    if (!login) return reply({});
    if (msg.op === 'vk-page' && login.provider === 'vk') {
      if (login.authorizing) return reply({});
      const all = await logins();
      const own = all[sender.tab.id];
      if (!own) return reply({});
      const route = own.route || 0;
      if (msg.error && route < VK_ROUTES.length - 1) {
        own.route = route + 1;
        await saveLogins(all);
        await chrome.tabs.update(sender.tab.id, {url: VK_ROUTES[own.route]});
      } else if (!msg.error && /^(m\.)?vk\.(ru|com)$/.test(String(msg.host || '')) && VK_SIGNED_IN.test(String(msg.path || ''))) {
        own.authorizing = true;
        await saveLogins(all);
        await chrome.tabs.update(sender.tab.id, {url: VK_URL});
      }
      return reply({});
    }
    if (msg.op === 'vk' && login.provider === 'vk') {
      const params = new URLSearchParams(String(msg.hash || '').replace(/^#/, ''));
      const token = params.get('access_token');
      if (token) await finish(sender.tab.id, {token}, 0);
      else await finish(sender.tab.id, {error: 'VK не выдал доступ: ' + (params.get('error_description') || params.get('error') || 'вход отменён')}, 0);
      return reply({});
    }
    if (msg.op === 'max' && login.provider === 'max') {
      await finish(sender.tab.id, {record: msg.record}, 2500);
      return reply({});
    }
    reply({});
  })();
  return true;
});

// A sign-in window closed by hand: the panel stops waiting.
chrome.windows.onRemoved.addListener(async windowId => {
  const all = await logins();
  for (const [tabId, login] of Object.entries(all)) {
    if (login.windowId === windowId) {
      delete all[tabId];
      await saveLogins(all);
      chrome.tabs.sendMessage(login.panelTab, {type: 'result', nonce: login.nonce, provider: login.provider, error: 'cancelled'},
        {frameId: login.panelFrame}).catch(() => {});
    }
  }
});

// Right after installation the panel's open tabs get the bridge too, so it notices the extension without a reload.
chrome.runtime.onInstalled.addListener(async () => {
  for (const tab of await chrome.tabs.query({url: WDTT_PANEL_MATCH})) {
    chrome.scripting.executeScript({target: {tabId: tab.id}, files: ['config.js', 'panel.js']}).catch(() => {});
  }
});
