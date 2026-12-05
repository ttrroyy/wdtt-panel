// wdtt-panel: opens the real VK and MAX sign-in windows for the panel this copy was downloaded from,
// as the MRTT app opens its WebView, and hands the account back to that panel only.
importScripts('config.js');

// VK as in proxy-turn-vk-android 1.4.6: sign in on m.vk.ru (the next route and fresh cookies after
// «Unknown method passed»), then take the token without windows the way vk.com itself does (act=web_token);
// the OAuth window of client 6287487 on oauth.vk.com is only the last resort.
const VK_ROUTES = ['https://m.vk.ru/login', 'https://m.vk.ru/', 'https://vk.ru/login'];
const VK_WEB_DOMAINS = ['vk.ru', 'vk.com'];
const VK_OAUTH_URL = 'https://oauth.vk.com/authorize?client_id=6287487&display=mobile&redirect_uri=' +
  encodeURIComponent('https://oauth.vk.com/blank.html') + '&response_type=token&scope=messages&state=wdtt&v=5.199';
const MAX_URL = 'https://web.max.ru/';

async function vkRemixSid() {
  for (const url of ['https://vk.com', 'https://vk.ru', 'https://m.vk.com', 'https://m.vk.ru', 'https://id.vk.com', 'https://id.vk.ru']) {
    const c = await chrome.cookies.get({url, name: 'remixsid'}).catch(() => null);
    if (c && c.value.trim()) return c.value.trim();
  }
  return '';
}
// The VK session for the panel: VK binds a token to the IP that took it, so the panel and its nodes take
// their own tokens from these cookies (act=web_token) instead of using the one taken in this browser.
async function vkSessionCookies() {
  for (const domain of VK_WEB_DOMAINS) {
    const all = await chrome.cookies.getAll({domain}).catch(() => []);
    if (!all.some(c => c.name === 'remixsid' && c.value.trim().length >= 8)) continue;
    const seen = new Set();
    return all.filter(c => !seen.has(c.name) && seen.add(c.name) && !/[;\r\n]/.test(c.value))
      .map(c => c.name + '=' + c.value).join('; ');
  }
  return '';
}
function onVkLoginFlow(url) {
  const u = String(url || '').toLowerCase();
  return (u.includes('id.vk.com') || u.includes('id.vk.ru')) && (u.includes('authorize') || u.includes('login') || u.includes('auth'));
}
// Runs inside the vk.ru (vk.com) page, so login.<domain> gets the session cookies and the page's own origin.
async function vkWebToken(domain) {
  try {
    const r = await fetch('https://login.' + domain + '/?act=web_token', {method: 'POST', credentials: 'include',
      body: new URLSearchParams({version: '1', app_id: '6287487', access_token: ''})});
    const j = await r.json();
    return (j && j.data && j.data.access_token) || '';
  } catch (e) { return ''; }
}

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
      const all = await logins();
      const own = all[sender.tab.id];
      if (!own || own.stage === 'oauth') return reply({});
      const host = String(msg.host || '');
      if (!own.stage) {
        const route = own.route || 0;
        if (msg.error) {
          if (route >= VK_ROUTES.length - 1) {
            await finish(sender.tab.id, {error: 'VK не пускает: Unknown method passed'}, 0);
            return reply({});
          }
          own.route = route + 1;
          await saveLogins(all);
          await chrome.browsingData.remove({origins: ['https://vk.ru', 'https://vk.com', 'https://m.vk.ru', 'https://m.vk.com',
            'https://id.vk.ru', 'https://id.vk.com', 'https://login.vk.ru', 'https://login.vk.com']}, {cookies: true}).catch(() => {});
          await chrome.tabs.update(sender.tab.id, {url: VK_ROUTES[own.route]});
          return reply({});
        }
        if ((await vkRemixSid()).length < 8 || onVkLoginFlow(sender.tab.url || 'https://' + host + msg.path)) return reply({});
        own.stage = 'web';
        own.web = 0;
        await saveLogins(all);
        await chrome.tabs.update(sender.tab.id, {url: 'https://' + VK_WEB_DOMAINS[0] + '/'});
        return reply({});
      }
      // stage 'web': the token is asked from the page of the domain it belongs to.
      const domain = VK_WEB_DOMAINS[own.web || 0];
      if (host !== domain || own.asking) return reply({});
      own.asking = true;
      await saveLogins(all);
      const [res] = await chrome.scripting.executeScript({target: {tabId: sender.tab.id}, world: 'MAIN', func: vkWebToken, args: [domain]}).catch(() => [{}]);
      const token = res && res.result;
      if (token) {
        await finish(sender.tab.id, {token, cookies: await vkSessionCookies()}, 0);
        return reply({});
      }
      const again = await logins();
      const cur = again[sender.tab.id];
      if (!cur) return reply({});
      cur.asking = false;
      if ((cur.web || 0) + 1 < VK_WEB_DOMAINS.length) {
        cur.web = (cur.web || 0) + 1;
        await saveLogins(again);
        await chrome.tabs.update(sender.tab.id, {url: 'https://' + VK_WEB_DOMAINS[cur.web] + '/'});
      } else {
        cur.stage = 'oauth';
        await saveLogins(again);
        await chrome.tabs.update(sender.tab.id, {url: VK_OAUTH_URL});
      }
      return reply({});
    }
    if (msg.op === 'vk' && login.provider === 'vk') {
      const params = new URLSearchParams(String(msg.hash || '').replace(/^#/, ''));
      const token = params.get('access_token');
      if (token) await finish(sender.tab.id, {token, cookies: await vkSessionCookies()}, 0);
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
