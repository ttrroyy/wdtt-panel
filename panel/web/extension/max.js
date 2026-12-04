// readMAXSession of the MRTT app, in the MAX window the panel opened: the token, the session's device and the open group.
(async () => {
  const hello = await chrome.runtime.sendMessage({op: 'max-hello'}).catch(() => null);
  if (!hello || !hello.login) return;

  const read = () => {
    const P = v => { try { return JSON.parse(v); } catch (e) { return v; } };
    const auth = P(localStorage.getItem('__oneme_auth'));
    if (!auth || typeof auth.token !== 'string') return {state: 'login'};
    const F = v => v ? [v.deviceId, v.device_id, v.deviceID, v.device && v.device.id] : [];
    const found = F(auth);
    ['__oneme_device_id', '__oneme_deviceId', 'oneme_device_id', 'deviceId', 'device_id', 'deviceID'].forEach(k => { const v = P(localStorage.getItem(k)); found.push(v, ...F(v)); });
    Object.keys(localStorage).forEach(k => { if (k.indexOf('__oneme_') === 0) found.push(...F(P(localStorage.getItem(k)))); });
    const device = found.find(v => typeof v === 'string' && /^\S{4,128}$/.test(v));
    if (!device) return {state: 'device'};
    const seg = location.pathname.split('/').filter(Boolean), q = new URLSearchParams(location.search);
    const first = ['chat', 'chats', 'c'].includes(seg[0]) ? seg[1] : seg[0];
    const group = [first, q.get('chat_id'), q.get('chatId'), q.get('chat'), q.get('chat_id_str')].find(v => v && /^-?[0-9]{1,63}$/.test(v));
    if (!group) return {state: 'group'};
    const lang = (navigator.language || 'ru').slice(0, 2);
    return {state: 'ready', record: {transport: 'web', token: auth.token, device_id: device, group_id: group, user_agent: {
      deviceType: 'WEB', pushDeviceType: 'WEBPUSH', locale: lang, deviceLocale: lang, osVersion: navigator.platform || 'Web', deviceName: 'Browser',
      headerUserAgent: navigator.userAgent, screen: screen.height + 'x' + screen.width + ' ' + devicePixelRatio + 'x',
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone}}};
  };

  const timer = setInterval(() => {
    const now = read();
    if (now.state !== 'ready') return;
    clearInterval(timer);
    chrome.runtime.sendMessage({op: 'max', record: now.record}).catch(() => {});
  }, 1000);
})();
