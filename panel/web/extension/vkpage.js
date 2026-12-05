// wdtt-panel: tells the sign-in window's worker which vk.com page is open, so it moves on once the user is signed in.
chrome.runtime.sendMessage({op: 'vk-page', path: location.pathname}).catch(() => {});
