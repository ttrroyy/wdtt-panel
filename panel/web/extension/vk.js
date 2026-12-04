// VK's page after sign-in carries the token in its address, as the MRTT app reads it from its WebView.
chrome.runtime.sendMessage({op: 'vk', hash: location.hash}).catch(() => {});
