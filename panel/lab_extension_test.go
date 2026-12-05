package panel

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func labExtensionFiles(t *testing.T, origin string) map[string]string {
	data, err := labExtensionZip(origin)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range z.File {
		r, _ := f.Open()
		body, _ := io.ReadAll(r)
		files[f.Name] = string(body)
	}
	return files
}

func TestLabExtensionIsBoundToThePanel(t *testing.T) {
	files := labExtensionFiles(t, "http://127.0.0.1:2860")
	for _, name := range []string{"manifest.json", "background.js", "panel.js", "vk.js", "vkpage.js", "max.js", "config.js", "icon-128.png"} {
		if _, ok := files["wdtt-panel-login/"+name]; !ok {
			t.Fatal("missing", name)
		}
	}
	var manifest struct {
		HostPermissions []string `json:"host_permissions"`
		ContentScripts  []struct {
			Matches []string `json:"matches"`
		} `json:"content_scripts"`
	}
	if err := json.Unmarshal([]byte(files["wdtt-panel-login/manifest.json"]), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.HostPermissions[0] != "http://127.0.0.1/*" || manifest.ContentScripts[0].Matches[0] != "http://127.0.0.1/*" {
		t.Fatal(manifest)
	}
	// VK ID fails with «Unknown method passed» when sign-in starts in the OAuth window of client 6287487.
	if bg := files["wdtt-panel-login/background.js"]; !strings.Contains(bg, "provider === 'vk' ? VK_ROUTES[0]") || !strings.Contains(bg, "op === 'vk-page'") {
		t.Fatal("VK sign-in must start on vk.ru before the OAuth window")
	}
	// The scheme of proxy-turn-vk-android: m.vk.ru routes, remixsid, act=web_token without windows, oauth.vk.com last.
	bg := files["wdtt-panel-login/background.js"]
	for _, want := range []string{"'https://m.vk.ru/login', 'https://m.vk.ru/', 'https://vk.ru/login'", "name: 'remixsid'",
		"/?act=web_token", "app_id: '6287487'", "https://oauth.vk.com/authorize?client_id=6287487&display=mobile", "state=wdtt",
		// VK binds a token to its IP: the panel gets the session cookies and takes its own token.
		"chrome.cookies.getAll({domain})", "cookies: await vkSessionCookies()"} {
		if !strings.Contains(bg, want) {
			t.Fatal("VK scheme differs from proxy-turn-vk-android:", want)
		}
	}
	// revoke=1 and the oauth.vk.ru window bring VK ID's «Продолжить как …», which ends with HTTP 405.
	if strings.Contains(bg, "revoke=1") || strings.Contains(bg, "oauth.vk.ru/authorize") {
		t.Fatal("VK token must not come from the oauth.vk.ru window")
	}
	if !strings.Contains(files["wdtt-panel-login/manifest.json"], `"https://*.vk.ru/*"`) || !strings.Contains(files["wdtt-panel-login/manifest.json"], `"cookies"`) {
		t.Fatal("extension needs vk.ru cookies and pages for the web token")
	}
	if !strings.Contains(files["wdtt-panel-login/vkpage.js"], "unknown method") {
		t.Fatal("vkpage.js must report VK ID's «Unknown method passed»")
	}
	if !strings.Contains(files["wdtt-panel-login/config.js"], `WDTT_PANEL_ORIGIN = "http://127.0.0.1:2860"`) {
		t.Fatal(files["wdtt-panel-login/config.js"])
	}
	if v6 := labExtensionFiles(t, "https://[2001:db8::1]:8443"); !strings.Contains(v6["wdtt-panel-login/manifest.json"], `"https://[2001:db8::1]/*"`) ||
		!strings.Contains(v6["wdtt-panel-login/config.js"], `"https://[2001:db8::1]:8443"`) {
		t.Fatal("IPv6 panel", v6["wdtt-panel-login/manifest.json"])
	}
	for _, bad := range []string{"", "javascript:alert(1)", "http://host/path", "http://user@host", "ftp://host"} {
		if _, err := labExtensionZip(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
