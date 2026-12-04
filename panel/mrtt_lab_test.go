package panel

import (
	"net/url"
	"strings"
	"testing"
)

func TestMRTTAssignStableAndOverrides(t *testing.T) {
	providers := map[string]string{"vk-1": "vk", "vk-2": "vk", "max-1": "max", "max-2": "max"}
	inbound := mrttInboundLab{Accounts: []string{"vk-1", "vk-2", "max-1"}}
	cfg := mrttLabConfig{Users: map[string]map[string]string{"b": {"max": "max-2", "vk": "-"}}}
	a := mrttAssign("a", inbound, cfg, providers)
	if a["vk"] == "" || a["max"] != "max-1" {
		t.Fatal(a)
	}
	// Adding an account moves only subscriptions that now prefer it.
	bigger := mrttInboundLab{Accounts: []string{"vk-1", "vk-2", "max-1", "vk-3"}}
	providers["vk-3"] = "vk"
	if again := mrttAssign("a", bigger, cfg, providers); again["vk"] != a["vk"] && again["vk"] != "vk-3" {
		t.Fatal("assignment moved to an old account", a, again)
	}
	b := mrttAssign("b", inbound, cfg, providers)
	if _, ok := b["vk"]; ok || b["max"] != "max-2" {
		t.Fatal("override ignored", b)
	}
	// A choice of the wrong service falls back to the pool.
	cfg.Users["c"] = map[string]string{"vk": "max-1"}
	if c := mrttAssign("c", inbound, cfg, providers); c["vk"] == "max-1" || c["vk"] == "" {
		t.Fatal(c)
	}
}

func TestMRTTRecordProvider(t *testing.T) {
	token := strings.Repeat("a", 40)
	if p, err := (mrttRecord{Transport: "vk", Token: token, DeviceID: "d1"}).provider(); p != "vk" || err != nil {
		t.Fatal(p, err)
	}
	max := mrttRecord{Transport: "web", Token: token, DeviceID: "d1", UserAgent: map[string]string{"deviceType": "WEB"}, GroupID: "-123"}
	if p, err := max.provider(); p != "max" || err != nil {
		t.Fatal(p, err)
	}
	max.GroupID = ""
	if _, err := max.provider(); err == nil {
		t.Fatal("MAX without a group accepted")
	}
	if _, err := (mrttRecord{Transport: "vk", Token: "short", DeviceID: "d"}).provider(); err == nil {
		t.Fatal("short token accepted")
	}
}

func TestRewriteMaxHTML(t *testing.T) {
	in := `<html><head><link href="/_app/immutable/x.js"><link href="https://st.max.ru"></head><script>base: "",import("/_app/immutable/entry/start.js")</script>`
	out := rewriteMaxHTML(in, "/p/panel/max/login")
	for _, want := range []string{`href="/p/panel/max/login/_app/immutable/x.js"`, `href="https://st.max.ru"`, `base: "/p/panel/max/login"`, `import("/p/panel/max/login/_app/`, `window.WebSocket=S`} {
		if !strings.Contains(out, want) {
			t.Fatal(want, out)
		}
	}
}

func TestVKTokenFromURL(t *testing.T) {
	u, _ := url.Parse("https://oauth.vk.com/blank.html#access_token=abc&expires_in=0&user_id=1")
	if vkTokenFromURL(u) != "abc" {
		t.Fatal("token not read")
	}
	u, _ = url.Parse("https://evil.example/blank.html#access_token=abc")
	if vkTokenFromURL(u) != "" {
		t.Fatal("token taken from a foreign host")
	}
}

func TestMaxVersionFromClientScript(t *testing.T) {
	m := maxVersionRe.FindSubmatch([]byte("e.env;var Xe=`wss://api.oneme.ru/websocket`,Ze=`26.12.2`,Qe=`23556`"))
	if m == nil || string(m[1]) != "26.12.2" {
		t.Fatal("version not found", m)
	}
}
