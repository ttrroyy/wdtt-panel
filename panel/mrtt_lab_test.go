package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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


func TestVKTokenFromPastedAddress(t *testing.T) {
	token := "vk1.a.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	for _, pasted := range []string{
		"https://oauth.vk.com/blank.html#access_token=" + token + "&expires_in=0&user_id=1",
		"https://oauth.vk.ru/blank.html#access_token=" + token + "&expires_in=0&user_id=1",
		"  oauth.vk.com/blank.html#access_token=" + token + "&user_id=1 ",
		token,
	} {
		if got := vkTokenFromPaste(pasted); got != token {
			t.Fatalf("%q -> %q", pasted, got)
		}
	}
	for _, bad := range []string{"https://evil.example/blank.html#access_token=" + token, "short", "with space " + token} {
		if got := vkTokenFromPaste(bad); got != "" {
			t.Fatalf("%q accepted as %q", bad, got)
		}
	}
}

func TestVKTokenIsCheckedByItsCallToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("access_token") == "good-token-1234567890" {
			fmt.Fprint(w, `{"response":{"token":"call"}}`)
			return
		}
		fmt.Fprint(w, `{"error":{"error_code":5,"error_msg":"User authorization failed"}}`)
	}))
	defer server.Close()
	previous := vkCallTokenURL
	vkCallTokenURL = server.URL
	defer func() { vkCallTokenURL = previous }()
	if err := vkCheckCallToken("good-token-1234567890"); err != nil {
		t.Fatal(err)
	}
	if err := vkCheckCallToken("revoked-token-1234567890"); err == nil {
		t.Fatal("a refused token was accepted")
	}
}

