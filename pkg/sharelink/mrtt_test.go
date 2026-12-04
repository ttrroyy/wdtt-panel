package sharelink

import (
	"net/url"
	"strings"
	"testing"
)

func TestMRTTLinkRoundTrip(t *testing.T) {
	sa := `{"pin":"sha256/x","prov":"max","dns":"t.example","dk":"k"}`
	link, err := MRTTLink(map[string]string{"v": "2", "name": "Мой VPN", "host": "1.2.3.4", "peer": "56800", "password": "a+b c", "sa": sa})
	if err != nil || !strings.HasPrefix(link, "mrtt://") {
		t.Fatal(link, err)
	}
	query, err := MRTTOpen(link)
	if err != nil || !strings.HasPrefix(query, "connect?v=2&name=") {
		t.Fatal(query, err)
	}
	values, err := url.ParseQuery(strings.TrimPrefix(query, "connect?"))
	if err != nil || values.Get("password") != "a+b c" || values.Get("sa") != sa || values.Get("name") != "Мой VPN" {
		t.Fatal(values, err)
	}
	if _, err := MRTTOpen(link[:len(link)-2] + "AA"); err == nil {
		t.Fatal("tampered link accepted")
	}
}
