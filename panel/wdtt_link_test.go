package panel

import (
	"net/url"
	"strings"
	"testing"
)

func TestBuildAllSubscriptionLinks(t *testing.T) {
	entry := &PasswordEntry{
		Comment: "TestUser",
		VkHash:  "abc123,def456",
		Ports:   "58101,58129,9011",
	}
	inbound := WdttInboundConfig{
		ServerHost: "94.156.114.115",
		DtlsPort:   56000,
		WgPort:     56001,
		ClientPort: 9000,
		Tag:        "WDTT",
		RawEnable:  true, RawDirectPort: 58117,
	}
	links, titles, err := buildAllSubscriptionLinks("94.156.114.115", "mypass", "TestUser", "WDTT VPN", entry, inbound, "https://example.com/sub/abc")
	if err != nil {
		t.Fatal(err)
	}
	if len(links) < 4 {
		t.Fatalf("expected at least 4 links, got %d: %v", len(links), links)
	}
	if len(titles) != len(links) {
		t.Fatalf("titles %d != links %d", len(titles), len(links))
	}
	if titles[0] != "WDTT JSON" {
		t.Fatalf("first title %q", titles[0])
	}
	payload, err := decodeWdttShareLink(links[0])
	if err != nil || payload.Dtls != 58101 || payload.Wg != 58129 || payload.Raw != 58117 {
		t.Fatalf("transport ports missing from link: %+v (%v)", payload, err)
	}
	inbound.RawEnable = false
	link, err := buildWdttShareLink("94.156.114.115", "mypass", "TestUser", "WDTT VPN", "", "", entry, inbound, "")
	if err != nil {
		t.Fatal(err)
	}
	payload, err = decodeWdttShareLink(link)
	if err != nil || payload.Raw != 0 || payload.Wg != 58129 {
		t.Fatalf("disabled RAW advertised: %+v (%v)", payload, err)
	}
	foundColon := false
	foundQwdtt := false
	for _, l := range links {
		if strings.HasPrefix(l, "wdtt://") && !strings.HasPrefix(l, "wdtt://eyJ") {
			foundColon = true
		}
		if strings.HasPrefix(l, "qwdtt://") {
			foundQwdtt = true
			u, err := url.Parse(l)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if q.Get("peer") != "94.156.114.115:58101" || q.Get("wg") != "58129" ||
				q.Get("raw") != "58117" || q.Get("port") != "9011" || q.Get("direct") != "" {
				t.Fatalf("incorrect qWDTT fallback: %s", l)
			}
		}
	}
	if !foundColon {
		t.Fatalf("missing colon link: %v", links)
	}
	if !foundQwdtt {
		t.Fatalf("missing qwdtt link: %v", links)
	}
}
