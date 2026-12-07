package panel

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSubscriptionWantsHTML(t *testing.T) {
	cases := []struct {
		name   string
		accept string
		ua     string
		query  string
		want   bool
	}{
		{"browser", "text/html,application/xhtml+xml", "Mozilla/5.0 Chrome/120", "", true},
		{"vpn client", "*/*", "HiddifyNext/1.0", "", false},
		{"okhttp", "*/*", "okhttp/4.9.0", "", false},
		{"explicit html", "*/*", "", "html=1", true},
		{"explicit raw", "text/html", "Mozilla/5.0", "format=raw", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/sub/test?"+tc.query, nil)
			if tc.accept != "" {
				r.Header.Set("Accept", tc.accept)
			}
			if tc.ua != "" {
				r.Header.Set("User-Agent", tc.ua)
			}
			if got := subscriptionWantsHTML(r); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestSubscriptionUsesBase64(t *testing.T) {
	for _, tc := range []struct {
		format           string
		configured, want bool
	}{
		{"raw", true, false},
		{"BASE64", false, true},
		{"sub", true, true},
		{"", false, false},
	} {
		if got := subscriptionUsesBase64(tc.format, tc.configured); got != tc.want {
			t.Errorf("format %q, configured %t: got %t, want %t", tc.format, tc.configured, got, tc.want)
		}
	}
}

func TestQwdttSubscriptionProfiles(t *testing.T) {
	profiles := qwdttSubscriptionProfiles([]protocolSubscriptionConnection{
		{Link: "mrtt://other"},
		{Link: "qwdtt://config?peer=node.example%3A56100&pass=secret-a&name=Node+A&dk=diag&raw=56103&direct=56102&wg=56127"},
		{Link: "qwdtt://config?peer=other.example%3A56200&pass=secret-b&workers=18&port=9010"},
		{Link: "qwdtt://config?peer=broken"},
	})
	if len(profiles) != 2 || profiles[0]["peer"] != "node.example:56100" || profiles[0]["diagKey"] != "diag" ||
		profiles[0]["name"] != "Node A" || profiles[0]["rawPort"] != 56103 || profiles[0]["directPort"] != 56102 || profiles[0]["wgPort"] != 56127 ||
		profiles[1]["workers"] != 18 || profiles[1]["port"] != 9010 {
		t.Fatalf("unexpected qWDTT profiles: %#v", profiles)
	}
}

func TestCountBoundDevicesAcrossSelectedInbounds(t *testing.T) {
	bundle := protocolSubscription{Connections: []protocolSubscriptionConnection{
		{Protocol: "mrtt", Link: "mrtt://first", DeviceIDs: []string{"same", "local"}},
		{Protocol: "n-one--mrtt", Link: "mrtt://second", DeviceIDs: []string{"same", "remote"}},
		{Protocol: "qwdtt", Link: "qwdtt://excluded", DeviceIDs: []string{"excluded"}},
	}}
	bundle.Connections = bundle.selectedConnections([]string{"mrtt", "n-one--mrtt"})
	if got := bundle.boundDevices([]string{"same", "native"}); len(got) != 4 {
		t.Fatalf("expected four unique device IDs, got %v", got)
	}
}
