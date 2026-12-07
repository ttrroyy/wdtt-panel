package sharelink

import (
	"net/url"
	"testing"
)

func TestBuildColonLink(t *testing.T) {
	link := BuildColonLink(ColonLinkParams{
		Host: "1.2.3.4", Password: "secret", VkHash: "abc123",
		DtlsPort: 56000, WgPort: 56001, LocalPort: 9000, HashLimit: 1,
	})
	want := "wdtt://1.2.3.4:56000:56001:9000:secret:abc123"
	if link != want {
		t.Fatalf("got %q want %q", link, want)
	}
	withName := BuildColonLink(ColonLinkParams{
		Host: "1.2.3.4", Password: "secret", Name: "User1", VkHash: "h1,h2",
		DtlsPort: 56000, WgPort: 56001, WithName: true,
	})
	if withName != "wdtt://1.2.3.4:56000:56001:0:secret:h1,h2#User1" {
		t.Fatalf("with name: %q", withName)
	}
}

func TestBuildQwdttLink(t *testing.T) {
	const password = "f1k-23&-89@+#"
	link := BuildQwdttLink(QwdttLinkParams{
		Host: "2001:db8::1", Password: password, Name: "MyVPN", VkHash: "hash1",
		Port: 9007, Workers: 18, DtlsPort: 57100, WgPort: 57109, RawPort: 57105,
	})
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if parsed.Scheme != "qwdtt" || parsed.Host != "config" || parsed.Fragment != "" ||
		query.Get("pass") != password || query.Get("peer") != "[2001:db8::1]:57100" ||
		query.Get("wg") != "57109" || query.Get("raw") != "57105" || query.Get("port") != "9007" {
		t.Fatalf("incorrect profile: %s", link)
	}
}
