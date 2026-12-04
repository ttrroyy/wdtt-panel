package panel

import (
	"os"
	"regexp"
	"testing"
	"time"
)

func TestLabBrowserDeviceIsUUID(t *testing.T) {
	if id := acctDeviceID(); !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatal(id)
	}
}

func TestLabBrowserRefusesBadInput(t *testing.T) {
	if _, err := startLabBrowser("telegram", "x-1", "", false); err == nil {
		t.Fatal("unknown service accepted")
	}
	if _, err := startLabBrowser("vk", "bad id", "", false); err == nil {
		t.Fatal("bad account id accepted")
	}
}

// Runs only where the installer put the browser: opens the VK page and waits for its picture.
func TestLabBrowserShowsThePage(t *testing.T) {
	if labBrowserPath() == "" {
		t.Skip("no browser")
	}
	b, err := startLabBrowser("vk", "vk-test", "", os.Getenv("LAB_DARK") != "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.stop()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		got := len(b.frame)
		b.mu.Unlock()
		if got > 1000 {
			if out := os.Getenv("LAB_FRAME_OUT"); out != "" {
				// Waits for the page to settle and keeps its picture, for a look at what the user will see.
				time.Sleep(6 * time.Second)
				b.mu.Lock()
				_ = os.WriteFile(out, b.frame, 0o600)
				b.mu.Unlock()
			}
			if err := b.input(labInput{Type: "click", X: 200, Y: 300}); err != nil {
				t.Fatal(err)
			}
			if href, _ := b.evaluate("location.host"); href != "id.vk.com" && href != "oauth.vk.com" && href != "id.vk.ru" && href != "oauth.vk.ru" {
				t.Fatal("unexpected page", href)
			}
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatal("no frame from the browser")
}
