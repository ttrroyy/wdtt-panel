package panel

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPanelDBBackupRestoresCommittedChanges(t *testing.T) {
	oldDB, oldPath, oldDir := panelDB, panelDBPath, wdttConfigDir
	wdttConfigDir = t.TempDir()
	panelDBPath = filepath.Join(wdttConfigDir, "panel.db")
	t.Cleanup(func() {
		if panelDB != nil && panelDB != oldDB {
			_ = panelDB.Close()
		}
		panelDB, panelDBPath, wdttConfigDir = oldDB, oldPath, oldDir
	})
	if err := initPanelDB(); err != nil {
		t.Fatal(err)
	}
	set := func(value string) {
		t.Helper()
		if _, err := panelDB.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('test-backup', ?)", value); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		var value string
		if err := panelDB.QueryRow("SELECT value FROM settings WHERE key='test-backup'").Scan(&value); err != nil || value != want {
			t.Fatalf("settings value = %q, want %q (%v)", value, want, err)
		}
	}
	set("saved")
	var backup bytes.Buffer
	if err := exportPanelDB(&backup); err != nil {
		t.Fatal(err)
	}
	set("current")
	if err := importPanelDBFromReader(bytes.NewBufferString("invalid")); err == nil {
		t.Fatal("invalid backup was accepted")
	}
	check("current")
	for range 2 {
		if err := importPanelDBFromReader(bytes.NewReader(backup.Bytes())); err != nil {
			t.Fatal(err)
		}
		check("saved")
		info, err := os.Stat(panelDBPath + ".bak")
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() == 0 {
			t.Fatal("empty pre-restore snapshot")
		}
	}
}
