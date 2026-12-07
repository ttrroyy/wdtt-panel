package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ildarmaga/wdtt/pkg/paneldb"
)

func TestUsersTransferKeepsExistingUsersAndRollsBackOnLimit(t *testing.T) {
	oldDB, oldPath, oldDir := panelDB, panelDBPath, wdttConfigDir
	wdttConfigDir = t.TempDir()
	panelDBPath = filepath.Join(wdttConfigDir, "panel.db")
	t.Cleanup(func() {
		_ = panelDB.Close()
		panelDB, panelDBPath, wdttConfigDir = oldDB, oldPath, oldDir
		invalidatePasswordsCache()
	})
	if err := initPanelDB(); err != nil {
		t.Fatal(err)
	}
	const main = "fixture-main"
	store := paneldb.NewStore()
	store.MainPassword = main
	store.Users[main] = &paneldb.User{}
	if err := paneldb.SaveStore(panelDB, store, paneldb.SaveOptions{}); err != nil {
		t.Fatal(err)
	}
	invalidatePasswordsCache()
	users := []userTransfer{
		{Password: main, Settings: PasswordEntry{Comment: "must not replace"}},
		{Password: "fixture-transfer", Settings: PasswordEntry{Comment: "Fixture", TotalBytes: 1234}, Inbounds: []string{"mrtt", "qwdtt"}},
		{Password: "fixture-extra"},
	}
	if _, _, err := importUsers(users, 2, true); err == nil {
		t.Fatal("expected user limit error")
	}
	if count, err := paneldb.UserCount(panelDB); err != nil || count != 1 {
		t.Fatalf("limit failure changed database, count=%d, error=%v", count, err)
	}
	created, skipped, err := importUsers(users[:2], 10, true)
	if err != nil || created != 1 || skipped != 1 {
		t.Fatalf("import: created=%d skipped=%d err=%v", created, skipped, err)
	}
	created, skipped, err = importUsers(users[:2], 10, true)
	if err != nil || created != 0 || skipped != 2 {
		t.Fatalf("retry: created=%d skipped=%d err=%v", created, skipped, err)
	}
	invalidatePasswordsCache()
	response := httptest.NewRecorder()
	(&App{}).handleUsersExport(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("export returned HTTP %d", response.Code)
	}
	var file usersTransferFile
	if err := json.Unmarshal(response.Body.Bytes(), &file); err != nil {
		t.Fatal(err)
	}
	if file.Version != 1 || len(file.Users) != 1 || file.Users[0].Password != "fixture-transfer" ||
		file.Users[0].Settings.TotalBytes != 1234 || strings.Join(file.Users[0].Inbounds, ",") != "mrtt,qwdtt" {
		t.Fatalf("export lost the fixture settings or protocol assignments: %+v", file)
	}
}
