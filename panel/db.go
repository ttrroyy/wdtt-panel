package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ildarmaga/wdtt/pkg/paneldb"
	"modernc.org/sqlite"
)

var panelDBPath = "/etc/wdtt/panel.db"

var panelDB *sql.DB

func panelDBEnabled() bool {
	return panelDB != nil
}

func initPanelDB() error {
	if err := os.MkdirAll(filepath.Dir(panelDBPath), 0700); err != nil {
		return err
	}
	dsn := panelDBPath + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return err
	}
	panelDB = db
	if err := migratePanelDB(); err != nil {
		db.Close()
		return err
	}
	return paneldb.OpenExisting(panelDB)
}

func migratePanelDB() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS schema_version (
			version INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY NOT NULL,
			value TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS mrtt_accounts (
			id TEXT PRIMARY KEY NOT NULL,
			provider TEXT NOT NULL,
			label TEXT NOT NULL DEFAULT '',
			record BLOB NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
	}
	for _, stmt := range stmts {
		if _, err := panelDB.Exec(stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	var ver int
	err := panelDB.QueryRow(`SELECT version FROM schema_version LIMIT 1`).Scan(&ver)
	if err == sql.ErrNoRows {
		if err := migratePanelDBV2(); err != nil {
			return err
		}
		if err := migratePanelDBV3(); err != nil {
			return err
		}
		if err := migratePanelDBV4(); err != nil {
			return err
		}
		if err := migratePanelDBV5(); err != nil {
			return err
		}
		if err := migratePanelDBV6(); err != nil {
			return err
		}
		if err := migratePanelDBV7(); err != nil {
			return err
		}
		if err := migratePanelDBV8(); err != nil {
			return err
		}
		if err := migratePanelDBV9(); err != nil {
			return err
		}
		if err := migratePanelDBV10(); err != nil {
			return err
		}
		if err := migratePanelDBV11(); err != nil {
			return err
		}
		if err := migratePanelDBV12(); err != nil {
			return err
		}
		if err := migratePanelDBV13(); err != nil {
			return err
		}
		if err := migratePanelDBV14(); err != nil {
			return err
		}
		if err := migratePanelDBV15(); err != nil {
			return err
		}
		if _, err = panelDB.Exec(`INSERT INTO schema_version (version) VALUES (?)`, dbSchemaVersion); err != nil {
			return err
		}
		migrateLegacyJSONFiles()
		return migrateEnsureUserSubIDs()
	}
	if err != nil {
		return err
	}
	if ver < 2 {
		if err := migratePanelDBV2(); err != nil {
			return err
		}
	}
	if ver < 3 {
		if err := migratePanelDBV3(); err != nil {
			return err
		}
	}
	if ver < 4 {
		if err := migratePanelDBV4(); err != nil {
			return err
		}
	}
	if ver < 5 {
		if err := migratePanelDBV5(); err != nil {
			return err
		}
	}
	if ver < 6 {
		if err := migratePanelDBV6(); err != nil {
			return err
		}
	}
	if ver < 7 {
		if err := migratePanelDBV7(); err != nil {
			return err
		}
	}
	if ver < 8 {
		if err := migratePanelDBV8(); err != nil {
			return err
		}
	}
	if ver < 9 {
		if err := migratePanelDBV9(); err != nil {
			return err
		}
	}
	if ver < 10 {
		if err := migratePanelDBV10(); err != nil {
			return err
		}
	}
	if ver < 11 {
		if err := migratePanelDBV11(); err != nil {
			return err
		}
	}
	if ver < 12 {
		if err := migratePanelDBV12(); err != nil {
			return err
		}
	}
	if ver < 13 {
		if err := migratePanelDBV13(); err != nil {
			return err
		}
	}
	if ver < 14 {
		if err := migratePanelDBV14(); err != nil {
			return err
		}
	}
	if ver < 15 {
		if err := migratePanelDBV15(); err != nil {
			return err
		}
	}
	if ver < dbSchemaVersion {
		_, err = panelDB.Exec(`UPDATE schema_version SET version = ?`, dbSchemaVersion)
	}
	if err != nil {
		return err
	}
	migrateLegacyJSONFiles()
	// Повторно после старого wdtt-server без sub_id в save/load.
	return migrateEnsureUserSubIDs()
}

func loadPanelConfigFromDB() (*PanelConfig, error) {
	return loadPanelConfigNorm()
}

func savePanelConfigToDB(cfg *PanelConfig) error {
	return savePanelConfigNorm(cfg)
}

func exportPanelDB(w io.Writer) error {
	folder, err := os.MkdirTemp(filepath.Dir(panelDBPath), ".export-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(folder)
	snapshot := filepath.Join(folder, "panel.db")
	// Copy through SQLite so committed changes in the WAL appear in the export.
	if _, err := panelDB.Exec("VACUUM INTO ?", snapshot); err != nil {
		return err
	}
	f, err := os.Open(snapshot)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

func importPanelDBFromReader(r io.Reader) error {
	if panelDB == nil {
		return fmt.Errorf("database not initialized")
	}
	folder, err := os.MkdirTemp(filepath.Dir(panelDBPath), ".import-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(folder)
	tmpPath := filepath.Join(folder, "panel.db")
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, r)
	if err := errors.Join(copyErr, out.Close()); err != nil {
		return err
	}
	testDB, err := sql.Open("sqlite", tmpPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer testDB.Close()
	var check string
	if err := testDB.QueryRow("PRAGMA quick_check").Scan(&check); err != nil {
		return fmt.Errorf("invalid sqlite database: %w", err)
	}
	if check != "ok" {
		return fmt.Errorf("файл резервной копии повреждён")
	}
	var ver int
	if err := testDB.QueryRow(`SELECT version FROM schema_version LIMIT 1`).Scan(&ver); err != nil {
		return fmt.Errorf("unsupported database schema: %w", err)
	}
	if ver != dbSchemaVersion {
		return fmt.Errorf("резервная копия использует схему %d, панель ожидает %d", ver, dbSchemaVersion)
	}
	for _, query := range []string{
		"SELECT key, value FROM settings LIMIT 0",
		"SELECT password, sub_id FROM wdtt_users LIMIT 0",
		"SELECT id, main_password FROM wdtt_global LIMIT 0",
	} {
		rows, err := testDB.Query(query)
		if err != nil {
			return fmt.Errorf("неполная резервная копия: %w", err)
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	conn, err := panelDB.Conn(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	snapshot := filepath.Join(folder, "previous.db")
	if _, err := conn.ExecContext(context.Background(), "VACUUM INTO ?", snapshot); err != nil {
		return fmt.Errorf("резервная копия перед восстановлением: %w", err)
	}
	if err := os.Chmod(snapshot, 0600); err != nil {
		return err
	}
	if err := os.Rename(snapshot, panelDBPath+".bak"); err != nil {
		return err
	}
	return conn.Raw(func(driver any) error {
		restorer, ok := driver.(interface {
			NewRestore(string) (*sqlite.Backup, error)
		})
		if !ok {
			return fmt.Errorf("SQLite driver does not support restore")
		}
		restore, err := restorer.NewRestore(tmpPath)
		if err != nil {
			return err
		}
		_, err = restore.Step(-1)
		return errors.Join(err, restore.Finish())
	})
}
