package panel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ildarmaga/wdtt/pkg/paneldb"
)

const maxUsersImportBytes = 16 << 20

type userTransfer struct {
	Password string        `json:"password"`
	Settings PasswordEntry `json:"settings"`
	Inbounds []string      `json:"inbounds"`
}

type usersTransferFile struct {
	Version int            `json:"version"`
	Users   []userTransfer `json:"users"`
}

func (a *App) handleUsersExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		jsonError(w, "Допустим только GET", http.StatusMethodNotAllowed)
		return
	}
	db, err := loadPasswords()
	if err != nil {
		jsonError(w, "Не удалось загрузить пользователей", http.StatusInternalServerError)
		return
	}
	file := usersTransferFile{Version: 1, Users: []userTransfer{}}
	for password, entry := range db.Passwords {
		if password == db.MainPassword || entry == nil {
			continue
		}
		protocols, err := paneldb.UserProtocols(panelDB, entry.SubID)
		if err != nil {
			jsonError(w, "Не удалось загрузить подключения пользователей", http.StatusInternalServerError)
			return
		}
		settings := *entry
		settings.DeviceID, settings.DeviceIDs = "", nil
		settings.SubID, settings.LastSeenAt = "", 0
		file.Users = append(file.Users, userTransfer{password, settings, protocols})
	}
	slices.SortFunc(file.Users, func(a, b userTransfer) int { return strings.Compare(a.Password, b.Password) })
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="wdtt-users.json"`)
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(file)
}

func (a *App) handleUsersImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		jsonError(w, "Допустим только POST", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUsersImportBytes)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	var file usersTransferFile
	if err := decoder.Decode(&file); err != nil || file.Version != 1 || file.Users == nil || decoder.Decode(new(any)) != io.EOF {
		jsonError(w, "Некорректный файл пользователей или размер больше 16 МиБ", http.StatusBadRequest)
		return
	}
	for i, user := range file.Users {
		s := user.Settings
		if !validPassword(user.Password) || strings.TrimSpace(user.Password) != user.Password ||
			strings.ContainsAny(user.Password, "\x00\r\n") || s.ExpiresAt < 0 ||
			s.DownBytes < 0 || s.UpBytes < 0 || s.TotalBytes < 0 || s.MaxDownMBps < 0 || s.MaxUpMBps < 0 {
			jsonError(w, fmt.Sprintf("Некорректные данные пользователя в строке %d", i+1), http.StatusBadRequest)
			return
		}
		if err := paneldb.ValidateProtocols(user.Inbounds); err != nil {
			jsonError(w, fmt.Sprintf("Недоступное или повторное подключение в строке %d", i+1), http.StatusBadRequest)
			return
		}
	}
	created, skipped, err := importUsers(file.Users, inboundMaxUsers(), true)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	warning := ""
	if created > 0 {
		invalidatePasswordsCache()
		if err := applyWdttConfigChangeHotOnly(); err != nil {
			warning = "Пользователи сохранены. Не удалось применить конфигурацию WDTT."
		}
	}
	jsonOK(w, map[string]any{"created": created, "skipped": skipped, "warning": warning})
}

func importUsers(users []userTransfer, maxUsers int, skipDuplicates bool) (created, skipped int, err error) {
	if !panelDBEnabled() {
		return 0, 0, fmt.Errorf("База данных панели недоступна")
	}
	tx, err := panelDB.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	var active int
	if err := tx.QueryRow("SELECT COUNT(*) FROM wdtt_users WHERE expires_at=0 OR expires_at>=?", now).Scan(&active); err != nil {
		return 0, 0, err
	}
	for _, user := range users {
		s := userEntryToPaneldb(&user.Settings)
		paneldb.NormalizeUser(s)
		subID, err := genSubID()
		if err != nil {
			return 0, 0, err
		}
		result, err := tx.Exec(`INSERT INTO wdtt_users (password, max_devices, expires_at, down_bytes, up_bytes,
   total_bytes, max_down_mbps, max_up_mbps, is_deactivated, comment, ports, vk_hash, sub_id)
   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(password) DO NOTHING`,
			user.Password, s.MaxDevices, s.ExpiresAt, s.DownBytes, s.UpBytes, s.TotalBytes, s.MaxDownMBps,
			s.MaxUpMBps, s.DeactivationFlags(), s.Comment, s.Ports, s.VkHash, subID)
		if err != nil {
			return 0, 0, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return 0, 0, err
		}
		if count == 0 {
			if !skipDuplicates {
				return 0, 0, fmt.Errorf("пароль уже существует, повторите создание")
			}
			skipped++
			continue
		}
		if s.ExpiresAt == 0 || s.ExpiresAt >= now {
			active++
			if active > maxUsers {
				return 0, 0, fmt.Errorf("Импорт превысит лимит в %d активных пользователей", maxUsers)
			}
		}
		if user.Inbounds != nil {
			protocols, err := json.Marshal(user.Inbounds)
			if err != nil {
				return 0, 0, err
			}
			if _, err := tx.Exec("INSERT INTO vpn_user_inbounds(sub_id, protocols) VALUES (?, ?)", subID, string(protocols)); err != nil {
				return 0, 0, err
			}
		}
		created++
	}
	if created > 0 {
		if _, err := tx.Exec("UPDATE wdtt_global SET users_rev = users_rev + 1 WHERE id = 1"); err != nil {
			return 0, 0, err
		}
	}
	return created, skipped, tx.Commit()
}
