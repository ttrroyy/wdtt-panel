package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/ildarmaga/wdtt/pkg/paneldb"
	"github.com/ildarmaga/wdtt/pkg/vkhash"
	"golang.zx2c4.com/wireguard/device"
)

type panelUserUpdateReq struct {
	OldPassword    string    `json:"old_password"`
	Password       string    `json:"password"`
	DeviceID       string    `json:"device_id"`
	DeviceIDs      *[]string `json:"device_ids"`
	MaxDevices     int       `json:"max_devices"`
	Comment        string    `json:"comment"`
	ExpiresAt      int64     `json:"expires_at"`
	TotalGB        float64   `json:"total_gb"`
	MaxDownMBps    float64   `json:"max_down_mbps"`
	MaxUpMBps      float64   `json:"max_up_mbps"`
	Active         *bool     `json:"active"`
	Ports          string    `json:"ports"`
	DtlsPort       int       `json:"dtls_port"`
	WgPort         int       `json:"wg_port"`
	ClientPort     int       `json:"client_port"`
	UseCustomPorts bool      `json:"use_custom_ports"`
	VkHash         string    `json:"vk_hash"`
	WbRoom         string    `json:"wb_room"`
}

func readAdminJSON(r *http.Request, v interface{}) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return fmt.Errorf("empty body")
	}
	return json.Unmarshal(body, v)
}

func writeAdminJSON(w http.ResponseWriter, ok bool, msg string) {
	w.Header().Set("Content-Type", "application/json")
	if ok {
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	_, _ = w.Write([]byte(`{"ok":false,"msg":` + jsonString(msg) + `}`))
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func gbToBytesPanel(gb float64) int64 {
	if gb <= 0 {
		return 0
	}
	return int64(gb * 1024 * 1024 * 1024)
}

func portsFromPanelReq(req panelUserUpdateReq) string {
	if req.Ports != "" {
		return strings.TrimSpace(req.Ports)
	}
	if !req.UseCustomPorts {
		return ""
	}
	if req.DtlsPort > 0 && req.WgPort > 0 && req.ClientPort > 0 {
		return fmt.Sprintf("%d,%d,%d", req.DtlsPort, req.WgPort, req.ClientPort)
	}
	return ""
}

func applyPanelUserUpdateLocked(wgDev *device.Device, req panelUserUpdateReq, manageDevices bool) error {
	oldPassword := strings.TrimSpace(req.OldPassword)
	newPassword := strings.TrimSpace(req.Password)
	if oldPassword == "" {
		return fmt.Errorf("пароль не указан")
	}
	if newPassword == "" {
		newPassword = oldPassword
	}
	if len(newPassword) == 0 || len(newPassword) > 128 {
		return fmt.Errorf("пароль должен быть от 1 до 128 символов")
	}
	cur, ok := db.Passwords[oldPassword]
	if !ok || cur == nil {
		return fmt.Errorf("пользователь не найден")
	}
	if oldPassword == db.MainPassword {
		if newPassword != oldPassword {
			return fmt.Errorf("смену главного пароля выполняйте в поле «Пароль»")
		}
		if !manageDevices {
			return fmt.Errorf("для главного пароля доступно только управление устройствами")
		}
		entry := *cur
		if req.DeviceIDs != nil {
			entry.DeviceIDs = append([]string(nil), (*req.DeviceIDs)...)
			entry.DeviceID = ""
		} else if id := strings.TrimSpace(req.DeviceID); id != "" {
			entry.DeviceIDs = []string{id}
		} else {
			entry.DeviceIDs = nil
			entry.DeviceID = ""
		}
		normalizeEntryDevices(&entry)
		entry.MaxDevices = 0
		return finalizeDeviceChangeLocked(wgDev, oldPassword, cur, &entry)
	}

	entry := *cur
	if req.Active != nil {
		entry.AccessPaused = !*req.Active
	}
	entry.Comment = strings.TrimSpace(req.Comment)
	entry.ExpiresAt = req.ExpiresAt
	entry.TotalBytes = gbToBytesPanel(req.TotalGB)
	entry.MaxDownMBps = req.MaxDownMBps
	entry.MaxUpMBps = req.MaxUpMBps
	// UI: use_custom_ports=false + empty ports → clear. VK Creator sends Ports without the flag.
	if req.UseCustomPorts {
		entry.Ports = portsFromPanelReq(req)
	} else if strings.TrimSpace(req.Ports) != "" {
		entry.Ports = strings.TrimSpace(req.Ports)
	} else {
		entry.Ports = ""
	}
	entry.VkHash = vkhash.Normalize(req.VkHash)
	// User modal does not send wb_room — empty must not wipe WB Creator link.
	// Explicit non-empty updates; clear only via SetUserWbRoom / stop room.
	if w := strings.TrimSpace(req.WbRoom); w != "" {
		entry.WbRoom = w
	}
	if req.MaxDevices > 0 {
		entry.MaxDevices = req.MaxDevices
	}
	if newPassword != oldPassword && db.Passwords[newPassword] != nil {
		return fmt.Errorf("пароль уже существует")
	}
	if strings.TrimSpace(entry.SubID) == "" {
		subID, err := genSubID()
		if err != nil {
			return err
		}
		entry.SubID = subID
	}
	if isPasswordExpired(cur) && !isPasswordExpired(&entry) && !isTrafficExceeded(&entry) {
		entry.IsDeactivated = false
	}
	normalizeEntryDevices(&entry)
	if manageDevices {
		if req.DeviceIDs != nil {
			entry.DeviceIDs = append([]string(nil), (*req.DeviceIDs)...)
			entry.DeviceID = ""
		} else if id := strings.TrimSpace(req.DeviceID); id != "" {
			entry.DeviceIDs = []string{id}
		} else {
			entry.DeviceIDs = nil
			entry.DeviceID = ""
		}
		normalizeEntryDevices(&entry)
	} else if len(entry.DeviceIDs) == 0 && entry.DeviceID == "" {
		entry.DeviceIDs = append([]string(nil), cur.DeviceIDs...)
		entry.DeviceID = cur.DeviceID
	}
	if entry.MaxDevices <= 0 {
		entry.MaxDevices = cur.MaxDevices
	}
	if len(entry.DeviceIDs) > entryMaxDevices(&entry) {
		return fmt.Errorf("привязано %d устройств — лимит %d, сначала отвяжите лишние", len(entry.DeviceIDs), entryMaxDevices(&entry))
	}
	// UI always sends device_ids → manageDevices=true. Password rename must still
	// RenameUserPassword + refresh WRAP; finalize alone only Upserts the new key.
	if newPassword != oldPassword {
		if err := persistUserRenameSQLiteLocked(oldPassword, newPassword, &entry); err != nil {
			return err
		}
		delete(db.Passwords, oldPassword)
	}
	if manageDevices {
		if err := finalizeDeviceChangeLocked(wgDev, newPassword, cur, &entry); err != nil {
			return err
		}
	} else if newPassword == oldPassword {
		if err := persistUserEntrySQLiteLocked(newPassword, &entry); err != nil {
			return err
		}
	}
	db.Passwords[newPassword] = &entry
	if entry.AccessPaused != cur.AccessPaused {
		syncUserAccessLocked(wgDev, oldPassword, &entry)
	}
	if err := refreshWrapKeysFromDBLocked(); err != nil {
		return err
	}
	return nil
}

func syncUserAccessLocked(wgDev *device.Device, password string, entry *PasswordEntry) {
	allowed := !entry.accessDisabled() && !entry.NativeDisabled && !isPasswordExpired(entry) && !isTrafficExceeded(entry)
	for _, id := range allEntryDeviceIDs(entry) {
		if dev := db.Devices[id]; wgDev != nil && dev != nil {
			if allowed {
				upsertPeerInWG(wgDev, dev)
			} else {
				removePeerFromWG(wgDev, dev)
			}
		}
	}
	if !allowed {
		cancelRawSessionsForPassword(password)
	}
}

func setPanelUserAccessLocked(wgDev *device.Device, password string, paused bool) error {
	syncPanelDeviceEditsLocked()
	if password == db.MainPassword {
		return fmt.Errorf("доступ владельца нельзя отключить")
	}
	entry := db.Passwords[password]
	if entry == nil {
		return fmt.Errorf("пользователь не найден")
	}
	sqlDB, err := openServerPanelDB()
	if err != nil {
		return err
	}
	quotaBlocked, err := paneldb.SetUserAccessPaused(sqlDB, password, paused)
	if err != nil {
		return err
	}
	entry.AccessPaused = paused
	entry.IsDeactivated = quotaBlocked || isTrafficExceeded(entry)
	syncUserAccessLocked(wgDev, password, entry)
	rememberUsersRevFromDisk()
	return refreshWrapKeysFromDBLocked()
}

func finalizeDeviceChangeLocked(wgDev *device.Device, pass string, cur, entry *PasswordEntry) error {
	removed := make([]string, 0)
	for _, devID := range cur.DeviceIDs {
		if entryHasDevice(entry, devID) {
			continue
		}
		removed = append(removed, devID)
		delete(db.Devices, devID)
		removeWGDeviceLocked(wgDev, devID)
	}
	db.Passwords[pass] = entry
	if err := persistUserDevicesSQLiteLocked(pass, entry, removed); err != nil {
		return err
	}
	return persistUserEntrySQLiteLocked(pass, entry)
}

func deletePanelUserLocked(wgDev *device.Device, pass string) error {
	pass = strings.TrimSpace(pass)
	if pass == "" {
		return fmt.Errorf("пароль не указан")
	}
	if pass == db.MainPassword {
		return fmt.Errorf("нельзя удалить главный пароль")
	}
	entry, ok := db.Passwords[pass]
	if !ok {
		return fmt.Errorf("пользователь не найден")
	}
	devIDs := allEntryDeviceIDs(entry)
	for _, devID := range devIDs {
		removeWGDeviceLocked(wgDev, devID)
		delete(db.Devices, devID)
	}
	delete(db.Passwords, pass)
	if err := persistDeleteUserSQLiteLocked(pass, devIDs); err != nil {
		return err
	}
	if err := refreshWrapKeysFromDBLocked(); err != nil {
		return err
	}
	return nil
}

func registerStoreAdminRoutes(mux *http.ServeMux, wgDev *device.Device) {
	mux.HandleFunc("/admin/users/update", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if !adminReloadAuthorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req panelUserUpdateReq
		if err := readAdminJSON(r, &req); err != nil {
			writeAdminJSON(w, false, err.Error())
			return
		}
		manageDevices := req.DeviceIDs != nil || strings.TrimSpace(req.DeviceID) != ""
		dbMutex.Lock()
		err := applyPanelUserUpdateLocked(wgDev, req, manageDevices)
		dbMutex.Unlock()
		if err != nil {
			writeAdminJSON(w, false, err.Error())
			return
		}
		// After unlock: live tc class replace (1→5 Mbit) without client reconnect.
		applyPass := strings.TrimSpace(req.Password)
		if applyPass == "" {
			applyPass = strings.TrimSpace(req.OldPassword)
		}
		applySpeedLimitForPassword(applyPass)
		log.Printf("[ADMIN] пользователь обновлён: %s", maskPassword(req.OldPassword))
		writeAdminJSON(w, true, "")
	})
	mux.HandleFunc("/admin/users/access", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if !adminReloadAuthorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Password string `json:"password"`
			Paused   *bool  `json:"paused"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := readAdminJSON(r, &req); err != nil || req.Paused == nil || req.Password == "" {
			writeAdminJSON(w, false, "укажите пароль и состояние доступа")
			return
		}
		dbMutex.Lock()
		err := setPanelUserAccessLocked(wgDev, req.Password, *req.Paused)
		dbMutex.Unlock()
		if err != nil {
			writeAdminJSON(w, false, err.Error())
			return
		}
		writeAdminJSON(w, true, "")
	})
	mux.HandleFunc("/admin/users/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if !adminReloadAuthorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Password string `json:"password"`
		}
		if err := readAdminJSON(r, &req); err != nil {
			writeAdminJSON(w, false, err.Error())
			return
		}
		dbMutex.Lock()
		err := deletePanelUserLocked(wgDev, req.Password)
		dbMutex.Unlock()
		if err != nil {
			writeAdminJSON(w, false, err.Error())
			return
		}
		log.Printf("[ADMIN] пользователь удалён: %s", maskPassword(req.Password))
		writeAdminJSON(w, true, "")
	})
}
