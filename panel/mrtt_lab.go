package panel

// Account lab: VK and MAX accounts of the panel, applied to MRTT inbounds (local and on nodes) for server binding.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	mrttLabKeyPath     = "/etc/wdtt/mrtt-lab.key"
	mrttLabSettingsKey = "mrtt_lab"
	// Standalone MRTT keeps its accounts here; the lab can take them over.
	mrttStandaloneDir = "/etc/mrtt"
)

var (
	mrttAccountIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	mrttGroupIDRe   = regexp.MustCompile(`^-?[0-9]{1,63}$`)
	mrttConvIDRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

type mrttAccount struct {
	ID        string          `json:"id"`
	Provider  string          `json:"provider"`
	Label     string          `json:"label"`
	Record    json.RawMessage `json:"-"`
	CreatedAt int64           `json:"created_at"`
	UpdatedAt int64           `json:"updated_at"`
}

// The panel's record format is MRTT's provider account (mrtt-server --provider-import).
type mrttRecord struct {
	Transport      string            `json:"transport"`
	Token          string            `json:"token"`
	DeviceID       string            `json:"device_id"`
	UserAgent      map[string]string `json:"user_agent,omitempty"`
	ConversationID string            `json:"conversation_id,omitempty"`
	GroupID        string            `json:"group_id,omitempty"`
	// VK only: the session cookies. VK binds a token to the IP that took it, so the panel and every node
	// take their own token from the session (act=web_token) instead of the one from the admin's browser.
	Cookies string `json:"cookies,omitempty"`
}

func (r mrttRecord) provider() (string, error) {
	if len(r.Token) < 16 || len(r.Token) > 8192 || strings.ContainsAny(r.Token, " \t\r\n") || r.DeviceID == "" || len(r.DeviceID) > 128 {
		return "", errors.New("в записи нет токена или ID устройства")
	}
	if r.ConversationID != "" && !mrttConvIDRe.MatchString(r.ConversationID) {
		return "", errors.New("некорректный conversation_id")
	}
	if len(r.Cookies) > 16384 || strings.ContainsAny(r.Cookies, "\r\n") || r.Cookies != "" && r.Transport != "vk" {
		return "", errors.New("некорректная сессия VK в записи")
	}
	if r.Transport == "vk" {
		if r.GroupID != "" || len(r.UserAgent) != 0 {
			return "", errors.New("запись VK не должна содержать группу MAX")
		}
		return "vk", nil
	}
	if r.Transport != "web" && r.Transport != "app" {
		return "", errors.New("неизвестный транспорт аккаунта")
	}
	if len(r.UserAgent) == 0 || len(r.UserAgent) > 32 {
		return "", errors.New("в записи MAX нет user_agent")
	}
	if r.ConversationID == "" && !mrttGroupIDRe.MatchString(r.GroupID) {
		return "", errors.New("в записи MAX нет группы")
	}
	return "max", nil
}

type mrttInboundLab struct {
	Accounts []string `json:"accounts"`
	Provider string   `json:"provider"`
}

type mrttLabConfig struct {
	Inbounds map[string]mrttInboundLab   `json:"inbounds"`
	Users    map[string]map[string]string `json:"users"`
	// The VK account the call creator in Settings works through.
	Creator string `json:"creator,omitempty"`
}

var (
	mrttLabMu      sync.Mutex
	mrttLabPushed  = map[string]string{}
	mrttLabWake    = make(chan struct{}, 1)
	mrttLabAEADVal cipher.AEAD
)

func mrttLabAEAD() (cipher.AEAD, error) {
	if mrttLabAEADVal != nil {
		return mrttLabAEADVal, nil
	}
	data, err := os.ReadFile(mrttLabKeyPath)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		data = []byte(base64.StdEncoding.EncodeToString(key) + "\n")
		if err = writePrivateFile(mrttLabKeyPath, data); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("повреждён ключ лаборатории аккаунтов " + mrttLabKeyPath)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	mrttLabAEADVal = aead
	return aead, nil
}

func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".private-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func sealOpen(aead cipher.AEAD, id string, data []byte, seal bool) ([]byte, error) {
	ad := []byte("wdtt-mrtt-account-v1:" + id)
	if seal {
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		return aead.Seal(nonce, nonce, data, ad), nil
	}
	if len(data) < aead.NonceSize() {
		return nil, errors.New("повреждена запись аккаунта " + id)
	}
	return aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], ad)
}

func mrttAccounts(withRecords bool) ([]mrttAccount, error) {
	rows, err := panelDB.Query(`SELECT id, provider, label, record, created_at, updated_at FROM mrtt_accounts ORDER BY provider, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var aead cipher.AEAD
	if withRecords {
		if aead, err = mrttLabAEAD(); err != nil {
			return nil, err
		}
	}
	result := []mrttAccount{}
	for rows.Next() {
		var a mrttAccount
		var sealed []byte
		if err := rows.Scan(&a.ID, &a.Provider, &a.Label, &sealed, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		if withRecords {
			if a.Record, err = sealOpen(aead, a.ID, sealed, false); err != nil {
				return nil, fmt.Errorf("аккаунт %s не расшифрован: %w", a.ID, err)
			}
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

func mrttLabRecord(id string) (mrttRecord, error) {
	var record mrttRecord
	accounts, err := mrttAccounts(true)
	if err != nil {
		return record, err
	}
	for _, account := range accounts {
		if account.ID == id {
			err = json.Unmarshal(account.Record, &record)
			return record, err
		}
	}
	return record, fmt.Errorf("аккаунт %s удалён из лаборатории аккаунтов", id)
}

func mrttSaveAccount(id, label string, record mrttRecord) (string, error) {
	if !mrttAccountIDRe.MatchString(id) {
		return "", errors.New("ID аккаунта: латиница, цифры, _ и -, до 64 символов")
	}
	label = strings.TrimSpace(label)
	if len([]rune(label)) > 100 {
		return "", errors.New("название аккаунта: до 100 символов")
	}
	provider, err := record.provider()
	if err != nil {
		return "", err
	}
	aead, err := mrttLabAEAD()
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(record)
	sealed, err := sealOpen(aead, id, body, true)
	if err != nil {
		return "", err
	}
	var existing string
	err = panelDB.QueryRow(`SELECT provider FROM mrtt_accounts WHERE id=?`, id).Scan(&existing)
	if err == nil && existing != provider {
		return "", fmt.Errorf("ID %s уже занят аккаунтом %s", id, strings.ToUpper(existing))
	}
	now := time.Now().Unix()
	_, err = panelDB.Exec(`INSERT INTO mrtt_accounts(id, provider, label, record, created_at, updated_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET label=CASE WHEN excluded.label='' THEN mrtt_accounts.label ELSE excluded.label END,
		record=excluded.record, updated_at=excluded.updated_at`, id, provider, label, sealed, now, now)
	return provider, err
}

func mrttLabLoad() mrttLabConfig {
	cfg := mrttLabConfig{}
	var raw string
	if panelDB.QueryRow(`SELECT value FROM settings WHERE key=?`, mrttLabSettingsKey).Scan(&raw) == nil {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Inbounds == nil {
		cfg.Inbounds = map[string]mrttInboundLab{}
	}
	if cfg.Users == nil {
		cfg.Users = map[string]map[string]string{}
	}
	return cfg
}

func mrttLabStore(cfg mrttLabConfig) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = panelDB.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, mrttLabSettingsKey, string(data))
	return err
}

type mrttInbound struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	NodeID string `json:"node_id"`
}

// MRTT inbounds of the installation: the local one ("mrtt") and those of nodes ("<node>--mrtt").
func mrttInbounds() []mrttInbound {
	var result []mrttInbound
	if installationRole() != "panel" {
		var st struct {
			Profiles map[string]bool `json:"profiles"`
		}
		data, _ := os.ReadFile("/etc/wdtt/protocols/state.json")
		if json.Unmarshal(data, &st) == nil && st.Profiles["mrtt"] {
			result = append(result, mrttInbound{Key: "mrtt", Name: "Эта VPS · MRTT", NodeID: "local"})
		}
	}
	data, _ := os.ReadFile(fleetDirectory + "/inbounds.json")
	var entries map[string]struct {
		NodeID  string `json:"node_id"`
		LocalID string `json:"local_id"`
		Name    string `json:"name"`
		Present bool   `json:"present"`
	}
	_ = json.Unmarshal(data, &entries)
	for key, e := range entries {
		if e.LocalID == "mrtt" && e.Present {
			result = append(result, mrttInbound{Key: key, Name: e.Name, NodeID: e.NodeID})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key < result[j].Key })
	return result
}

// Subscriptions on each inbound key, from the user memberships.
func mrttMembers() (map[string][]string, map[string]string, error) {
	rows, err := panelDB.Query(`SELECT v.sub_id, v.protocols, COALESCE(u.comment, '') FROM vpn_user_inbounds v LEFT JOIN wdtt_users u ON u.sub_id=v.sub_id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	members := map[string][]string{}
	names := map[string]string{}
	for rows.Next() {
		var sub, raw, comment string
		if err := rows.Scan(&sub, &raw, &comment); err != nil {
			return nil, nil, err
		}
		names[sub] = comment
		var protocols []string
		_ = json.Unmarshal([]byte(raw), &protocols)
		for _, p := range protocols {
			members[p] = append(members[p], sub)
		}
	}
	return members, names, rows.Err()
}

// Accounts an inbound hands out: its own list, or every account of the panel when the list was never set
// (a new or reinstalled node), so its users are not left without TURN.
func mrttPool(key string, cfg mrttLabConfig, providers map[string]string) []string {
	if lab, ok := cfg.Inbounds[key]; ok {
		return lab.Accounts
	}
	pool := make([]string, 0, len(providers))
	for id := range providers {
		pool = append(pool, id)
	}
	sort.Strings(pool)
	return pool
}

// Accounts of every subscription on an inbound: the user's choice ("-" none, "" automatic), the rest spread
// evenly over the pool. Rendezvous order with a load cap: the counts differ by at most one, and a new
// subscription moves at most a few others.
func mrttAssignInbound(subs []string, pool []string, cfg mrttLabConfig, providers map[string]string) map[string]map[string]string {
	result := map[string]map[string]string{}
	for _, sub := range subs {
		result[sub] = map[string]string{}
	}
	for _, provider := range []string{"vk", "max"} {
		load := map[string]int{}
		var accounts []string
		for _, id := range pool {
			if providers[id] == provider {
				if _, dup := load[id]; !dup {
					accounts = append(accounts, id)
				}
				load[id] = 0
			}
		}
		var auto []string
		explicit := 0
		for _, sub := range subs {
			choice := cfg.Users[sub][provider]
			switch {
			case choice == "-":
			case choice != "" && providers[choice] == provider:
				result[sub][provider] = choice
				if _, inPool := load[choice]; inPool {
					load[choice]++
					explicit++
				}
			default:
				auto = append(auto, sub)
			}
		}
		if len(accounts) == 0 || len(auto) == 0 {
			continue
		}
		limit := (explicit + len(auto) + len(accounts) - 1) / len(accounts)
		sort.Strings(auto)
		for _, sub := range auto {
			ranked := append([]string(nil), accounts...)
			score := func(id string) string {
				sum := sha256.Sum256([]byte(sub + "\x00" + id))
				return hex.EncodeToString(sum[:])
			}
			sort.Slice(ranked, func(i, j int) bool { return score(ranked[i]) > score(ranked[j]) })
			for _, id := range ranked {
				if load[id] < limit {
					result[sub][provider] = id
					load[id]++
					break
				}
			}
		}
	}
	for sub, assigned := range result {
		if len(assigned) == 0 {
			delete(result, sub)
		}
	}
	return result
}

type mrttLabPayload struct {
	Op       string                       `json:"op"`
	Protocol string                       `json:"protocol"`
	Accounts map[string]mrttPushAccount   `json:"accounts"`
	Users    map[string]map[string]string `json:"users"`
	Provider string                       `json:"provider"`
}

type mrttPushAccount struct {
	Provider string          `json:"provider"`
	Record   json.RawMessage `json:"record"`
}

func mrttLabPayloads() (map[string]mrttLabPayload, map[string]mrttInbound, error) {
	accounts, err := mrttAccounts(true)
	if err != nil {
		return nil, nil, err
	}
	providers := map[string]string{}
	records := map[string]json.RawMessage{}
	for _, a := range accounts {
		providers[a.ID] = a.Provider
		records[a.ID] = a.Record
	}
	members, _, err := mrttMembers()
	if err != nil {
		return nil, nil, err
	}
	cfg := mrttLabLoad()
	payloads := map[string]mrttLabPayload{}
	inbounds := map[string]mrttInbound{}
	for _, inbound := range mrttInbounds() {
		lab := cfg.Inbounds[inbound.Key]
		p := mrttLabPayload{Op: "mrtt-lab", Protocol: "mrtt", Accounts: map[string]mrttPushAccount{}, Users: map[string]map[string]string{}, Provider: lab.Provider}
		for sub, assigned := range mrttAssignInbound(members[inbound.Key], mrttPool(inbound.Key, cfg, providers), cfg, providers) {
			p.Users[sub] = assigned
			for provider, id := range assigned {
				p.Accounts[id] = mrttPushAccount{Provider: provider, Record: records[id]}
			}
		}
		payloads[inbound.Key] = p
		inbounds[inbound.Key] = inbound
	}
	return payloads, inbounds, nil
}

func mrttLabSendLocal(ctx context.Context, payload []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", protocolController)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.Output()
	return mrttLabResult(out, err)
}

func mrttLabResult(out []byte, err error) error {
	var response struct {
		Success bool   `json:"success"`
		Msg     string `json:"msg"`
	}
	if json.Unmarshal(out, &response) == nil && !response.Success && response.Msg != "" {
		return errors.New(response.Msg)
	}
	if err != nil {
		return err
	}
	return nil
}

// Pushes the accounts and assignments to every MRTT inbound whose payload changed.
func mrttLabSync(ctx context.Context, force bool) map[string]string {
	mrttLabMu.Lock()
	defer mrttLabMu.Unlock()
	errs := map[string]string{}
	payloads, inbounds, err := mrttLabPayloads()
	if err != nil {
		errs[""] = err.Error()
		return errs
	}
	for key, p := range payloads {
		body, _ := json.Marshal(p)
		sum := sha256.Sum256(body)
		signature := hex.EncodeToString(sum[:])
		if !force && mrttLabPushed[key] == signature {
			continue
		}
		inbound := inbounds[key]
		if inbound.NodeID == "local" {
			err = mrttLabSendLocal(ctx, body)
		} else {
			var out []byte
			out, err = runFleet(ctx, map[string]interface{}{"op": "protocols", "node_id": inbound.NodeID, "request": p})
			err = mrttLabResult(out, err)
		}
		if err != nil {
			delete(mrttLabPushed, key)
			errs[key] = err.Error()
			log.Printf("[MRTT-LAB] %s: %v", key, err)
			continue
		}
		mrttLabPushed[key] = signature
	}
	for key := range mrttLabPushed {
		if _, ok := payloads[key]; !ok {
			delete(mrttLabPushed, key)
		}
	}
	return errs
}

func mrttLabNotify() {
	select {
	case mrttLabWake <- struct{}{}:
	default:
	}
}

// Background loop: catches new users, nodes and inbounds; edits in the lab wake it at once.
func startMRTTLabLoop() {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			mrttLabSync(context.Background(), false)
			select {
			case <-ticker.C:
			case <-mrttLabWake:
			}
		}
	}()
}

// The VK token MRTT uses (client 6287487, scope messages), taken with the admin's VK login session.
// vkCallTokenURL is where the MRTT server asks VK for the account's call token.
var vkCallTokenURL = "https://api.vk.ru/method/messages.getCallToken?v=5.285&client_id=6287487"

var vkTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]{16,}$`)

// vkTokenFromPaste takes the token from the address the VK sign-in window ends on
// (oauth.vk.com/blank.html#access_token=…), or the token itself.
func vkTokenFromPaste(text string) string {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "access_token=") {
		if !strings.Contains(text, "://") {
			text = "https://" + text
		}
		u, err := url.Parse(text)
		if err != nil || (u.Host != "oauth.vk.com" && u.Host != "oauth.vk.ru") || u.Path != "/blank.html" {
			return ""
		}
		values, _ := url.ParseQuery(u.Fragment)
		text = values.Get("access_token")
	}
	if len(text) > 4096 || !vkTokenRe.MatchString(text) {
		return ""
	}
	return text
}

// vkCheckCallToken asks VK for a call token, as the MRTT server does with the account before each call.
func vkCheckCallToken(token string) error {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.PostForm(vkCallTokenURL, url.Values{"access_token": {token}})
	if err != nil {
		return errors.New("VK недоступен: " + err.Error())
	}
	defer resp.Body.Close()
	var out struct {
		Response struct {
			Token string `json:"token"`
		} `json:"response"`
		Error struct {
			Code int    `json:"error_code"`
			Msg  string `json:"error_msg"`
		} `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil {
		return errors.New("VK вернул непонятный ответ")
	}
	if out.Response.Token == "" {
		return fmt.Errorf("VK не принял токен (код %d: %s). Войдите в окне VK заново", out.Error.Code, out.Error.Msg)
	}
	return nil
}

// Accounts of a standalone MRTT on this VPS: /etc/mrtt/max-accounts/<id>.enc under /etc/mrtt/max.key.
func mrttStandaloneAccounts(dir string) (map[string]mrttRecord, error) {
	data, err := os.ReadFile(filepath.Join(dir, "max.key"))
	if err != nil {
		return nil, errors.New("на этой VPS нет аккаунтов MRTT (" + dir + "/max.key)")
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("повреждён ключ " + dir + "/max.key")
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	files, _ := filepath.Glob(filepath.Join(dir, "max-accounts", "*.enc"))
	result := map[string]mrttRecord{}
	for _, file := range files {
		id := strings.TrimSuffix(filepath.Base(file), ".enc")
		sealed, err := os.ReadFile(file)
		if err != nil || len(sealed) < 12 || !mrttAccountIDRe.MatchString(id) {
			continue
		}
		plain, err := aead.Open(nil, sealed[:12], sealed[12:], []byte("mrtt-max-account-v1:"+id))
		if err != nil {
			return nil, fmt.Errorf("аккаунт %s не расшифрован ключом MRTT", id)
		}
		var record mrttRecord
		if json.Unmarshal(plain, &record) == nil {
			result[id] = record
		}
	}
	if len(result) == 0 {
		return nil, errors.New("в " + dir + "/max-accounts нет аккаунтов")
	}
	return result, nil
}

func (a *App) handleMRTTLab(w http.ResponseWriter, r *http.Request) {
	// requireAuthCSRF has checked the session or the API key.
	if r.Method == http.MethodGet {
		a.mrttLabState(w)
		return
	}
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var in struct {
		Op       string          `json:"op"`
		ID       string          `json:"id"`
		Label    string          `json:"label"`
		Record   json.RawMessage `json:"record"`
		Key      string          `json:"key"`
		Accounts []string        `json:"accounts"`
		Provider string          `json:"provider"`
		SubID    string          `json:"sub_id"`
		VK       string          `json:"vk"`
		MAX      string          `json:"max"`
		Text     string          `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		jsonError(w, "Некорректный запрос", http.StatusBadRequest)
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	var err error
	switch in.Op {
	case "vk-token":
		// The MRTT app's VK binding: the token of client 6287487 with access to messages, and a device of its own.
		token := vkTokenFromPaste(in.Text)
		if token == "" {
			err = errors.New("вставьте адрес из окна VK: он начинается с https://oauth.vk.com/blank.html#access_token=")
			break
		}
		if err = vkCheckCallToken(token); err != nil {
			break
		}
		_, err = mrttSaveAccount(in.ID, in.Label, mrttRecord{Transport: "vk", Token: token, DeviceID: mrttNewDeviceID()})
	case "vk-session":
		// The extension's VK session: this VPS takes its own token, as each node will (a token from the
		// admin's browser fails here with «access_token was given to another ip address»).
		cookies := strings.TrimSpace(in.Text)
		if len(cookies) > 16384 || strings.ContainsAny(cookies, "\r\n") || !strings.Contains(cookies, "remixsid=") {
			err = errors.New("нет сессии VK: войдите в VK в окне расширения заново")
			break
		}
		var token string
		if token, err = vkWebToken(cookies); err != nil {
			err = errors.New("VK не выдал токен этой VPS по сессии: " + err.Error())
			break
		}
		if err = vkCheckCallToken(token); err != nil {
			break
		}
		_, err = mrttSaveAccount(in.ID, in.Label, mrttRecord{Transport: "vk", Token: token, Cookies: cookies, DeviceID: mrttNewDeviceID()})
	case "import":
		var record mrttRecord
		if err = json.Unmarshal(in.Record, &record); err != nil {
			err = errors.New("запись аккаунта: ожидается JSON MRTT (transport, token, device_id…)")
			break
		}
		_, err = mrttSaveAccount(in.ID, in.Label, record)
	case "import-local":
		var records map[string]mrttRecord
		if records, err = mrttStandaloneAccounts(mrttStandaloneDir); err != nil {
			break
		}
		for id, record := range records {
			if _, err = mrttSaveAccount(id, "", record); err != nil {
				err = fmt.Errorf("%s: %w", id, err)
				break
			}
		}
	case "rename":
		if len([]rune(strings.TrimSpace(in.Label))) > 100 {
			err = errors.New("название аккаунта: до 100 символов")
			break
		}
		_, err = panelDB.Exec(`UPDATE mrtt_accounts SET label=? WHERE id=?`, strings.TrimSpace(in.Label), in.ID)
	case "delete":
		if _, err = panelDB.Exec(`DELETE FROM mrtt_accounts WHERE id=?`, in.ID); err == nil {
			cfg := mrttLabLoad()
			for key, inbound := range cfg.Inbounds {
				inbound.Accounts = mrttWithout(inbound.Accounts, in.ID)
				cfg.Inbounds[key] = inbound
			}
			if cfg.Creator == in.ID {
				cfg.Creator = ""
			}
			for sub, choice := range cfg.Users {
				for provider, id := range choice {
					if id == in.ID {
						delete(choice, provider)
					}
				}
				if len(choice) == 0 {
					delete(cfg.Users, sub)
				}
			}
			err = mrttLabStore(cfg)
		}
	case "inbound":
		err = mrttLabSetInbound(in.Key, in.Accounts, in.Provider)
	case "user":
		err = mrttLabSetUser(in.SubID, in.VK, in.MAX)
	case "creator":
		cfg := mrttLabLoad()
		if in.ID != "" {
			if record, e := mrttLabRecord(in.ID); e != nil || record.Transport != "vk" {
				err = errors.New("для звонков нужен аккаунт VK из лаборатории")
				break
			}
		}
		cfg.Creator = in.ID
		err = mrttLabStore(cfg)
	case "sync":
		if errs := mrttLabSync(r.Context(), true); len(errs) > 0 {
			var parts []string
			for key, msg := range errs {
				parts = append(parts, strings.TrimPrefix(key+": ", ": ")+msg)
			}
			sort.Strings(parts)
			err = errors.New(strings.Join(parts, "; "))
		}
	default:
		err = errors.New("неизвестная операция")
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	mrttLabNotify()
	a.mrttLabState(w)
}

// A random UUID v4 for a new VK account's calls.
func mrttNewDeviceID() string {
	device := make([]byte, 16)
	_, _ = rand.Read(device)
	device[6], device[8] = device[6]&0x0f|0x40, device[8]&0x3f|0x80
	id := hex.EncodeToString(device)
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

func mrttWithout(list []string, id string) []string {
	out := list[:0:0]
	for _, v := range list {
		if v != id {
			out = append(out, v)
		}
	}
	return out
}

func mrttProviders() (map[string]string, error) {
	accounts, err := mrttAccounts(false)
	if err != nil {
		return nil, err
	}
	providers := map[string]string{}
	for _, a := range accounts {
		providers[a.ID] = a.Provider
	}
	return providers, nil
}

func mrttLabSetInbound(key string, accounts []string, provider string) error {
	if key == "" || len(key) > 200 || (provider != "" && provider != "vk" && provider != "max") {
		return errors.New("некорректный инбаунд или сервис")
	}
	providers, err := mrttProviders()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	clean := []string{}
	for _, id := range accounts {
		if providers[id] == "" {
			return errors.New("неизвестный аккаунт " + id)
		}
		if !seen[id] {
			seen[id] = true
			clean = append(clean, id)
		}
	}
	cfg := mrttLabLoad()
	cfg.Inbounds[key] = mrttInboundLab{Accounts: clean, Provider: provider}
	return mrttLabStore(cfg)
}

func mrttLabSetUser(sub, vk, max string) error {
	if sub == "" || len(sub) > 64 {
		return errors.New("не указана подписка")
	}
	var exists int
	if err := panelDB.QueryRow(`SELECT COUNT(*) FROM wdtt_users WHERE sub_id=?`, sub).Scan(&exists); err != nil || exists == 0 {
		return errors.New("подписка не найдена")
	}
	providers, err := mrttProviders()
	if err != nil {
		return err
	}
	choice := map[string]string{}
	for provider, id := range map[string]string{"vk": vk, "max": max} {
		if id == "" {
			continue
		}
		if id != "-" && providers[id] != provider {
			return fmt.Errorf("аккаунт %s не найден среди аккаунтов %s", id, strings.ToUpper(provider))
		}
		choice[provider] = id
	}
	cfg := mrttLabLoad()
	if len(choice) == 0 {
		delete(cfg.Users, sub)
	} else {
		cfg.Users[sub] = choice
	}
	return mrttLabStore(cfg)
}

func (a *App) mrttLabState(w http.ResponseWriter) {
	accounts, err := mrttAccounts(false)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cfg := mrttLabLoad()
	members, names, err := mrttMembers()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	providers := map[string]string{}
	for _, acc := range accounts {
		providers[acc.ID] = acc.Provider
	}
	usage := map[string]int{}
	type inboundRow struct {
		mrttInbound
		Accounts []string            `json:"accounts"`
		Provider string              `json:"provider"`
		Users    []map[string]string `json:"users"`
	}
	inbounds := []inboundRow{}
	for _, inbound := range mrttInbounds() {
		lab := cfg.Inbounds[inbound.Key]
		row := inboundRow{mrttInbound: inbound, Accounts: mrttPool(inbound.Key, cfg, providers), Provider: lab.Provider, Users: []map[string]string{}}
		if row.Accounts == nil {
			row.Accounts = []string{}
		}
		subs := append([]string(nil), members[inbound.Key]...)
		sort.Strings(subs)
		assignments := mrttAssignInbound(subs, row.Accounts, cfg, providers)
		for _, sub := range subs {
			assigned := assignments[sub]
			for _, id := range assigned {
				usage[id]++
			}
			row.Users = append(row.Users, map[string]string{"sub_id": sub, "name": names[sub], "vk": assigned["vk"], "max": assigned["max"]})
		}
		inbounds = append(inbounds, row)
	}
	type accountRow struct {
		mrttAccount
		Users int `json:"users"`
	}
	rows := []accountRow{}
	for _, acc := range accounts {
		rows = append(rows, accountRow{acc, usage[acc.ID]})
	}
	_, standaloneErr := os.Stat(filepath.Join(mrttStandaloneDir, "max.key"))
	jsonOK(w, map[string]interface{}{
		"accounts":   rows,
		"inbounds":   inbounds,
		"users":      cfg.Users,
		"standalone": standaloneErr == nil,
	})
}
