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
	vkGrantFormRe   = regexp.MustCompile(`(?is)<form[^>]+action="([^"]*grant_access[^"]*)"`)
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
}

func (r mrttRecord) provider() (string, error) {
	if len(r.Token) < 16 || len(r.Token) > 8192 || strings.ContainsAny(r.Token, " \t\r\n") || r.DeviceID == "" || len(r.DeviceID) > 128 {
		return "", errors.New("в записи нет токена или ID устройства")
	}
	if r.ConversationID != "" && !mrttConvIDRe.MatchString(r.ConversationID) {
		return "", errors.New("некорректный conversation_id")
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

// Rendezvous choice: stable per subscription, and a pool change moves only the subscriptions it must.
func mrttPick(sub string, pool []string) string {
	best, bestScore := "", ""
	for _, id := range pool {
		sum := sha256.Sum256([]byte(sub + "\x00" + id))
		score := hex.EncodeToString(sum[:])
		if score > bestScore {
			best, bestScore = id, score
		}
	}
	return best
}

// Assignment of one subscription on an inbound: the user's choice ("-" none, "" automatic) or the pool.
func mrttAssign(sub string, inbound mrttInboundLab, cfg mrttLabConfig, providers map[string]string) map[string]string {
	result := map[string]string{}
	for _, provider := range []string{"vk", "max"} {
		choice := cfg.Users[sub][provider]
		if choice == "-" {
			continue
		}
		if choice != "" && providers[choice] == provider {
			result[provider] = choice
			continue
		}
		var pool []string
		for _, id := range inbound.Accounts {
			if providers[id] == provider {
				pool = append(pool, id)
			}
		}
		if id := mrttPick(sub, pool); id != "" {
			result[provider] = id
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
		for _, sub := range members[inbound.Key] {
			assigned := mrttAssign(sub, lab, cfg, providers)
			if len(assigned) == 0 {
				continue
			}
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
func vkMessagesToken(client *http.Client) (string, error) {
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	target := "https://oauth.vk.com/authorize?" + url.Values{
		"client_id": {"6287487"}, "display": {"mobile"}, "redirect_uri": {"https://oauth.vk.com/blank.html"},
		"response_type": {"token"}, "scope": {"messages"}, "state": {"mrtt"}, "v": {vkOAuthAPIVersion},
	}.Encode()
	method, form := http.MethodGet, ""
	for i := 0; i < 12; i++ {
		req, err := http.NewRequest(method, target, strings.NewReader(form))
		if err != nil {
			return "", err
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		vkSetBrowserHeaders(req, "https://oauth.vk.com/")
		resp, err := noRedirect.Do(req)
		if err != nil {
			return "", err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		location := resp.Header.Get("Location")
		if location != "" {
			next, err := resp.Request.URL.Parse(location)
			if err != nil {
				return "", err
			}
			if token := vkTokenFromURL(next); token != "" {
				return token, nil
			}
			if strings.Contains(next.Fragment, "error") || next.Query().Get("error") != "" {
				return "", errors.New("VK отказал в доступе: " + next.Query().Get("error_description") + next.Fragment)
			}
			target, method, form = next.String(), http.MethodGet, ""
			continue
		}
		// First use of the app: VK asks to allow access; the form grants it.
		if m := vkGrantFormRe.FindSubmatch(body); m != nil {
			next, err := resp.Request.URL.Parse(strings.ReplaceAll(string(m[1]), "&amp;", "&"))
			if err != nil {
				return "", err
			}
			target, method, form = next.String(), http.MethodPost, ""
			continue
		}
		if strings.Contains(string(body), "act=login") || strings.Contains(string(body), "name=\"pass\"") {
			return "", errors.New("сессия VK не активна: войдите в VK заново")
		}
		return "", fmt.Errorf("VK не выдал токен (HTTP %d)", resp.StatusCode)
	}
	return "", errors.New("VK не выдал токен: слишком много перенаправлений")
}

func vkTokenFromURL(u *url.URL) string {
	values, _ := url.ParseQuery(u.Fragment)
	if token := values.Get("access_token"); token != "" && u.Host == "oauth.vk.com" && u.Path == "/blank.html" {
		return token
	}
	return ""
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
	// requireAuthCSRF has checked the session or the API key; VK login state belongs to the session user.
	user := "api"
	if sess := a.parseSession(r); sess != nil {
		user = sess.User
	}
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
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		jsonError(w, "Некорректный запрос", http.StatusBadRequest)
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	var err error
	switch in.Op {
	case "vk-login":
		// The lab's own VK login: unlike /vk/auth/login it does not replace the call creator's cookies.
		var login vkPasswordLoginInput
		if err = json.Unmarshal(in.Record, &login); err != nil {
			err = errors.New("некорректные данные входа VK")
			break
		}
		st, e := getVKLoginState(user)
		if e != nil {
			err = e
			break
		}
		out, e := vkPasswordLogin(st, login)
		if e != nil {
			err = e
			break
		}
		jsonOK(w, out)
		return
	case "vk-status":
		jsonOK(w, vkAuthStatus(user))
		return
	case "vk-reset":
		clearVKLoginState(user)
		jsonOK(w, vkAuthStatus(user))
		return
	case "vk-add":
		st, e := getVKLoginState(user)
		if e != nil || !vkJarHasRemixsid(st.jar) {
			err = errors.New("сначала войдите в VK")
			break
		}
		var token string
		if token, err = vkMessagesToken(vkLoginHTTPClient(st.jar)); err != nil {
			break
		}
		device := make([]byte, 16)
		_, _ = rand.Read(device)
		device[6], device[8] = device[6]&0x0f|0x40, device[8]&0x3f|0x80
		id := hex.EncodeToString(device)
		record := mrttRecord{Transport: "vk", Token: token, DeviceID: id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]}
		if _, err = mrttSaveAccount(in.ID, in.Label, record); err == nil {
			// The next VK account starts from a clean login.
			clearVKLoginState(user)
		}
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
		row := inboundRow{mrttInbound: inbound, Accounts: lab.Accounts, Provider: lab.Provider, Users: []map[string]string{}}
		if row.Accounts == nil {
			row.Accounts = []string{}
		}
		subs := append([]string(nil), members[inbound.Key]...)
		sort.Strings(subs)
		for _, sub := range subs {
			assigned := mrttAssign(sub, lab, cfg, providers)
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
