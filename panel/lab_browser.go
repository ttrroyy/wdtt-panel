package panel

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The account lab's sign-in window: a browser on the VPS shows the real VK or MAX page in the panel,
// as the MRTT app shows them in its WebView, and takes the account from the page once the user is in.

const (
	labBrowserWidth  = 400
	labBrowserHeight = 720
	labBrowserIdle   = 10 * time.Minute
)

// A phone-sized page drawn at twice its size, so the picture stays sharp on any screen.
var labMetrics = map[string]any{"width": labBrowserWidth, "height": labBrowserHeight, "deviceScaleFactor": 2, "mobile": false}

var labScreencast = map[string]any{"format": "jpeg", "quality": 30, "maxWidth": labBrowserWidth, "maxHeight": labBrowserHeight}

var labBrowserPaths = []string{"/usr/bin/chromium-headless-shell", "/usr/lib/chromium/chromium-headless-shell",
	"/usr/local/lib/wdtt/chrome-headless-shell/chrome-headless-shell", "/usr/bin/chromium", "/usr/bin/google-chrome"}

type cdpMessage struct {
	ID        int             `json:"id"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	Result    json.RawMessage `json:"result"`
	SessionID string          `json:"sessionId"`
	Error     *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type labBrowser struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	dir      string
	pipe     *os.File
	seq      int
	waiters  map[int]chan cdpMessage
	session  string
	provider string
	id       string
	label    string
	frame    []byte
	frameSeq int
	changed  chan struct{}
	cast     []byte
	dirty    chan struct{}
	status   string
	done     bool
	failure  string
	used     time.Time
	stopped  chan struct{}
}

var (
	labBrowserMu  sync.Mutex
	labBrowserCur *labBrowser
)

func labBrowserPath() string {
	for _, path := range labBrowserPaths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return path
		}
	}
	return ""
}

// startLabBrowser opens a clean browser profile on the sign-in page; one window at a time.
func startLabBrowser(provider, id, label string, dark bool) (*labBrowser, error) {
	if provider != "vk" && provider != "max" {
		return nil, errors.New("неизвестный сервис")
	}
	if !mrttAccountIDRe.MatchString(id) {
		return nil, errors.New("ID аккаунта: латиница, цифры, _ и -, до 64 символов")
	}
	path := labBrowserPath()
	if path == "" {
		return nil, errors.New("браузер для входа не установлен: обновите панель установщиком или вставьте запись MRTT")
	}
	labBrowserMu.Lock()
	defer labBrowserMu.Unlock()
	if labBrowserCur != nil {
		labBrowserCur.stop()
	}
	dir, err := os.MkdirTemp("", "wdtt-lab-browser-")
	if err != nil {
		return nil, err
	}
	commands, chromeIn, err := os.Pipe()
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	chromeOut, events, err := os.Pipe()
	if err != nil {
		commands.Close()
		chromeIn.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	cmd := exec.Command(path, "--headless", "--remote-debugging-pipe", "--user-data-dir="+dir, "--no-sandbox",
		"--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check", "--mute-audio",
		"--hide-scrollbars", "--lang=ru-RU", "--disable-features=Translate,MediaRouter",
		fmt.Sprintf("--window-size=%d,%d", 2*labBrowserWidth, 2*labBrowserHeight), "about:blank")
	// Chrome reads commands on fd 3 and writes replies on fd 4.
	cmd.ExtraFiles = []*os.File{commands, events}
	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{commands, chromeIn, chromeOut, events} {
			f.Close()
		}
		os.RemoveAll(dir)
		return nil, fmt.Errorf("браузер не запустился: %w", err)
	}
	commands.Close()
	events.Close()
	b := &labBrowser{cmd: cmd, dir: dir, pipe: chromeIn, waiters: map[int]chan cdpMessage{}, provider: provider, id: id,
		label: label, changed: make(chan struct{}), dirty: make(chan struct{}, 1), status: "Открываем страницу…", used: time.Now(), stopped: make(chan struct{})}
	go b.read(chromeOut)
	go func() { _ = cmd.Wait(); b.stop() }()
	if err := b.open(dark); err != nil {
		b.stop()
		return nil, err
	}
	labBrowserCur = b
	go b.watch()
	go b.capture()
	return b, nil
}

func (b *labBrowser) open(dark bool) error {
	var version struct {
		Product string `json:"product"`
	}
	if raw, err := b.call(false, "Browser.getVersion", nil); err == nil {
		_ = json.Unmarshal(raw, &version)
	}
	major := "146"
	if m := regexp.MustCompile(`/(\d+)\.`).FindStringSubmatch(version.Product); m != nil {
		major = m[1]
	}
	raw, err := b.call(false, "Target.createTarget", map[string]any{"url": "about:blank"})
	if err != nil {
		return err
	}
	var target struct {
		TargetID string `json:"targetId"`
	}
	_ = json.Unmarshal(raw, &target)
	if raw, err = b.call(false, "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}); err != nil {
		return err
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(raw, &attached)
	b.session = attached.SessionID
	// An ordinary desktop Chrome: the headless one names itself, and the sites refuse it.
	agent := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
	// The pages follow the panel's theme, as the MRTT app's WebView follows the phone's.
	// VK ID ignores the browser's scheme and takes its own from the address.
	scheme := map[bool]string{true: "dark", false: "light"}[dark]
	vkScheme := `(() => { const u = new URL(location.href); if (/^id\.vk\.(com|ru)$/.test(u.host) && !u.searchParams.has('scheme')) { u.searchParams.set('scheme', '` + scheme + `'); location.replace(u) } })()`
	for _, step := range []struct {
		method string
		params any
	}{
		{"Page.enable", nil},
		{"Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": vkScheme}},
		{"Network.setUserAgentOverride", map[string]any{"userAgent": agent, "acceptLanguage": "ru-RU,ru;q=0.9", "platform": "Win32"}},
		{"Emulation.setEmulatedMedia", map[string]any{"features": []map[string]string{{"name": "prefers-color-scheme", "value": scheme}}}},
		{"Emulation.setTimezoneOverride", map[string]any{"timezoneId": "Europe/Moscow"}},
		{"Emulation.setDeviceMetricsOverride", labMetrics},
		{"Page.startScreencast", labScreencast},
		{"Page.navigate", map[string]any{"url": labBrowserStart(b.provider)}},
	} {
		if _, err := b.call(true, step.method, step.params); err != nil {
			return fmt.Errorf("браузер: %s: %w", step.method, err)
		}
	}
	return nil
}

func labBrowserStart(provider string) string {
	if provider == "max" {
		return "https://web.max.ru/"
	}
	// The MRTT app's VK token: client 6287487 with access to messages.
	return "https://oauth.vk.com/authorize?" + url.Values{"client_id": {"6287487"}, "display": {"page"},
		"redirect_uri": {"https://oauth.vk.com/blank.html"}, "response_type": {"token"}, "scope": {"messages"},
		"state": {"mrtt"}, "v": {"5.199"}}.Encode()
}

func (b *labBrowser) read(pipe *os.File) {
	defer pipe.Close()
	reader := bufio.NewReaderSize(pipe, 1<<20)
	for {
		line, err := reader.ReadBytes(0)
		if err != nil {
			return
		}
		var msg cdpMessage
		if json.Unmarshal(line[:len(line)-1], &msg) != nil {
			continue
		}
		if msg.ID != 0 {
			b.mu.Lock()
			waiter := b.waiters[msg.ID]
			delete(b.waiters, msg.ID)
			b.mu.Unlock()
			if waiter != nil {
				waiter <- msg
			}
			continue
		}
		if msg.Method == "Page.screencastFrame" {
			var frame struct {
				Data      string `json:"data"`
				SessionID int    `json:"sessionId"`
			}
			if json.Unmarshal(msg.Params, &frame) == nil {
				if data, err := base64.StdEncoding.DecodeString(frame.Data); err == nil {
					// The cast only says the page changed: its frames come cropped or at half size in headless Chrome.
					if !bytes.Equal(data, b.cast) {
						b.cast = data
						select {
						case b.dirty <- struct{}{}:
						default:
						}
					}
				}
				// Chrome paints the next frame only after the ack: a late ack caps the stream near 10 frames a second,
				// as pages like MAX repaint all the time and would flood a slow link and delay clicks.
				time.AfterFunc(100*time.Millisecond, func() {
					b.call(true, "Page.screencastFrameAck", map[string]any{"sessionId": frame.SessionID})
				})
			}
		}
	}
}

func (b *labBrowser) call(inPage bool, method string, params any) (json.RawMessage, error) {
	b.mu.Lock()
	if b.pipe == nil {
		b.mu.Unlock()
		return nil, errors.New("окно входа закрыто")
	}
	b.seq++
	id := b.seq
	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if inPage {
		msg["sessionId"] = b.session
	}
	data, _ := json.Marshal(msg)
	waiter := make(chan cdpMessage, 1)
	b.waiters[id] = waiter
	_, err := b.pipe.Write(append(data, 0))
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case reply := <-waiter:
		if reply.Error != nil {
			return nil, errors.New(reply.Error.Message)
		}
		return reply.Result, nil
	case <-b.stopped:
		return nil, errors.New("окно входа закрыто")
	case <-time.After(20 * time.Second):
		b.mu.Lock()
		delete(b.waiters, id)
		b.mu.Unlock()
		return nil, errors.New("браузер не ответил")
	}
}

func (b *labBrowser) evaluate(expression string) (string, error) {
	raw, err := b.call(true, "Runtime.evaluate", map[string]any{"expression": expression, "returnByValue": true})
	if err != nil {
		return "", err
	}
	var out struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
	}
	_ = json.Unmarshal(raw, &out)
	value, _ := out.Result.Value.(string)
	return value, nil
}

func (b *labBrowser) setStatus(text string, done bool, failure string) {
	b.mu.Lock()
	b.status, b.failure = text, failure
	b.done = b.done || done
	close(b.changed)
	b.changed = make(chan struct{})
	b.mu.Unlock()
}

func (b *labBrowser) stop() {
	b.mu.Lock()
	if b.pipe == nil {
		b.mu.Unlock()
		return
	}
	b.pipe.Close()
	b.pipe = nil
	close(b.stopped)
	b.mu.Unlock()
	if b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
	}
	os.RemoveAll(b.dir)
}

// capture takes a full-size picture whenever the page changes, at most about ten a second.
func (b *labBrowser) capture() {
	for {
		select {
		case <-b.stopped:
			return
		case <-b.dirty:
		}
		raw, err := b.call(true, "Page.captureScreenshot", map[string]any{"format": "jpeg", "quality": 80})
		var shot struct {
			Data string `json:"data"`
		}
		if err == nil && json.Unmarshal(raw, &shot) == nil {
			if data, err := base64.StdEncoding.DecodeString(shot.Data); err == nil {
				b.mu.Lock()
				if !bytes.Equal(data, b.frame) {
					b.frame, b.frameSeq = data, b.frameSeq+1
					close(b.changed)
					b.changed = make(chan struct{})
				}
				b.mu.Unlock()
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
}

// watch reads the page as the MRTT app reads its WebView, until the account is saved or the window is left idle.
func (b *labBrowser) watch() {
	b.setStatus(map[string]string{"vk": "Войдите в VK и разрешите доступ.", "max": "Войдите в MAX по номеру или QR-коду."}[b.provider], false, "")
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	host := ""
	for {
		select {
		case <-b.stopped:
			return
		case <-ticker.C:
		}
		b.mu.Lock()
		idle := time.Since(b.used) > labBrowserIdle
		b.mu.Unlock()
		if idle {
			b.setStatus("Окно входа закрыто: долго не было действий.", true, "timeout")
			b.stop()
			return
		}
		// A move to another site swaps the page's process and loses the page size: set it again and restart the capture.
		if now, _ := b.evaluate("location.host"); now != host {
			if host != "" {
				b.call(true, "Emulation.setDeviceMetricsOverride", labMetrics)
				b.call(true, "Page.stopScreencast", nil)
				b.call(true, "Page.startScreencast", labScreencast)
			}
			host = now
		}
		var err error
		var saved bool
		if b.provider == "vk" {
			saved, err = b.watchVK()
		} else {
			saved, err = b.watchMAX()
		}
		if err != nil {
			b.setStatus(err.Error(), false, err.Error())
			continue
		}
		if saved {
			mrttLabNotify()
			b.setStatus("Аккаунт сохранён.", true, "")
			time.AfterFunc(3*time.Second, b.stop)
			return
		}
	}
}

func (b *labBrowser) watchVK() (bool, error) {
	href, err := b.evaluate("location.href")
	if err != nil || !strings.Contains(href, "/blank.html") {
		return false, nil
	}
	if strings.Contains(href, "error=") {
		b.setStatus("VK не выдал доступ. Нажмите «Начать заново» и разрешите доступ.", false, "denied")
		return false, nil
	}
	token := vkTokenFromPaste(href)
	if token == "" {
		return false, nil
	}
	if err := vkCheckCallToken(token); err != nil {
		return false, err
	}
	device := acctDeviceID()
	_, err = mrttSaveAccount(b.id, b.label, mrttRecord{Transport: "vk", Token: token, DeviceID: device})
	return err == nil, err
}

// readMAXSession of the MRTT app: the token, the session's device and the group open in the page.
const labReadMAX = `(() => {
  try {
    if (location.host !== 'web.max.ru') return '';
    const P = v => { try { return JSON.parse(v) } catch (e) { return v } };
    const auth = P(localStorage.getItem('__oneme_auth'));
    if (!auth || typeof auth.token !== 'string') return '';
    const F = v => v ? [v.deviceId, v.device_id, v.deviceID, v.device && v.device.id] : [];
    const found = F(auth);
    ['__oneme_device_id','__oneme_deviceId','oneme_device_id','deviceId','device_id','deviceID'].forEach(k => { const v = P(localStorage.getItem(k)); found.push(v, ...F(v)) });
    Object.keys(localStorage).forEach(k => { if (k.indexOf('__oneme_') === 0) found.push(...F(P(localStorage.getItem(k)))) });
    const device = found.find(v => typeof v === 'string' && /^\S{4,128}$/.test(v)) || '';
    const seg = location.pathname.split('/').filter(Boolean), q = new URLSearchParams(location.search);
    const first = ['chat','chats','c'].includes(seg[0]) ? seg[1] : seg[0];
    const group = [first, q.get('chat_id'), q.get('chatId'), q.get('chat'), q.get('chat_id_str')].find(v => v && /^-?[0-9]{1,63}$/.test(v)) || '';
    return JSON.stringify({token: auth.token, device, group, agent: navigator.userAgent,
      screen: screen.height + 'x' + screen.width + ' ' + devicePixelRatio + 'x', zone: Intl.DateTimeFormat().resolvedOptions().timeZone});
  } catch (e) { return '' }
})()`

func (b *labBrowser) watchMAX() (bool, error) {
	text, err := b.evaluate(labReadMAX)
	if err != nil || text == "" {
		return false, nil
	}
	var page struct {
		Token, Device, Group, Agent, Screen, Zone string
	}
	if json.Unmarshal([]byte(text), &page) != nil {
		return false, nil
	}
	if page.Device == "" || page.Group == "" {
		b.setStatus("Вход выполнен. Создайте группу для звонков или откройте существующую.", false, "")
		return false, nil
	}
	agent := map[string]string{"deviceType": "WEB", "pushDeviceType": "WEBPUSH", "locale": "ru", "deviceLocale": "ru",
		"osVersion": "Windows", "deviceName": "Chrome", "headerUserAgent": page.Agent, "screen": page.Screen, "timezone": page.Zone}
	_, err = mrttSaveAccount(b.id, b.label, mrttRecord{Transport: "web", Token: page.Token, DeviceID: page.Device,
		UserAgent: agent, GroupID: page.Group})
	return err == nil, err
}

func acctDeviceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

type labInput struct {
	Type string  `json:"type"`
	X    float64 `json:"x"`
	Y    float64 `json:"y"`
	DY   float64 `json:"dy"`
	Key  string  `json:"key"`
	Text string  `json:"text"`
}

var labKeys = map[string]int{"Backspace": 8, "Tab": 9, "Enter": 13, "Escape": 27, "ArrowLeft": 37, "ArrowUp": 38,
	"ArrowRight": 39, "ArrowDown": 40, "Delete": 46, "Home": 36, "End": 35}

func (b *labBrowser) input(in labInput) error {
	b.mu.Lock()
	b.used = time.Now()
	b.mu.Unlock()
	x, y := math.Min(math.Max(in.X, 0), labBrowserWidth), math.Min(math.Max(in.Y, 0), labBrowserHeight)
	mouse := func(kind string, extra map[string]any) error {
		params := map[string]any{"type": kind, "x": x, "y": y}
		for k, v := range extra {
			params[k] = v
		}
		_, err := b.call(true, "Input.dispatchMouseEvent", params)
		return err
	}
	switch in.Type {
	case "click":
		if err := mouse("mouseMoved", nil); err != nil {
			return err
		}
		if err := mouse("mousePressed", map[string]any{"button": "left", "clickCount": 1}); err != nil {
			return err
		}
		return mouse("mouseReleased", map[string]any{"button": "left", "clickCount": 1})
	case "wheel":
		return mouse("mouseWheel", map[string]any{"deltaX": 0, "deltaY": math.Min(math.Max(in.DY, -2000), 2000)})
	case "text":
		if in.Text == "" || len(in.Text) > 4096 {
			return nil
		}
		_, err := b.call(true, "Input.insertText", map[string]any{"text": in.Text})
		return err
	case "key":
		code, ok := labKeys[in.Key]
		if !ok {
			return errors.New("неизвестная клавиша")
		}
		down := map[string]any{"type": "rawKeyDown", "key": in.Key, "code": in.Key, "windowsVirtualKeyCode": code}
		if in.Key == "Enter" {
			down["type"], down["text"] = "keyDown", "\r"
		}
		if _, err := b.call(true, "Input.dispatchKeyEvent", down); err != nil {
			return err
		}
		_, err := b.call(true, "Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": in.Key, "code": in.Key, "windowsVirtualKeyCode": code})
		return err
	case "back":
		_, err := b.evaluate("history.back(), ''")
		return err
	}
	return errors.New("неизвестное действие")
}

// handleLabBrowser: GET is the window's picture as an MJPEG stream; POST start, state, input and stop.
// The picture can show a sign-in QR code, so it goes only to a signed-in admin, not to a read-only API key.
func (a *App) handleLabBrowser(w http.ResponseWriter, r *http.Request) {
	labBrowserMu.Lock()
	b := labBrowserCur
	labBrowserMu.Unlock()
	if r.Method == http.MethodGet {
		if a.parseSession(r) == nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if b == nil {
			http.Error(w, "окно входа закрыто", http.StatusNotFound)
			return
		}
		b.stream(w, r)
		return
	}
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var in struct {
		Op       string   `json:"op"`
		Provider string   `json:"provider"`
		ID       string   `json:"id"`
		Label    string   `json:"label"`
		Dark     bool     `json:"dark"`
		Input    labInput `json:"input"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		jsonError(w, "Некорректный запрос", http.StatusBadRequest)
		return
	}
	var err error
	switch in.Op {
	case "state":
		if b == nil {
			jsonOK(w, map[string]any{"open": false})
			return
		}
		b.mu.Lock()
		b.used = time.Now()
		out := map[string]any{"open": b.pipe != nil, "provider": b.provider, "id": b.id, "status": b.status, "done": b.done, "error": b.failure}
		b.mu.Unlock()
		jsonOK(w, out)
		return
	case "start":
		_, err = startLabBrowser(in.Provider, strings.TrimSpace(in.ID), strings.TrimSpace(in.Label), in.Dark)
	case "input":
		if b == nil {
			err = errors.New("окно входа закрыто")
		} else {
			err = b.input(in.Input)
		}
	case "stop":
		if b != nil {
			b.stop()
		}
	default:
		err = errors.New("неизвестная операция")
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	jsonOK(w, map[string]any{"ok": true})
}

// stream sends each new picture as soon as the browser paints it, until the window or the request closes.
func (b *labBrowser) stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=frame")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	seen := 0
	for {
		b.mu.Lock()
		changed, frame, current := b.changed, b.frame, b.frameSeq
		b.mu.Unlock()
		if current > seen && frame != nil {
			seen = current
			if _, err := fmt.Fprintf(w, "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", len(frame)); err != nil {
				return
			}
			if _, err := w.Write(frame); err != nil {
				return
			}
			fmt.Fprint(w, "\r\n")
			flusher.Flush()
		}
		select {
		case <-changed:
		case <-b.stopped:
			return
		case <-r.Context().Done():
			return
		}
	}
}
