package panel

// MAX login through the panel, as the MRTT app does it in a WebView: web.max.ru opens under the panel origin,
// its WebSocket goes out from this VPS, and the lab page reads the session from the page's localStorage.

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const maxWebOrigin = "https://web.max.ru"

var (
	maxRootRefRe = regexp.MustCompile(`((?:href|src)=")/([^/"])`)
	maxBaseRe    = regexp.MustCompile(`\bbase: ""`)
	maxWSHostRe  = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*\.oneme\.ru$`)
	// The web client's version sits next to its WebSocket address; the account record reports it like the client does.
	maxVersionRe = regexp.MustCompile("wss://api\\.oneme\\.ru/websocket`,\\w+=`([0-9.]{3,20})`")
	maxClient    = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

func maxLoginPrefix(base string) string {
	return strings.TrimSuffix(base, "/") + "/panel/max/login"
}

// The page's WebSocket to *.oneme.ru goes through the panel, which connects with the web.max.ru origin.
func maxLoginHook(prefix string) string {
	return `<script>(()=>{const P=` + jsonEscape(prefix) + `,W=window.WebSocket;` +
		`function S(u,p){try{const x=new URL(u,location.href);if(/(^|\.)oneme\.ru$/.test(x.hostname)){` +
		`u=(location.protocol==='https:'?'wss:':'ws:')+'//'+location.host+P+'/ws?h='+encodeURIComponent(x.hostname)+'&p='+encodeURIComponent(x.pathname+x.search)}}catch(e){}` +
		`return p===undefined?new W(u):new W(u,p)}S.prototype=W.prototype;S.CONNECTING=0;S.OPEN=1;S.CLOSING=2;S.CLOSED=3;window.WebSocket=S;` +
		`if(navigator.serviceWorker){navigator.serviceWorker.register=()=>Promise.reject(new Error('disabled'))}})();</script>`
}

func rewriteMaxHTML(body, prefix string) string {
	body = maxRootRefRe.ReplaceAllString(body, "${1}"+prefix+"/$2")
	body = strings.ReplaceAll(body, `import("/_app/`, `import("`+prefix+`/_app/`)
	body = maxBaseRe.ReplaceAllString(body, `base: `+jsonEscape(prefix))
	if loc := vkHeadTagRe.FindStringIndex(body); loc != nil {
		return body[:loc[1]] + maxLoginHook(prefix) + body[loc[1]:]
	}
	return maxLoginHook(prefix) + body
}

func (a *App) handleMaxLoginProxy(w http.ResponseWriter, r *http.Request) {
	if a.parseSession(r) == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	prefix := maxLoginPrefix(a.cfg.basePath())
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	if rest == "/ws" {
		maxWebSocketTunnel(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if rest == "" || strings.Contains(rest, "service-worker") {
		if rest == "" {
			http.Redirect(w, r, prefix+"/", http.StatusFound)
		} else {
			http.NotFound(w, r)
		}
		return
	}
	target := maxWebOrigin + rest
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Header.Set("User-Agent", r.Header.Get("User-Agent"))
	req.Header.Set("Accept", r.Header.Get("Accept"))
	req.Header.Set("Accept-Language", r.Header.Get("Accept-Language"))
	resp, err := maxClient.Do(req)
	if err != nil {
		http.Error(w, "web.max.ru недоступен с этой VPS: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if location := resp.Header.Get("Location"); location != "" {
		if next, err := url.Parse(location); err == nil && (next.Host == "" || next.Host == "web.max.ru") {
			http.Redirect(w, r, prefix+next.RequestURI(), resp.StatusCode)
			return
		}
	}
	for _, name := range []string{"Content-Type", "Cache-Control", "Last-Modified", "ETag"} {
		if value := resp.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.WriteString(w, rewriteMaxHTML(string(body), prefix))
		return
	}
	if strings.Contains(resp.Header.Get("Content-Type"), "javascript") && resp.ContentLength < 8<<20 {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if m := maxVersionRe.FindSubmatch(body); m != nil {
			body = append(body, []byte("\n;globalThis.__wdttMaxVersion="+jsonEscape(string(m[1]))+";\n")...)
			w.Header().Set("Cache-Control", "no-store")
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// Raw tunnel after the upgrade: the handshake is forwarded with the MAX origin, frames pass unchanged.
func maxWebSocketTunnel(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("h")
	path := r.URL.Query().Get("p")
	if !maxWSHostRe.MatchString(host) || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n ") ||
		!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket unsupported", http.StatusInternalServerError)
		return
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	upstream, err := tls.DialWithDialer(dialer, "tcp", host+":443", &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
	if err != nil {
		http.Error(w, "MAX недоступен с этой VPS", http.StatusBadGateway)
		return
	}
	var handshake strings.Builder
	fmt.Fprintf(&handshake, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: %s\r\n", path, host, maxWebOrigin)
	for _, name := range []string{"Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol", "User-Agent", "Accept-Language"} {
		if value := r.Header.Get(name); value != "" && !strings.ContainsAny(value, "\r\n") {
			fmt.Fprintf(&handshake, "%s: %s\r\n", name, value)
		}
	}
	handshake.WriteString("\r\n")
	if _, err := io.WriteString(upstream, handshake.String()); err != nil {
		upstream.Close()
		http.Error(w, "MAX недоступен с этой VPS", http.StatusBadGateway)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	go maxPipe(upstream, client, buffered.Reader)
	maxPipe(client, upstream, bufio.NewReader(upstream))
}

func maxPipe(dst, src net.Conn, reader *bufio.Reader) {
	_, _ = io.Copy(dst, reader)
	dst.Close()
	src.Close()
}
