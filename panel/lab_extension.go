package panel

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
)

// The account lab's sign-in extension: the panel hands out a copy bound to its own address,
// so the real VK and MAX windows it opens give the account to this panel and to no other site.

//go:embed web/extension/*
var labExtensionFS embed.FS

// labExtensionZip builds wdtt-panel-login.zip for the panel at origin (scheme://host[:port]).
func labExtensionZip(origin string) ([]byte, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("некорректный адрес панели")
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	// Chrome match patterns carry no port; the scripts check the full origin themselves.
	match := u.Scheme + "://" + host + "/*"
	quoted, _ := json.Marshal(match)
	config, _ := json.Marshal(u.Scheme + "://" + u.Host)
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	err = fs.WalkDir(labExtensionFS, "web/extension", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := labExtensionFS.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, "/manifest.json") {
			data = bytes.ReplaceAll(data, []byte(`"__PANEL_MATCH__"`), quoted)
		}
		w, err := z.Create("wdtt-panel-login/" + strings.TrimPrefix(path, "web/extension/"))
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	})
	if err != nil {
		return nil, err
	}
	w, err := z.Create("wdtt-panel-login/config.js")
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(w, "// The panel this copy belongs to.\nconst WDTT_PANEL_ORIGIN = %s;\nconst WDTT_PANEL_MATCH = %s;\n", config, quoted)
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// handleLabExtension: GET ?origin=<the panel address as the browser sees it> downloads the extension.
func (a *App) handleLabExtension(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := labExtensionZip(r.URL.Query().Get("origin"))
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="wdtt-panel-login.zip"`)
	_, _ = w.Write(data)
}
