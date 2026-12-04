package sharelink

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// The MRTT app's link format: AES-256-GCM under a fixed key, base64url(nonce || ciphertext).
var mrttKey = sha256.Sum256([]byte("mrtt-chiper-key"))

var mrttOrder = []string{"v", "name", "host", "peer", "password", "client", "workers", "dk", "sa", "binding"}

// MRTTLink builds an mrtt:// link from the connect query fields (v, host, peer, password, ...).
func MRTTLink(fields map[string]string) (string, error) {
	if fields["host"] == "" || fields["peer"] == "" {
		return "", fmt.Errorf("не указан адрес сервера MRTT")
	}
	keys := make([]string, 0, len(fields))
	for _, key := range mrttOrder {
		if _, ok := fields[key]; ok {
			keys = append(keys, key)
		}
	}
	var rest []string
	for key := range fields {
		known := false
		for _, k := range mrttOrder {
			known = known || k == key
		}
		if !known {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	parts := make([]string, 0, len(fields))
	for _, key := range append(keys, rest...) {
		parts = append(parts, key+"="+url.QueryEscape(fields[key]))
	}
	return "mrtt://" + mrttSeal("connect?"+strings.Join(parts, "&")), nil
}

func mrttSeal(text string) string {
	block, _ := aes.NewCipher(mrttKey[:])
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(text), nil))
}

// MRTTOpen decrypts an mrtt:// link back to its connect query.
func MRTTOpen(link string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(link), "mrtt://"))
	if err != nil || len(raw) < 28 {
		return "", fmt.Errorf("неверная ссылка MRTT")
	}
	block, _ := aes.NewCipher(mrttKey[:])
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, raw[:12], raw[12:], nil)
	if err != nil {
		return "", fmt.Errorf("неверная ссылка MRTT")
	}
	return string(plain), nil
}
