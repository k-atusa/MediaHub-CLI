package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/k-atusa/USAG-Lib/Bencode"
	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/k-atusa/USAG-Lib/Opsec"
)

const (
	PEPPER    = "_PROJECT_WHY_MEDIAHUB_PEPPER_2026_!@#$"
	KEY_BYTES = 44 // 32B AES key + 12B PID seed
)

type SessionCfg struct {
	URL   string `json:"server_url"`
	User  string `json:"username"`
	UHash string `json:"uhash"`
	Key   string `json:"ukey_hex"`
	Insec bool   `json:"insecure_tls"`
}

type FolderInfo struct {
	Name   string
	PID    string
	Prefix string
}

type Client struct {
	URL     string
	User    string
	Pass    string
	Insec   bool
	MemOnly bool
	UHash   string
	uKey    []byte            // masked via Bencrypt.Masker
	folders map[string][]byte // masked 44B folder keys
	http    *http.Client
	mask    *Bencrypt.Masker
}

func NewClient(url, user, pass string, insec bool) *Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insec}}
	return &Client{
		URL:     strings.TrimRight(url, "/"),
		User:    user,
		Pass:    pass,
		Insec:   insec,
		folders: make(map[string][]byte),
		http:    &http.Client{Transport: tr, Timeout: 0},
		mask:    Bencrypt.GetMasker(-1),
	}
}

func (c *Client) Configure(url string, insec bool) {
	if url != "" {
		c.URL = strings.TrimRight(url, "/")
	}
	if insec {
		c.Insec = true
		if tr, ok := c.http.Transport.(*http.Transport); ok {
			tr.TLSClientConfig.InsecureSkipVerify = true
		}
	}
}

// Clear wipes owned key material and credentials from memory.
func (c *Client) Clear() {
	Bencrypt.Clear(c.uKey)
	c.uKey = nil
	c.UHash = ""
	clearKeyMap(c.folders)
	c.Pass = ""
}

func (c *Client) UserPID(key []byte) string {
	return hex.EncodeToString(Bencrypt.SHA3256(key)[:16])
}

func (c *Client) ObjPID(key []byte) string {
	if len(key) < KEY_BYTES {
		return ""
	}
	return hex.EncodeToString(key[32:44])
}

func (c *Client) maskBytes(plain []byte) ([]byte, error) {
	if c.mask == nil {
		c.mask = Bencrypt.GetMasker(-1)
	}
	return c.mask.XOR(plain)
}

func (c *Client) SetAuth(uHash string, uKey []byte) error {
	masked, err := c.maskBytes(uKey)
	if err != nil {
		return err
	}
	Bencrypt.Clear(c.uKey)
	c.UHash = uHash
	c.uKey = masked
	return nil
}

func (c *Client) withUserKey(fn func([]byte) error) error {
	if len(c.uKey) == 0 {
		return errors.New("not authenticated")
	}
	key, err := c.maskBytes(c.uKey)
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(key)
	return fn(key)
}

// ========== Auth & Session ==========

func (c *Client) deriveCreds(pass string) (string, []byte, error) {
	salt := Bencrypt.SHA3256([]byte(c.User + PEPPER))
	pw := Bencode.NormPW(pass)
	defer Bencrypt.Clear(pw)

	hm := new(Bencrypt.HashMaster)
	if err := hm.Init("arg2st", 32, 32); err != nil {
		return "", nil, err
	}
	stKey, uKey, err := hm.KDF(pw, salt)
	defer Bencrypt.Clear(stKey)
	if err != nil {
		Bencrypt.Clear(uKey)
		return "", nil, err
	}
	return c.UserPID(stKey), uKey[:32], nil
}

func (c *Client) Auth() error {
	uHash, uKey, err := c.deriveCreds(c.Pass)
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(uKey)
	c.Pass = ""
	return c.SetAuth(uHash, uKey)
}

func (c *Client) ChangePassword(oldPw, newPw string) error {
	if c.User == "" || c.UHash == "" {
		return errors.New("not authenticated: run login first")
	}
	if oldPw == newPw {
		return errors.New("new password cannot be the same as current password")
	}

	oldHash, oldKey, err := c.deriveCreds(oldPw)
	Bencrypt.Clear(oldKey)
	if err != nil {
		return fmt.Errorf("current password verification failed: %w", err)
	}
	if oldHash != c.UHash {
		return errors.New("current password does not match active session")
	}

	if _, err := c.FetchFolders(); err != nil {
		return fmt.Errorf("failed to load current userdata: %w", err)
	}

	newHash, newKey, err := c.deriveCreds(newPw)
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(newKey)

	plainFolders, err := c.unmaskFolders()
	if err != nil {
		return err
	}
	defer clearKeyMap(plainFolders)

	enc, err := encryptCfg(newKey, plainFolders)
	if err != nil {
		return err
	}

	resp, err := c.doReq(http.MethodPost, "/api/userdata/"+newHash, bytes.NewReader(enc), int64(len(enc)), map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UHash,
		"X-Old-Hash":   c.UHash,
	})
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("password change rejected by server: HTTP %d", resp.StatusCode)
	}

	if newHash != c.UHash {
		if delResp, err := c.doReq(http.MethodDelete, "/api/userdata/"+c.UHash, nil, 0, map[string]string{
			"X-User-Hash": c.UHash,
		}); err == nil {
			delResp.Body.Close()
		}
	}

	if err := c.SetAuth(newHash, newKey); err != nil {
		return err
	}
	return c.SaveSession()
}

func ConfigFilePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".mediahub", "config.json"), nil
}

func (c *Client) SaveSession() error {
	if c.MemOnly {
		return nil
	}
	path, err := ConfigFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}

	var data []byte
	err = c.withUserKey(func(key []byte) error {
		cfg := SessionCfg{
			URL:   c.URL,
			User:  c.User,
			UHash: c.UHash,
			Key:   hex.EncodeToString(key),
			Insec: c.Insec,
		}
		var err error
		data, err = json.MarshalIndent(cfg, "", "  ")
		return err
	})
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(data)
	return os.WriteFile(path, data, 0600)
}

func LoadSavedSession() (*Client, error) {
	path, err := ConfigFilePath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("no active session: please run 'mediahub login' first")
		}
		return nil, err
	}
	defer Bencrypt.Clear(data)

	var cfg SessionCfg
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("corrupted session config: %w", err)
	}
	uKey, err := hex.DecodeString(cfg.Key)
	if err != nil {
		return nil, fmt.Errorf("invalid stored key: %w", err)
	}
	defer Bencrypt.Clear(uKey)

	c := NewClient(cfg.URL, cfg.User, "", cfg.Insec)
	if err := c.SetAuth(cfg.UHash, uKey); err != nil {
		return nil, err
	}
	return c, nil
}

func ClearSession() error {
	path, err := ConfigFilePath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ========== Folders & Share Tokens ==========

func (c *Client) FetchFolders() ([]FolderInfo, error) {
	if c.UHash == "" {
		return nil, errors.New("not authenticated: run login or auth first")
	}

	resp, err := c.doReq(http.MethodGet, "/api/userdata/"+c.UHash, nil, 0, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	clearKeyMap(c.folders)
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if len(body) > 0 {
			var plain map[string][]byte
			if err := c.withUserKey(func(key []byte) error {
				var decErr error
				plain, decErr = decryptCfg(key, body)
				return decErr
			}); err != nil {
				return nil, fmt.Errorf("failed to decrypt user data: %w", err)
			}
			defer clearKeyMap(plain)
			for name, fKey := range plain {
				masked, err := c.maskBytes(fKey)
				if err != nil {
					return nil, err
				}
				c.folders[name] = masked
			}
		}
	case http.StatusNotFound:
	default:
		return nil, fmt.Errorf("server error: HTTP %d", resp.StatusCode)
	}
	return c.FolderList()
}

func (c *Client) FolderList() ([]FolderInfo, error) {
	names := SortedKeys(c.folders)
	list := make([]FolderInfo, 0, len(names))
	for _, name := range names {
		fKey, err := c.maskBytes(c.folders[name])
		if err != nil {
			return nil, err
		}
		prefix := ""
		if len(fKey) > 0 {
			prefix = fmt.Sprintf("%x...", fKey[:min(6, len(fKey))])
		}
		list = append(list, FolderInfo{Name: name, PID: c.ObjPID(fKey), Prefix: prefix})
		Bencrypt.Clear(fKey)
	}
	return list, nil
}

func (c *Client) unmaskFolders() (map[string][]byte, error) {
	res := make(map[string][]byte, len(c.folders))
	for name, masked := range c.folders {
		plain, err := c.maskBytes(masked)
		if err != nil {
			clearKeyMap(res)
			return nil, err
		}
		res[name] = plain
	}
	return res, nil
}

func (c *Client) saveFolders() error {
	if c.UHash == "" {
		return errors.New("not authenticated")
	}
	plain, err := c.unmaskFolders()
	if err != nil {
		return err
	}
	defer clearKeyMap(plain)

	var enc []byte
	if err := c.withUserKey(func(key []byte) error {
		var encErr error
		enc, encErr = encryptCfg(key, plain)
		return encErr
	}); err != nil {
		return err
	}

	resp, err := c.doReq(http.MethodPost, "/api/userdata/"+c.UHash, bytes.NewReader(enc), int64(len(enc)), map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UHash,
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to save folders: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) CreateFolder(name string) error {
	if _, err := c.FetchFolders(); err != nil {
		return err
	}
	if _, exists := c.folders[name]; exists {
		return fmt.Errorf("folder '%s' already exists", name)
	}

	fKey := Bencrypt.Random(KEY_BYTES)
	defer Bencrypt.Clear(fKey)

	masked, err := c.maskBytes(fKey)
	if err != nil {
		return err
	}
	c.folders[name] = masked
	if err := c.saveFolders(); err != nil {
		return err
	}
	return c.saveFiles(c.ObjPID(fKey), fKey, map[string][]byte{})
}

func (c *Client) ResolveFolder(target string) (string, string, []byte, error) {
	if _, err := c.FetchFolders(); err != nil {
		return "", "", nil, err
	}
	if masked, exists := c.folders[target]; exists {
		fKey, err := c.maskBytes(masked)
		if err != nil {
			return "", "", nil, err
		}
		return target, c.ObjPID(fKey), fKey, nil
	}
	for name, masked := range c.folders {
		fKey, err := c.maskBytes(masked)
		if err != nil {
			return "", "", nil, err
		}
		if c.ObjPID(fKey) == target {
			return name, target, fKey, nil
		}
		Bencrypt.Clear(fKey)
	}
	return "", "", nil, fmt.Errorf("folder '%s' not found (by name or PID)", target)
}

func (c *Client) UnlinkFolder(target string) error {
	name, _, fKey, err := c.ResolveFolder(target)
	if err != nil {
		return err
	}
	Bencrypt.Clear(fKey)
	Bencrypt.Clear(c.folders[name])
	delete(c.folders, name)
	return c.saveFolders()
}

func (c *Client) DeleteFolder(target string) error {
	name, fPid, fKey, err := c.ResolveFolder(target)
	if err != nil {
		return err
	}
	Bencrypt.Clear(fKey)

	resp, err := c.doReq(http.MethodDelete, fmt.Sprintf("/api/storage/%s/names", fPid), nil, 0, map[string]string{
		"X-User-Hash": c.UHash,
	})
	if err != nil {
		return fmt.Errorf("failed to delete folder storage on server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to delete folder on server: HTTP %d", resp.StatusCode)
	}

	Bencrypt.Clear(c.folders[name])
	delete(c.folders, name)
	return c.saveFolders()
}

func (c *Client) ExportShare(target, pass string) (string, error) {
	if pass == "" {
		return "", errors.New("password cannot be empty")
	}
	name, _, fKey, err := c.ResolveFolder(target)
	if err != nil {
		return "", err
	}
	defer Bencrypt.Clear(fKey)

	op := new(Opsec.Opsec)
	op.Init()
	defer op.Clear()
	op.Smsg = name
	op.SmsgInfo = bytes.Clone(fKey)

	pw := Bencode.NormPW(pass)
	defer Bencrypt.Clear(pw)

	head, err := op.Encpw("arg2st", pw, nil)
	if err != nil {
		return "", err
	}
	return Bencode.Encode64(head, "#", 40, 10)
}

func (c *Client) ImportShare(token, pass string) (string, error) {
	if pass == "" || strings.TrimSpace(token) == "" {
		return "", errors.New("password and token cannot be empty")
	}

	raw, err := Bencode.Decode64(strings.TrimSpace(token), "#")
	if err != nil {
		return "", fmt.Errorf("invalid token encoding: %w", err)
	}

	op := new(Opsec.Opsec)
	defer op.Clear()
	if err := safeOpsecView(op, raw); err != nil {
		return "", fmt.Errorf("invalid share token header: %w", err)
	}

	pw := Bencode.NormPW(pass)
	defer Bencrypt.Clear(pw)
	if err := op.Decpw(pw, nil); err != nil {
		return "", fmt.Errorf("failed to decrypt share token: %w", err)
	}
	if op.Smsg == "" || len(op.SmsgInfo) == 0 {
		return "", errors.New("empty folder share payload")
	}

	if _, err := c.FetchFolders(); err != nil {
		return "", err
	}

	name := op.Smsg
	for n := 1; ; n++ {
		if _, exists := c.folders[name]; !exists {
			break
		}
		name = fmt.Sprintf("%s_%d", op.Smsg, n)
	}

	masked, err := c.maskBytes(op.SmsgInfo)
	if err != nil {
		return "", err
	}
	c.folders[name] = masked
	if err := c.saveFolders(); err != nil {
		return "", err
	}
	return name, nil
}

// ========== Shared Helpers ==========

func (c *Client) doReq(method, path string, body io.Reader, size int64, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(method, c.URL+path, body)
	if err != nil {
		return nil, err
	}
	if size > 0 {
		req.ContentLength = size
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connection error: %w", err)
	}
	return resp, nil
}

func SortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func clearKeyMap(m map[string][]byte) {
	for k, v := range m {
		Bencrypt.Clear(v)
		delete(m, k)
	}
}

func encryptCfg(key []byte, m map[string][]byte) ([]byte, error) {
	if len(key) < 32 {
		return nil, errors.New("encryption key too short")
	}
	raw, err := Opsec.EncodeCfg(m)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(raw)

	sm := new(Bencrypt.SymMaster)
	if err := sm.Init("gcm1", key[:32]); err != nil {
		return nil, err
	}
	return sm.EnBin(raw)
}

func decryptCfg(key []byte, data []byte) (map[string][]byte, error) {
	if len(key) < 32 {
		return nil, errors.New("decryption key too short")
	}
	sm := new(Bencrypt.SymMaster)
	if err := sm.Init("gcm1", key[:32]); err != nil {
		return nil, err
	}
	raw, err := sm.DeBin(data)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(raw)

	decoded := Opsec.DecodeCfg(raw)
	res := make(map[string][]byte, len(decoded))
	for k, v := range decoded {
		res[k] = bytes.Clone(v)
	}
	return res, nil
}

func safeOpsecView(op *Opsec.Opsec, raw []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("malformed opsec header")
		}
	}()
	op.View(raw)
	return nil
}
