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
	"strings"

	"github.com/k-atusa/USAG-Lib/Bencode"
	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/k-atusa/USAG-Lib/Opsec"
)

const (
	PEPPER        = "_PROJECT_WHY_MEDIAHUB_PEPPER_2026_!@#$"
	KEY_TOTAL_LEN = 44 // 32B AES key + 12B PID seed
)

// ========== Client Lifecycle ==========

type SessionConfig struct {
	ServerURL   string `json:"server_url"`
	Username    string `json:"username"`
	UserHash    string `json:"uhash"`
	UserKeyHex  string `json:"ukey_hex"`
	InsecureTLS bool   `json:"insecure_tls"`
}

type Client struct {
	ServerURL   string
	Username    string
	Password    string
	InsecureTLS bool
	UserHash    string
	UserKey     []byte
	Folders     map[string][]byte
	HTTPClient  *http.Client
}

func NewClient(serverURL, username, password string, insecureTLS bool) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureTLS},
	}
	return &Client{
		ServerURL:   strings.TrimRight(serverURL, "/"),
		Username:    username,
		Password:    password,
		InsecureTLS: insecureTLS,
		Folders:     make(map[string][]byte),
		HTTPClient:  &http.Client{Transport: tr, Timeout: 0},
	}
}

// Clear zeroes owned key material from memory.
func (c *Client) Clear() {
	Bencrypt.Clear(c.UserKey)
	c.UserKey = nil
	clearKeyMap(c.Folders)
	c.Password = ""
}

func (c *Client) UserPID(key []byte) string {
	return hex.EncodeToString(Bencrypt.SHA3256(key)[:16])
}

func (c *Client) ObjectPID(key []byte) string {
	if len(key) < KEY_TOTAL_LEN {
		return ""
	}
	return hex.EncodeToString(key[32:44])
}

func (c *Client) SetAuth(userHash string, userKey []byte) {
	Bencrypt.Clear(c.UserKey)
	c.UserHash = userHash
	c.UserKey = bytes.Clone(userKey)
}

// ========== Auth & Session ==========

func (c *Client) deriveCreds(password string) (string, []byte, error) {
	salt := Bencrypt.SHA3256([]byte(c.Username + PEPPER))
	pw := Bencode.NormPW(password)
	defer Bencrypt.Clear(pw)

	hm := new(Bencrypt.HashMaster)
	if err := hm.Init("arg2st", 32, 32); err != nil {
		return "", nil, err
	}
	storeKey, userKey, err := hm.KDF(pw, salt)
	defer Bencrypt.Clear(storeKey)
	if err != nil {
		Bencrypt.Clear(userKey)
		return "", nil, err
	}
	return c.UserPID(storeKey), userKey[:32], nil
}

func (c *Client) Auth() error {
	userHash, userKey, err := c.deriveCreds(c.Password)
	if err != nil {
		return err
	}
	c.SetAuth(userHash, userKey)
	Bencrypt.Clear(userKey)
	c.Password = ""
	return nil
}

func (c *Client) ChangePassword(oldPassword, newPassword string) error {
	if c.Username == "" || c.UserHash == "" {
		return errors.New("not authenticated: run login first")
	}

	oldHash, oldKey, err := c.deriveCreds(oldPassword)
	Bencrypt.Clear(oldKey)
	if err != nil {
		return fmt.Errorf("current password verification failed: %w", err)
	}
	if oldHash != c.UserHash {
		return errors.New("current password does not match active session")
	}

	if _, err := c.FetchFolders(); err != nil {
		return fmt.Errorf("failed to load current userdata: %w", err)
	}

	newHash, newKey, err := c.deriveCreds(newPassword)
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(newKey)

	encData, err := encryptCfg(newKey, c.Folders)
	if err != nil {
		return err
	}

	resp, err := c.doRequest(http.MethodPost, "/api/userdata/"+newHash, bytes.NewReader(encData), int64(len(encData)), map[string]string{
		"Content-Type": "application/octet-stream",
		"X-Old-Hash":   c.UserHash,
	})
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("password change rejected by server: HTTP %d", resp.StatusCode)
	}

	if delResp, err := c.doRequest(http.MethodDelete, "/api/userdata/"+c.UserHash, nil, 0, nil); err == nil {
		delResp.Body.Close()
	}

	c.SetAuth(newHash, newKey)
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
	cfgPath, err := ConfigFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
		return err
	}

	cfg := SessionConfig{
		ServerURL:   c.ServerURL,
		Username:    c.Username,
		UserHash:    c.UserHash,
		UserKeyHex:  hex.EncodeToString(c.UserKey),
		InsecureTLS: c.InsecureTLS,
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(data)
	return os.WriteFile(cfgPath, data, 0600)
}

func LoadSavedSession() (*Client, error) {
	cfgPath, err := ConfigFilePath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("no active session: please run 'mediahub login' first")
		}
		return nil, err
	}
	defer Bencrypt.Clear(data)

	var cfg SessionConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("corrupted session config: %w", err)
	}
	userKey, err := hex.DecodeString(cfg.UserKeyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid stored key: %w", err)
	}
	defer Bencrypt.Clear(userKey)

	client := NewClient(cfg.ServerURL, cfg.Username, "", cfg.InsecureTLS)
	client.SetAuth(cfg.UserHash, userKey)
	return client, nil
}

func ClearSession() error {
	cfgPath, err := ConfigFilePath()
	if err != nil {
		return err
	}
	if err := os.Remove(cfgPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ========== Folders & Share Tokens ==========

func (c *Client) FetchFolders() (map[string][]byte, error) {
	if c.UserHash == "" {
		return nil, errors.New("not authenticated: run login or auth first")
	}

	resp, err := c.doRequest(http.MethodGet, "/api/userdata/"+c.UserHash, nil, 0, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	clearKeyMap(c.Folders)
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if len(body) > 0 {
			folders, err := decryptCfg(c.UserKey, body)
			if err != nil {
				return nil, fmt.Errorf("failed to decrypt user data: %w", err)
			}
			c.Folders = folders
		}
	case http.StatusNotFound:
	default:
		return nil, fmt.Errorf("server error: HTTP %d", resp.StatusCode)
	}
	return c.Folders, nil
}

func (c *Client) saveFolders() error {
	if c.UserHash == "" {
		return errors.New("not authenticated")
	}
	encData, err := encryptCfg(c.UserKey, c.Folders)
	if err != nil {
		return err
	}
	resp, err := c.doRequest(http.MethodPost, "/api/userdata/"+c.UserHash, bytes.NewReader(encData), int64(len(encData)), map[string]string{
		"Content-Type": "application/octet-stream",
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
	if _, exists := c.Folders[name]; exists {
		return fmt.Errorf("folder '%s' already exists", name)
	}

	folderKey := Bencrypt.Random(KEY_TOTAL_LEN)
	c.Folders[name] = folderKey
	if err := c.saveFolders(); err != nil {
		return err
	}
	return c.saveFiles(c.ObjectPID(folderKey), folderKey, map[string][]byte{})
}

func (c *Client) ResolveFolder(target string) (string, string, []byte, error) {
	if _, err := c.FetchFolders(); err != nil {
		return "", "", nil, err
	}
	if folderKey, exists := c.Folders[target]; exists {
		return target, c.ObjectPID(folderKey), folderKey, nil
	}
	for name, folderKey := range c.Folders {
		if c.ObjectPID(folderKey) == target {
			return name, target, folderKey, nil
		}
	}
	return "", "", nil, fmt.Errorf("folder '%s' not found (by name or PID)", target)
}

func (c *Client) UnlinkFolder(target string) error {
	name, _, _, err := c.ResolveFolder(target)
	if err != nil {
		return err
	}
	Bencrypt.Clear(c.Folders[name])
	delete(c.Folders, name)
	return c.saveFolders()
}

func (c *Client) DeleteFolder(target string) error {
	name, folderPID, _, err := c.ResolveFolder(target)
	if err != nil {
		return err
	}

	resp, err := c.doRequest(http.MethodDelete, fmt.Sprintf("/api/storage/%s/names", folderPID), nil, 0, map[string]string{
		"X-User-Hash": c.UserHash,
	})
	if err != nil {
		return fmt.Errorf("failed to delete folder storage on server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to delete folder on server: HTTP %d", resp.StatusCode)
	}

	Bencrypt.Clear(c.Folders[name])
	delete(c.Folders, name)
	return c.saveFolders()
}

func (c *Client) ExportShare(target, password string) (string, error) {
	if password == "" {
		return "", errors.New("password cannot be empty")
	}
	name, _, folderKey, err := c.ResolveFolder(target)
	if err != nil {
		return "", err
	}

	op := new(Opsec.Opsec)
	op.Init()
	defer op.Clear()
	op.Smsg = name
	op.SmsgInfo = bytes.Clone(folderKey)

	pw := Bencode.NormPW(password)
	defer Bencrypt.Clear(pw)

	head, err := op.Encpw("arg2st", pw, nil)
	if err != nil {
		return "", err
	}
	return Bencode.Encode64(head, "#", 40, 10)
}

func (c *Client) ImportShare(tokenText, password string) (string, error) {
	if password == "" || strings.TrimSpace(tokenText) == "" {
		return "", errors.New("password and token cannot be empty")
	}

	raw, err := Bencode.Decode64(strings.TrimSpace(tokenText), "#")
	if err != nil {
		return "", fmt.Errorf("invalid token encoding: %w", err)
	}

	op := new(Opsec.Opsec)
	defer op.Clear()
	if err := safeOpsecView(op, raw); err != nil {
		return "", fmt.Errorf("invalid share token header: %w", err)
	}

	pw := Bencode.NormPW(password)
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

	targetName := op.Smsg
	for counter := 1; ; counter++ {
		if _, exists := c.Folders[targetName]; !exists {
			break
		}
		targetName = fmt.Sprintf("%s_%d", op.Smsg, counter)
	}

	c.Folders[targetName] = bytes.Clone(op.SmsgInfo)
	if err := c.saveFolders(); err != nil {
		return "", err
	}
	return targetName, nil
}

// ========== Shared Helpers ==========

func (c *Client) doRequest(method, path string, body io.Reader, contentLen int64, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(method, c.ServerURL+path, body)
	if err != nil {
		return nil, err
	}
	if contentLen > 0 {
		req.ContentLength = contentLen
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connection error: %w", err)
	}
	return resp, nil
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
