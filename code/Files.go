package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/k-atusa/USAG-Lib/Opsec"
)

func init() {
	image.RegisterFormat("jpeg", "\xff\xd8", jpeg.Decode, jpeg.DecodeConfig)
	image.RegisterFormat("png", "\x89PNG\r\n\x1a\n", png.Decode, png.DecodeConfig)
	image.RegisterFormat("gif", "GIF", gif.Decode, gif.DecodeConfig)
}

type ProgressFn func(sent, total int64, speed float64)

type FileInfo struct {
	Name string
	Size int64
	PID  string
}

type FolderStats struct {
	Name       string
	PID        string
	KeyHex     string
	TotalFiles int
	TotalSize  int64
}

type FileStats struct {
	FolderName string
	FolderPID  string
	Name       string
	PID        string
	KeyHex     string
	OrigSize   int64
	EncSize    int64
	PadSize    int64
}

// ========== File Metadata & CRUD ==========

func (c *Client) ResolveFile(fileMap map[string][]byte, target string) (string, string, []byte, error) {
	if meta, exists := fileMap[target]; exists && len(meta) >= 52 {
		return target, c.ObjPID(meta[:KEY_BYTES]), meta, nil
	}
	for name, meta := range fileMap {
		if len(meta) >= KEY_BYTES && c.ObjPID(meta[:KEY_BYTES]) == target {
			return name, target, meta, nil
		}
	}
	return "", "", nil, fmt.Errorf("file '%s' not found (by name or PID)", target)
}

func (c *Client) GetFiles(folder string) (string, []byte, map[string][]byte, error) {
	_, fPid, fKey, err := c.ResolveFolder(folder)
	if err != nil {
		return "", nil, nil, err
	}

	resp, err := c.doReq(http.MethodGet, fmt.Sprintf("/api/storage/%s/names", fPid), nil, 0, nil)
	if err != nil {
		Bencrypt.Clear(fKey)
		return "", nil, nil, err
	}
	defer resp.Body.Close()

	fileMap := make(map[string][]byte)
	if resp.StatusCode == http.StatusOK {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			Bencrypt.Clear(fKey)
			return "", nil, nil, err
		}
		if len(body) > 0 {
			fileMap, err = decryptCfg(fKey, body)
			if err != nil {
				Bencrypt.Clear(fKey)
				return "", nil, nil, fmt.Errorf("failed to decrypt file list: %w", err)
			}
		}
	} else if resp.StatusCode != http.StatusNotFound {
		Bencrypt.Clear(fKey)
		return "", nil, nil, fmt.Errorf("failed to fetch files: HTTP %d", resp.StatusCode)
	}
	return fPid, fKey, fileMap, nil
}

func (c *Client) saveFiles(fPid string, fKey []byte, fileMap map[string][]byte) error {
	encMeta, err := encryptCfg(fKey, fileMap)
	if err != nil {
		return err
	}
	resp, err := c.doReq(http.MethodPost, fmt.Sprintf("/api/storage/%s/names", fPid), bytes.NewReader(encMeta), int64(len(encMeta)), map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UHash,
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to sync file metadata: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) ListFiles(folder string) ([]FileInfo, error) {
	_, fKey, fileMap, err := c.GetFiles(folder)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(fKey)
	defer clearKeyMap(fileMap)

	files := make([]FileInfo, 0, len(fileMap))
	for name, meta := range fileMap {
		if len(meta) < 52 {
			continue
		}
		files = append(files, FileInfo{
			Name: name,
			Size: int64(Opsec.DecodeInt(meta[44:52])),
			PID:  c.ObjPID(meta[:KEY_BYTES]),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

func (c *Client) InspectFolder(target string) (*FolderStats, error) {
	name, fPid, fKey, err := c.ResolveFolder(target)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(fKey)

	_, fKey2, fileMap, err := c.GetFiles(name)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(fKey2)
	defer clearKeyMap(fileMap)

	st := &FolderStats{Name: name, PID: fPid, KeyHex: fmt.Sprintf("%x", fKey)}
	for _, meta := range fileMap {
		if len(meta) >= 52 {
			st.TotalFiles++
			st.TotalSize += int64(Opsec.DecodeInt(meta[44:52]))
		}
	}
	return st, nil
}

func (c *Client) InspectFile(folder, file string) (*FileStats, error) {
	fldName, fPid, fKey, err := c.ResolveFolder(folder)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(fKey)

	_, fKey2, fileMap, err := c.GetFiles(fldName)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(fKey2)
	defer clearKeyMap(fileMap)

	fileName, pid, meta, err := c.ResolveFile(fileMap, file)
	if err != nil {
		return nil, err
	}
	key := meta[:KEY_BYTES]
	origSz := int64(Opsec.DecodeInt(meta[44:52]))

	smx := new(Bencrypt.SymMaster)
	if err := smx.Init("gcmx1", key[:32]); err != nil {
		return nil, err
	}
	encSz := smx.AfterSize(origSz)
	return &FileStats{
		FolderName: fldName,
		FolderPID:  fPid,
		Name:       fileName,
		PID:        pid,
		KeyHex:     fmt.Sprintf("%x", key),
		OrigSize:   origSz,
		EncSize:    encSz,
		PadSize:    Opsec.PadLen(encSz),
	}, nil
}

func (c *Client) UploadFile(folder, localPath string, onProg ProgressFn) error {
	stat, err := os.Stat(localPath)
	if err != nil {
		return fmt.Errorf("cannot access file: %w", err)
	}
	if stat.IsDir() {
		return fmt.Errorf("'%s' is a directory, use directory upload instead", localPath)
	}

	name := filepath.Base(localPath)
	origSz := stat.Size()

	fPid, fKey, fileMap, err := c.GetFiles(folder)
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(fKey)
	defer clearKeyMap(fileMap)

	key := Bencrypt.Random(KEY_BYTES)
	defer Bencrypt.Clear(key)
	pid := c.ObjPID(key)

	c.uploadThumb(fPid, pid, key, localPath)

	smx := new(Bencrypt.SymMaster)
	if err := smx.Init("gcmx1", key[:32]); err != nil {
		return err
	}
	encSz := smx.AfterSize(origSz)
	padSz := Opsec.PadLen(encSz)
	upSz := encSz + padSz

	tmp, err := os.CreateTemp("", "mediahub-up-*")
	if err != nil {
		return fmt.Errorf("failed to create temporary file: %w", err)
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()

	in, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := smx.EnFile(in, origSz, tmp); err != nil {
		return fmt.Errorf("encryption failed: %w", err)
	}
	if padSz > 0 {
		if err := Opsec.PadFile(tmp, padSz); err != nil {
			return fmt.Errorf("padding failed: %w", err)
		}
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}

	pr := NewProgressReader(tmp, upSz, onProg)
	resp, err := c.doReq(http.MethodPost, fmt.Sprintf("/api/media/%s/%s/dat", fPid, pid), pr, upSz, map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UHash,
	})
	if err != nil {
		return fmt.Errorf("upload network error: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upload rejected by server: HTTP %d", resp.StatusCode)
	}

	if onProg != nil {
		onProg(upSz, upSz, 0)
	}

	fileMap[name] = append(bytes.Clone(key), Opsec.EncodeInt(uint64(origSz), 8)...)
	return c.saveFiles(fPid, fKey, fileMap)
}

func (c *Client) DownloadFile(folder, file, outPath string, onProg ProgressFn) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return err
	}
	dst, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("failed to create destination file: %w", err)
	}
	defer dst.Close()

	return c.downloadToWriter(folder, file, dst, onProg)
}

func (c *Client) CatFile(folder, file string, dst io.Writer) error {
	return c.downloadToWriter(folder, file, dst, nil)
}

func (c *Client) downloadToWriter(folder, file string, dst io.Writer, onProg ProgressFn) error {
	fPid, fKey, fileMap, err := c.GetFiles(folder)
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(fKey)
	defer clearKeyMap(fileMap)

	_, pid, meta, err := c.ResolveFile(fileMap, file)
	if err != nil {
		return err
	}

	origSz := int64(Opsec.DecodeInt(meta[44:52]))
	smx := new(Bencrypt.SymMaster)
	if err := smx.Init("gcmx1", meta[:32]); err != nil {
		return err
	}
	ciphSz := smx.AfterSize(origSz)

	resp, err := c.doReq(http.MethodGet, fmt.Sprintf("/api/media/%s/%s/dat", fPid, pid), nil, 0, nil)
	if err != nil {
		return fmt.Errorf("download connection error: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	var src io.Reader = resp.Body
	if onProg != nil {
		src = NewProgressReader(resp.Body, ciphSz, onProg)
	}
	if err := smx.DeFile(src, ciphSz, dst); err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}
	if onProg != nil {
		onProg(origSz, origSz, 0)
	}
	return nil
}

func (c *Client) DeleteFile(folder, file string) error {
	fPid, fKey, fileMap, err := c.GetFiles(folder)
	if err != nil {
		return err
	}
	defer Bencrypt.Clear(fKey)
	defer clearKeyMap(fileMap)

	name, pid, _, err := c.ResolveFile(fileMap, file)
	if err != nil {
		return err
	}

	hdr := map[string]string{"X-User-Hash": c.UHash}
	for _, sfx := range []string{"/dat", "/thumb"} {
		if resp, err := c.doReq(http.MethodDelete, fmt.Sprintf("/api/media/%s/%s%s", fPid, pid, sfx), nil, 0, hdr); err == nil {
			resp.Body.Close()
		}
	}

	Bencrypt.Clear(fileMap[name])
	delete(fileMap, name)
	return c.saveFiles(fPid, fKey, fileMap)
}

func (c *Client) TrimFolder(folder string) (string, error) {
	fPid, fKey, fileMap, err := c.GetFiles(folder)
	if err != nil {
		return "", err
	}
	defer Bencrypt.Clear(fKey)
	defer clearKeyMap(fileMap)

	pids := make([]string, 0, len(fileMap))
	for _, meta := range fileMap {
		if len(meta) >= KEY_BYTES {
			pids = append(pids, c.ObjPID(meta[:KEY_BYTES]))
		}
	}

	payload, err := json.Marshal(map[string][]string{"pids": pids})
	if err != nil {
		return "", err
	}
	resp, err := c.doReq(http.MethodPost, "/api/trim/"+fPid, bytes.NewReader(payload), int64(len(payload)), map[string]string{
		"Content-Type": "application/json",
		"X-User-Hash":  c.UHash,
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("trim failed: HTTP %d: %s", resp.StatusCode, string(body))
	}
	return string(body), nil
}

func (c *Client) GetNotice() (string, error) {
	resp, err := c.doReq(http.MethodGet, "/api/notice", nil, 0, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to fetch notice: HTTP %d", resp.StatusCode)
	}

	var data struct {
		Notice string `json:"notice"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", err
	}
	return data.Notice, nil
}

// ========== Progress & Thumbnails ==========

type ProgressReader struct {
	r        io.Reader
	total    int64
	sent     int64
	start    time.Time
	lastTick time.Time
	onProg   ProgressFn
}

func NewProgressReader(r io.Reader, total int64, onProg ProgressFn) *ProgressReader {
	now := time.Now()
	return &ProgressReader{r: r, total: total, start: now, lastTick: now, onProg: onProg}
}

func (pr *ProgressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	if n > 0 {
		pr.sent += int64(n)
		now := time.Now()
		if pr.onProg != nil && (now.Sub(pr.lastTick) >= 100*time.Millisecond || pr.sent >= pr.total) {
			var speed float64
			if sec := now.Sub(pr.start).Seconds(); sec > 0 {
				speed = float64(pr.sent) / sec
			}
			pr.onProg(pr.sent, pr.total, speed)
			pr.lastTick = now
		}
	}
	return n, err
}

func (c *Client) uploadThumb(fPid, pid string, key []byte, localPath string) {
	thumb := genThumb(localPath)
	if len(thumb) == 0 {
		return
	}
	sm := new(Bencrypt.SymMaster)
	if err := sm.Init("gcm1", key[:32]); err != nil {
		return
	}
	enc, err := sm.EnBin(thumb)
	if err != nil {
		return
	}
	resp, err := c.doReq(http.MethodPost, fmt.Sprintf("/api/media/%s/%s/thumb", fPid, pid), bytes.NewReader(enc), int64(len(enc)), map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UHash,
	})
	if err == nil {
		resp.Body.Close()
	}
}

func genThumb(path string) []byte {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jpg", ".jpeg", ".png", ".gif":
	default:
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	img, _, err := image.Decode(f)
	if err != nil {
		return nil
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return nil
	}

	tw, th := 256, 256
	if ratio := float64(w) / float64(h); ratio >= 0.6666 && ratio <= 1.5 {
		if w >= h {
			th = max(1, int(256.0/ratio))
		} else {
			tw = max(1, int(256.0*ratio))
		}
	}

	dst := image.NewRGBA(image.Rect(0, 0, tw, th))
	for y := 0; y < th; y++ {
		for x := 0; x < tw; x++ {
			r, g, bl, a := img.At(b.Min.X+(x*w/tw), b.Min.Y+(y*h/th)).RGBA()
			dst.Set(x, y, color.RGBA{R: uint8(r >> 8), G: uint8(g >> 8), B: uint8(bl >> 8), A: uint8(a >> 8)})
		}
	}

	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: 70}); err != nil {
		return nil
	}
	return out.Bytes()
}
