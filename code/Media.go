package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/k-atusa/USAG-Lib/Opsec"
)

const (
	PLAIN_CHUNK_SIZE  = 1048576
	CIPHER_CHUNK_SIZE = PLAIN_CHUNK_SIZE + 16
	MAX_CHUNK_CACHE   = 32
)

var (
	rangeRegex       = regexp.MustCompile(`^bytes=(\d+)-(\d*)$`)
	rangeSuffixRegex = regexp.MustCompile(`^bytes=-(\d+)$`)
)

func init() {
	image.RegisterFormat("jpeg", "\xff\xd8", jpeg.Decode, jpeg.DecodeConfig)
	image.RegisterFormat("png", "\x89PNG\r\n\x1a\n", png.Decode, png.DecodeConfig)
	image.RegisterFormat("gif", "GIF", gif.Decode, gif.DecodeConfig)
}

type ProgressFunc func(sent, total int64, speed float64)

type FileInfo struct {
	Name string
	Size int64
	PID  string
	Key  []byte
}

// ========== File Metadata & CRUD ==========

func (c *Client) ResolveFile(fileMap map[string][]byte, target string) (string, string, []byte, error) {
	if meta, exists := fileMap[target]; exists && len(meta) >= 52 {
		return target, c.ObjectPID(meta[:KEY_TOTAL_LEN]), meta, nil
	}
	for name, meta := range fileMap {
		if len(meta) >= KEY_TOTAL_LEN && c.ObjectPID(meta[:KEY_TOTAL_LEN]) == target {
			return name, target, meta, nil
		}
	}
	return "", "", nil, fmt.Errorf("file '%s' not found (by name or PID)", target)
}

func (c *Client) GetFiles(folderTarget string) (string, []byte, map[string][]byte, error) {
	_, folderPID, folderKey, err := c.ResolveFolder(folderTarget)
	if err != nil {
		return "", nil, nil, err
	}

	resp, err := c.doRequest(http.MethodGet, fmt.Sprintf("/api/storage/%s/names", folderPID), nil, 0, nil)
	if err != nil {
		return "", nil, nil, err
	}
	defer resp.Body.Close()

	fileMap := make(map[string][]byte)
	if resp.StatusCode == http.StatusOK {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", nil, nil, err
		}
		if len(body) > 0 {
			fileMap, err = decryptCfg(folderKey, body)
			if err != nil {
				return "", nil, nil, fmt.Errorf("failed to decrypt file list: %w", err)
			}
		}
	} else if resp.StatusCode != http.StatusNotFound {
		return "", nil, nil, fmt.Errorf("failed to fetch files: HTTP %d", resp.StatusCode)
	}
	return folderPID, folderKey, fileMap, nil
}

func (c *Client) saveFiles(folderPID string, folderKey []byte, fileMap map[string][]byte) error {
	encMeta, err := encryptCfg(folderKey, fileMap)
	if err != nil {
		return err
	}
	resp, err := c.doRequest(http.MethodPost, fmt.Sprintf("/api/storage/%s/names", folderPID), bytes.NewReader(encMeta), int64(len(encMeta)), map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UserHash,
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

func (c *Client) ListFiles(folderName string) ([]FileInfo, error) {
	_, _, fileMap, err := c.GetFiles(folderName)
	if err != nil {
		return nil, err
	}

	files := make([]FileInfo, 0, len(fileMap))
	for name, meta := range fileMap {
		if len(meta) < 52 {
			continue
		}
		fileKey := meta[:KEY_TOTAL_LEN]
		files = append(files, FileInfo{
			Name: name,
			Size: int64(Opsec.DecodeInt(meta[44:52])),
			PID:  c.ObjectPID(fileKey),
			Key:  fileKey,
		})
	}
	return files, nil
}

func (c *Client) UploadFile(folderName, localPath string, onProgress ProgressFunc) error {
	stat, err := os.Stat(localPath)
	if err != nil {
		return fmt.Errorf("cannot access file: %w", err)
	}
	if stat.IsDir() {
		return fmt.Errorf("'%s' is a directory, use directory upload instead", localPath)
	}

	fileName := filepath.Base(localPath)
	origSize := stat.Size()

	folderPID, folderKey, fileMap, err := c.GetFiles(folderName)
	if err != nil {
		return err
	}

	fileKey := Bencrypt.Random(KEY_TOTAL_LEN)
	filePID := c.ObjectPID(fileKey)

	c.uploadThumbnail(folderPID, filePID, fileKey, localPath)

	smx := new(Bencrypt.SymMaster)
	if err := smx.Init("gcmx1", fileKey[:32]); err != nil {
		return err
	}
	encSize := smx.AfterSize(origSize)
	padSize := Opsec.PadLen(encSize)
	uploadSize := encSize + padSize

	tmpFile, err := os.CreateTemp("", "mediahub-up-*")
	if err != nil {
		return fmt.Errorf("failed to create temporary file: %w", err)
	}
	defer func() {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
	}()

	inFile, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer inFile.Close()

	if err := smx.EnFile(inFile, origSize, tmpFile); err != nil {
		return fmt.Errorf("encryption failed: %w", err)
	}
	if padSize > 0 {
		if err := Opsec.PadFile(tmpFile, padSize); err != nil {
			return fmt.Errorf("padding failed: %w", err)
		}
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return err
	}

	pr := NewProgressReader(tmpFile, uploadSize, onProgress)
	resp, err := c.doRequest(http.MethodPost, fmt.Sprintf("/api/media/%s/%s/dat", folderPID, filePID), pr, uploadSize, map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UserHash,
	})
	if err != nil {
		return fmt.Errorf("upload network error: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upload rejected by server: HTTP %d", resp.StatusCode)
	}

	if onProgress != nil {
		onProgress(uploadSize, uploadSize, 0)
	}

	fileMap[fileName] = append(fileKey, Opsec.EncodeInt(uint64(origSize), 8)...)
	return c.saveFiles(folderPID, folderKey, fileMap)
}

func (c *Client) DownloadFile(folderTarget, fileTarget, outPath string, onProgress ProgressFunc) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return err
	}
	destFile, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("failed to create destination file: %w", err)
	}
	defer destFile.Close()

	return c.downloadToWriter(folderTarget, fileTarget, destFile, onProgress)
}

func (c *Client) CatFile(folderTarget, fileTarget string, dst io.Writer) error {
	return c.downloadToWriter(folderTarget, fileTarget, dst, nil)
}

func (c *Client) downloadToWriter(folderTarget, fileTarget string, dst io.Writer, onProgress ProgressFunc) error {
	folderPID, _, fileMap, err := c.GetFiles(folderTarget)
	if err != nil {
		return err
	}
	_, filePID, meta, err := c.ResolveFile(fileMap, fileTarget)
	if err != nil {
		return err
	}

	fileKey := meta[:KEY_TOTAL_LEN]
	origSize := int64(Opsec.DecodeInt(meta[44:52]))

	smx := new(Bencrypt.SymMaster)
	if err := smx.Init("gcmx1", fileKey[:32]); err != nil {
		return err
	}
	cipherSize := smx.AfterSize(origSize)

	resp, err := c.doRequest(http.MethodGet, fmt.Sprintf("/api/media/%s/%s/dat", folderPID, filePID), nil, 0, nil)
	if err != nil {
		return fmt.Errorf("download connection error: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	var src io.Reader = resp.Body
	if onProgress != nil {
		src = NewProgressReader(resp.Body, cipherSize, onProgress)
	}
	if err := smx.DeFile(src, cipherSize, dst); err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}
	if onProgress != nil {
		onProgress(origSize, origSize, 0)
	}
	return nil
}

func (c *Client) DeleteFile(folderTarget, fileTarget string) error {
	folderPID, folderKey, fileMap, err := c.GetFiles(folderTarget)
	if err != nil {
		return err
	}
	fileName, filePID, _, err := c.ResolveFile(fileMap, fileTarget)
	if err != nil {
		return err
	}

	headers := map[string]string{"X-User-Hash": c.UserHash}
	for _, suffix := range []string{"/dat", "/thumb"} {
		if resp, err := c.doRequest(http.MethodDelete, fmt.Sprintf("/api/media/%s/%s%s", folderPID, filePID, suffix), nil, 0, headers); err == nil {
			resp.Body.Close()
		}
	}

	Bencrypt.Clear(fileMap[fileName])
	delete(fileMap, fileName)
	return c.saveFiles(folderPID, folderKey, fileMap)
}

func (c *Client) TrimFolder(folderName string) (string, error) {
	folderPID, _, fileMap, err := c.GetFiles(folderName)
	if err != nil {
		return "", err
	}

	pids := make([]string, 0, len(fileMap))
	for _, meta := range fileMap {
		if len(meta) >= KEY_TOTAL_LEN {
			pids = append(pids, c.ObjectPID(meta[:KEY_TOTAL_LEN]))
		}
	}

	payload, err := json.Marshal(map[string][]string{"pids": pids})
	if err != nil {
		return "", err
	}
	resp, err := c.doRequest(http.MethodPost, "/api/trim/"+folderPID, bytes.NewReader(payload), int64(len(payload)), map[string]string{
		"Content-Type": "application/json",
		"X-User-Hash":  c.UserHash,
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
	resp, err := c.doRequest(http.MethodGet, "/api/notice", nil, 0, nil)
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
	reader     io.Reader
	total      int64
	sent       int64
	startTime  time.Time
	lastUpdate time.Time
	onProgress ProgressFunc
}

func NewProgressReader(r io.Reader, total int64, onProgress ProgressFunc) *ProgressReader {
	now := time.Now()
	return &ProgressReader{reader: r, total: total, startTime: now, lastUpdate: now, onProgress: onProgress}
}

func (pr *ProgressReader) Read(p []byte) (int, error) {
	n, err := pr.reader.Read(p)
	if n > 0 {
		pr.sent += int64(n)
		now := time.Now()
		if pr.onProgress != nil && (now.Sub(pr.lastUpdate) >= 100*time.Millisecond || pr.sent >= pr.total) {
			elapsed := now.Sub(pr.startTime).Seconds()
			var speed float64
			if elapsed > 0 {
				speed = float64(pr.sent) / elapsed
			}
			pr.onProgress(pr.sent, pr.total, speed)
			pr.lastUpdate = now
		}
	}
	return n, err
}

func (c *Client) uploadThumbnail(folderPID, filePID string, fileKey []byte, localPath string) {
	thumb := generateThumb(localPath)
	if len(thumb) == 0 {
		return
	}
	sm := new(Bencrypt.SymMaster)
	if err := sm.Init("gcm1", fileKey[:32]); err != nil {
		return
	}
	enc, err := sm.EnBin(thumb)
	if err != nil {
		return
	}
	resp, err := c.doRequest(http.MethodPost, fmt.Sprintf("/api/media/%s/%s/thumb", folderPID, filePID), bytes.NewReader(enc), int64(len(enc)), map[string]string{
		"Content-Type": "application/octet-stream",
		"X-User-Hash":  c.UserHash,
	})
	if err == nil {
		resp.Body.Close()
	}
}

func generateThumb(filePath string) []byte {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".jpg", ".jpeg", ".png", ".gif":
	default:
		return nil
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer f.Close()

	img, _, err := image.Decode(f)
	if err != nil {
		return nil
	}
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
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
			r, g, b, a := img.At(bounds.Min.X+(x*w/tw), bounds.Min.Y+(y*h/th)).RGBA()
			dst.Set(x, y, color.RGBA{R: uint8(r >> 8), G: uint8(g >> 8), B: uint8(b >> 8), A: uint8(a >> 8)})
		}
	}

	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: 70}); err != nil {
		return nil
	}
	return out.Bytes()
}

// ========== StreamProxy ==========

type StreamProxy struct {
	server    *http.Server
	listener  net.Listener
	client    *Client
	folderPID string
	files     map[string][]byte
	port      int
	mu        sync.RWMutex

	ivCache    map[string][]byte
	chunkCache map[string][]byte
	cacheMu    sync.Mutex
}

func NewStreamProxy(client *Client, port int) *StreamProxy {
	return &StreamProxy{
		client:     client,
		files:      make(map[string][]byte),
		port:       port,
		ivCache:    make(map[string][]byte),
		chunkCache: make(map[string][]byte),
	}
}

func (sp *StreamProxy) UpdateContext(folderPID string, fileMap map[string][]byte) {
	sp.mu.Lock()
	sp.folderPID = folderPID
	clearKeyMap(sp.files)
	sp.files = make(map[string][]byte, len(fileMap))
	for k, v := range fileMap {
		sp.files[k] = bytes.Clone(v)
	}
	sp.mu.Unlock()

	sp.cacheMu.Lock()
	sp.ivCache = make(map[string][]byte)
	sp.chunkCache = make(map[string][]byte)
	sp.cacheMu.Unlock()
}

func (sp *StreamProxy) Start() (int, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sp.port))
	if err != nil && sp.port != 0 {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return 0, err
	}
	sp.listener = ln
	sp.port = ln.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/stream/", sp.handleStream)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	sp.server = &http.Server{Handler: corsMiddleware(mux)}
	go func() { _ = sp.server.Serve(ln) }()
	return sp.port, nil
}

func (sp *StreamProxy) Stop() error {
	if sp.server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return sp.server.Shutdown(ctx)
}

func (sp *StreamProxy) StreamURL(folderPID, fileName string) string {
	return fmt.Sprintf("http://127.0.0.1:%d/stream/%s/%s", sp.port, folderPID, url.PathEscape(fileName))
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Range")
		w.Header().Set("Access-Control-Expose-Headers", "Content-Range, Content-Length, Accept-Ranges")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (sp *StreamProxy) handleStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	folderPID, rawName, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/stream/"), "/")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	targetName, err := url.PathUnescape(rawName)
	if err != nil {
		targetName = rawName
	}

	meta, fileName, found := sp.lookupFile(folderPID, targetName)
	if !found || len(meta) < 52 {
		http.Error(w, "File Not Found", http.StatusNotFound)
		return
	}

	fileKey := meta[:KEY_TOTAL_LEN]
	aesKey := fileKey[:32]
	origSize := int64(Opsec.DecodeInt(meta[44:52]))
	filePID := sp.client.ObjectPID(fileKey)

	start, end, isPartial := parseRange(r.Header.Get("Range"), origSize)
	if start > end || start >= origSize {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", origSize))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	w.Header().Set("Content-Type", detectMIME(fileName))
	w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", "no-store")
	if isPartial {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, origSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	if r.Method == http.MethodHead {
		return
	}

	globalIV, err := sp.getGlobalIV(folderPID, filePID)
	if err != nil {
		return
	}

	firstChunk, lastChunk := int(start/PLAIN_CHUNK_SIZE), int(end/PLAIN_CHUNK_SIZE)
	for chunkIdx := firstChunk; chunkIdx <= lastChunk; chunkIdx++ {
		chunk, err := sp.getDecryptedChunk(folderPID, filePID, aesKey, origSize, uint64(chunkIdx), globalIV)
		if err != nil || len(chunk) == 0 {
			break
		}
		base := int64(chunkIdx) * PLAIN_CHUNK_SIZE
		sliceStart := max(start, base) - base
		sliceEnd := min(end, base+int64(len(chunk))-1) - base
		if sliceStart <= sliceEnd && sliceStart >= 0 && sliceEnd < int64(len(chunk)) {
			if _, err := w.Write(chunk[sliceStart : sliceEnd+1]); err != nil {
				break
			}
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}
	}
}

func (sp *StreamProxy) lookupFile(folderPID, target string) ([]byte, string, bool) {
	sp.mu.RLock()
	defer sp.mu.RUnlock()

	if sp.folderPID != folderPID {
		return nil, "", false
	}
	if meta, ok := sp.files[target]; ok {
		return meta, target, true
	}
	for name, meta := range sp.files {
		if len(meta) >= KEY_TOTAL_LEN && sp.client.ObjectPID(meta[:KEY_TOTAL_LEN]) == target {
			return meta, name, true
		}
	}
	return nil, "", false
}

func parseRange(header string, total int64) (int64, int64, bool) {
	start, end := int64(0), total-1
	if header == "" {
		return start, end, false
	}
	if m := rangeRegex.FindStringSubmatch(header); len(m) == 3 {
		start, _ = strconv.ParseInt(m[1], 10, 64)
		if m[2] != "" {
			end, _ = strconv.ParseInt(m[2], 10, 64)
		}
		return start, end, true
	}
	if m := rangeSuffixRegex.FindStringSubmatch(header); len(m) == 2 {
		suffixLen, _ := strconv.ParseInt(m[1], 10, 64)
		return max(int64(0), total-suffixLen), end, true
	}
	return start, end, false
}

func (sp *StreamProxy) getGlobalIV(folderPID, filePID string) ([]byte, error) {
	cacheKey := folderPID + "_" + filePID
	sp.cacheMu.Lock()
	if iv, ok := sp.ivCache[cacheKey]; ok {
		sp.cacheMu.Unlock()
		return iv, nil
	}
	sp.cacheMu.Unlock()

	resp, err := sp.client.doRequest(http.MethodGet, fmt.Sprintf("/api/media/%s/%s/dat", folderPID, filePID), nil, 0, map[string]string{
		"Range": "bytes=0-11",
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("failed to fetch IV: HTTP %d", resp.StatusCode)
	}

	iv := make([]byte, 12)
	if _, err := io.ReadFull(resp.Body, iv); err != nil {
		return nil, err
	}

	sp.cacheMu.Lock()
	sp.ivCache[cacheKey] = iv
	sp.cacheMu.Unlock()
	return iv, nil
}

func (sp *StreamProxy) getDecryptedChunk(folderPID, filePID string, aesKey []byte, origSize int64, idx uint64, globalIV []byte) ([]byte, error) {
	cacheKey := fmt.Sprintf("%s_%s_%d", folderPID, filePID, idx)
	sp.cacheMu.Lock()
	if plain, ok := sp.chunkCache[cacheKey]; ok {
		sp.cacheMu.Unlock()
		return plain, nil
	}
	sp.cacheMu.Unlock()

	offset := 12 + int64(idx)*CIPHER_CHUNK_SIZE
	plainLen := min(int64(PLAIN_CHUNK_SIZE), origSize-int64(idx)*PLAIN_CHUNK_SIZE)
	cipherLen := int(plainLen) + 16
	endOffset := offset + int64(cipherLen) - 1

	resp, err := sp.client.doRequest(http.MethodGet, fmt.Sprintf("/api/media/%s/%s/dat", folderPID, filePID), nil, 0, map[string]string{
		"Range": fmt.Sprintf("bytes=%d-%d", offset, endOffset),
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("failed to fetch chunk: HTTP %d", resp.StatusCode)
	}

	// Build [chunkIV 12B][ciphertext] so Bencrypt.SymMaster("gcm1") decrypts in one pass.
	buf := make([]byte, 12+cipherLen)
	copy(buf[:12], globalIV)
	var counter [8]byte
	binary.LittleEndian.PutUint64(counter[:], idx)
	for i := 0; i < 8; i++ {
		buf[4+i] ^= counter[i]
	}
	if _, err := io.ReadFull(resp.Body, buf[12:]); err != nil {
		return nil, err
	}

	sm := new(Bencrypt.SymMaster)
	if err := sm.Init("gcm1", aesKey); err != nil {
		return nil, err
	}
	plain, err := sm.DeBin(buf)
	if err != nil {
		return nil, err
	}

	sp.cacheMu.Lock()
	if len(sp.chunkCache) > MAX_CHUNK_CACHE {
		for k := range sp.chunkCache {
			delete(sp.chunkCache, k)
			break
		}
	}
	sp.chunkCache[cacheKey] = plain
	sp.cacheMu.Unlock()
	return plain, nil
}

func detectMIME(fileName string) string {
	ext := strings.ToLower(filepath.Ext(fileName))
	switch ext {
	case ".mp4", ".mov":
		return "video/mp4"
	case ".webm":
		return "video/webm"
	case ".mkv":
		return "video/x-matroska"
	case ".avi":
		return "video/x-msvideo"
	case ".mp3":
		return "audio/mpeg"
	case ".flac":
		return "audio/flac"
	case ".wav":
		return "audio/wav"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".svg":
		return "image/svg+xml"
	case ".pdf":
		return "application/pdf"
	case ".txt":
		return "text/plain; charset=utf-8"
	default:
		if m := mime.TypeByExtension(ext); m != "" {
			return m
		}
		return "application/octet-stream"
	}
}
