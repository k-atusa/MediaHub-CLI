package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/k-atusa/USAG-Lib/Opsec"
)

const (
	PLAIN_CHUNK  = 1048576
	CIPHER_CHUNK = PLAIN_CHUNK + 16
	MAX_CACHE    = 32
)

var (
	rangeRe       = regexp.MustCompile(`^bytes=(\d+)-(\d*)$`)
	rangeSuffixRe = regexp.MustCompile(`^bytes=-(\d+)$`)
)

type proxyEntry struct {
	pid       string
	maskedKey []byte // 32B AES key masked via Bencrypt.Masker
	origSize  int64
}

type StreamProxy struct {
	srv     *http.Server
	ln      net.Listener
	client  *Client
	fPid    string
	files   map[string]proxyEntry
	port    int
	mu      sync.RWMutex
	mask    *Bencrypt.Masker
	ivCache map[string][]byte
	chunks  map[string][]byte
	cacheMu sync.Mutex
}

func NewStreamProxy(client *Client, port int) *StreamProxy {
	return &StreamProxy{
		client:  client,
		files:   make(map[string]proxyEntry),
		port:    port,
		mask:    Bencrypt.GetMasker(-1),
		ivCache: make(map[string][]byte),
		chunks:  make(map[string][]byte),
	}
}

// UpdateContext replaces proxy metadata and masks resting file keys in RAM.
func (sp *StreamProxy) UpdateContext(fPid string, fileMap map[string][]byte) {
	next := make(map[string]proxyEntry, len(fileMap))
	for name, meta := range fileMap {
		if len(meta) < 52 {
			continue
		}
		masked, err := sp.mask.XOR(meta[:32])
		if err != nil {
			continue
		}
		next[name] = proxyEntry{
			pid:       sp.client.ObjPID(meta[:KEY_BYTES]),
			maskedKey: masked,
			origSize:  int64(Opsec.DecodeInt(meta[44:52])),
		}
	}

	sp.mu.Lock()
	sp.fPid = fPid
	for _, e := range sp.files {
		Bencrypt.Clear(e.maskedKey)
	}
	sp.files = next
	sp.mu.Unlock()

	sp.cacheMu.Lock()
	sp.ivCache = make(map[string][]byte)
	for _, ch := range sp.chunks {
		Bencrypt.Clear(ch)
	}
	sp.chunks = make(map[string][]byte)
	sp.cacheMu.Unlock()
}

// LoadFolder fetches folder file metadata, updates proxy context, and returns sorted file names.
func (sp *StreamProxy) LoadFolder(folder string) (string, []string, error) {
	fPid, fKey, fileMap, err := sp.client.GetFiles(folder)
	if err != nil {
		return "", nil, err
	}
	defer Bencrypt.Clear(fKey)
	defer clearKeyMap(fileMap)

	sp.UpdateContext(fPid, fileMap)
	names := SortedKeys(fileMap)
	sort.Strings(names)
	return fPid, names, nil
}

func (sp *StreamProxy) Start() (int, error) {
	if sp.srv != nil {
		return sp.port, nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sp.port))
	if err != nil && sp.port != 0 {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return 0, err
	}
	sp.ln = ln
	sp.port = ln.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/stream/", sp.handleStream)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	sp.srv = &http.Server{Handler: corsMiddleware(mux)}
	go func() { _ = sp.srv.Serve(ln) }()
	return sp.port, nil
}

func (sp *StreamProxy) Stop() error {
	sp.mu.Lock()
	for _, e := range sp.files {
		Bencrypt.Clear(e.maskedKey)
	}
	sp.files = make(map[string]proxyEntry)
	sp.mu.Unlock()

	sp.cacheMu.Lock()
	for _, ch := range sp.chunks {
		Bencrypt.Clear(ch)
	}
	sp.chunks = make(map[string][]byte)
	sp.cacheMu.Unlock()

	if sp.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := sp.srv.Shutdown(ctx)
	sp.srv = nil
	return err
}

func (sp *StreamProxy) StreamURL(fPid, fileName string) string {
	return fmt.Sprintf("http://127.0.0.1:%d/stream/%s/%s", sp.port, fPid, url.PathEscape(fileName))
}

// ========== HTTP Stream Handler ==========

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

	fPid, rawName, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/stream/"), "/")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	target, err := url.PathUnescape(rawName)
	if err != nil {
		target = rawName
	}

	entry, fileName, found := sp.lookup(fPid, target)
	if !found {
		http.Error(w, "File Not Found", http.StatusNotFound)
		return
	}

	start, end, partial := parseRange(r.Header.Get("Range"), entry.origSize)
	if start > end || start >= entry.origSize {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", entry.origSize))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	w.Header().Set("Content-Type", detectMIME(fileName))
	w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", "no-store")
	if partial {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, entry.origSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	if r.Method == http.MethodHead {
		return
	}

	gIV, err := sp.getGlobalIV(fPid, entry.pid)
	if err != nil {
		return
	}

	first, last := int(start/PLAIN_CHUNK), int(end/PLAIN_CHUNK)
	for idx := first; idx <= last; idx++ {
		chunk, err := sp.getChunk(fPid, entry, uint64(idx), gIV)
		if err != nil || len(chunk) == 0 {
			break
		}
		base := int64(idx) * PLAIN_CHUNK
		s := max(start, base) - base
		e := min(end, base+int64(len(chunk))-1) - base
		if s <= e && s >= 0 && e < int64(len(chunk)) {
			if _, err := w.Write(chunk[s : e+1]); err != nil {
				break
			}
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}
	}
}

func (sp *StreamProxy) lookup(fPid, target string) (proxyEntry, string, bool) {
	sp.mu.RLock()
	defer sp.mu.RUnlock()

	if sp.fPid != fPid {
		return proxyEntry{}, "", false
	}
	if e, ok := sp.files[target]; ok {
		return e, target, true
	}
	for name, e := range sp.files {
		if e.pid == target {
			return e, name, true
		}
	}
	return proxyEntry{}, "", false
}

func parseRange(hdr string, total int64) (int64, int64, bool) {
	start, end := int64(0), total-1
	if hdr == "" {
		return start, end, false
	}
	if m := rangeRe.FindStringSubmatch(hdr); len(m) == 3 {
		start, _ = strconv.ParseInt(m[1], 10, 64)
		if m[2] != "" {
			end, _ = strconv.ParseInt(m[2], 10, 64)
		}
		return start, end, true
	}
	if m := rangeSuffixRe.FindStringSubmatch(hdr); len(m) == 2 {
		suf, _ := strconv.ParseInt(m[1], 10, 64)
		return max(int64(0), total-suf), end, true
	}
	return start, end, false
}

func (sp *StreamProxy) getGlobalIV(fPid, pid string) ([]byte, error) {
	cKey := fPid + "_" + pid
	sp.cacheMu.Lock()
	if iv, ok := sp.ivCache[cKey]; ok {
		sp.cacheMu.Unlock()
		return iv, nil
	}
	sp.cacheMu.Unlock()

	resp, err := sp.client.doReq(http.MethodGet, fmt.Sprintf("/api/media/%s/%s/dat", fPid, pid), nil, 0, map[string]string{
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
	sp.ivCache[cKey] = iv
	sp.cacheMu.Unlock()
	return iv, nil
}

func (sp *StreamProxy) getChunk(fPid string, entry proxyEntry, idx uint64, gIV []byte) ([]byte, error) {
	cKey := fmt.Sprintf("%s_%s_%d", fPid, entry.pid, idx)
	sp.cacheMu.Lock()
	if plain, ok := sp.chunks[cKey]; ok {
		sp.cacheMu.Unlock()
		return plain, nil
	}
	sp.cacheMu.Unlock()

	off := 12 + int64(idx)*CIPHER_CHUNK
	pLen := min(int64(PLAIN_CHUNK), entry.origSize-int64(idx)*PLAIN_CHUNK)
	cLen := int(pLen) + 16
	endOff := off + int64(cLen) - 1

	resp, err := sp.client.doReq(http.MethodGet, fmt.Sprintf("/api/media/%s/%s/dat", fPid, entry.pid), nil, 0, map[string]string{
		"Range": fmt.Sprintf("bytes=%d-%d", off, endOff),
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("failed to fetch chunk: HTTP %d", resp.StatusCode)
	}

	buf := make([]byte, 12+cLen)
	copy(buf[:12], gIV)
	var cnt [8]byte
	binary.LittleEndian.PutUint64(cnt[:], idx)
	for i := 0; i < 8; i++ {
		buf[4+i] ^= cnt[i]
	}
	if _, err := io.ReadFull(resp.Body, buf[12:]); err != nil {
		return nil, err
	}

	aesKey, err := sp.mask.XOR(entry.maskedKey)
	if err != nil {
		return nil, err
	}
	defer Bencrypt.Clear(aesKey)

	sm := new(Bencrypt.SymMaster)
	if err := sm.Init("gcm1", aesKey); err != nil {
		return nil, err
	}
	plain, err := sm.DeBin(buf)
	if err != nil {
		return nil, err
	}

	sp.cacheMu.Lock()
	if len(sp.chunks) > MAX_CACHE {
		for k, old := range sp.chunks {
			Bencrypt.Clear(old)
			delete(sp.chunks, k)
			break
		}
	}
	sp.chunks[cKey] = plain
	sp.cacheMu.Unlock()
	return plain, nil
}

// ========== UI-Agnostic Display Helpers ==========

func FormatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func FileTypeIcon(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".mp4", ".mkv", ".webm", ".mov", ".avi", ".ts", ".flv":
		return "🎬"
	case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".svg":
		return "🖼️"
	case ".pdf", ".epub":
		return "📕"
	case ".txt", ".md", ".json", ".log", ".yaml", ".yml", ".py", ".go", ".c", ".cpp":
		return "📄"
	case ".mp3", ".flac", ".wav", ".aac", ".ogg", ".m4a":
		return "🎵"
	case ".apk", ".zip", ".tar", ".gz", ".7z", ".rar":
		return "📦"
	default:
		return "📎"
	}
}

func detectMIME(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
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
