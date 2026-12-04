package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// ========== Mock Server ==========

type MockMediaHubServer struct {
	mu       sync.Mutex
	userdata map[string][]byte
	storage  map[string]map[string][]byte
	media    map[string][]byte
	ts       *httptest.Server
}

func newMockServer() *MockMediaHubServer {
	s := &MockMediaHubServer{
		userdata: make(map[string][]byte),
		storage:  make(map[string]map[string][]byte),
		media:    make(map[string][]byte),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/userdata/", func(w http.ResponseWriter, r *http.Request) {
		userHash := strings.TrimPrefix(r.URL.Path, "/api/userdata/")
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusOK)
			if data, ok := s.userdata[userHash]; ok {
				w.Write(data)
			}
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			s.userdata[userHash] = body
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("Success"))
		case http.MethodDelete:
			delete(s.userdata, userHash)
			w.WriteHeader(http.StatusOK)
		}
	})

	mux.HandleFunc("/api/storage/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/storage/"), "/")
		if len(parts) < 2 {
			http.Error(w, "bad request", 400)
			return
		}
		folderPID, metaType := parts[0], parts[1]
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.storage[folderPID] == nil {
			s.storage[folderPID] = make(map[string][]byte)
		}
		switch r.Method {
		case http.MethodGet:
			if data, ok := s.storage[folderPID][metaType]; ok {
				w.WriteHeader(http.StatusOK)
				w.Write(data)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			s.storage[folderPID][metaType] = body
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("Success"))
		case http.MethodDelete:
			delete(s.storage, folderPID)
			w.WriteHeader(http.StatusOK)
		}
	})

	mux.HandleFunc("/api/media/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/media/"), "/")
		if len(parts) < 3 {
			http.Error(w, "bad request", 400)
			return
		}
		key := strings.Join(parts[:3], "/")
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			data, ok := s.media[key]
			if !ok {
				http.Error(w, "not found", 404)
				return
			}
			http.ServeContent(w, r, parts[1]+"."+parts[2], time.Now(), bytes.NewReader(data))
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			s.media[key] = body
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("Success"))
		case http.MethodDelete:
			delete(s.media, key)
			w.WriteHeader(http.StatusOK)
		}
	})

	mux.HandleFunc("/api/trim/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"trimmed":0}`))
	})

	mux.HandleFunc("/api/notice", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"notice":"Welcome to MediaHub E2E test"}`))
	})

	s.ts = httptest.NewServer(mux)
	return s
}

// ========== UI, TUI & CLI Tests ==========

func captureStdout(fn func()) string {
	orig := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	r.Close()
	return buf.String()
}

func TestUIHelpersAndTable(t *testing.T) {
	if got := FormatBytes(512); got != "512 B" {
		t.Fatalf("FormatBytes(512) = %q", got)
	}
	if got := FormatBytes(2048); got != "2.00 KB" {
		t.Fatalf("FormatBytes(2048) = %q", got)
	}
	if got := FileTypeIcon("movie.mp4"); got != "🎬" {
		t.Fatalf("FileTypeIcon(mp4) = %q", got)
	}
	if got := FileTypeIcon("notes.txt"); got != "📄" {
		t.Fatalf("FileTypeIcon(txt) = %q", got)
	}

	barOut := captureStdout(func() {
		RenderProgressBar("sample.bin", 512, 1024, 2048)
		RenderProgressBar("sample.bin", 1024, 1024, 0)
	})
	if !strings.Contains(barOut, "50.0%") || !strings.Contains(barOut, "100.0%") {
		t.Fatalf("unexpected progress bar output: %q", barOut)
	}

	cols := []TableColumn{
		{Header: "File Name", Align: ALIGN_LEFT, Flex: true, MinWidth: 20},
		{Header: "Size", Align: ALIGN_RIGHT, MinWidth: 10, TextColor: COLOR_YELLOW},
		{Header: "File PID", Align: ALIGN_LEFT, MinWidth: 24, MaxWidth: 24, TextColor: COLOR_GRAY},
	}
	rows := [][]string{
		{FileTypeIcon("1681697997.jpg") + " 1681697997.jpg", FormatBytes(37770), "91d28d9b163b76bf059b3460"},
		{FileTypeIcon("인데아멍.mp4") + " 인데아멍.mp4", FormatBytes(29340000), "ef27108c8999637f0cfb298f"},
	}
	tableOut := captureStdout(func() { RenderResponsiveTable(cols, rows) })
	for _, want := range []string{"File Name", "1681697997.jpg", "36.88 KB", "인데아멍.mp4", "27.98 MB"} {
		if !strings.Contains(tableOut, want) {
			t.Fatalf("table output missing %q:\n%s", want, tableOut)
		}
	}
}

func TestTUIModelNavigationAndView(t *testing.T) {
	client := NewClient("https://example.local", "alice", "", true)
	m := newTUIModel(client)

	next, _ := m.Update(foldersMsg{names: []string{"Docs", "Videos"}})
	tm := next.(tuiModel)
	if tm.busy || len(tm.folders) != 2 || tm.cursor != 0 {
		t.Fatalf("unexpected folder load state: %+v", tm)
	}
	if view := tm.View(); !strings.Contains(view, "Docs") || !strings.Contains(view, "Videos") {
		t.Fatalf("folder view missing items:\n%s", view)
	}

	next, _ = tm.Update(tea.KeyMsg{Type: tea.KeyDown})
	tm = next.(tuiModel)
	if tm.cursor != 1 {
		t.Fatalf("expected cursor=1, got %d", tm.cursor)
	}
	next, cmd := tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	tm = next.(tuiModel)
	if !tm.busy || cmd == nil {
		t.Fatalf("expected busy + file load cmd on enter")
	}

	next, _ = tm.Update(filesMsg{
		folder: "Videos",
		files:  []FileInfo{{Name: "clip.mp4", Size: 4096, PID: "pid1"}},
	})
	tm = next.(tuiModel)
	if tm.view != VIEW_FILES || len(tm.files) != 1 {
		t.Fatalf("unexpected files view state: %+v", tm)
	}
	if view := tm.View(); !strings.Contains(view, "MediaHub / Videos") || !strings.Contains(view, "clip.mp4") {
		t.Fatalf("files view missing expected content:\n%s", view)
	}

	next, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	tm = next.(tuiModel)
	if tm.view != VIEW_FOLDERS {
		t.Fatalf("expected return to VIEW_FOLDERS, got %v", tm.view)
	}

	_, quitCmd := tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if quitCmd == nil {
		t.Fatalf("expected quit cmd on 'q'")
	}
}

func TestCLICommandWiring(t *testing.T) {
	expected := []string{
		"login", "logout", "status", "passwd", "notice", "tui",
		"folder", "ls", "mkdir", "rmdir", "share", "import",
		"file", "upload", "download", "download-all", "delete", "trim", "cat",
		"info", "play", "stream",
	}
	for _, name := range expected {
		if cmd, _, err := RootCmd.Find([]string{name}); err != nil || cmd == nil || cmd.Name() != name {
			t.Fatalf("command %q not registered properly: cmd=%v err=%v", name, cmd, err)
		}
	}
}

// ========== Engine Lifecycle & E2E Tests ==========

func TestEngineLifecycleAndEdgeCases(t *testing.T) {
	srv := newMockServer()
	defer srv.ts.Close()

	tmpHome := t.TempDir()
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("HOME", tmpHome)

	alice := NewClient(srv.ts.URL, "alice", "SecretPassword2026!", true)
	defer alice.Clear()
	if err := alice.Auth(); err != nil {
		t.Fatalf("Auth failed: %v", err)
	}
	if alice.Password != "" {
		t.Fatalf("expected password to be cleared after Auth")
	}

	if err := alice.SaveSession(); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}
	loaded, err := LoadSavedSession()
	if err != nil || loaded.UserHash != alice.UserHash || !bytes.Equal(loaded.UserKey, alice.UserKey) {
		t.Fatalf("LoadSavedSession mismatch: err=%v", err)
	}
	loaded.Clear()

	folderName := "TestVideos"
	if err := alice.CreateFolder(folderName); err != nil {
		t.Fatalf("CreateFolder failed: %v", err)
	}
	if err := alice.CreateFolder(folderName); err == nil {
		t.Fatalf("expected duplicate folder error")
	}

	tmpDir := t.TempDir()
	samplePath := filepath.Join(tmpDir, "sample.mp4")
	sampleData := bytes.Repeat([]byte("0123456789ABCDEF"), 200*1024)
	if err := os.WriteFile(samplePath, sampleData, 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	var lastSent, lastTotal int64
	if err := alice.UploadFile(folderName, samplePath, func(sent, total int64, speed float64) {
		lastSent = sent
		lastTotal = total
	}); err != nil {
		t.Fatalf("UploadFile failed: %v", err)
	}
	if lastSent != lastTotal || lastTotal == 0 {
		t.Fatalf("Upload progress incomplete: %d / %d", lastSent, lastTotal)
	}

	imgPath := filepath.Join(tmpDir, "pic.png")
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var imgBuf bytes.Buffer
	_ = png.Encode(&imgBuf, img)
	if err := os.WriteFile(imgPath, imgBuf.Bytes(), 0644); err != nil {
		t.Fatalf("WriteFile png failed: %v", err)
	}
	if err := alice.UploadFile(folderName, imgPath, nil); err != nil {
		t.Fatalf("UploadFile png failed: %v", err)
	}

	files, err := alice.ListFiles(folderName)
	if err != nil || len(files) != 2 {
		t.Fatalf("ListFiles failed: err=%v len=%d", err, len(files))
	}

	downloadPath := filepath.Join(tmpDir, "downloaded.mp4")
	if err := alice.DownloadFile(folderName, "sample.mp4", downloadPath, nil); err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	downBytes, err := os.ReadFile(downloadPath)
	if err != nil || !bytes.Equal(sampleData, downBytes) {
		t.Fatalf("Downloaded content mismatch: err=%v", err)
	}

	folderPID, _, fileMap, err := alice.GetFiles(folderName)
	if err != nil {
		t.Fatalf("GetFiles failed: %v", err)
	}
	proxy := NewStreamProxy(alice, 0)
	proxy.UpdateContext(folderPID, fileMap)
	port, err := proxy.Start()
	if err != nil {
		t.Fatalf("StreamProxy start failed: %v", err)
	}
	defer proxy.Stop()

	streamURL := proxy.StreamURL(folderPID, "sample.mp4")
	if !strings.Contains(streamURL, fmt.Sprintf("%d", port)) {
		t.Fatalf("Stream URL port mismatch: %s", streamURL)
	}

	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	req, _ := http.NewRequest(http.MethodGet, streamURL, nil)
	req.Header.Set("Range", "bytes=1500000-2500000")
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("Proxy range request failed: %v", err)
	}
	streamed, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(sampleData[1500000:2500001], streamed) {
		t.Fatalf("Range 206 mismatch: status=%d len=%d", resp.StatusCode, len(streamed))
	}

	headReq, _ := http.NewRequest(http.MethodHead, streamURL, nil)
	headResp, err := httpClient.Do(headReq)
	if err != nil || headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD failed: err=%v status=%v", err, headResp)
	}
	headResp.Body.Close()

	badReq, _ := http.NewRequest(http.MethodGet, streamURL, nil)
	badReq.Header.Set("Range", "bytes=999999999-")
	badResp, err := httpClient.Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("Expected 416 for invalid range, got %v err=%v", badResp, err)
	}
	badResp.Body.Close()

	shareToken, err := alice.ExportShare(folderName, "BobSharePass123")
	if err != nil {
		t.Fatalf("ExportShare failed: %v", err)
	}

	bob := NewClient(srv.ts.URL, "bob", "BobMasterPW99!", true)
	defer bob.Clear()
	if err := bob.Auth(); err != nil {
		t.Fatalf("Bob auth failed: %v", err)
	}
	if _, err := bob.ImportShare(shareToken, "WrongPassword"); err == nil {
		t.Fatalf("expected error on wrong share password")
	}
	imported1, err := bob.ImportShare(shareToken, "BobSharePass123")
	if err != nil || imported1 != folderName {
		t.Fatalf("ImportShare failed: %v, got %q", err, imported1)
	}
	imported2, err := bob.ImportShare(shareToken, "BobSharePass123")
	if err != nil || imported2 != folderName+"_1" {
		t.Fatalf("ImportShare collision rename failed: %v, got %q", err, imported2)
	}
	if err := bob.UnlinkFolder(imported1); err != nil {
		t.Fatalf("Bob UnlinkFolder failed: %v", err)
	}

	if notice, err := alice.GetNotice(); err != nil || notice != "Welcome to MediaHub E2E test" {
		t.Fatalf("GetNotice failed: %v, %s", err, notice)
	}
	if trimRes, err := alice.TrimFolder(folderName); err != nil || !strings.Contains(trimRes, "trimmed") {
		t.Fatalf("TrimFolder failed: %v, %s", err, trimRes)
	}

	var samplePID string
	for _, f := range files {
		if f.Name == "sample.mp4" {
			samplePID = f.PID
		}
	}
	var catBuf bytes.Buffer
	if err := alice.CatFile(folderPID, samplePID, &catBuf); err != nil || !bytes.Equal(sampleData, catBuf.Bytes()) {
		t.Fatalf("CatFile by PID failed: %v", err)
	}
	if err := alice.DeleteFile(folderPID, samplePID); err != nil {
		t.Fatalf("DeleteFile by PID failed: %v", err)
	}

	oldHash := alice.UserHash
	if err := alice.ChangePassword("SecretPassword2026!", "NewSecretPass2027!"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if alice.UserHash == oldHash {
		t.Fatalf("expected UserHash to change after ChangePassword")
	}

	reauth := NewClient(srv.ts.URL, "alice", "NewSecretPass2027!", true)
	defer reauth.Clear()
	if err := reauth.Auth(); err != nil {
		t.Fatalf("re-auth failed: %v", err)
	}
	if flds, err := reauth.FetchFolders(); err != nil || len(flds) != 1 {
		t.Fatalf("FetchFolders after password change failed: %v, len=%d", err, len(flds))
	}

	if err := reauth.DeleteFolder(folderName); err != nil {
		t.Fatalf("DeleteFolder failed: %v", err)
	}
	if err := ClearSession(); err != nil {
		t.Fatalf("ClearSession failed: %v", err)
	}
}
