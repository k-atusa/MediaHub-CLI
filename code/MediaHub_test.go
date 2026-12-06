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

// ========== CLI & UI Tests ==========

func TestUIHelpersAndTable(t *testing.T) {
	if FormatBytes(512) != "512 B" || FormatBytes(2048) != "2.00 KB" {
		t.Fatalf("unexpected FormatBytes result")
	}
	if FileTypeIcon("movie.mp4") != "🎬" || FileTypeIcon("notes.txt") != "📄" {
		t.Fatalf("unexpected FileTypeIcon result")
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
			t.Fatalf("table output missing %q", want)
		}
	}
}

func TestCLICommandWiringAndRootHelp(t *testing.T) {
	if RootCmd.RunE != nil || RootCmd.Run != nil {
		t.Fatalf("RootCmd must show help without launching TUI")
	}
	expected := []string{
		"tui", "login", "logout", "status", "passwd", "notice",
		"folder", "ls", "mkdir", "rmdir", "share", "import",
		"file", "upload", "download", "download-all", "delete", "trim", "cat",
		"info", "play", "stream",
	}
	for _, name := range expected {
		if cmd, _, err := RootCmd.Find([]string{name}); err != nil || cmd == nil || cmd.Name() != name {
			t.Fatalf("command %q not registered: cmd=%v err=%v", name, cmd, err)
		}
	}
}

// ========== TUI In-Memory Lifecycle Tests ==========

func TestTUIInMemoryLifecycle(t *testing.T) {
	srv := newMockServer()
	defer srv.ts.Close()

	tmpHome := t.TempDir()
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("HOME", tmpHome)

	m := newTUIModel(NewClient("", "", "", true))
	if m.view != VIEW_LOGIN || !m.client.MemOnly {
		t.Fatalf("expected VIEW_LOGIN with MemOnly=true")
	}

	// Submit login form -> authenticates into memory only
	m.srv, m.usr, m.pw, m.field = srv.ts.URL, "tuiuser", "TuiSecret123!", 2
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatalf("expected loginCmd on enter")
	}
	next, _ = next.(tuiModel).Update(cmd())
	tm := next.(tuiModel)
	if tm.view != VIEW_FOLDERS || tm.errMsg != "" {
		t.Fatalf("TUI login failed: view=%v err=%q", tm.view, tm.errMsg)
	}

	// Create folder via inline prompt
	next, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	tm = next.(tuiModel)
	for _, r := range "InMemFolder" {
		next, _ = tm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		tm = next.(tuiModel)
	}
	next, cmd = tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	next, reloadCmd := next.(tuiModel).Update(cmd())
	next, _ = next.(tuiModel).Update(reloadCmd())
	tm = next.(tuiModel)
	if len(tm.folders) != 1 || tm.folders[0] != "InMemFolder" {
		t.Fatalf("expected InMemFolder, got %v", tm.folders)
	}

	// Open folder -> back -> logout -> quit
	next, cmd = tm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	next, _ = next.(tuiModel).Update(cmd())
	tm = next.(tuiModel)
	if tm.view != VIEW_FILES || !strings.Contains(tm.View(), "MediaHub / InMemFolder") {
		t.Fatalf("expected VIEW_FILES for InMemFolder, got view=%v", tm.view)
	}
	next, _ = tm.Update(tea.KeyMsg{Type: tea.KeyEsc})
	next, _ = next.(tuiModel).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'L'}})
	tm = next.(tuiModel)
	if tm.view != VIEW_LOGIN || tm.client.UHash != "" {
		t.Fatalf("expected VIEW_LOGIN after logout, got view=%v", tm.view)
	}
	if _, quitCmd := tm.Update(tea.KeyMsg{Type: tea.KeyEsc}); quitCmd == nil {
		t.Fatalf("expected quitCmd on Esc in login view")
	}

	// Verify zero session file created on disk
	cfgPath, err := ConfigFilePath()
	if err != nil {
		t.Fatalf("ConfigFilePath error: %v", err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected no config.json in TUI mode, found %s", cfgPath)
	}
}

// ========== Engine & Proxy Tests ==========

func TestEngineLifecycleAndEdgeCases(t *testing.T) {
	srv := newMockServer()
	defer srv.ts.Close()

	tmpHome := t.TempDir()
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("HOME", tmpHome)

	alice := NewClient(srv.ts.URL, "alice", "SecretPassword2026!", true)
	defer alice.Clear()
	if err := alice.Auth(); err != nil || alice.Pass != "" {
		t.Fatalf("Auth failed or password not cleared: %v", err)
	}

	// Verify in-memory user key is masked via Bencrypt.Masker
	var aliceKeyCopy []byte
	_ = alice.withUserKey(func(k []byte) error {
		aliceKeyCopy = append([]byte(nil), k...)
		return nil
	})
	if len(aliceKeyCopy) == 0 || bytes.Equal(alice.uKey, aliceKeyCopy) {
		t.Fatalf("expected alice.uKey to be masked in RAM")
	}

	if err := alice.SaveSession(); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}
	loaded, err := LoadSavedSession()
	if err != nil || loaded.UHash != alice.UHash {
		t.Fatalf("LoadSavedSession mismatch: %v", err)
	}
	var loadedKeyCopy []byte
	_ = loaded.withUserKey(func(k []byte) error {
		loadedKeyCopy = append([]byte(nil), k...)
		return nil
	})
	if !bytes.Equal(loadedKeyCopy, aliceKeyCopy) {
		t.Fatalf("LoadSavedSession key mismatch")
	}
	loaded.Clear()
	if loaded.uKey != nil || loaded.UHash != "" || len(loaded.folders) != 0 {
		t.Fatalf("Clear() did not wipe sensitive fields")
	}

	folderName := "TestVideos"
	if err := alice.CreateFolder(folderName); err != nil {
		t.Fatalf("CreateFolder failed: %v", err)
	}
	if err := alice.CreateFolder(folderName); err == nil {
		t.Fatalf("expected duplicate folder error")
	}

	// Multi-chunk file (>1MB) + PNG thumbnail upload
	tmpDir := t.TempDir()
	samplePath := filepath.Join(tmpDir, "sample.mp4")
	sampleData := bytes.Repeat([]byte("0123456789ABCDEF"), 200*1024)
	if err := os.WriteFile(samplePath, sampleData, 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	var lastSent, lastTotal int64
	if err := alice.UploadFile(folderName, samplePath, func(sent, total int64, _ float64) {
		lastSent, lastTotal = sent, total
	}); err != nil || lastSent != lastTotal || lastTotal == 0 {
		t.Fatalf("UploadFile failed: err=%v sent=%d/%d", err, lastSent, lastTotal)
	}

	imgPath := filepath.Join(tmpDir, "pic.png")
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var imgBuf bytes.Buffer
	_ = png.Encode(&imgBuf, img)
	_ = os.WriteFile(imgPath, imgBuf.Bytes(), 0644)
	if err := alice.UploadFile(folderName, imgPath, nil); err != nil {
		t.Fatalf("UploadFile png failed: %v", err)
	}

	// Sorted listing + InspectFolder / InspectFile
	files, err := alice.ListFiles(folderName)
	if err != nil || len(files) != 2 || files[0].Name != "pic.png" || files[1].Name != "sample.mp4" {
		t.Fatalf("unexpected sorted files: err=%v files=%+v", err, files)
	}
	fStats, err := alice.InspectFolder(folderName)
	if err != nil || fStats.TotalFiles != 2 || fStats.TotalSize <= int64(len(sampleData)) {
		t.Fatalf("InspectFolder mismatch: err=%v stats=%+v", err, fStats)
	}
	sStats, err := alice.InspectFile(folderName, "sample.mp4")
	if err != nil || sStats.OrigSize != int64(len(sampleData)) || sStats.EncSize <= sStats.OrigSize {
		t.Fatalf("InspectFile mismatch: err=%v stats=%+v", err, sStats)
	}

	// Download & Cat by PID
	downPath := filepath.Join(tmpDir, "downloaded.mp4")
	if err := alice.DownloadFile(folderName, "sample.mp4", downPath, nil); err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	if downBytes, err := os.ReadFile(downPath); err != nil || !bytes.Equal(sampleData, downBytes) {
		t.Fatalf("Downloaded content mismatch: %v", err)
	}

	// StreamProxy: Range 206, suffix range, HEAD, 416
	proxy := NewStreamProxy(alice, 0)
	folderPID, _, err := proxy.LoadFolder(folderName)
	if err != nil {
		t.Fatalf("LoadFolder failed: %v", err)
	}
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

	for _, tc := range []struct {
		method     string
		rangeHdr   string
		wantStatus int
		wantSlice  []byte
	}{
		{http.MethodGet, "bytes=1500000-2500000", http.StatusPartialContent, sampleData[1500000:2500001]},
		{http.MethodGet, "bytes=-1024", http.StatusPartialContent, sampleData[len(sampleData)-1024:]},
		{http.MethodHead, "", http.StatusOK, nil},
		{http.MethodGet, "bytes=999999999-", http.StatusRequestedRangeNotSatisfiable, nil},
	} {
		req, _ := http.NewRequest(tc.method, streamURL, nil)
		if tc.rangeHdr != "" {
			req.Header.Set("Range", tc.rangeHdr)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("proxy request %s %q failed: %v", tc.method, tc.rangeHdr, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.wantStatus {
			t.Fatalf("proxy %s %q status=%d want=%d", tc.method, tc.rangeHdr, resp.StatusCode, tc.wantStatus)
		}
		if tc.wantSlice != nil && !bytes.Equal(tc.wantSlice, body) {
			t.Fatalf("proxy slice mismatch for %q: got=%d want=%d", tc.rangeHdr, len(body), len(tc.wantSlice))
		}
	}

	// Share token export/import (wrong password + collision + unlink)
	shareToken, err := alice.ExportShare(folderName, "BobSharePass123")
	if err != nil {
		t.Fatalf("ExportShare failed: %v", err)
	}
	bob := NewClient(srv.ts.URL, "bob", "BobMasterPW99!", true)
	defer bob.Clear()
	_ = bob.Auth()
	if _, err := bob.ImportShare(shareToken, "WrongPassword"); err == nil {
		t.Fatalf("expected wrong password error")
	}
	if name1, err := bob.ImportShare(shareToken, "BobSharePass123"); err != nil || name1 != folderName {
		t.Fatalf("ImportShare failed: %v %q", err, name1)
	}
	if name2, err := bob.ImportShare(shareToken, "BobSharePass123"); err != nil || name2 != folderName+"_1" {
		t.Fatalf("ImportShare collision rename failed: %v %q", err, name2)
	}
	if err := bob.UnlinkFolder(folderName); err != nil {
		t.Fatalf("UnlinkFolder failed: %v", err)
	}

	// Notice, Trim, Cat, Delete, ChangePassword, DeleteFolder, ClearSession
	if notice, err := alice.GetNotice(); err != nil || notice != "Welcome to MediaHub E2E test" {
		t.Fatalf("GetNotice failed: %v %s", err, notice)
	}
	if trimRes, err := alice.TrimFolder(folderName); err != nil || !strings.Contains(trimRes, "trimmed") {
		t.Fatalf("TrimFolder failed: %v %s", err, trimRes)
	}

	var catBuf bytes.Buffer
	if err := alice.CatFile(folderPID, files[1].PID, &catBuf); err != nil || !bytes.Equal(sampleData, catBuf.Bytes()) {
		t.Fatalf("CatFile by PID failed: %v", err)
	}
	if err := alice.DeleteFile(folderPID, files[1].PID); err != nil {
		t.Fatalf("DeleteFile by PID failed: %v", err)
	}

	if err := alice.ChangePassword("SecretPassword2026!", "SecretPassword2026!"); err == nil {
		t.Fatalf("expected error when oldPw == newPw")
	}
	oldHash := alice.UHash
	if err := alice.ChangePassword("SecretPassword2026!", "NewSecretPass2027!"); err != nil || alice.UHash == oldHash {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	reauth := NewClient(srv.ts.URL, "alice", "NewSecretPass2027!", true)
	defer reauth.Clear()
	_ = reauth.Auth()
	if flds, err := reauth.FetchFolders(); err != nil || len(flds) != 1 {
		t.Fatalf("FetchFolders after ChangePassword failed: %v", err)
	}
	if err := reauth.DeleteFolder(folderName); err != nil {
		t.Fatalf("DeleteFolder failed: %v", err)
	}
	if err := ClearSession(); err != nil {
		t.Fatalf("ClearSession failed: %v", err)
	}
}
