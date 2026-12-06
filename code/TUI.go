package main

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var (
	styleTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	styleCursor = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("10"))
	styleMuted  = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	styleError  = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	styleStatus = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	styleBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("8")).Padding(0, 1)
)

type tuiView int

const (
	VIEW_LOGIN tuiView = iota
	VIEW_FOLDERS
	VIEW_FILES
)

type promptMode int

const (
	PROMPT_NONE promptMode = iota
	PROMPT_MKDIR
	PROMPT_UPLOAD
	PROMPT_DELETE_FOLDER
	PROMPT_DELETE_FILE
)

type loginMsg struct {
	client *Client
	names  []string
	err    error
}

type foldersMsg struct {
	names []string
	err   error
}

type filesMsg struct {
	folder string
	files  []FileInfo
	err    error
}

type actionMsg struct {
	status string
	reload bool
	err    error
}

type tuiModel struct {
	client  *Client
	proxy   *StreamProxy
	view    tuiView
	field   int
	srv     string
	usr     string
	pw      string
	insec   bool
	folders []string
	fld     string
	files   []FileInfo
	cursor  int
	height  int
	prompt  promptMode
	input   string
	status  string
	errMsg  string
	busy    bool
}

func newTUIModel(c *Client) tuiModel {
	if c == nil {
		c = NewClient("", "", "", false)
	}
	c.MemOnly = true

	m := tuiModel{client: c, srv: c.URL, usr: c.User, insec: c.Insec, height: 20}
	if c.UHash != "" && len(c.uKey) > 0 {
		m.view = VIEW_FOLDERS
		m.status = "Loading folders (in-memory session)..."
		m.busy = true
	} else {
		m.view = VIEW_LOGIN
		m.status = "In-memory session (no config file will be written)"
	}
	return m
}

func RunTUI(c *Client) error {
	final, err := tea.NewProgram(newTUIModel(c), tea.WithAltScreen()).Run()
	if tm, ok := final.(tuiModel); ok && tm.proxy != nil {
		_ = tm.proxy.Stop()
	}
	return err
}

func (m tuiModel) Init() tea.Cmd {
	if m.view == VIEW_FOLDERS {
		return m.loadFolders()
	}
	return nil
}

// ========== Update Loop ==========

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.height = max(10, msg.Height-8)

	case loginMsg:
		m.busy = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.client.Clear()
		*m.client = *msg.client
		m.pw = ""
		m.errMsg = ""
		m.view = VIEW_FOLDERS
		m.folders = msg.names
		m.cursor = 0
		m.status = fmt.Sprintf("%d folders", len(m.folders))

	case foldersMsg:
		m.busy = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.errMsg = ""
		m.view = VIEW_FOLDERS
		m.folders = msg.names
		m.cursor = clamp(m.cursor, len(m.folders))
		m.status = fmt.Sprintf("%d folders", len(m.folders))

	case filesMsg:
		m.busy = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.errMsg = ""
		m.view = VIEW_FILES
		m.fld = msg.folder
		m.files = msg.files
		m.cursor = clamp(m.cursor, len(m.files))
		m.status = fmt.Sprintf("%s: %d files", msg.folder, len(m.files))

	case actionMsg:
		m.busy = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.errMsg = ""
		m.status = msg.status
		if msg.reload {
			m.busy = true
			if m.view == VIEW_FOLDERS {
				return m, m.loadFolders()
			}
			return m, m.loadFiles(m.fld)
		}

	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m.quit()
		}
		if m.view == VIEW_LOGIN {
			return m.updateLogin(msg)
		}
		if m.prompt != PROMPT_NONE {
			return m.updatePrompt(msg)
		}
		return m.updateBrowser(msg)
	}
	return m, nil
}

func (m tuiModel) updateLogin(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.busy {
		return m, nil
	}
	switch msg.String() {
	case "esc":
		return m.quit()
	case "tab", "down":
		m.field = (m.field + 1) % 4
	case "shift+tab", "up":
		m.field = (m.field + 3) % 4
	case " ":
		if m.field == 3 {
			m.insec = !m.insec
			return m, nil
		}
		fallthrough
	default:
		if msg.String() == "enter" {
			if m.field < 2 {
				m.field++
				return m, nil
			}
			if m.srv == "" || m.usr == "" || m.pw == "" {
				m.errMsg = "server, username, and password are required"
				return m, nil
			}
			m.busy, m.errMsg, m.status = true, "", "Authenticating in memory..."
			return m, m.doLogin()
		}
		if t := m.activeField(); t != nil {
			editInput(t, msg)
		}
	}
	return m, nil
}

func (m *tuiModel) activeField() *string {
	switch m.field {
	case 0:
		return &m.srv
	case 1:
		return &m.usr
	case 2:
		return &m.pw
	default:
		return nil
	}
}

func (m tuiModel) updatePrompt(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.prompt, m.input, m.errMsg = PROMPT_NONE, "", ""
	case "enter":
		val := strings.TrimSpace(m.input)
		mode := m.prompt
		m.prompt, m.input = PROMPT_NONE, ""
		return m.submitPrompt(mode, val)
	default:
		editInput(&m.input, msg)
	}
	return m, nil
}

func (m tuiModel) submitPrompt(mode promptMode, val string) (tea.Model, tea.Cmd) {
	switch mode {
	case PROMPT_MKDIR:
		if val == "" {
			return m, nil
		}
		m.busy, m.status = true, "Creating folder "+val+"..."
		return m, runAction("Created folder "+val, true, func() error { return m.client.CreateFolder(val) })
	case PROMPT_UPLOAD:
		if val == "" {
			return m, nil
		}
		fld := m.fld
		m.busy, m.status = true, "Uploading "+val+"..."
		return m, runAction("Uploaded "+val, true, func() error { return m.client.UploadFile(fld, val, nil) })
	case PROMPT_DELETE_FOLDER:
		if !strings.EqualFold(val, "y") {
			return m, nil
		}
		fld := m.folders[m.cursor]
		m.busy, m.status = true, "Deleting folder "+fld+"..."
		return m, runAction("Deleted folder "+fld, true, func() error { return m.client.DeleteFolder(fld) })
	case PROMPT_DELETE_FILE:
		if !strings.EqualFold(val, "y") {
			return m, nil
		}
		fld, file := m.fld, m.files[m.cursor].Name
		m.busy, m.status = true, "Deleting "+file+"..."
		return m, runAction("Deleted "+file, true, func() error { return m.client.DeleteFile(fld, file) })
	}
	return m, nil
}

func (m tuiModel) updateBrowser(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q":
		return m.quit()
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		m.cursor = clamp(m.cursor+1, m.listLen())
	case "r":
		m.busy, m.errMsg = true, ""
		if m.view == VIEW_FOLDERS {
			return m, m.loadFolders()
		}
		return m, m.loadFiles(m.fld)
	case "enter", "l":
		if m.view == VIEW_FOLDERS && len(m.folders) > 0 && !m.busy {
			m.busy, m.status = true, "Opening "+m.folders[m.cursor]+"..."
			return m, m.loadFiles(m.folders[m.cursor])
		}
	case "esc", "backspace", "h":
		if m.view == VIEW_FILES {
			m.view, m.files, m.errMsg = VIEW_FOLDERS, nil, ""
			m.cursor = clamp(0, len(m.folders))
			m.status = fmt.Sprintf("%d folders", len(m.folders))
		}
	case "n":
		if m.view == VIEW_FOLDERS && !m.busy {
			m.prompt, m.input = PROMPT_MKDIR, ""
		}
	case "u":
		if m.view == VIEW_FILES && !m.busy {
			m.prompt, m.input = PROMPT_UPLOAD, ""
		}
	case "d":
		if m.view == VIEW_FILES && len(m.files) > 0 && !m.busy {
			fld, file := m.fld, m.files[m.cursor].Name
			m.busy, m.status = true, "Downloading "+file+"..."
			return m, runAction("Downloaded -> ./"+file, false, func() error { return m.client.DownloadFile(fld, file, file, nil) })
		}
	case "s":
		if m.view == VIEW_FILES && len(m.files) > 0 {
			url, err := m.streamURL(m.fld, m.files[m.cursor].Name)
			if err != nil {
				m.errMsg = err.Error()
			} else {
				m.errMsg, m.status = "", "Stream: "+url
			}
		}
	case "x":
		if !m.busy && m.listLen() > 0 {
			m.input = ""
			if m.view == VIEW_FOLDERS {
				m.prompt = PROMPT_DELETE_FOLDER
			} else {
				m.prompt = PROMPT_DELETE_FILE
			}
		}
	case "L":
		m.client.Clear()
		if m.proxy != nil {
			_ = m.proxy.Stop()
			m.proxy = nil
		}
		m.folders, m.files, m.pw = nil, nil, ""
		m.view, m.status = VIEW_LOGIN, "Logged out (in-memory session cleared)"
	}
	return m, nil
}

func (m tuiModel) quit() (tea.Model, tea.Cmd) {
	m.pw = ""
	if m.proxy != nil {
		_ = m.proxy.Stop()
		m.proxy = nil
	}
	return m, tea.Quit
}

// ========== View Rendering ==========

func (m tuiModel) View() string {
	var b strings.Builder

	if m.view == VIEW_LOGIN {
		b.WriteString(styleTitle.Render("MediaHub TUI Login") + "\n")
		fields := []struct{ label, val string }{
			{"Server URL  ", m.srv},
			{"Username    ", m.usr},
			{"Password    ", strings.Repeat("*", len([]rune(m.pw)))},
			{"Insecure TLS", map[bool]string{true: "[x] skip verify", false: "[ ] verify"}[m.insec]},
		}
		var box strings.Builder
		for i, f := range fields {
			prefix := "  "
			if i == m.field {
				prefix = styleCursor.Render("> ")
			}
			box.WriteString(fmt.Sprintf("%s%s: %s\n", prefix, f.label, f.val))
		}
		b.WriteString(styleBox.Render(strings.TrimRight(box.String(), "\n")) + "\n")
		m.drawFooter(&b, "tab/↑/↓ field • space toggle TLS • enter login • esc quit")
		return b.String()
	}

	hdr := "MediaHub"
	if m.view == VIEW_FILES {
		hdr += " / " + m.fld
	}
	b.WriteString(styleTitle.Render(hdr) + "  " + styleMuted.Render(m.client.URL+" (memory)") + "\n")

	var list strings.Builder
	n := m.listLen()
	if n == 0 {
		if m.busy {
			list.WriteString(styleMuted.Render("Loading..."))
		} else {
			list.WriteString(styleMuted.Render("(empty)"))
		}
	} else {
		start, end := window(m.cursor, n, m.height)
		for i := start; i < end; i++ {
			prefix, line := "  ", m.rowText(i)
			if i == m.cursor {
				prefix, line = styleCursor.Render("> "), styleCursor.Render(line)
			}
			list.WriteString(prefix + line + "\n")
		}
	}
	b.WriteString(styleBox.Render(strings.TrimRight(list.String(), "\n")) + "\n")

	if m.prompt != PROMPT_NONE {
		b.WriteString(styleTitle.Render(m.promptLabel()+m.input+"_") + "\n")
	}

	help := "↑/↓ move • enter open • n new • x delete • r refresh • L logout • q quit"
	if m.view == VIEW_FILES {
		help = "↑/↓ move • esc back • u upload • d download • s stream • x delete • r refresh • q quit"
	}
	m.drawFooter(&b, help)
	return b.String()
}

func (m tuiModel) drawFooter(b *strings.Builder, help string) {
	if m.errMsg != "" {
		b.WriteString(styleError.Render("Error: "+m.errMsg) + "\n")
	} else if m.status != "" {
		b.WriteString(styleStatus.Render(m.status) + "\n")
	}
	b.WriteString(styleMuted.Render(help))
}

func (m tuiModel) promptLabel() string {
	switch m.prompt {
	case PROMPT_MKDIR:
		return "New folder name: "
	case PROMPT_UPLOAD:
		return "Local file path to upload: "
	case PROMPT_DELETE_FOLDER:
		return fmt.Sprintf("Delete folder '%s'? (y/N): ", m.folders[m.cursor])
	case PROMPT_DELETE_FILE:
		return fmt.Sprintf("Delete file '%s'? (y/N): ", m.files[m.cursor].Name)
	default:
		return ""
	}
}

func (m tuiModel) listLen() int {
	if m.view == VIEW_FOLDERS {
		return len(m.folders)
	}
	return len(m.files)
}

func (m tuiModel) rowText(i int) string {
	if m.view == VIEW_FOLDERS {
		return "📁 " + m.folders[i]
	}
	f := m.files[i]
	return fmt.Sprintf("%s %s (%s)", FileTypeIcon(f.Name), f.Name, FormatBytes(f.Size))
}

// ========== Async Commands & Input Helpers ==========

func (m tuiModel) doLogin() tea.Cmd {
	srv, usr, pw, insec := strings.TrimSpace(m.srv), strings.TrimSpace(m.usr), m.pw, m.insec
	return func() tea.Msg {
		c := NewClient(srv, usr, pw, insec)
		c.MemOnly = true
		if err := c.Auth(); err != nil {
			c.Clear()
			return loginMsg{err: err}
		}
		flds, err := c.FetchFolders()
		if err != nil {
			c.Clear()
			return loginMsg{err: err}
		}
		names := make([]string, 0, len(flds))
		for _, f := range flds {
			names = append(names, f.Name)
		}
		return loginMsg{client: c, names: names}
	}
}

func (m tuiModel) loadFolders() tea.Cmd {
	return func() tea.Msg {
		flds, err := m.client.FetchFolders()
		if err != nil {
			return foldersMsg{err: err}
		}
		names := make([]string, 0, len(flds))
		for _, f := range flds {
			names = append(names, f.Name)
		}
		return foldersMsg{names: names}
	}
}

func (m tuiModel) loadFiles(fld string) tea.Cmd {
	return func() tea.Msg {
		files, err := m.client.ListFiles(fld)
		if err != nil {
			return filesMsg{err: err}
		}
		return filesMsg{folder: fld, files: files}
	}
}

func runAction(status string, reload bool, fn func() error) tea.Cmd {
	return func() tea.Msg {
		if err := fn(); err != nil {
			return actionMsg{err: err}
		}
		return actionMsg{status: status, reload: reload}
	}
}

func (m *tuiModel) streamURL(fld, name string) (string, error) {
	if m.proxy == nil {
		m.proxy = NewStreamProxy(m.client, 0)
	}
	fPid, _, err := m.proxy.LoadFolder(fld)
	if err != nil {
		return "", err
	}
	if _, err := m.proxy.Start(); err != nil {
		return "", err
	}
	return m.proxy.StreamURL(fPid, name), nil
}

func editInput(dst *string, msg tea.KeyMsg) {
	switch msg.String() {
	case "backspace":
		r := []rune(*dst)
		if len(r) > 0 {
			*dst = string(r[:len(r)-1])
		}
	case " ":
		*dst += " "
	default:
		if len(msg.Runes) > 0 {
			*dst += string(msg.Runes)
		}
	}
}

func clamp(cur, total int) int {
	if total <= 0 {
		return 0
	}
	return max(0, min(cur, total-1))
}

func window(cur, total, maxRows int) (int, int) {
	if total <= maxRows || maxRows <= 0 {
		return 0, total
	}
	start := max(0, cur-maxRows/2)
	if start+maxRows > total {
		start = total - maxRows
	}
	return start, start + maxRows
}
