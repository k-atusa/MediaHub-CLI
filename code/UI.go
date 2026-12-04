package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	"golang.org/x/term"
)

// ========== Terminal Styles ==========

const (
	COLOR_RESET  = "\033[0m"
	COLOR_BOLD   = "\033[1m"
	COLOR_DIM    = "\033[2m"
	COLOR_RED    = "\033[31m"
	COLOR_GREEN  = "\033[32m"
	COLOR_YELLOW = "\033[33m"
	COLOR_CYAN   = "\033[36m"
	COLOR_GRAY   = "\033[90m"
)

var (
	styleTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	styleCursor = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("10"))
	styleMuted  = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	styleError  = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	styleStatus = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	styleBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("8")).Padding(0, 1)
)

// ========== CLI Output & Input ==========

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

func ReadPasswordSecurely(prompt string) (string, error) {
	fmt.Print(prompt)
	secret, err := term.ReadPassword(int(syscall.Stdin))
	defer clear(secret)
	fmt.Println()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(secret)), nil
}

func RenderProgressBar(label string, current, total int64, speed float64) {
	if total <= 0 {
		return
	}
	const barWidth = 30
	ratio := min(1.0, float64(current)/float64(total))
	filled := int(ratio * float64(barWidth))

	bar := strings.Repeat("=", filled)
	if filled < barWidth {
		bar += ">" + strings.Repeat(" ", barWidth-filled-1)
	}

	speedText := ""
	if speed > 0 {
		speedText = fmt.Sprintf(" %s/s", FormatBytes(int64(speed)))
	}

	fmt.Printf("\r%s [%s] %s / %s (%.1f%%)%s",
		label, bar, FormatBytes(current), FormatBytes(total), ratio*100.0, speedText)
	if current >= total {
		fmt.Println()
	}
}

func FileTypeIcon(fileName string) string {
	switch strings.ToLower(filepath.Ext(fileName)) {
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

// ========== Responsive Table ==========

type Alignment int

const (
	ALIGN_LEFT Alignment = iota
	ALIGN_RIGHT
)

type TableColumn struct {
	Header    string
	Align     Alignment
	MinWidth  int
	MaxWidth  int
	Flex      bool
	TextColor string
}

func padString(s string, targetWidth int, align Alignment) string {
	width := runewidth.StringWidth(s)
	if width >= targetWidth {
		return s
	}
	pad := strings.Repeat(" ", targetWidth-width)
	if align == ALIGN_RIGHT {
		return pad + s
	}
	return s + pad
}

func truncateString(s string, maxWidth int) string {
	if maxWidth <= 3 {
		return runewidth.Truncate(s, maxWidth, "")
	}
	if runewidth.StringWidth(s) <= maxWidth {
		return s
	}
	return runewidth.Truncate(s, maxWidth, "...")
}

func RenderResponsiveTable(cols []TableColumn, rows [][]string) {
	if len(cols) == 0 || len(rows) == 0 {
		return
	}

	termWidth := 100
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 40 {
		termWidth = w
	}

	colCount := len(cols)
	widths := make([]int, colCount)
	for i, col := range cols {
		widths[i] = max(runewidth.StringWidth(col.Header), col.MinWidth)
	}
	for _, row := range rows {
		for i := 0; i < colCount && i < len(row); i++ {
			widths[i] = max(widths[i], runewidth.StringWidth(row[i]))
		}
	}

	const colGap = 3
	fixedWidth := (colCount - 1) * colGap
	flexCol := -1
	for i, col := range cols {
		if col.Flex {
			flexCol = i
			continue
		}
		if col.MaxWidth > 0 && widths[i] > col.MaxWidth {
			widths[i] = col.MaxWidth
		}
		fixedWidth += widths[i]
	}
	if flexCol != -1 {
		widths[flexCol] = max(15, max(cols[flexCol].MinWidth, termWidth-fixedWidth))
	}

	var headerLine, sepLine strings.Builder
	for i, col := range cols {
		if i > 0 {
			headerLine.WriteString(strings.Repeat(" ", colGap))
			sepLine.WriteString(strings.Repeat(" ", colGap))
		}
		headerLine.WriteString(padString(truncateString(col.Header, widths[i]), widths[i], col.Align))
		sepLine.WriteString(strings.Repeat("─", widths[i]))
	}
	fmt.Println(COLOR_BOLD + COLOR_CYAN + headerLine.String() + COLOR_RESET)
	fmt.Println(COLOR_DIM + COLOR_GRAY + sepLine.String() + COLOR_RESET)

	for _, row := range rows {
		var rowLine strings.Builder
		for i := 0; i < colCount && i < len(row); i++ {
			if i > 0 {
				rowLine.WriteString(strings.Repeat(" ", colGap))
			}
			cell := padString(truncateString(row[i], widths[i]), widths[i], cols[i].Align)
			if cols[i].TextColor != "" {
				rowLine.WriteString(cols[i].TextColor + cell + COLOR_RESET)
			} else {
				rowLine.WriteString(cell)
			}
		}
		fmt.Println(rowLine.String())
	}
}

// ========== BubbleTea TUI ==========

type tuiView int

const (
	VIEW_FOLDERS tuiView = iota
	VIEW_FILES
)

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
	err    error
}

type tuiModel struct {
	client  *Client
	proxy   *StreamProxy
	view    tuiView
	folders []string
	folder  string
	files   []FileInfo
	cursor  int
	status  string
	errText string
	busy    bool
	height  int
}

func newTUIModel(client *Client) tuiModel {
	return tuiModel{
		client: client,
		view:   VIEW_FOLDERS,
		status: "Loading folders...",
		busy:   true,
		height: 20,
	}
}

func RunTUI(client *Client) error {
	m := newTUIModel(client)
	finalModel, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	if tm, ok := finalModel.(tuiModel); ok && tm.proxy != nil {
		_ = tm.proxy.Stop()
	}
	return err
}

func (m tuiModel) Init() tea.Cmd {
	return m.loadFoldersCmd()
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.height = max(10, msg.Height-7)

	case foldersMsg:
		m.busy = false
		if msg.err != nil {
			m.errText = msg.err.Error()
			return m, nil
		}
		m.errText = ""
		m.folders = msg.names
		m.cursor = clampCursor(m.cursor, len(m.folders))
		m.status = fmt.Sprintf("%d folders", len(m.folders))

	case filesMsg:
		m.busy = false
		if msg.err != nil {
			m.errText = msg.err.Error()
			return m, nil
		}
		m.errText = ""
		m.view = VIEW_FILES
		m.folder = msg.folder
		m.files = msg.files
		m.cursor = 0
		m.status = fmt.Sprintf("%s: %d files", msg.folder, len(msg.files))

	case actionMsg:
		m.busy = false
		if msg.err != nil {
			m.errText = msg.err.Error()
		} else {
			m.errText = ""
			m.status = msg.status
		}

	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			if m.proxy != nil {
				_ = m.proxy.Stop()
				m.proxy = nil
			}
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			m.cursor = clampCursor(m.cursor+1, m.listLen())
		case "r":
			m.busy = true
			m.errText = ""
			if m.view == VIEW_FOLDERS {
				return m, m.loadFoldersCmd()
			}
			return m, m.loadFilesCmd(m.folder)
		case "enter", "l":
			if m.view == VIEW_FOLDERS && len(m.folders) > 0 {
				m.busy = true
				m.status = "Opening " + m.folders[m.cursor] + "..."
				return m, m.loadFilesCmd(m.folders[m.cursor])
			}
		case "esc", "backspace", "h":
			if m.view == VIEW_FILES {
				m.view = VIEW_FOLDERS
				m.files = nil
				m.cursor = clampCursor(0, len(m.folders))
				m.errText = ""
				m.status = fmt.Sprintf("%d folders", len(m.folders))
			}
		case "d":
			if m.view == VIEW_FILES && len(m.files) > 0 && !m.busy {
				file := m.files[m.cursor]
				m.busy = true
				m.status = "Downloading " + file.Name + "..."
				return m, m.downloadCmd(m.folder, file.Name)
			}
		case "s":
			if m.view == VIEW_FILES && len(m.files) > 0 {
				file := m.files[m.cursor]
				url, err := m.ensureStreamURL(m.folder, file.Name)
				if err != nil {
					m.errText = err.Error()
				} else {
					m.errText = ""
					m.status = "Stream: " + url
				}
			}
		}
	}
	return m, nil
}

func (m tuiModel) View() string {
	var b strings.Builder

	header := "MediaHub"
	if m.view == VIEW_FILES {
		header += " / " + m.folder
	}
	b.WriteString(styleTitle.Render(header) + "  " + styleMuted.Render(m.client.ServerURL) + "\n")

	var list strings.Builder
	count := m.listLen()
	if count == 0 {
		if m.busy {
			list.WriteString(styleMuted.Render("Loading..."))
		} else {
			list.WriteString(styleMuted.Render("(empty)"))
		}
	} else {
		start, end := visibleWindow(m.cursor, count, m.height)
		for i := start; i < end; i++ {
			prefix := "  "
			line := m.rowText(i)
			if i == m.cursor {
				prefix = styleCursor.Render("> ")
				line = styleCursor.Render(line)
			}
			list.WriteString(prefix + line + "\n")
		}
	}
	b.WriteString(styleBox.Render(strings.TrimRight(list.String(), "\n")) + "\n")

	if m.errText != "" {
		b.WriteString(styleError.Render("Error: "+m.errText) + "\n")
	} else if m.status != "" {
		b.WriteString(styleStatus.Render(m.status) + "\n")
	}

	help := "↑/↓ move • enter open • r refresh • q quit"
	if m.view == VIEW_FILES {
		help = "↑/↓ move • esc back • d download • s stream URL • r refresh • q quit"
	}
	b.WriteString(styleMuted.Render(help))
	return b.String()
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

func (m tuiModel) loadFoldersCmd() tea.Cmd {
	return func() tea.Msg {
		folders, err := m.client.FetchFolders()
		if err != nil {
			return foldersMsg{err: err}
		}
		names := make([]string, 0, len(folders))
		for name := range folders {
			names = append(names, name)
		}
		sort.Strings(names)
		return foldersMsg{names: names}
	}
}

func (m tuiModel) loadFilesCmd(folder string) tea.Cmd {
	return func() tea.Msg {
		files, err := m.client.ListFiles(folder)
		if err != nil {
			return filesMsg{err: err}
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
		return filesMsg{folder: folder, files: files}
	}
}

func (m tuiModel) downloadCmd(folder, fileName string) tea.Cmd {
	return func() tea.Msg {
		if err := m.client.DownloadFile(folder, fileName, fileName, nil); err != nil {
			return actionMsg{err: err}
		}
		return actionMsg{status: "Downloaded -> ./" + fileName}
	}
}

func (m *tuiModel) ensureStreamURL(folder, fileName string) (string, error) {
	folderPID, _, fileMap, err := m.client.GetFiles(folder)
	if err != nil {
		return "", err
	}
	if m.proxy == nil {
		m.proxy = NewStreamProxy(m.client, 0)
		if _, err := m.proxy.Start(); err != nil {
			m.proxy = nil
			return "", err
		}
	}
	m.proxy.UpdateContext(folderPID, fileMap)
	return m.proxy.StreamURL(folderPID, fileName), nil
}

func clampCursor(cursor, total int) int {
	if total <= 0 {
		return 0
	}
	return max(0, min(cursor, total-1))
}

func visibleWindow(cursor, total, maxRows int) (int, int) {
	if total <= maxRows || maxRows <= 0 {
		return 0, total
	}
	start := max(0, cursor-maxRows/2)
	if start+maxRows > total {
		start = total - maxRows
	}
	return start, start + maxRows
}
