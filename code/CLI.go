package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/mattn/go-runewidth"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// ========== CLI Output & Table ==========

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

func ReadPasswordSecurely(prompt string) (string, error) {
	fmt.Print(prompt)
	secret, err := term.ReadPassword(int(syscall.Stdin))
	defer Bencrypt.Clear(secret)
	fmt.Println()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(secret)), nil
}

func RenderProgressBar(label string, cur, total int64, speed float64) {
	if total <= 0 {
		return
	}
	const width = 30
	ratio := min(1.0, float64(cur)/float64(total))
	filled := int(ratio * float64(width))

	bar := strings.Repeat("=", filled)
	if filled < width {
		bar += ">" + strings.Repeat(" ", width-filled-1)
	}

	spd := ""
	if speed > 0 {
		spd = fmt.Sprintf(" %s/s", FormatBytes(int64(speed)))
	}

	fmt.Printf("\r%s [%s] %s / %s (%.1f%%)%s",
		label, bar, FormatBytes(cur), FormatBytes(total), ratio*100.0, spd)
	if cur >= total {
		fmt.Println()
	}
}

func padStr(s string, w int, align Alignment) string {
	cur := runewidth.StringWidth(s)
	if cur >= w {
		return s
	}
	pad := strings.Repeat(" ", w-cur)
	if align == ALIGN_RIGHT {
		return pad + s
	}
	return s + pad
}

func truncStr(s string, maxW int) string {
	if maxW <= 3 {
		return runewidth.Truncate(s, maxW, "")
	}
	if runewidth.StringWidth(s) <= maxW {
		return s
	}
	return runewidth.Truncate(s, maxW, "...")
}

func RenderResponsiveTable(cols []TableColumn, rows [][]string) {
	if len(cols) == 0 || len(rows) == 0 {
		return
	}

	termW := 100
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 40 {
		termW = w
	}

	n := len(cols)
	widths := make([]int, n)
	for i, col := range cols {
		widths[i] = max(runewidth.StringWidth(col.Header), col.MinWidth)
	}
	for _, row := range rows {
		for i := 0; i < n && i < len(row); i++ {
			widths[i] = max(widths[i], runewidth.StringWidth(row[i]))
		}
	}

	const gap = 3
	fixedW := (n - 1) * gap
	flex := -1
	for i, col := range cols {
		if col.Flex {
			flex = i
			continue
		}
		if col.MaxWidth > 0 && widths[i] > col.MaxWidth {
			widths[i] = col.MaxWidth
		}
		fixedW += widths[i]
	}
	if flex != -1 {
		widths[flex] = max(15, max(cols[flex].MinWidth, termW-fixedW))
	}

	var hdr, sep strings.Builder
	for i, col := range cols {
		if i > 0 {
			hdr.WriteString(strings.Repeat(" ", gap))
			sep.WriteString(strings.Repeat(" ", gap))
		}
		hdr.WriteString(padStr(truncStr(col.Header, widths[i]), widths[i], col.Align))
		sep.WriteString(strings.Repeat("─", widths[i]))
	}
	fmt.Println(COLOR_BOLD + COLOR_CYAN + hdr.String() + COLOR_RESET)
	fmt.Println(COLOR_DIM + COLOR_GRAY + sep.String() + COLOR_RESET)

	for _, row := range rows {
		var line strings.Builder
		for i := 0; i < n && i < len(row); i++ {
			if i > 0 {
				line.WriteString(strings.Repeat(" ", gap))
			}
			cell := padStr(truncStr(row[i], widths[i]), widths[i], cols[i].Align)
			if cols[i].TextColor != "" {
				line.WriteString(cols[i].TextColor + cell + COLOR_RESET)
			} else {
				line.WriteString(cell)
			}
		}
		fmt.Println(line.String())
	}
}

// ========== CLI Flags & Helpers ==========

var (
	inSrv, inUsr, inPw string
	inInsec            bool
	shPw, shOut, impPw string
	outDir, outFile    string
	yesFlag, noPlay    bool
	port               int
	player             string
)

func promptVal(r *bufio.Reader, val, label string) (string, error) {
	if val != "" {
		return val, nil
	}
	fmt.Print(label)
	line, _ := r.ReadString('\n')
	v := strings.TrimSpace(line)
	if v == "" {
		return "", errors.New("value is required")
	}
	return v, nil
}

func pick(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func readReqPw(prompt, emptyMsg string) (string, error) {
	pw, err := ReadPasswordSecurely(prompt)
	if err != nil {
		return "", err
	}
	if pw == "" {
		return "", errors.New(emptyMsg)
	}
	return pw, nil
}

func progBar(label string) ProgressFn {
	return func(sent, total int64, speed float64) { RenderProgressBar(label, sent, total, speed) }
}

// ========== Auth, Account & Notice Commands ==========

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate with a MediaHub server and save the session locally",
	RunE: func(cmd *cobra.Command, args []string) error {
		r := bufio.NewReader(os.Stdin)
		srv, err := promptVal(r, pick(inSrv, flagSrv), "Server URL (e.g. https://localhost:443): ")
		if err != nil {
			return errors.New("server URL is required")
		}
		usr, err := promptVal(r, pick(inUsr, flagUsr), "Username: ")
		if err != nil {
			return errors.New("username is required")
		}
		pw := pick(inPw, flagPw)
		if pw == "" {
			if pw, err = ReadPasswordSecurely("Password: "); err != nil {
				return err
			}
		}

		fmt.Printf("%s[+] Deriving Zero-Knowledge keys with Argon2id...%s\n", COLOR_CYAN, COLOR_RESET)
		c := NewClient(srv, usr, pw, inInsec || flagInsec)
		defer c.Clear()
		if err := c.Auth(); err != nil {
			return fmt.Errorf("key derivation failed: %w", err)
		}

		fmt.Printf("%s[+] Verifying credentials with %s...%s\n", COLOR_CYAN, srv, COLOR_RESET)
		flds, err := c.FetchFolders()
		if err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
		if err := c.SaveSession(); err != nil {
			return fmt.Errorf("failed to save session: %w", err)
		}

		fmt.Printf("%s[✓] Successfully authenticated as '%s'!%s\n", COLOR_GREEN, usr, COLOR_RESET)
		fmt.Printf("    Server: %s\n", srv)
		fmt.Printf("    User Hash: %s\n", c.UHash)
		fmt.Printf("    Decrypted Folders: %d\n", len(flds))
		return nil
	},
}

var logoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Clear the saved local authentication session",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := ClearSession(); err != nil {
			return fmt.Errorf("failed to clear session: %w", err)
		}
		fmt.Printf("%s[✓] Session cleared successfully.%s\n", COLOR_GREEN, COLOR_RESET)
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:     "status",
	Aliases: []string{"whoami"},
	Short:   "Show current session status, user hash, and server connectivity",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := LoadSavedSession()
		if err != nil {
			fmt.Printf("%s[-] No active session: %v%s\n", COLOR_YELLOW, err, COLOR_RESET)
			return nil
		}
		defer c.Clear()

		fmt.Printf("%sMediaHub Active Session:%s\n", COLOR_BOLD, COLOR_RESET)
		fmt.Printf("  Server:    %s\n", c.URL)
		fmt.Printf("  Username:  %s\n", c.User)
		fmt.Printf("  User Hash: %s\n", c.UHash)
		fmt.Printf("  Insecure:  %v\n", c.Insec)
		if flds, err := c.FetchFolders(); err != nil {
			fmt.Printf("  Status:    %sOffline / Server Error: %v%s\n", COLOR_RED, err, COLOR_RESET)
		} else {
			fmt.Printf("  Status:    %sConnected (Found %d folders)%s\n", COLOR_GREEN, len(flds), COLOR_RESET)
		}
		return nil
	},
}

var passwdCmd = &cobra.Command{
	Use:     "passwd",
	Aliases: []string{"change-password"},
	Short:   "Change account password and re-encrypt personal userdata",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			oldPw, err := readReqPw("Current password: ", "current password cannot be empty")
			if err != nil {
				return err
			}
			newPw, err := readReqPw("New password: ", "new password cannot be empty")
			if err != nil {
				return err
			}
			rePw, err := ReadPasswordSecurely("Retype new password: ")
			if err != nil {
				return err
			}
			if newPw != rePw {
				return errors.New("new passwords do not match")
			}

			fmt.Printf("%s[*] Deriving new keys and re-encrypting userdata...%s\n", COLOR_CYAN, COLOR_RESET)
			if err := c.ChangePassword(oldPw, newPw); err != nil {
				return err
			}
			fmt.Printf("%s[✓] Password successfully changed! New session saved.%s\n", COLOR_GREEN, COLOR_RESET)
			fmt.Printf("    New User Hash: %s\n", c.UHash)
			return nil
		})
	},
}

var noticeCmd = &cobra.Command{
	Use:   "notice",
	Short: "Fetch and display public server notification",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			msg, err := c.GetNotice()
			if err != nil {
				return err
			}
			if msg == "" {
				fmt.Println("No public notice posted on server.")
				return nil
			}
			fmt.Printf("\n%s--- Server Notice ---%s\n", COLOR_CYAN, COLOR_RESET)
			fmt.Println(msg)
			fmt.Printf("%s---------------------%s\n", COLOR_CYAN, COLOR_RESET)
			return nil
		})
	},
}

// ========== Folder Commands ==========

var folderCmd = &cobra.Command{
	Use:     "folder",
	Aliases: []string{"fld"},
	Short:   "Manage encrypted folders (create, list, delete, unlink, share, import)",
}

var folderListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List all decrypted folders in your account",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			flds, err := c.FetchFolders()
			if err != nil {
				return err
			}
			if len(flds) == 0 {
				fmt.Println("No folders found. Create one with 'mediahub mkdir <name>'")
				return nil
			}

			cols := []TableColumn{
				{Header: "Folder Name", Align: ALIGN_LEFT, Flex: true, MinWidth: 20},
				{Header: "Folder PID", Align: ALIGN_LEFT, MinWidth: 24, MaxWidth: 24, TextColor: COLOR_CYAN},
				{Header: "Key Prefix", Align: ALIGN_LEFT, MinWidth: 14, MaxWidth: 14, TextColor: COLOR_GRAY},
			}
			rows := make([][]string, 0, len(flds))
			for _, f := range flds {
				rows = append(rows, []string{"📁 " + f.Name, f.PID, f.Prefix})
			}
			RenderResponsiveTable(cols, rows)
			fmt.Printf("\n%sTotal: %d folders%s\n", COLOR_DIM, len(flds), COLOR_RESET)
			return nil
		})
	},
}

var folderCreateCmd = &cobra.Command{
	Use:     "create <folderName>",
	Aliases: []string{"mkdir", "mk"},
	Short:   "Create a new encrypted folder",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			if err := c.CreateFolder(args[0]); err != nil {
				return err
			}
			fmt.Printf("%s[✓] Folder '%s' successfully created and synchronized with server.%s\n", COLOR_GREEN, args[0], COLOR_RESET)
			return nil
		})
	},
}

var folderUnlinkCmd = &cobra.Command{
	Use:   "unlink <folderName>",
	Short: "Unlink a shared folder from your account (safe: retains server storage)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			if err := c.UnlinkFolder(args[0]); err != nil {
				return err
			}
			fmt.Printf("%s[✓] Folder '%s' has been unlinked from your account.%s\n", COLOR_GREEN, args[0], COLOR_RESET)
			return nil
		})
	},
}

var folderDeleteCmd = &cobra.Command{
	Use:     "delete <folderName>",
	Aliases: []string{"rmdir", "rm"},
	Short:   "Permanently destroy a folder and its contents on the server",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		fld := args[0]
		return withClient(func(c *Client) error {
			if !yesFlag {
				fmt.Printf("%s[!] WARNING: This will permanently wipe all encrypted files and metadata for folder '%s' from the server.%s\n",
					COLOR_YELLOW, fld, COLOR_RESET)
				fmt.Print("Are you sure? Enter folder name to confirm: ")
				in, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				if strings.TrimSpace(in) != fld {
					fmt.Println("Aborted: folder name does not match.")
					return nil
				}
			}
			if err := c.DeleteFolder(fld); err != nil {
				return err
			}
			fmt.Printf("%s[✓] Folder '%s' and its remote files were permanently deleted.%s\n", COLOR_GREEN, fld, COLOR_RESET)
			return nil
		})
	},
}

var folderShareCmd = &cobra.Command{
	Use:   "share <folderName>",
	Short: "Generate an encrypted share token for a folder",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			pw := shPw
			if pw == "" {
				var err error
				if pw, err = readReqPw("Enter password to protect share token: ", "password cannot be empty"); err != nil {
					return err
				}
			}
			tok, err := c.ExportShare(args[0], pw)
			if err != nil {
				return err
			}
			if shOut != "" {
				if err := os.WriteFile(shOut, []byte(tok), 0600); err != nil {
					return fmt.Errorf("failed to save share token to %s: %w", shOut, err)
				}
				fmt.Printf("%s[✓] Share token saved to '%s'%s\n", COLOR_GREEN, shOut, COLOR_RESET)
				return nil
			}
			fmt.Printf("\n%s--- MediaHub Share Token for '%s' ---%s\n", COLOR_CYAN, args[0], COLOR_RESET)
			fmt.Println(tok)
			fmt.Printf("%s----------------------------------------%s\n", COLOR_CYAN, COLOR_RESET)
			fmt.Println("Anyone with this token and the share password can access this folder.")
			return nil
		})
	},
}

var folderImportCmd = &cobra.Command{
	Use:   "import <token-or-file>",
	Short: "Import an encrypted share token to access a shared folder",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			tok := args[0]
			if _, err := os.Stat(tok); err == nil {
				data, err := os.ReadFile(tok)
				if err != nil {
					return fmt.Errorf("failed to read token file: %w", err)
				}
				tok = string(data)
			}
			pw := impPw
			if pw == "" {
				var err error
				if pw, err = ReadPasswordSecurely("Enter share password: "); err != nil {
					return err
				}
			}
			name, err := c.ImportShare(tok, pw)
			if err != nil {
				return err
			}
			fmt.Printf("%s[✓] Successfully imported folder as '%s'!%s\n", COLOR_GREEN, name, COLOR_RESET)
			return nil
		})
	},
}

var lsCmd = &cobra.Command{
	Use:   "ls [folderName]",
	Short: "List folders or files inside a folder",
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return folderListCmd.RunE(cmd, args)
		}
		return fileListCmd.RunE(cmd, args)
	},
}

var mkdirCmd = &cobra.Command{Use: "mkdir <folderName>", Short: "Create a new encrypted folder", Args: cobra.ExactArgs(1), RunE: folderCreateCmd.RunE}
var rmdirCmd = &cobra.Command{Use: "rmdir <folderName>", Short: "Permanently delete a folder", Args: cobra.ExactArgs(1), RunE: folderDeleteCmd.RunE}

// ========== File & Info Commands ==========

var fileCmd = &cobra.Command{
	Use:     "file",
	Aliases: []string{"fl"},
	Short:   "Manage encrypted files (list, upload, download, delete, trim)",
}

var fileListCmd = &cobra.Command{
	Use:     "list <folderName>",
	Aliases: []string{"ls"},
	Short:   "List all files in an encrypted folder",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			files, err := c.ListFiles(args[0])
			if err != nil {
				return err
			}
			if len(files) == 0 {
				fmt.Printf("Folder '%s' is empty.\n", args[0])
				return nil
			}

			cols := []TableColumn{
				{Header: "File Name", Align: ALIGN_LEFT, Flex: true, MinWidth: 24},
				{Header: "Size", Align: ALIGN_RIGHT, MinWidth: 10, TextColor: COLOR_YELLOW},
				{Header: "File PID", Align: ALIGN_LEFT, MinWidth: 24, MaxWidth: 24, TextColor: COLOR_GRAY},
			}
			var total int64
			rows := make([][]string, 0, len(files))
			for _, f := range files {
				total += f.Size
				rows = append(rows, []string{FileTypeIcon(f.Name) + " " + f.Name, FormatBytes(f.Size), f.PID})
			}
			RenderResponsiveTable(cols, rows)
			fmt.Printf("\n%sTotal: %d files (%s)%s\n", COLOR_DIM, len(files), FormatBytes(total), COLOR_RESET)
			return nil
		})
	},
}

var fileUploadCmd = &cobra.Command{
	Use:     "upload <folderName> <path...>",
	Aliases: []string{"put", "up"},
	Short:   "Encrypt and upload one or more files or directories",
	Args:    cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			fld := args[0]
			for _, target := range args[1:] {
				stat, err := os.Stat(target)
				if err != nil {
					return fmt.Errorf("cannot read '%s': %w", target, err)
				}
				if !stat.IsDir() {
					if err := uploadOne(c, fld, target); err != nil {
						return err
					}
					continue
				}
				if err := filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
					if walkErr != nil || d.IsDir() {
						return walkErr
					}
					return uploadOne(c, fld, p)
				}); err != nil {
					return err
				}
			}
			fmt.Printf("%s[✓] All uploads completed successfully!%s\n", COLOR_GREEN, COLOR_RESET)
			return nil
		})
	},
}

func uploadOne(c *Client, fld, path string) error {
	base := filepath.Base(path)
	fmt.Printf("%s[*] Encrypting & uploading '%s'...%s\n", COLOR_CYAN, base, COLOR_RESET)
	if err := c.UploadFile(fld, path, progBar(base)); err != nil {
		fmt.Printf("\n%s[✗] Upload failed for '%s': %v%s\n", COLOR_RED, base, err, COLOR_RESET)
		return err
	}
	fmt.Printf("%s[✓] Uploaded '%s'%s\n", COLOR_GREEN, base, COLOR_RESET)
	return nil
}

var fileDownloadCmd = &cobra.Command{
	Use:     "download <folderName> <fileName>",
	Aliases: []string{"get", "down"},
	Short:   "Download and decrypt a file from the server",
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			fld, file := args[0], args[1]
			dst := outFile
			if dst == "" {
				dst = file
				if outDir != "" {
					dst = filepath.Join(outDir, file)
				}
			}
			fmt.Printf("%s[*] Downloading & decrypting '%s' -> '%s'...%s\n", COLOR_CYAN, file, dst, COLOR_RESET)
			if err := c.DownloadFile(fld, file, dst, progBar(file)); err != nil {
				return fmt.Errorf("download failed: %w", err)
			}
			fmt.Printf("%s[✓] Successfully downloaded '%s'!%s\n", COLOR_GREEN, dst, COLOR_RESET)
			return nil
		})
	},
}

var fileDownloadAllCmd = &cobra.Command{
	Use:     "download-all <folderName>",
	Aliases: []string{"get-all"},
	Short:   "Download and decrypt all files in a folder",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			fld := args[0]
			files, err := c.ListFiles(fld)
			if err != nil {
				return err
			}
			dir := pick(outDir, fld)
			if err := os.MkdirAll(dir, 0755); err != nil {
				return err
			}
			fmt.Printf("%s[*] Downloading %d files into '%s'...%s\n", COLOR_CYAN, len(files), dir, COLOR_RESET)
			for i, f := range files {
				fmt.Printf("[%d/%d] %s (%s)\n", i+1, len(files), f.Name, FormatBytes(f.Size))
				if err := c.DownloadFile(fld, f.Name, filepath.Join(dir, f.Name), progBar(f.Name)); err != nil {
					fmt.Printf("%s[✗] Failed to download '%s': %v%s\n", COLOR_RED, f.Name, err, COLOR_RESET)
				}
			}
			fmt.Printf("%s[✓] Download finished.%s\n", COLOR_GREEN, COLOR_RESET)
			return nil
		})
	},
}

var fileDeleteCmd = &cobra.Command{
	Use:     "delete <folderName> <fileName>",
	Aliases: []string{"rm"},
	Short:   "Delete an encrypted file from a folder",
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			if err := c.DeleteFile(args[0], args[1]); err != nil {
				return err
			}
			fmt.Printf("%s[✓] File '%s' deleted from '%s'.%s\n", COLOR_GREEN, args[1], args[0], COLOR_RESET)
			return nil
		})
	},
}

var fileTrimCmd = &cobra.Command{
	Use:   "trim <folderName>",
	Short: "Clean up orphan encrypted data blocks in a folder on the server",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			res, err := c.TrimFolder(args[0])
			if err != nil {
				return err
			}
			fmt.Printf("%s[✓] Trim executed: %s%s\n", COLOR_GREEN, res, COLOR_RESET)
			return nil
		})
	},
}

var fileCatCmd = &cobra.Command{
	Use:     "cat <folderName> <fileName>",
	Aliases: []string{"view"},
	Short:   "Decrypt and print file contents directly to standard output",
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			return c.CatFile(args[0], args[1], os.Stdout)
		})
	},
}

var infoCmd = &cobra.Command{
	Use:     "info <folderName> [fileName]",
	Aliases: []string{"stat"},
	Short:   "Display cryptographic details and metadata for a folder or file",
	Args:    cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			if len(args) == 1 {
				st, err := c.InspectFolder(args[0])
				if err != nil {
					return err
				}
				fmt.Printf("\n%sFolder Information:%s\n", COLOR_BOLD, COLOR_RESET)
				fmt.Printf("  Name:             %s%s%s\n", COLOR_CYAN, st.Name, COLOR_RESET)
				fmt.Printf("  PID:              %s\n", st.PID)
				fmt.Printf("  Key (Full 44B):   %s\n", st.KeyHex)
				fmt.Printf("  Total Files:      %d\n", st.TotalFiles)
				fmt.Printf("  Total Size:       %s (%d bytes)\n", FormatBytes(st.TotalSize), st.TotalSize)
				return nil
			}

			st, err := c.InspectFile(args[0], args[1])
			if err != nil {
				return err
			}
			fmt.Printf("\n%sFile Cryptographic Details:%s\n", COLOR_BOLD, COLOR_RESET)
			fmt.Printf("  Folder:           %s (PID: %s)\n", st.FolderName, st.FolderPID)
			fmt.Printf("  File Name:        %s%s%s\n", COLOR_CYAN, st.Name, COLOR_RESET)
			fmt.Printf("  File PID:         %s\n", st.PID)
			fmt.Printf("  File Key (44B):   %s\n", st.KeyHex)
			fmt.Printf("  Original Size:    %s (%d bytes)\n", FormatBytes(st.OrigSize), st.OrigSize)
			fmt.Printf("  Encrypted Size:   %s (%d bytes)\n", FormatBytes(st.EncSize), st.EncSize)
			fmt.Printf("  Obsec Padding:    %s (%d bytes)\n", FormatBytes(st.PadSize), st.PadSize)
			fmt.Printf("  Stored on Server: %s (%d bytes)\n", FormatBytes(st.EncSize+st.PadSize), st.EncSize+st.PadSize)
			return nil
		})
	},
}

// ========== Streaming Commands ==========

var playCmd = &cobra.Command{
	Use:   "play <folderName> <fileName>",
	Short: "Stream and play an encrypted video/audio file with instant seeking",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			proxy := NewStreamProxy(c, port)
			fPid, _, err := proxy.LoadFolder(args[0])
			if err != nil {
				return err
			}
			_, name, ok := proxy.lookup(fPid, args[1])
			if !ok {
				return fmt.Errorf("file '%s' not found (by name or PID)", args[1])
			}

			bound, err := proxy.Start()
			if err != nil {
				return fmt.Errorf("failed to start stream proxy: %w", err)
			}
			defer proxy.Stop()

			url := proxy.StreamURL(fPid, name)
			fmt.Printf("%s[✓] Stream proxy running on port %d%s\n", COLOR_GREEN, bound, COLOR_RESET)
			fmt.Printf("    Streaming URL: %s%s%s\n", COLOR_CYAN, url, COLOR_RESET)

			if noPlay {
				fmt.Printf("\nOpen the URL above in VLC, MPV, or your web browser.\n")
				fmt.Println("Press Ctrl+C to stop streaming proxy.")
				waitForSignal()
				return nil
			}

			bin, pArgs := findPlayer(player, url)
			if bin == "" {
				fmt.Printf("%s[!] No dedicated media player (mpv/vlc/ffplay/iina) found in PATH.%s\n", COLOR_YELLOW, COLOR_RESET)
				fmt.Printf("    You can stream this file in any player by opening:\n    %s\n\n", url)
				fmt.Println("Press Ctrl+C to stop streaming proxy.")
				waitForSignal()
				return nil
			}

			fmt.Printf("%s[*] Launching player: %s %v...%s\n", COLOR_CYAN, bin, pArgs, COLOR_RESET)
			proc := exec.Command(bin, pArgs...)
			proc.Stdout, proc.Stderr, proc.Stdin = os.Stdout, os.Stderr, os.Stdin
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
			go func() {
				<-sigCh
				if proc.Process != nil {
					_ = proc.Process.Kill()
				}
			}()
			_ = proc.Run()
			fmt.Printf("\n%s[✓] Playback ended. Streaming proxy closed.%s\n", COLOR_GREEN, COLOR_RESET)
			return nil
		})
	},
}

var streamCmd = &cobra.Command{
	Use:   "stream <folderName>",
	Short: "Start a local streaming proxy server for all files in a folder",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(c *Client) error {
			proxy := NewStreamProxy(c, port)
			fPid, names, err := proxy.LoadFolder(args[0])
			if err != nil {
				return err
			}
			bound, err := proxy.Start()
			if err != nil {
				return fmt.Errorf("failed to start stream proxy: %w", err)
			}
			defer proxy.Stop()

			bar := COLOR_BOLD + COLOR_CYAN
			fmt.Printf("\n%s======================================================%s\n", bar, COLOR_RESET)
			fmt.Printf("%s  MediaHub Real-Time Encrypted Streaming Server%s\n", COLOR_BOLD, COLOR_RESET)
			fmt.Printf("  Folder: %s%s%s (PID: %s)\n", COLOR_GREEN, args[0], COLOR_RESET, fPid)
			fmt.Printf("  Proxy Address: %shttp://127.0.0.1:%d%s\n", COLOR_CYAN, bound, COLOR_RESET)
			fmt.Printf("%s======================================================%s\n\n", bar, COLOR_RESET)

			cols := []TableColumn{
				{Header: "File Name", Align: ALIGN_LEFT, Flex: true, MinWidth: 20},
				{Header: "Direct Streaming URL", Align: ALIGN_LEFT, MinWidth: 40, TextColor: COLOR_CYAN},
			}
			rows := make([][]string, 0, len(names))
			for _, name := range names {
				rows = append(rows, []string{FileTypeIcon(name) + " " + name, proxy.StreamURL(fPid, name)})
			}
			RenderResponsiveTable(cols, rows)

			fmt.Println("\nTo play a stream with mpv or vlc:")
			if len(names) > 0 {
				sample := proxy.StreamURL(fPid, names[0])
				fmt.Printf("  mpv \"%s\"\n", sample)
				fmt.Printf("  vlc \"%s\"\n", sample)
			}
			fmt.Printf("\n%sPress Ctrl+C to shutdown stream proxy server.%s\n", COLOR_YELLOW, COLOR_RESET)
			waitForSignal()
			return nil
		})
	},
}

func findPlayer(pref, url string) (string, []string) {
	cands := []string{"mpv", "iina", "vlc", "ffplay"}
	if pref != "" {
		cands = append([]string{pref}, cands...)
	}
	for _, name := range cands {
		if path, err := exec.LookPath(name); err == nil {
			return path, []string{url}
		}
	}
	if runtime.GOOS == "darwin" {
		for _, app := range []string{"VLC", "IINA"} {
			if _, err := os.Stat("/Applications/" + app + ".app"); err == nil {
				return "open", []string{"-a", app, url}
			}
		}
		return "open", []string{url}
	}
	if runtime.GOOS == "linux" {
		if path, err := exec.LookPath("xdg-open"); err == nil {
			return path, []string{url}
		}
	}
	return "", nil
}

func waitForSignal() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\nStopping streaming proxy...")
}

func init() {
	loginCmd.Flags().StringVarP(&inSrv, "server", "s", "", "MediaHub server URL")
	loginCmd.Flags().StringVarP(&inUsr, "user", "u", "", "Username")
	loginCmd.Flags().StringVarP(&inPw, "password", "p", "", "Password")
	loginCmd.Flags().BoolVarP(&inInsec, "insecure", "k", false, "Skip TLS verification")

	folderDeleteCmd.Flags().BoolVarP(&yesFlag, "yes", "y", false, "Skip deletion confirmation prompt")
	rmdirCmd.Flags().BoolVarP(&yesFlag, "yes", "y", false, "Skip deletion confirmation prompt")
	folderShareCmd.Flags().StringVarP(&shPw, "password", "p", "", "Password to encrypt the share token")
	folderShareCmd.Flags().StringVarP(&shOut, "out", "o", "", "Output file path to write token")
	folderImportCmd.Flags().StringVarP(&impPw, "password", "p", "", "Password to decrypt the share token")

	fileDownloadCmd.Flags().StringVarP(&outFile, "out", "o", "", "Destination file path")
	fileDownloadCmd.Flags().StringVarP(&outDir, "dir", "d", "", "Destination directory")
	fileDownloadAllCmd.Flags().StringVarP(&outDir, "out", "o", "", "Destination directory")

	playCmd.Flags().IntVarP(&port, "port", "P", 18080, "Port for local decrypted streaming proxy")
	playCmd.Flags().StringVar(&player, "player", "", "Specific player executable to use (mpv, vlc, ffplay, etc.)")
	playCmd.Flags().BoolVar(&noPlay, "no-player", false, "Do not launch player automatically, only output stream URL")
	streamCmd.Flags().IntVarP(&port, "port", "P", 18080, "Port for local decrypted streaming proxy")

	folderCmd.AddCommand(folderListCmd, folderCreateCmd, folderUnlinkCmd, folderDeleteCmd, folderShareCmd, folderImportCmd)
	fileCmd.AddCommand(fileListCmd, fileUploadCmd, fileDownloadCmd, fileDownloadAllCmd, fileDeleteCmd, fileTrimCmd, fileCatCmd)

	RootCmd.AddCommand(
		loginCmd, logoutCmd, statusCmd, passwdCmd, noticeCmd,
		folderCmd, lsCmd, mkdirCmd, rmdirCmd, folderShareCmd, folderImportCmd,
		fileCmd, fileUploadCmd, fileDownloadCmd, fileDownloadAllCmd, fileDeleteCmd, fileTrimCmd, fileCatCmd,
		infoCmd, playCmd, streamCmd,
	)
}
