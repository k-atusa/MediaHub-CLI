package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/k-atusa/USAG-Lib/Opsec"
	"github.com/spf13/cobra"
)

var (
	optServer, optUser, optPass     string
	optInsecure, optYes, optNoPlay  bool
	loginServer, loginUser, loginPW string
	loginInsecure                   bool
	optSharePW, optShareOut         string
	optImportPW                     string
	optOutDir, optOutFile           string
	optPort                         int
	optPlayer                       string
)

var RootCmd = &cobra.Command{
	Use:   "mediahub",
	Short: "MediaHub CLI: Zero-Trust Encrypted File Sharing & Media Streaming Platform",
	Long: `MediaHub CLI is an enterprise-grade command-line interface for the MediaHub
zero-knowledge, end-to-end encrypted (E2EE) file sharing and video streaming platform.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(RunTUI)
	},
}

func main() {
	if err := RootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%sError: %v%s\n", COLOR_RED, err, COLOR_RESET)
		os.Exit(1)
	}
}

// ========== Client & Input Helpers ==========

func getClient() (*Client, error) {
	if optServer != "" && optUser != "" {
		pass := optPass
		if pass == "" {
			var err error
			if pass, err = ReadPasswordSecurely("Enter password: "); err != nil {
				return nil, err
			}
		}
		client := NewClient(optServer, optUser, pass, optInsecure)
		if err := client.Auth(); err != nil {
			return nil, fmt.Errorf("authentication failed: %w", err)
		}
		return client, nil
	}

	client, err := LoadSavedSession()
	if err != nil {
		return nil, errors.New("not logged in. Please run 'mediahub login' or provide --server and --user flags")
	}
	if optServer != "" {
		client.ServerURL = strings.TrimRight(optServer, "/")
	}
	if optInsecure {
		client.InsecureTLS = true
		if tr, ok := client.HTTPClient.Transport.(*http.Transport); ok {
			tr.TLSClientConfig.InsecureSkipVerify = true
		}
	}
	return client, nil
}

func withClient(fn func(*Client) error) error {
	client, err := getClient()
	if err != nil {
		return err
	}
	defer client.Clear()
	return fn(client)
}

func promptValue(reader *bufio.Reader, value, label string) (string, error) {
	if value != "" {
		return value, nil
	}
	fmt.Print(label)
	line, _ := reader.ReadString('\n')
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", errors.New("value is required")
	}
	return trimmed, nil
}

func pickFirst(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ========== Auth, Account & Notice Commands ==========

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Launch interactive terminal UI browser",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(RunTUI)
	},
}

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate with a MediaHub server and save the session locally",
	RunE: func(cmd *cobra.Command, args []string) error {
		reader := bufio.NewReader(os.Stdin)
		server, err := promptValue(reader, pickFirst(loginServer, optServer), "Server URL (e.g. https://localhost:443): ")
		if err != nil {
			return errors.New("server URL is required")
		}
		user, err := promptValue(reader, pickFirst(loginUser, optUser), "Username: ")
		if err != nil {
			return errors.New("username is required")
		}
		pass := pickFirst(loginPW, optPass)
		if pass == "" {
			if pass, err = ReadPasswordSecurely("Password: "); err != nil {
				return err
			}
		}

		fmt.Printf("%s[+] Deriving Zero-Knowledge keys with Argon2id...%s\n", COLOR_CYAN, COLOR_RESET)
		client := NewClient(server, user, pass, loginInsecure || optInsecure)
		defer client.Clear()
		if err := client.Auth(); err != nil {
			return fmt.Errorf("key derivation failed: %w", err)
		}

		fmt.Printf("%s[+] Verifying credentials with %s...%s\n", COLOR_CYAN, server, COLOR_RESET)
		folders, err := client.FetchFolders()
		if err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
		if err := client.SaveSession(); err != nil {
			return fmt.Errorf("failed to save session: %w", err)
		}

		fmt.Printf("%s[✓] Successfully authenticated as '%s'!%s\n", COLOR_GREEN, user, COLOR_RESET)
		fmt.Printf("    Server: %s\n    User Hash: %s\n    Decrypted Folders: %d\n", server, client.UserHash, len(folders))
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
		client, err := LoadSavedSession()
		if err != nil {
			fmt.Printf("%s[-] No active session: %v%s\n", COLOR_YELLOW, err, COLOR_RESET)
			return nil
		}
		defer client.Clear()

		fmt.Printf("%sMediaHub Active Session:%s\n", COLOR_BOLD, COLOR_RESET)
		fmt.Printf("  Server:    %s\n  Username:  %s\n  User Hash: %s\n  Insecure:  %v\n",
			client.ServerURL, client.Username, client.UserHash, client.InsecureTLS)
		if folders, err := client.FetchFolders(); err != nil {
			fmt.Printf("  Status:    %sOffline / Server Error: %v%s\n", COLOR_RED, err, COLOR_RESET)
		} else {
			fmt.Printf("  Status:    %sConnected (Found %d folders)%s\n", COLOR_GREEN, len(folders), COLOR_RESET)
		}
		return nil
	},
}

var passwdCmd = &cobra.Command{
	Use:     "passwd",
	Aliases: []string{"change-password"},
	Short:   "Change account password and re-encrypt personal userdata",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(client *Client) error {
			oldPass, err := ReadPasswordSecurely("Current password: ")
			if err != nil {
				return err
			}
			newPass, err := ReadPasswordSecurely("New password: ")
			if err != nil {
				return err
			}
			confirmPass, err := ReadPasswordSecurely("Retype new password: ")
			if err != nil {
				return err
			}
			if oldPass == "" || newPass == "" {
				return errors.New("passwords cannot be empty")
			}
			if newPass != confirmPass {
				return errors.New("new passwords do not match")
			}

			fmt.Printf("%s[*] Deriving new keys and re-encrypting userdata...%s\n", COLOR_CYAN, COLOR_RESET)
			if err := client.ChangePassword(oldPass, newPass); err != nil {
				return err
			}
			fmt.Printf("%s[✓] Password successfully changed! New session saved.%s\n    New User Hash: %s\n",
				COLOR_GREEN, COLOR_RESET, client.UserHash)
			return nil
		})
	},
}

var noticeCmd = &cobra.Command{
	Use:   "notice",
	Short: "Fetch and display public server notification",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(client *Client) error {
			notice, err := client.GetNotice()
			if err != nil {
				return err
			}
			if notice == "" {
				fmt.Println("No public notice posted on server.")
				return nil
			}
			fmt.Printf("\n%s--- Server Notice ---%s\n%s\n%s---------------------%s\n",
				COLOR_CYAN, COLOR_RESET, notice, COLOR_CYAN, COLOR_RESET)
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
		return withClient(func(client *Client) error {
			folders, err := client.FetchFolders()
			if err != nil {
				return err
			}
			if len(folders) == 0 {
				fmt.Println("No folders found. Create one with 'mediahub mkdir <name>'")
				return nil
			}

			names := make([]string, 0, len(folders))
			for name := range folders {
				names = append(names, name)
			}
			sort.Strings(names)

			cols := []TableColumn{
				{Header: "Folder Name", Align: ALIGN_LEFT, Flex: true, MinWidth: 20},
				{Header: "Folder PID", Align: ALIGN_LEFT, MinWidth: 24, MaxWidth: 24, TextColor: COLOR_CYAN},
				{Header: "Key Prefix", Align: ALIGN_LEFT, MinWidth: 14, MaxWidth: 14, TextColor: COLOR_GRAY},
			}
			rows := make([][]string, 0, len(names))
			for _, name := range names {
				key := folders[name]
				rows = append(rows, []string{"📁 " + name, client.ObjectPID(key), fmt.Sprintf("%x...", key[:min(6, len(key))])})
			}
			RenderResponsiveTable(cols, rows)
			fmt.Printf("\n%sTotal: %d folders%s\n", COLOR_DIM, len(names), COLOR_RESET)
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
		return withClient(func(client *Client) error {
			if err := client.CreateFolder(args[0]); err != nil {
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
		return withClient(func(client *Client) error {
			if err := client.UnlinkFolder(args[0]); err != nil {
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
		folderName := args[0]
		return withClient(func(client *Client) error {
			if !optYes {
				fmt.Printf("%s[!] WARNING: This will permanently wipe all encrypted files and metadata for folder '%s' from the server.%s\n",
					COLOR_YELLOW, folderName, COLOR_RESET)
				fmt.Print("Are you sure? Enter folder name to confirm: ")
				input, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				if strings.TrimSpace(input) != folderName {
					fmt.Println("Aborted: folder name does not match.")
					return nil
				}
			}
			if err := client.DeleteFolder(folderName); err != nil {
				return err
			}
			fmt.Printf("%s[✓] Folder '%s' and its remote files were permanently deleted.%s\n", COLOR_GREEN, folderName, COLOR_RESET)
			return nil
		})
	},
}

var folderShareCmd = &cobra.Command{
	Use:   "share <folderName>",
	Short: "Generate an encrypted share token for a folder",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(client *Client) error {
			pass := optSharePW
			if pass == "" {
				var err error
				if pass, err = ReadPasswordSecurely("Enter password to protect share token: "); err != nil {
					return err
				}
				if pass == "" {
					return errors.New("password cannot be empty")
				}
			}
			token, err := client.ExportShare(args[0], pass)
			if err != nil {
				return err
			}
			if optShareOut != "" {
				if err := os.WriteFile(optShareOut, []byte(token), 0600); err != nil {
					return fmt.Errorf("failed to save share token to %s: %w", optShareOut, err)
				}
				fmt.Printf("%s[✓] Share token saved to '%s'%s\n", COLOR_GREEN, optShareOut, COLOR_RESET)
				return nil
			}
			fmt.Printf("\n%s--- MediaHub Share Token for '%s' ---%s\n%s\n%s----------------------------------------%s\n",
				COLOR_CYAN, args[0], COLOR_RESET, token, COLOR_CYAN, COLOR_RESET)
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
		return withClient(func(client *Client) error {
			token := args[0]
			if _, err := os.Stat(token); err == nil {
				data, err := os.ReadFile(token)
				if err != nil {
					return fmt.Errorf("failed to read token file: %w", err)
				}
				token = string(data)
			}
			pass := optImportPW
			if pass == "" {
				var err error
				if pass, err = ReadPasswordSecurely("Enter share password: "); err != nil {
					return err
				}
			}
			importedName, err := client.ImportShare(token, pass)
			if err != nil {
				return err
			}
			fmt.Printf("%s[✓] Successfully imported folder as '%s'!%s\n", COLOR_GREEN, importedName, COLOR_RESET)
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
		return withClient(func(client *Client) error {
			files, err := client.ListFiles(args[0])
			if err != nil {
				return err
			}
			if len(files) == 0 {
				fmt.Printf("Folder '%s' is empty.\n", args[0])
				return nil
			}
			sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

			cols := []TableColumn{
				{Header: "File Name", Align: ALIGN_LEFT, Flex: true, MinWidth: 24},
				{Header: "Size", Align: ALIGN_RIGHT, MinWidth: 10, TextColor: COLOR_YELLOW},
				{Header: "File PID", Align: ALIGN_LEFT, MinWidth: 24, MaxWidth: 24, TextColor: COLOR_GRAY},
			}
			var totalSize int64
			rows := make([][]string, 0, len(files))
			for _, f := range files {
				totalSize += f.Size
				rows = append(rows, []string{FileTypeIcon(f.Name) + " " + f.Name, FormatBytes(f.Size), f.PID})
			}
			RenderResponsiveTable(cols, rows)
			fmt.Printf("\n%sTotal: %d files (%s)%s\n", COLOR_DIM, len(files), FormatBytes(totalSize), COLOR_RESET)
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
		return withClient(func(client *Client) error {
			folderName := args[0]
			for _, target := range args[1:] {
				stat, err := os.Stat(target)
				if err != nil {
					return fmt.Errorf("cannot read '%s': %w", target, err)
				}
				if !stat.IsDir() {
					if err := uploadSingleFile(client, folderName, target); err != nil {
						return err
					}
					continue
				}
				err = filepath.WalkDir(target, func(path string, entry fs.DirEntry, walkErr error) error {
					if walkErr != nil || entry.IsDir() {
						return walkErr
					}
					return uploadSingleFile(client, folderName, path)
				})
				if err != nil {
					return err
				}
			}
			fmt.Printf("%s[✓] All uploads completed successfully!%s\n", COLOR_GREEN, COLOR_RESET)
			return nil
		})
	},
}

func uploadSingleFile(client *Client, folderName, localPath string) error {
	baseName := filepath.Base(localPath)
	fmt.Printf("%s[*] Encrypting & uploading '%s'...%s\n", COLOR_CYAN, baseName, COLOR_RESET)
	onProgress := func(sent, total int64, speed float64) { RenderProgressBar(baseName, sent, total, speed) }
	if err := client.UploadFile(folderName, localPath, onProgress); err != nil {
		fmt.Printf("\n%s[✗] Upload failed for '%s': %v%s\n", COLOR_RED, baseName, err, COLOR_RESET)
		return err
	}
	fmt.Printf("%s[✓] Uploaded '%s'%s\n", COLOR_GREEN, baseName, COLOR_RESET)
	return nil
}

var fileDownloadCmd = &cobra.Command{
	Use:     "download <folderName> <fileName>",
	Aliases: []string{"get", "down"},
	Short:   "Download and decrypt a file from the server",
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(client *Client) error {
			folderName, fileName := args[0], args[1]
			outPath := optOutFile
			if outPath == "" {
				outPath = fileName
				if optOutDir != "" {
					outPath = filepath.Join(optOutDir, fileName)
				}
			}
			fmt.Printf("%s[*] Downloading & decrypting '%s' -> '%s'...%s\n", COLOR_CYAN, fileName, outPath, COLOR_RESET)
			onProgress := func(sent, total int64, speed float64) { RenderProgressBar(fileName, sent, total, speed) }
			if err := client.DownloadFile(folderName, fileName, outPath, onProgress); err != nil {
				return fmt.Errorf("download failed: %w", err)
			}
			fmt.Printf("%s[✓] Successfully downloaded '%s'!%s\n", COLOR_GREEN, outPath, COLOR_RESET)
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
		return withClient(func(client *Client) error {
			folderName := args[0]
			files, err := client.ListFiles(folderName)
			if err != nil {
				return err
			}
			outDir := pickFirst(optOutDir, folderName)
			if err := os.MkdirAll(outDir, 0755); err != nil {
				return err
			}
			fmt.Printf("%s[*] Downloading %d files into '%s'...%s\n", COLOR_CYAN, len(files), outDir, COLOR_RESET)
			for i, f := range files {
				fmt.Printf("[%d/%d] %s (%s)\n", i+1, len(files), f.Name, FormatBytes(f.Size))
				onProgress := func(sent, total int64, speed float64) { RenderProgressBar(f.Name, sent, total, speed) }
				if err := client.DownloadFile(folderName, f.Name, filepath.Join(outDir, f.Name), onProgress); err != nil {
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
		return withClient(func(client *Client) error {
			if err := client.DeleteFile(args[0], args[1]); err != nil {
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
		return withClient(func(client *Client) error {
			result, err := client.TrimFolder(args[0])
			if err != nil {
				return err
			}
			fmt.Printf("%s[✓] Trim executed: %s%s\n", COLOR_GREEN, result, COLOR_RESET)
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
		return withClient(func(client *Client) error {
			return client.CatFile(args[0], args[1], os.Stdout)
		})
	},
}

var infoCmd = &cobra.Command{
	Use:     "info <folderName> [fileName]",
	Aliases: []string{"stat"},
	Short:   "Display cryptographic details and metadata for a folder or file",
	Args:    cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(client *Client) error {
			folderName, folderPID, folderKey, err := client.ResolveFolder(args[0])
			if err != nil {
				return err
			}
			_, _, fileMap, err := client.GetFiles(folderName)
			if err != nil {
				return err
			}

			if len(args) == 1 {
				var totalFiles int
				var totalSize int64
				for _, meta := range fileMap {
					if len(meta) >= 52 {
						totalFiles++
						totalSize += int64(Opsec.DecodeInt(meta[44:52]))
					}
				}
				fmt.Printf("\n%sFolder Information:%s\n  Name:             %s%s%s\n  PID:              %s\n  Key (Full 44B):   %s\n  Total Files:      %d\n  Total Size:       %s (%d bytes)\n",
					COLOR_BOLD, COLOR_RESET, COLOR_CYAN, folderName, COLOR_RESET,
					folderPID, hex.EncodeToString(folderKey), totalFiles, FormatBytes(totalSize), totalSize)
				return nil
			}

			fileName, filePID, meta, err := client.ResolveFile(fileMap, args[1])
			if err != nil {
				return err
			}
			fileKey := meta[:KEY_TOTAL_LEN]
			origSize := int64(Opsec.DecodeInt(meta[44:52]))
			smx := new(Bencrypt.SymMaster)
			_ = smx.Init("gcmx1", fileKey[:32])
			encSize := smx.AfterSize(origSize)
			padSize := Opsec.PadLen(encSize)

			fmt.Printf("\n%sFile Cryptographic Details:%s\n  Folder:           %s (PID: %s)\n  File Name:        %s%s%s\n  File PID:         %s\n  File Key (44B):   %s\n  Original Size:    %s (%d bytes)\n  Encrypted Size:   %s (%d bytes)\n  Opsec Padding:    %s (%d bytes)\n  Stored on Server: %s (%d bytes)\n",
				COLOR_BOLD, COLOR_RESET, folderName, folderPID, COLOR_CYAN, fileName, COLOR_RESET,
				filePID, hex.EncodeToString(fileKey),
				FormatBytes(origSize), origSize, FormatBytes(encSize), encSize,
				FormatBytes(padSize), padSize, FormatBytes(encSize+padSize), encSize+padSize)
			return nil
		})
	},
}

// ========== Streaming Commands ==========

func startFolderProxy(client *Client, folderTarget string) (*StreamProxy, string, map[string][]byte, int, error) {
	folderPID, _, fileMap, err := client.GetFiles(folderTarget)
	if err != nil {
		return nil, "", nil, 0, err
	}
	proxy := NewStreamProxy(client, optPort)
	proxy.UpdateContext(folderPID, fileMap)
	port, err := proxy.Start()
	if err != nil {
		return nil, "", nil, 0, fmt.Errorf("failed to start stream proxy: %w", err)
	}
	return proxy, folderPID, fileMap, port, nil
}

var playCmd = &cobra.Command{
	Use:   "play <folderName> <fileName>",
	Short: "Stream and play an encrypted video/audio file with instant seeking",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withClient(func(client *Client) error {
			proxy, folderPID, fileMap, port, err := startFolderProxy(client, args[0])
			if err != nil {
				return err
			}
			defer proxy.Stop()

			fileName, _, _, err := client.ResolveFile(fileMap, args[1])
			if err != nil {
				return err
			}
			streamURL := proxy.StreamURL(folderPID, fileName)
			fmt.Printf("%s[✓] Stream proxy running on port %d%s\n    Streaming URL: %s%s%s\n",
				COLOR_GREEN, port, COLOR_RESET, COLOR_CYAN, streamURL, COLOR_RESET)

			if optNoPlay {
				fmt.Println("\nOpen the URL above in VLC, MPV, or your web browser.\nPress Ctrl+C to stop streaming proxy.")
				waitForSignal()
				return nil
			}

			playerBin, playerArgs := findMediaPlayer(optPlayer, streamURL)
			if playerBin == "" {
				fmt.Printf("%s[!] No dedicated media player (mpv/vlc/ffplay/iina) found in PATH.%s\n    You can stream this file in any player by opening:\n    %s\n\nPress Ctrl+C to stop streaming proxy.\n",
					COLOR_YELLOW, COLOR_RESET, streamURL)
				waitForSignal()
				return nil
			}

			fmt.Printf("%s[*] Launching player: %s %v...%s\n", COLOR_CYAN, playerBin, playerArgs, COLOR_RESET)
			playerCmd := exec.Command(playerBin, playerArgs...)
			playerCmd.Stdout, playerCmd.Stderr, playerCmd.Stdin = os.Stdout, os.Stderr, os.Stdin
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
			go func() {
				<-sigCh
				if playerCmd.Process != nil {
					_ = playerCmd.Process.Kill()
				}
			}()
			_ = playerCmd.Run()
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
		return withClient(func(client *Client) error {
			proxy, folderPID, fileMap, port, err := startFolderProxy(client, args[0])
			if err != nil {
				return err
			}
			defer proxy.Stop()

			bar := COLOR_BOLD + COLOR_CYAN
			fmt.Printf("\n%s======================================================%s\n", bar, COLOR_RESET)
			fmt.Printf("%s  MediaHub Real-Time Encrypted Streaming Server%s\n", COLOR_BOLD, COLOR_RESET)
			fmt.Printf("  Folder: %s%s%s (PID: %s)\n  Proxy Address: %shttp://127.0.0.1:%d%s\n",
				COLOR_GREEN, args[0], COLOR_RESET, folderPID, COLOR_CYAN, port, COLOR_RESET)
			fmt.Printf("%s======================================================%s\n\n", bar, COLOR_RESET)

			names := make([]string, 0, len(fileMap))
			for name := range fileMap {
				names = append(names, name)
			}
			sort.Strings(names)

			cols := []TableColumn{
				{Header: "File Name", Align: ALIGN_LEFT, Flex: true, MinWidth: 20},
				{Header: "Direct Streaming URL", Align: ALIGN_LEFT, MinWidth: 40, TextColor: COLOR_CYAN},
			}
			rows := make([][]string, 0, len(names))
			for _, name := range names {
				rows = append(rows, []string{FileTypeIcon(name) + " " + name, proxy.StreamURL(folderPID, name)})
			}
			RenderResponsiveTable(cols, rows)

			if len(names) > 0 {
				sampleURL := proxy.StreamURL(folderPID, names[0])
				fmt.Printf("\nTo play a stream with mpv or vlc:\n  mpv \"%s\"\n  vlc \"%s\"\n", sampleURL, sampleURL)
			}
			fmt.Printf("\n%sPress Ctrl+C to shutdown stream proxy server.%s\n", COLOR_YELLOW, COLOR_RESET)
			waitForSignal()
			return nil
		})
	},
}

func findMediaPlayer(preferred, streamURL string) (string, []string) {
	candidates := []string{"mpv", "iina", "vlc", "ffplay"}
	if preferred != "" {
		candidates = append([]string{preferred}, candidates...)
	}
	for _, name := range candidates {
		if path, err := exec.LookPath(name); err == nil {
			return path, []string{streamURL}
		}
	}
	if runtime.GOOS == "darwin" {
		for _, app := range []string{"VLC", "IINA"} {
			if _, err := os.Stat("/Applications/" + app + ".app"); err == nil {
				return "open", []string{"-a", app, streamURL}
			}
		}
		return "open", []string{streamURL}
	}
	if runtime.GOOS == "linux" {
		if path, err := exec.LookPath("xdg-open"); err == nil {
			return path, []string{streamURL}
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
	RootCmd.PersistentFlags().StringVarP(&optServer, "server", "s", "", "MediaHub server URL (e.g. https://localhost:443)")
	RootCmd.PersistentFlags().StringVarP(&optUser, "user", "u", "", "Username for authentication")
	RootCmd.PersistentFlags().StringVarP(&optPass, "password", "p", "", "Password for authentication")
	RootCmd.PersistentFlags().BoolVarP(&optInsecure, "insecure", "k", false, "Skip TLS certificate verification (for self-signed certs)")

	loginCmd.Flags().StringVarP(&loginServer, "server", "s", "", "MediaHub server URL")
	loginCmd.Flags().StringVarP(&loginUser, "user", "u", "", "Username")
	loginCmd.Flags().StringVarP(&loginPW, "password", "p", "", "Password")
	loginCmd.Flags().BoolVarP(&loginInsecure, "insecure", "k", false, "Skip TLS verification")

	folderDeleteCmd.Flags().BoolVarP(&optYes, "yes", "y", false, "Skip deletion confirmation prompt")
	folderShareCmd.Flags().StringVarP(&optSharePW, "password", "p", "", "Password to encrypt the share token")
	folderShareCmd.Flags().StringVarP(&optShareOut, "out", "o", "", "Output file path to write token")
	folderImportCmd.Flags().StringVarP(&optImportPW, "password", "p", "", "Password to decrypt the share token")

	fileDownloadCmd.Flags().StringVarP(&optOutFile, "out", "o", "", "Destination file path")
	fileDownloadCmd.Flags().StringVarP(&optOutDir, "dir", "d", "", "Destination directory")
	fileDownloadAllCmd.Flags().StringVarP(&optOutDir, "out", "o", "", "Destination directory")

	playCmd.Flags().IntVarP(&optPort, "port", "P", 18080, "Port for local decrypted streaming proxy")
	playCmd.Flags().StringVar(&optPlayer, "player", "", "Specific player executable to use (mpv, vlc, ffplay, etc.)")
	playCmd.Flags().BoolVar(&optNoPlay, "no-player", false, "Do not launch player automatically, only output stream URL")
	streamCmd.Flags().IntVarP(&optPort, "port", "P", 18080, "Port for local decrypted streaming proxy")

	folderCmd.AddCommand(folderListCmd, folderCreateCmd, folderUnlinkCmd, folderDeleteCmd, folderShareCmd, folderImportCmd)
	fileCmd.AddCommand(fileListCmd, fileUploadCmd, fileDownloadCmd, fileDownloadAllCmd, fileDeleteCmd, fileTrimCmd, fileCatCmd)

	RootCmd.AddCommand(
		tuiCmd, loginCmd, logoutCmd, statusCmd, passwdCmd, noticeCmd,
		folderCmd, lsCmd, mkdirCmd, rmdirCmd, folderShareCmd, folderImportCmd,
		fileCmd, fileUploadCmd, fileDownloadCmd, fileDownloadAllCmd, fileDeleteCmd, fileTrimCmd, fileCatCmd,
		infoCmd, playCmd, streamCmd,
	)
}
