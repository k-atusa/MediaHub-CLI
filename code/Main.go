package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	flagSrv   string
	flagUsr   string
	flagPw    string
	flagInsec bool
)

var RootCmd = &cobra.Command{
	Use:   "mediahub",
	Short: "MediaHub CLI: Zero-Trust Encrypted File Sharing & Media Streaming Platform",
	Long: `MediaHub CLI is an enterprise-grade command-line interface for the MediaHub 
zero-knowledge, end-to-end encrypted (E2EE) file sharing and video streaming platform.

Features:
  - Client-side Argon2id key derivation & Zero-Trust zero-knowledge architecture
  - AES-256-GCM authenticated encryption with traffic-analysis obfuscation padding
  - Real-time on-demand media streaming proxy with HTTP Range seeking support
  - Cross-platform shared folder tokens with password protection
  - Seamless directory batch uploading and downloading`,
}

func main() {
	if err := RootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%sError: %v%s\n", COLOR_RED, err, COLOR_RESET)
		os.Exit(1)
	}
}

func getClient() (*Client, error) {
	if flagSrv != "" && flagUsr != "" {
		pw := flagPw
		if pw == "" {
			var err error
			if pw, err = ReadPasswordSecurely("Enter password: "); err != nil {
				return nil, err
			}
		}
		c := NewClient(flagSrv, flagUsr, pw, flagInsec)
		if err := c.Auth(); err != nil {
			c.Clear()
			return nil, fmt.Errorf("authentication failed: %w", err)
		}
		return c, nil
	}

	c, err := LoadSavedSession()
	if err != nil {
		return nil, errors.New("not logged in. Please run 'mediahub login' or provide --server and --user flags")
	}
	c.Configure(flagSrv, flagInsec)
	return c, nil
}

func withClient(fn func(*Client) error) error {
	c, err := getClient()
	if err != nil {
		return err
	}
	defer c.Clear()
	return fn(c)
}

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Launch interactive terminal UI browser (in-memory session)",
	RunE: func(cmd *cobra.Command, args []string) error {
		var c *Client
		if flagSrv != "" && flagUsr != "" {
			var err error
			if c, err = getClient(); err != nil {
				return err
			}
		} else if saved, err := LoadSavedSession(); err == nil {
			saved.Configure(flagSrv, flagInsec)
			c = saved
		} else {
			c = NewClient(flagSrv, flagUsr, "", flagInsec)
		}
		c.MemOnly = true
		defer c.Clear()
		return RunTUI(c)
	},
}

func init() {
	RootCmd.PersistentFlags().StringVarP(&flagSrv, "server", "s", "", "MediaHub server URL (e.g. https://localhost:443)")
	RootCmd.PersistentFlags().StringVarP(&flagUsr, "user", "u", "", "Username for authentication")
	RootCmd.PersistentFlags().StringVarP(&flagPw, "password", "p", "", "Password for authentication")
	RootCmd.PersistentFlags().BoolVarP(&flagInsec, "insecure", "k", false, "Skip TLS certificate verification (for self-signed certs)")

	RootCmd.AddCommand(tuiCmd)
}
