package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/ui"

	"github.com/spf13/cobra"
)

const (
	completionStartMarker = "# >>> xray-proxya completion >>>"
	completionEndMarker   = "# <<< xray-proxya completion <<<"

	bashCompletionVersion = "2.19.0"
	bashCompletionURL     = "https://raw.githubusercontent.com/scop/bash-completion/2.19.0/bash_completion"
	maxBashCompletionSize = 1 << 20
)

// pinnedBashCompletionSHA256 is the SHA256 of the upstream bash_completion
// file for bashCompletionVersion. It is a var so tests can substitute a
// fixture digest.
var pinnedBashCompletionSHA256 = "78c180ba3e093273b77884b328399c4197c7740fde62973015d98bccf2e72f31"

var completionHomeDir = config.GetHomeDir

type completionLayout struct {
	shell           string
	home            string
	directory       string
	file            string
	profile         string
	frameworkFile   string
	legacyProfileID string
}

var doctorCompletionFetchBashCompletion bool

var doctorCompletionCmd = &cobra.Command{
	Use:   "completion",
	Short: "Install or remove shell completion for the detected shell",
	Long: `Install or remove completion for the login shell detected from $SHELL
(or the login shell recorded in /etc/passwd).
Supported shells are bash, zsh, and fish. When bash is detected and the
bash-completion framework is missing, a pinned copy is downloaded to the
per-user data directory after confirmation; declining cancels the install.`,
	Args: cobra.NoArgs,
}

var doctorCompletionInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Generate and install completion for the detected shell",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		layout, err := detectedCompletionLayout()
		if err != nil {
			return err
		}
		if layout.shell == "bash" {
			if err := ensureBashCompletionFramework(cmd, layout, doctorCompletionFetchBashCompletion); err != nil {
				return err
			}
			if filepath.Base(strings.TrimSpace(os.Getenv("SHELL"))) != "bash" {
				fmt.Fprintln(cmd.OutOrStdout(), ui.Notice("Current session shell is not bash; open a new bash session to use completion."))
			}
		}
		if err := installCompletion(layout); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s\n", ui.Success(fmt.Sprintf("Installed %s completion: %s", layout.shell, layout.file)))
		if layout.profile != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "%s\n", ui.Success(fmt.Sprintf("Updated shell profile: %s", layout.profile)))
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Open a new shell or reload its profile to activate completion.")
		return nil
	},
}

var doctorCompletionUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Remove completion for the detected shell",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		layout, err := detectedCompletionLayout()
		if err != nil {
			return err
		}
		if err := uninstallCompletion(layout); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "✔ Removed %s completion.\n", layout.shell)
		return nil
	},
}

func detectedCompletionLayout() (completionLayout, error) {
	shell, err := detectShell()
	if err != nil {
		return completionLayout{}, err
	}
	return completionLayoutFor(shell, completionHomeDir())
}

var completionPasswdPath = "/etc/passwd"

// shellFromPasswdFile returns the login shell recorded for uid in a passwd
// file, or "" when absent. Parsing the file directly keeps detection working
// on minimal systems (e.g. OpenWrt busybox) that ship no getent.
func shellFromPasswdFile(path string, uid int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		entryUID, err := parseUID(fields[2])
		if err != nil || entryUID != uid {
			continue
		}
		return filepath.Base(strings.TrimSpace(fields[6]))
	}
	return ""
}

func parseUID(s string) (int, error) {
	var uid int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &uid)
	return uid, err
}

func detectShell() (string, error) {
	if shell := filepath.Base(strings.TrimSpace(os.Getenv("SHELL"))); isSupportedShell(shell) {
		return shell, nil
	}

	// Non-interactive callers may not have SHELL. Fall back to the login
	// shell recorded for the effective user, first from /etc/passwd and
	// then (for NSS-only setups) via getent when available.
	if shell := shellFromPasswdFile(completionPasswdPath, os.Getuid()); isSupportedShell(shell) {
		return shell, nil
	}
	if out, err := exec.Command("getent", "passwd", fmt.Sprint(os.Getuid())).Output(); err == nil {
		fields := strings.Split(strings.TrimSpace(string(out)), ":")
		if len(fields) >= 7 {
			if shell := filepath.Base(fields[len(fields)-1]); isSupportedShell(shell) {
				return shell, nil
			}
		}
	}
	return "", fmt.Errorf("unable to detect a supported login shell; set SHELL to bash, zsh, or fish")
}

func isSupportedShell(shell string) bool {
	return shell == "bash" || shell == "zsh" || shell == "fish"
}

func completionLayoutFor(shell, home string) (completionLayout, error) {
	switch shell {
	case "bash":
		directory := filepath.Join(home, ".local", "share", "bash-completion", "completions")
		return completionLayout{shell: shell, home: home, directory: directory, file: filepath.Join(directory, "xray-proxya"), profile: filepath.Join(home, ".bashrc"), frameworkFile: filepath.Join(home, ".local", "share", "xray-proxya", "bash-completion", "bash_completion"), legacyProfileID: directory}, nil
	case "zsh":
		directory := filepath.Join(home, ".local", "share", "zsh", "site-functions")
		return completionLayout{shell: shell, home: home, directory: directory, file: filepath.Join(directory, "_xray-proxya"), profile: filepath.Join(home, ".zshrc"), legacyProfileID: directory}, nil
	case "fish":
		directory := filepath.Join(home, ".config", "fish", "completions")
		return completionLayout{shell: shell, home: home, directory: directory, file: filepath.Join(directory, "xray-proxya.fish")}, nil
	default:
		return completionLayout{}, fmt.Errorf("unsupported shell %q (supported: bash, zsh, fish)", shell)
	}
}

// Test seams for the framework download path.
var bashCompletionFetchFunc = downloadBashCompletion
var completionConfirmFunc = func(in io.Reader, out io.Writer, prompt string) (bool, error) {
	return ui.Confirm(in, out, prompt)
}
var completionIsTTYFunc = func() bool { return ui.IsTerminal(os.Stdin.Fd()) }
var completionFileExistsFunc = func(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// bashCompletionFrameworkCandidates lists framework locations in source
// order: the per-user copy managed by this command first, then the usual
// system locations, then the XDG per-user location.
func bashCompletionFrameworkCandidates(layout completionLayout) []string {
	return []string{
		layout.frameworkFile,
		"/usr/share/bash-completion/bash_completion",
		"/etc/bash_completion",
		filepath.Join(layout.home, ".local", "share", "bash-completion", "bash_completion"),
	}
}

func existingBashCompletionFramework(layout completionLayout) string {
	for _, candidate := range bashCompletionFrameworkCandidates(layout) {
		if candidate != "" && completionFileExistsFunc(candidate) {
			return candidate
		}
	}
	return ""
}

// ensureBashCompletionFramework makes sure bash and the bash-completion
// framework are available before installing bash completion. An existing
// framework is reused as-is; a missing one is downloaded (pinned version,
// SHA256-verified) either on explicit request or after interactive
// confirmation. Declining, or a non-interactive run without the fetch flag,
// cancels the install.
func ensureBashCompletionFramework(cmd *cobra.Command, layout completionLayout, fetch bool) error {
	if _, err := exec.LookPath("bash"); err != nil {
		return fmt.Errorf("bash executable not found in PATH; install bash first (e.g. apk add bash)")
	}
	out := cmd.OutOrStdout()
	if existing := existingBashCompletionFramework(layout); existing != "" {
		fmt.Fprintln(out, ui.Notice(fmt.Sprintf("bash-completion framework found, skipping download: %s", existing)))
		return nil
	}
	if !fetch {
		if !completionIsTTYFunc() {
			return fmt.Errorf("bash-completion framework not found; run this command in an interactive terminal or pass --fetch-bash-completion to download it")
		}
		shortSHA := pinnedBashCompletionSHA256
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		prompt := ui.Warning(fmt.Sprintf("bash-completion %s framework not found; download from %s (SHA256 %s...)?", bashCompletionVersion, bashCompletionURL, shortSHA))
		confirmed, err := completionConfirmFunc(cmd.InOrStdin(), out, prompt)
		if err != nil {
			return fmt.Errorf("read confirmation: %w", err)
		}
		if !confirmed {
			return fmt.Errorf("installation cancelled: bash-completion framework is required for bash completion")
		}
	}
	data, err := bashCompletionFetchFunc(cmd.Context())
	if err != nil {
		return fmt.Errorf("download bash-completion framework: %w", err)
	}
	if err := writeBashCompletionFramework(layout.frameworkFile, data); err != nil {
		return err
	}
	fmt.Fprintln(out, ui.Success(fmt.Sprintf("Downloaded bash-completion %s framework: %s", bashCompletionVersion, layout.frameworkFile)))
	return nil
}

func downloadBashCompletion(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bashCompletionURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBashCompletionSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBashCompletionSize {
		return nil, fmt.Errorf("response exceeds %d bytes", maxBashCompletionSize)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != pinnedBashCompletionSHA256 {
		return nil, fmt.Errorf("SHA256 mismatch (got %s)", got)
	}
	return data, nil
}

func writeBashCompletionFramework(dest string, data []byte) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create bash-completion directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".bash_completion-*")
	if err != nil {
		return fmt.Errorf("create temporary bash-completion file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write bash-completion framework: %w", err)
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod bash-completion framework: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close bash-completion framework: %w", err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return fmt.Errorf("install bash-completion framework: %w", err)
	}
	return nil
}

// removeDownloadedFramework removes the per-user framework copy only when it
// still matches the pinned download, so a user-customized file is preserved.
func removeDownloadedFramework(layout completionLayout) error {
	if layout.frameworkFile == "" {
		return nil
	}
	data, err := os.ReadFile(layout.frameworkFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read downloaded bash-completion framework: %w", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pinnedBashCompletionSHA256 {
		return nil
	}
	if err := os.Remove(layout.frameworkFile); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove downloaded bash-completion framework: %w", err)
	}
	return nil
}

// detectExtraCompletePaths returns binary paths (other than the bare command
// name cobra already registers) that exist on this system, so completion
// also triggers when the binary is invoked by absolute path.
func detectExtraCompletePaths(layout completionLayout) []string {
	candidates := []string{
		"/usr/bin/xray-proxya",
		filepath.Join(layout.home, ".local", "bin", "xray-proxya"),
	}
	if exe, err := os.Executable(); err == nil && filepath.Base(exe) == "xray-proxya" {
		candidates = append(candidates, exe)
	}
	seen := make(map[string]bool)
	var paths []string
	for _, candidate := range candidates {
		if candidate == "" || seen[candidate] || !completionFileExistsFunc(candidate) {
			continue
		}
		seen[candidate] = true
		paths = append(paths, candidate)
	}
	return paths
}

func appendExtraCompleteRegistrations(layout completionLayout) error {
	paths := detectExtraCompletePaths(layout)
	if len(paths) == 0 {
		return nil
	}
	quoted := make([]string, 0, len(paths))
	for _, p := range paths {
		quoted = append(quoted, fmt.Sprintf("%q", p))
	}
	f, err := os.OpenFile(layout.file, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("append completion registrations: %w", err)
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "\ncomplete -F __start_xray-proxya %s\n", strings.Join(quoted, " ")); err != nil {
		return fmt.Errorf("append completion registrations: %w", err)
	}
	return nil
}

func installCompletion(layout completionLayout) error {
	if err := os.MkdirAll(layout.directory, 0755); err != nil {
		return fmt.Errorf("create completion directory: %w", err)
	}
	if err := generateCompletion(layout); err != nil {
		return err
	}
	if layout.profile == "" {
		return nil
	}
	if err := updateCompletionProfile(layout, true); err != nil {
		return err
	}
	return nil
}

func uninstallCompletion(layout completionLayout) error {
	if err := os.Remove(layout.file); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove completion file: %w", err)
	}
	if layout.profile == "" {
		return nil
	}
	if err := updateCompletionProfile(layout, false); err != nil {
		return err
	}
	return removeDownloadedFramework(layout)
}

func generateCompletion(layout completionLayout) error {
	var err error
	switch layout.shell {
	case "bash":
		err = rootCmd.GenBashCompletionFileV2(layout.file, true)
		if err == nil {
			err = appendExtraCompleteRegistrations(layout)
		}
	case "zsh":
		err = rootCmd.GenZshCompletionFile(layout.file)
	case "fish":
		err = rootCmd.GenFishCompletionFile(layout.file, true)
	default:
		return fmt.Errorf("unsupported shell %q", layout.shell)
	}
	if err != nil {
		return fmt.Errorf("generate %s completion: %w", layout.shell, err)
	}
	return nil
}

func updateCompletionProfile(layout completionLayout, install bool) error {
	data, err := os.ReadFile(layout.profile)
	if err != nil {
		if os.IsNotExist(err) && !install {
			return nil
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("read shell profile: %w", err)
		}
	}
	content := stripCompletionBlock(string(data))
	content = stripLegacyCompletionProfile(content, layout)
	if install {
		content = strings.TrimRight(content, "\n") + "\n\n" + completionProfileBlock(layout) + "\n"
	}
	if err := os.WriteFile(layout.profile, []byte(content), 0644); err != nil {
		return fmt.Errorf("write shell profile: %w", err)
	}
	return nil
}

func completionProfileBlock(layout completionLayout) string {
	switch layout.shell {
	case "bash":
		localBin := filepath.Join(layout.home, ".local", "bin")
		return strings.Join([]string{
			completionStartMarker,
			"if ! declare -F _get_comp_words_by_ref >/dev/null; then",
			fmt.Sprintf("  for completion_base in %q /usr/share/bash-completion/bash_completion /etc/bash_completion; do", layout.frameworkFile),
			"    [ -r \"$completion_base\" ] && . \"$completion_base\" && break",
			"  done",
			"fi",
			// bash-completion >= 2.16 renamed _get_comp_words_by_ref to
			// _comp_get_words; the single-file framework ships no compat
			// alias, so forward to the new name when needed.
			"if ! declare -F _get_comp_words_by_ref >/dev/null && declare -F _comp_get_words >/dev/null; then",
			"  _get_comp_words_by_ref() { _comp_get_words \"$@\"; }",
			"fi",
			fmt.Sprintf("case \":$PATH:\" in *\":%s:\"*) ;; *) export PATH=\"%s:$PATH\" ;; esac", localBin, localBin),
			fmt.Sprintf("[ -r %q ] && . %q", layout.file, layout.file),
			completionEndMarker,
		}, "\n")
	case "zsh":
		return strings.Join([]string{
			completionStartMarker,
			fmt.Sprintf("fpath=(%q $fpath)", layout.directory),
			"autoload -Uz compinit && compinit",
			completionEndMarker,
		}, "\n")
	default:
		return ""
	}
}

func stripCompletionBlock(content string) string {
	start := strings.Index(content, completionStartMarker)
	if start < 0 {
		return content
	}
	end := strings.Index(content[start:], completionEndMarker)
	if end < 0 {
		return content
	}
	end += start + len(completionEndMarker)
	if end < len(content) && content[end] == '\n' {
		end++
	}
	return content[:start] + content[end:]
}

// stripLegacyCompletionProfile removes only the profile lines created by the
// pre-v0.4.0 top-level completion command. It intentionally leaves a user's
// general bash-completion or compinit setup untouched.
func stripLegacyCompletionProfile(content string, layout completionLayout) string {
	lines := strings.Split(content, "\n")
	var kept []string
	for index := 0; index < len(lines); index++ {
		if lines[index] != "# Xray-Proxya Completion" {
			kept = append(kept, lines[index])
			continue
		}
		if index+1 < len(lines) && strings.Contains(lines[index+1], layout.legacyProfileID) {
			index++
			if layout.shell == "zsh" && index+1 < len(lines) && strings.TrimSpace(lines[index+1]) == "autoload -Uz _xray-proxya" {
				index++
			}
			continue
		}
		kept = append(kept, lines[index])
	}
	return strings.Join(kept, "\n")
}

var completionCmd = &cobra.Command{
	Use:   "completion [bash|zsh|fish]",
	Short: "Generate shell completion script for stdout",
	Long: strings.TrimSpace(`
Generate shell completion script for the specified shell (bash, zsh, or fish) to stdout.

Examples:
  # Load completion in current bash session
  source <(xray-proxya completion bash)

  # Load completion in current zsh session
  source <(xray-proxya completion zsh)

  # Load completion in current fish session
  xray-proxya completion fish | source

  # For persistent setup without manual file editing, use:
  xray-proxya doctor completion install
`),
	DisableFlagsInUseLine: true,
	ValidArgs:             []string{"bash", "zsh", "fish"},
	Args:                  cobra.ExactValidArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		switch args[0] {
		case "bash":
			return rootCmd.GenBashCompletionV2(out, true)
		case "zsh":
			return rootCmd.GenZshCompletion(out)
		case "fish":
			return rootCmd.GenFishCompletion(out, true)
		default:
			return fmt.Errorf("unsupported shell type %q (supported: bash, zsh, fish)", args[0])
		}
	},
}

func init() {
	doctorCompletionInstallCmd.Flags().BoolVar(&doctorCompletionFetchBashCompletion, "fetch-bash-completion", false, "Download the pinned bash-completion framework when missing instead of prompting")
	doctorCompletionCmd.AddCommand(doctorCompletionInstallCmd, doctorCompletionUninstallCmd)
	rootCmd.AddCommand(completionCmd)
}
