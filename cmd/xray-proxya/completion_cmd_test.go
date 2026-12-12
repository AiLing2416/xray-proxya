package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"xray-proxya/internal/relayspeed"

	"github.com/spf13/cobra"
)

func TestTopLevelCompletionRegisteredAndStdoutSupported(t *testing.T) {
	command, _, err := doctorCmd.Find([]string{"completion"})
	if err != nil {
		t.Fatalf("find doctor completion: %v", err)
	}
	if command != doctorCompletionCmd {
		t.Fatalf("doctor completion command = %q, want %q", command.Name(), doctorCompletionCmd.Name())
	}

	topCmd, _, err := rootCmd.Find([]string{"completion"})
	if err != nil {
		t.Fatalf("find top-level completion: %v", err)
	}
	if topCmd != completionCmd {
		t.Fatalf("top-level completion command = %v, want %v", topCmd, completionCmd)
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
		output := captureStdout(t, func() {
			if err := completionCmd.RunE(completionCmd, []string{shell}); err != nil {
				t.Fatalf("completionCmd error for %s: %v", shell, err)
			}
		})
		if len(output) == 0 || !strings.Contains(output, "xray-proxya") {
			t.Fatalf("expected valid %s completion script, got %d bytes", shell, len(output))
		}
	}

	// Unsupported shell should return error
	if err := completionCmd.RunE(completionCmd, []string{"unsupported-shell"}); err == nil {
		t.Fatal("expected error for unsupported shell")
	}
}

func TestCompletionLayoutForEachSupportedShell(t *testing.T) {
	home := t.TempDir()
	for _, test := range []struct {
		shell, wantFile string
	}{
		{"bash", ".local/share/bash-completion/completions/xray-proxya"},
		{"zsh", ".local/share/zsh/site-functions/_xray-proxya"},
		{"fish", ".config/fish/completions/xray-proxya.fish"},
	} {
		layout, err := completionLayoutFor(test.shell, home)
		if err != nil {
			t.Fatalf("layout for %s: %v", test.shell, err)
		}
		if got := strings.TrimPrefix(layout.file, home+string(filepath.Separator)); got != test.wantFile {
			t.Fatalf("%s file = %q, want %q", test.shell, got, test.wantFile)
		}
	}
}

func TestGenerateCompletionForEachSupportedShell(t *testing.T) {
	home := t.TempDir()
	for _, shell := range []string{"bash", "zsh", "fish"} {
		layout, err := completionLayoutFor(shell, filepath.Join(home, shell))
		if err != nil {
			t.Fatalf("layout for %s: %v", shell, err)
		}
		if err := installCompletion(layout); err != nil {
			t.Fatalf("install %s completion: %v", shell, err)
		}
		script, err := os.ReadFile(layout.file)
		if err != nil {
			t.Fatalf("read %s completion: %v", shell, err)
		}
		if len(script) == 0 || !strings.Contains(string(script), "xray-proxya") {
			t.Fatalf("generated %s completion is invalid", shell)
		}
		if err := uninstallCompletion(layout); err != nil {
			t.Fatalf("uninstall %s completion: %v", shell, err)
		}
	}
}

func TestInstallAndUninstallBashCompletionPreservesUserProfile(t *testing.T) {
	home := t.TempDir()
	previousHome := completionHomeDir
	completionHomeDir = func() string { return home }
	t.Cleanup(func() { completionHomeDir = previousHome })

	layout, err := completionLayoutFor("bash", home)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.profile, []byte("alias ll='ls -la'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installCompletion(layout); err != nil {
		t.Fatalf("install completion: %v", err)
	}
	script, err := os.ReadFile(layout.file)
	if err != nil {
		t.Fatalf("read generated completion: %v", err)
	}
	if !strings.Contains(string(script), "__start_xray-proxya") || !strings.Contains(string(script), "__complete") {
		t.Fatal("generated bash completion does not include expected dynamic completion handlers")
	}
	if !strings.Contains(string(script), "words[@]:0:$cword+1") {
		t.Fatal("generated bash completion missing cursor truncation logic for middle-of-command completion")
	}
	profile, err := os.ReadFile(layout.profile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(profile), completionStartMarker) || !strings.Contains(string(profile), "/usr/share/bash-completion/bash_completion") || !strings.Contains(string(profile), "alias ll='ls -la'") {
		t.Fatalf("profile missing managed block or user configuration:\n%s", profile)
	}
	if err := uninstallCompletion(layout); err != nil {
		t.Fatalf("uninstall completion: %v", err)
	}
	if _, err := os.Stat(layout.file); !os.IsNotExist(err) {
		t.Fatalf("completion file remains after uninstall: %v", err)
	}
	profile, err = os.ReadFile(layout.profile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(profile), completionStartMarker) || !strings.Contains(string(profile), "alias ll='ls -la'") {
		t.Fatalf("uninstall did not preserve user profile:\n%s", profile)
	}
}

func TestStripLegacyZshCompletionPreservesCompinit(t *testing.T) {
	layout, err := completionLayoutFor("zsh", "/home/test")
	if err != nil {
		t.Fatal(err)
	}
	content := strings.Join([]string{
		"autoload -Uz compinit && compinit",
		"# Xray-Proxya Completion",
		"fpath=(/home/test/.local/share/zsh/site-functions $fpath)",
		"autoload -Uz _xray-proxya",
		"alias ll='ls -la'",
	}, "\n")
	cleaned := stripLegacyCompletionProfile(content, layout)
	if strings.Contains(cleaned, "# Xray-Proxya Completion") || strings.Contains(cleaned, "_xray-proxya") {
		t.Fatalf("legacy completion remains:\n%s", cleaned)
	}
	if !strings.Contains(cleaned, "compinit") || !strings.Contains(cleaned, "alias ll='ls -la'") {
		t.Fatalf("user zsh configuration was removed:\n%s", cleaned)
	}
}

func containsCompletion(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestCLIAutocompletionCoverage(t *testing.T) {
	// 1. Verify doctor subcommands completion
	doctorSubCmds := make(map[string]bool)
	for _, c := range doctorCmd.Commands() {
		doctorSubCmds[c.Name()] = true
	}
	for _, want := range []string{"completion", "linger", "selinux"} {
		if !doctorSubCmds[want] {
			t.Errorf("doctor missing subcommand %q", want)
		}
	}

	// 2. Verify doctor linger subcommands
	lingerSubCmds := make(map[string]bool)
	for _, c := range doctorLingerCmd.Commands() {
		lingerSubCmds[c.Name()] = true
	}
	for _, want := range []string{"enable", "disable"} {
		if !lingerSubCmds[want] {
			t.Errorf("doctor linger missing subcommand %q", want)
		}
	}

	// 3. Verify sub commands have ValidArgsFunction registered
	for _, subCommand := range []*cobra.Command{subSetCmd, subShowCmd, subRunCmd, subValidateCmd} {
		if subCommand.ValidArgsFunction == nil {
			t.Errorf("sub command %q missing ValidArgsFunction for positional arg completion", subCommand.Name())
		}
	}

	// 4. Verify presets set completion
	if presetsSetCmd.ValidArgsFunction == nil {
		t.Error("presets set missing ValidArgsFunction")
	}

	// 5. Verify service commands completion
	for _, action := range []string{"start", "stop", "restart", "status", "enable", "disable"} {
		cmd, _, err := serviceCmd.Find([]string{action})
		if err != nil || cmd.ValidArgsFunction == nil {
			t.Errorf("service command %q missing ValidArgsFunction", action)
		}
	}

	// 6. Verify init command flag completion
	if fn, ok := initCmd.GetFlagCompletionFunc("role"); !ok || fn == nil {
		t.Error("init missing --role completion")
	} else {
		candidates, directive := fn(initCmd, nil, "")
		if directive != cobra.ShellCompDirectiveNoFileComp || !containsCompletion(candidates, "server") || !containsCompletion(candidates, "gateway") {
			t.Errorf("init --role completion unexpected: %v, %v", candidates, directive)
		}
	}

	// 7. Verify path commands completions
	if fn, ok := pathSetCmd.GetFlagCompletionFunc("relay"); !ok || fn == nil {
		t.Error("path set missing --relay completion")
	}
	if fn, ok := pathUnsetCmd.GetFlagCompletionFunc("relay"); !ok || fn == nil {
		t.Error("path unset missing --relay completion")
	}
	for _, pathCmd := range []*cobra.Command{pathListCmd, pathSetCmd, pathUnsetCmd, pathPingCmd, pathTraceCmd, pathMTUCmd} {
		if pathCmd.ValidArgsFunction == nil {
			t.Errorf("path command %q missing ValidArgsFunction", pathCmd.Name())
		}
	}

	// 8. Verify guests commands completion
	for _, guestCommand := range []*cobra.Command{
		guestsRemoveCmd, guestsSetCmd, guestsPauseCmd, guestsResumeCmd, guestsInfoCmd,
		guestsSubEnableCmd, guestsSubDisableCmd, guestsSubRotateCmd, guestsSubShowCmd,
	} {
		if guestCommand.ValidArgsFunction == nil {
			t.Errorf("guest command %q missing ValidArgsFunction", guestCommand.Name())
		}
	}
	if fn, ok := guestsSetCmd.GetFlagCompletionFunc("quota"); !ok || fn == nil {
		t.Error("guests set missing --quota completion")
	}

	// 9. Verify proxy commands completion
	for _, proxyCommand := range []*cobra.Command{proxySetCmd, proxyUnsetCmd, proxyRunCmd, proxyTestCmd, proxyProbeCmd, proxyEnvCmd} {
		if proxyCommand.ValidArgsFunction == nil {
			t.Errorf("proxy command %q missing ValidArgsFunction", proxyCommand.Name())
		}
	}
	for _, flag := range []string{"socks", "http"} {
		if proxyUnsetCmd.Flags().Lookup(flag) == nil {
			t.Errorf("proxy unset missing --%s flag", flag)
		}
	}

	// 10. Verify relay/outbound commands completion
	for _, relayCommand := range []*cobra.Command{
		testOutboundCmd, infoOutboundCmd, speedOutboundCmd, removeOutboundCmd,
		bindInterfaceCmd, setDNSRelayCmd, setPrivateTargetsRelayCmd,
		probeLocalOutboundCmd, resolveOutboundCmd,
	} {
		if relayCommand.ValidArgsFunction == nil {
			t.Errorf("relay command %q missing ValidArgsFunction", relayCommand.Name())
		}
	}
	if fn, ok := speedOutboundCmd.GetFlagCompletionFunc("provider"); !ok || fn == nil {
		t.Error("speed outbound missing --provider completion")
	} else {
		candidates, directive := fn(speedOutboundCmd, nil, "")
		if directive != cobra.ShellCompDirectiveNoFileComp {
			t.Errorf("speed --provider directive = %v, want ShellCompDirectiveNoFileComp", directive)
		}
		for _, p := range relayspeed.SupportedProviders() {
			if !containsCompletion(candidates, p) {
				t.Errorf("speed --provider completion missing %q: %v", p, candidates)
			}
		}
	}

	// 11. Verify tune commands completion
	for _, tuneCommand := range []*cobra.Command{tuneDiffCmd, tuneUseCmd, tuneVerifyCmd} {
		if tuneCommand.ValidArgsFunction == nil {
			t.Errorf("tune command %q missing ValidArgsFunction", tuneCommand.Name())
		}
	}

	// 12. Verify gateway set and tproxy flag completions
	for _, gwCmd := range []*cobra.Command{gatewaySetCmd, gatewayTProxyCmd} {
		for _, flag := range []string{"relay", "lan", "state", "mode", "bypass-countries", "bypass-dns", "interface", "wan"} {
			if fn, ok := gwCmd.GetFlagCompletionFunc(flag); !ok || fn == nil {
				t.Errorf("gateway %s missing --%s completion", gwCmd.Name(), flag)
			}
		}
	}
	for _, flag := range []string{"mode", "strategy", "servers", "listen"} {
		if fn, ok := gatewayDNSSetCmd.GetFlagCompletionFunc(flag); !ok || fn == nil {
			t.Errorf("gateway dns (%s) missing --%s completion", gatewayDNSSetCmd.Name(), flag)
		}
	}
	for _, flag := range []string{"to", "target", "interface", "mac", "ip"} {
		if fn, ok := gatewayRuleSetCmd.GetFlagCompletionFunc(flag); !ok || fn == nil {
			t.Errorf("gateway rule (%s) missing --%s completion", gatewayRuleSetCmd.Name(), flag)
		}
	}
	for _, flag := range []string{"interface", "mac", "ip"} {
		if fn, ok := gatewayRuleDelCmd.GetFlagCompletionFunc(flag); !ok || fn == nil {
			t.Errorf("gateway rule del missing --%s completion", flag)
		}
	}
	for _, gwDomainCmd := range []*cobra.Command{gatewayDomainSetCmd, gatewayDomainRemoveCmd, gatewayRuleDelCmd} {
		if gwDomainCmd.ValidArgsFunction == nil {
			t.Errorf("gateway command %q missing ValidArgsFunction", gwDomainCmd.Name())
		}
	}

	// 13. Verify apply --hard flag exists
	if applyCmd.Flags().Lookup("hard") == nil {
		t.Error("apply missing --hard flag")
	}
}

func TestListenFlagCompletionReturnsIPAddresses(t *testing.T) {
	for _, cmd := range []*cobra.Command{proxySetCmd, proxyRunCmd, subSetCmd} {
		fn, ok := cmd.GetFlagCompletionFunc("listen")
		if !ok || fn == nil {
			t.Fatalf("command %s missing --listen completion", cmd.Name())
		}
		candidates, directive := fn(cmd, nil, "")
		if directive != cobra.ShellCompDirectiveNoFileComp {
			t.Errorf("command %s unexpected directive: %v", cmd.Name(), directive)
		}

		containsIP := func(ip string) bool {
			for _, c := range candidates {
				parts := strings.SplitN(c, "\t", 2)
				if parts[0] == ip {
					return true
				}
			}
			return false
		}

		if !containsIP("127.0.0.1") {
			t.Errorf("command %s candidates missing 127.0.0.1: %v", cmd.Name(), candidates)
		}
		if !containsIP("0.0.0.0") {
			t.Errorf("command %s candidates missing 0.0.0.0: %v", cmd.Name(), candidates)
		}
		for _, c := range candidates {
			parts := strings.SplitN(c, "\t", 2)
			ipStr := parts[0]
			if net.ParseIP(ipStr) == nil {
				t.Errorf("command %s candidate %q is not a valid IP address", cmd.Name(), ipStr)
			}
		}
	}
}

func TestRelaySpeedProviderFlagCompletion(t *testing.T) {
	expected := relayspeed.SupportedProviders()

	// 1. Direct flag completion function
	fn, ok := speedOutboundCmd.GetFlagCompletionFunc("provider")
	if !ok || fn == nil {
		t.Fatal("speedOutboundCmd missing flag completion for provider")
	}
	candidates, directive := fn(speedOutboundCmd, nil, "")
	if directive != cobra.ShellCompDirectiveNoFileComp {
		t.Errorf("expected directive %v, got %v", cobra.ShellCompDirectiveNoFileComp, directive)
	}
	for _, exp := range expected {
		if !containsCompletion(candidates, exp) {
			t.Errorf("expected candidate %q not found in %v", exp, candidates)
		}
	}

	// 2. Cobra __complete command with shorthand -p
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"__complete", "relay", "speed", "-p", ""})
	defer func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	}()

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("__complete with -p error: %v", err)
	}
	output := buf.String()
	for _, exp := range expected {
		if !strings.Contains(output, exp) {
			t.Errorf("__complete output with -p missing provider %q: %s", exp, output)
		}
	}
}

func TestBashCompletionMiddleOfCommandLine(t *testing.T) {
	// Verify that the generated bash completion script is V2 and includes
	// cursor truncation logic (${words[@]:0:$cword+1}) which allows completion
	// in the middle of a command line.
	var buf bytes.Buffer
	if err := rootCmd.GenBashCompletionV2(&buf, true); err != nil {
		t.Fatalf("GenBashCompletionV2: %v", err)
	}
	script := buf.String()
	if !strings.Contains(script, `words=("${words[@]:0:$cword+1}")`) {
		t.Error("Bash completion V2 script does not contain cursor truncation logic (${words[@]:0:$cword+1})")
	}

	executeComplete := func(args []string) string {
		out := new(bytes.Buffer)
		rootCmd.SetOut(out)
		rootCmd.SetErr(out)
		rootCmd.SetArgs(append([]string{"__complete"}, args...))
		defer func() {
			rootCmd.SetOut(nil)
			rootCmd.SetErr(nil)
			rootCmd.SetArgs(nil)
		}()
		_ = rootCmd.Execute()
		return out.String()
	}

	// 1. Subcommand completion in the middle: cursor on "rel" before trailing "test"
	out := executeComplete([]string{"rel"})
	if !strings.Contains(out, "relay") {
		t.Errorf("expected 'relay' completion for 'rel', got:\n%s", out)
	}

	// 2. Subcommand completion in the middle: cursor on empty space after "relay" before trailing "test"
	out = executeComplete([]string{"relay", ""})
	for _, sub := range []string{"test", "speed", "remove", "add", "list"} {
		if !strings.Contains(out, sub) {
			t.Errorf("expected subcommand %q in relay completions, got:\n%s", sub, out)
		}
	}

	// 3. Flag name completion in the middle: cursor on "--ro" before trailing "--some-flag"
	out = executeComplete([]string{"init", "--ro"})
	if !strings.Contains(out, "--role") {
		t.Errorf("expected '--role' in init flag completions, got:\n%s", out)
	}

	// 4. Flag value completion in the middle: cursor on "" after "--role" before trailing "--some-flag"
	out = executeComplete([]string{"init", "--role", ""})
	if !strings.Contains(out, "server") || !strings.Contains(out, "gateway") {
		t.Errorf("expected 'server' and 'gateway' in --role completions, got:\n%s", out)
	}
}

func TestBashCompletionInRealSubshell(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}

	tempDir := t.TempDir()
	binPath := filepath.Join(tempDir, "xray-proxya")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build test binary failed: %v\nOutput: %s", err, string(out))
	}

	scriptFile := filepath.Join(tempDir, "xray-proxya.bash")
	if err := rootCmd.GenBashCompletionFileV2(scriptFile, true); err != nil {
		t.Fatalf("GenBashCompletionFileV2: %v", err)
	}

	testCases := []struct {
		name      string
		compLine  string
		compPoint int
		compWords []string
		compCword int
		wantComps []string
	}{
		{
			name:      "subcommand prefix in middle",
			compLine:  "xray-proxya rel test",
			compPoint: 14,
			compWords: []string{"xray-proxya", "rel", "test"},
			compCword: 1,
			wantComps: []string{"relay"},
		},
		{
			name:      "subcommand empty position in middle",
			compLine:  "xray-proxya relay  test",
			compPoint: 17,
			compWords: []string{"xray-proxya", "relay", `""`, "test"},
			compCword: 2,
			wantComps: []string{"test", "speed", "remove", "add"},
		},
		{
			name:      "flag value in middle",
			compLine:  "xray-proxya init --role s --some-flag",
			compPoint: 24,
			compWords: []string{"xray-proxya", "init", "--role", "s", "--some-flag"},
			compCword: 3,
			wantComps: []string{"server"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			bashScript := fmt.Sprintf(`
export PATH=%q:"$PATH"
source /usr/share/bash-completion/bash_completion 2>/dev/null || true
compopt() { return 0; }
source %q

COMP_LINE=%q
COMP_POINT=%d
COMP_WORDS=(%s)
COMP_CWORD=%d
COMPREPLY=()
__start_xray-proxya
for comp in "${COMPREPLY[@]}"; do
    echo "$comp"
done
`, tempDir, scriptFile, tc.compLine, tc.compPoint, strings.Join(tc.compWords, " "), tc.compCword)

			cmd := exec.Command(bashPath, "-c", bashScript)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("bash execution failed: %v\nOutput: %s", err, string(out))
			}
			outStr := string(out)
			for _, want := range tc.wantComps {
				if !strings.Contains(outStr, want) {
					t.Errorf("completion output missing %q:\n%s", want, outStr)
				}
			}
		})
	}
}

func TestShellFromPasswdFileOpenWrt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd")
	content := "root:x:0:0:root:/root:/bin/ash\naling:x:1000:1000::/home/ailing:/bin/bash\n\nmalformed-line\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if got := shellFromPasswdFile(path, 0); got != "ash" {
		t.Errorf("shellFromPasswdFile(0) = %q, want ash", got)
	}
	if got := shellFromPasswdFile(path, 1000); got != "bash" {
		t.Errorf("shellFromPasswdFile(1000) = %q, want bash", got)
	}
	if got := shellFromPasswdFile(path, 9999); got != "" {
		t.Errorf("shellFromPasswdFile(9999) = %q, want empty", got)
	}
	if got := shellFromPasswdFile(filepath.Join(t.TempDir(), "missing"), 0); got != "" {
		t.Errorf("shellFromPasswdFile(missing) = %q, want empty", got)
	}
}

func TestBashLayoutFrameworkAndProfileBlock(t *testing.T) {
	home := t.TempDir()
	layout, err := completionLayoutFor("bash", home)
	if err != nil {
		t.Fatal(err)
	}
	wantFramework := filepath.Join(home, ".local", "share", "xray-proxya", "bash-completion", "bash_completion")
	if layout.frameworkFile != wantFramework {
		t.Fatalf("frameworkFile = %q, want %q", layout.frameworkFile, wantFramework)
	}
	block := completionProfileBlock(layout)
	if !strings.Contains(block, layout.frameworkFile) {
		t.Errorf("profile block missing per-user framework candidate:\n%s", block)
	}
	localBin := filepath.Join(home, ".local", "bin")
	if !strings.Contains(block, fmt.Sprintf("export PATH=%q:$PATH", localBin+":")) && !strings.Contains(block, localBin) {
		t.Errorf("profile block missing PATH guard for %s:\n%s", localBin, block)
	}
	if !strings.Contains(block, "/usr/share/bash-completion/bash_completion") {
		t.Errorf("profile block missing system framework candidate:\n%s", block)
	}
	if !strings.Contains(block, `_get_comp_words_by_ref() { _comp_get_words "$@"; }`) {
		t.Errorf("profile block missing _comp_get_words compat alias:\n%s", block)
	}
}

func TestEnsureBashCompletionFramework(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found")
	}
	origFetch := bashCompletionFetchFunc
	origConfirm := completionConfirmFunc
	origTTY := completionIsTTYFunc
	origExists := completionFileExistsFunc
	t.Cleanup(func() {
		bashCompletionFetchFunc = origFetch
		completionConfirmFunc = origConfirm
		completionIsTTYFunc = origTTY
		completionFileExistsFunc = origExists
	})

	newCmd := func() *cobra.Command {
		c := &cobra.Command{}
		out := &bytes.Buffer{}
		c.SetOut(out)
		c.SetErr(out)
		c.SetIn(strings.NewReader(""))
		return c
	}

	setup := func(t *testing.T, frameworkExists bool) (completionLayout, *bool) {
		t.Helper()
		called := false
		bashCompletionFetchFunc = func(ctx context.Context) ([]byte, error) {
			called = true
			return []byte("fake framework"), nil
		}
		completionFileExistsFunc = func(p string) bool { return false }
		if frameworkExists {
			completionFileExistsFunc = func(p string) bool {
				_, err := os.Stat(p)
				return err == nil
			}
		}
		layout, err := completionLayoutFor("bash", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return layout, &called
	}

	t.Run("missing non-interactive without flag fails", func(t *testing.T) {
		layout, called := setup(t, false)
		completionIsTTYFunc = func() bool { return false }
		err := ensureBashCompletionFramework(newCmd(), layout, false)
		if err == nil || !strings.Contains(err.Error(), "--fetch-bash-completion") {
			t.Fatalf("err = %v, want --fetch-bash-completion hint", err)
		}
		if *called {
			t.Error("downloader called unexpectedly")
		}
	})

	t.Run("missing interactive decline cancels", func(t *testing.T) {
		layout, called := setup(t, false)
		completionIsTTYFunc = func() bool { return true }
		completionConfirmFunc = func(in io.Reader, out io.Writer, prompt string) (bool, error) {
			if !strings.Contains(prompt, "download") {
				t.Errorf("confirm prompt missing download wording: %q", prompt)
			}
			return false, nil
		}
		err := ensureBashCompletionFramework(newCmd(), layout, false)
		if err == nil || !strings.Contains(err.Error(), "cancelled") {
			t.Fatalf("err = %v, want cancelled", err)
		}
		if *called {
			t.Error("downloader called after decline")
		}
	})

	t.Run("missing interactive accept downloads", func(t *testing.T) {
		layout, called := setup(t, false)
		completionIsTTYFunc = func() bool { return true }
		completionConfirmFunc = func(in io.Reader, out io.Writer, prompt string) (bool, error) { return true, nil }
		if err := ensureBashCompletionFramework(newCmd(), layout, false); err != nil {
			t.Fatalf("ensure: %v", err)
		}
		if !*called {
			t.Error("downloader not called after accept")
		}
		data, err := os.ReadFile(layout.frameworkFile)
		if err != nil || string(data) != "fake framework" {
			t.Errorf("framework file = %q, err=%v", data, err)
		}
	})

	t.Run("missing with fetch flag downloads without prompt", func(t *testing.T) {
		layout, called := setup(t, false)
		completionIsTTYFunc = func() bool { return false }
		completionConfirmFunc = func(in io.Reader, out io.Writer, prompt string) (bool, error) {
			t.Error("confirm called despite fetch flag")
			return false, nil
		}
		if err := ensureBashCompletionFramework(newCmd(), layout, true); err != nil {
			t.Fatalf("ensure: %v", err)
		}
		if !*called {
			t.Error("downloader not called with fetch flag")
		}
	})

	t.Run("existing framework skips download", func(t *testing.T) {
		layout, called := setup(t, true)
		if err := os.MkdirAll(filepath.Dir(layout.frameworkFile), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(layout.frameworkFile, []byte("already here"), 0644); err != nil {
			t.Fatal(err)
		}
		completionIsTTYFunc = func() bool { return false }
		if err := ensureBashCompletionFramework(newCmd(), layout, false); err != nil {
			t.Fatalf("ensure: %v", err)
		}
		if *called {
			t.Error("downloader called despite existing framework")
		}
	})
}

func TestUninstallBashRemovesOnlyPinnedFramework(t *testing.T) {
	origPinned := pinnedBashCompletionSHA256
	content := []byte("fake pinned framework")
	sum := sha256.Sum256(content)
	pinnedBashCompletionSHA256 = hex.EncodeToString(sum[:])
	t.Cleanup(func() { pinnedBashCompletionSHA256 = origPinned })

	home := t.TempDir()
	layout, err := completionLayoutFor("bash", home)
	if err != nil {
		t.Fatal(err)
	}
	if err := installCompletion(layout); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(layout.frameworkFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.frameworkFile, content, 0644); err != nil {
		t.Fatal(err)
	}
	if err := uninstallCompletion(layout); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if _, err := os.Stat(layout.frameworkFile); !os.IsNotExist(err) {
		t.Errorf("pinned framework still present after uninstall, stat err = %v", err)
	}
	// A customized framework file must be preserved.
	if err := os.WriteFile(layout.frameworkFile, []byte("customized by user"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installCompletion(layout); err != nil {
		t.Fatal(err)
	}
	if err := uninstallCompletion(layout); err != nil {
		t.Fatalf("second uninstall: %v", err)
	}
	if _, err := os.Stat(layout.frameworkFile); err != nil {
		t.Errorf("customized framework removed unexpectedly: %v", err)
	}
}

func TestInstallBashAppendsExistingBinaryRegistrations(t *testing.T) {
	home := t.TempDir()
	layout, err := completionLayoutFor("bash", home)
	if err != nil {
		t.Fatal(err)
	}
	localBin := filepath.Join(home, ".local", "bin", "xray-proxya")
	if err := os.MkdirAll(filepath.Dir(localBin), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localBin, []byte("fake binary"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := installCompletion(layout); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(layout.file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), fmt.Sprintf("%q", localBin)) {
		t.Errorf("generated script missing absolute-path registration for %s:\n%s", localBin, script)
	}
	if !strings.Contains(string(script), "__start_xray-proxya") {
		t.Error("generated script missing cobra start function")
	}
}
