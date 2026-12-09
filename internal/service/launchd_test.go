package service

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeLaunchctl records the calls; "print" fails, as if no service were loaded.
func fakeLaunchctl(t *testing.T, bootstrapFailures int) *[]string {
	t.Helper()
	var calls []string
	origCtl, origSleep := Launchctl, Sleep
	Launchctl = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "print":
			return nil, errors.New("not found")
		case "bootstrap":
			if bootstrapFailures > 0 {
				bootstrapFailures--
				return []byte("5: Input/output error"), errors.New("exit 5")
			}
		}
		return nil, nil
	}
	Sleep = func(time.Duration) {}
	t.Cleanup(func() { Launchctl, Sleep = origCtl, origSleep })
	return &calls
}

func TestStartRetriesBootstrap(t *testing.T) {
	calls := fakeLaunchctl(t, 2)
	if err := Start("/x.plist"); err != nil {
		t.Fatal(err)
	}
	bootstraps := 0
	for _, c := range *calls {
		if strings.HasPrefix(c, "bootstrap") {
			bootstraps++
		}
	}
	if bootstraps != 3 || !strings.HasPrefix((*calls)[0], "bootout") {
		t.Errorf("calls %v", *calls)
	}
}

func TestStartGivesUp(t *testing.T) {
	fakeLaunchctl(t, 99)
	if err := Start("/x.plist"); err == nil || !strings.Contains(err.Error(), "Input/output") {
		t.Errorf("%v", err)
	}
}

func TestState(t *testing.T) {
	fakeLaunchctl(t, 0)
	if s := State(); s != "not loaded" {
		t.Errorf("%q", s)
	}
	Launchctl = func(...string) ([]byte, error) { return []byte("{\n\tstate = running\n}"), nil }
	if s := State(); s != "running" {
		t.Errorf("%q", s)
	}
	Stop()
}

func TestRenderPlist(t *testing.T) {
	out := RenderPlist([]string{"/a b/<x>&y", "run"}, "/log")
	if !strings.Contains(out, "<string>/a b/&lt;x&gt;&amp;y</string>") || !strings.Contains(out, Label) {
		t.Errorf("%s", out)
	}
	lint, err := exec.LookPath("plutil")
	if err != nil {
		t.Skip("plutil not available")
	}
	path := filepath.Join(t.TempDir(), "x.plist")
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(lint, "-lint", path).CombinedOutput(); err != nil {
		t.Errorf("plutil: %s", out)
	}
}

func TestPaths(t *testing.T) {
	p := Paths{Home: "/h"}
	for got, want := range map[string]string{
		p.Binary(): "/h/.local/bin/ssh-legacy-key-alert",
		p.Socket(): "/h/.ssh/legacy-key-alert.sock",
		p.Log():    "/h/Library/Logs/ssh-legacy-key-alert.log",
		p.ErrLog(): "/h/Library/Logs/ssh-legacy-key-alert.err.log",
		p.Plist():  "/h/Library/LaunchAgents/" + Label + ".plist",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
