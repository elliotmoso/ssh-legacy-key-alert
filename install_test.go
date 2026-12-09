package main

import (
	"bytes"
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
	origCtl, origSleep := launchctl, sleep
	launchctl = func(args ...string) ([]byte, error) {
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
	sleep = func(time.Duration) {}
	t.Cleanup(func() { launchctl, sleep = origCtl, origSleep })
	return &calls
}

func TestPlanInstallDiscoversKeys(t *testing.T) {
	ssh := t.TempDir()
	genKey(t, ssh, "id_ed25519", "-t", "ed25519")
	genKey(t, ssh, "id_rsa", "-t", "rsa", "-b", "2048")
	genKey(t, ssh, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	plan, err := planInstall(ssh, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.newKeys) != 1 || filepath.Base(plan.newKeys[0].Path) != "id_ecdsa" {
		t.Errorf("new %+v", plan.newKeys)
	}
	if len(plan.legacyKeys) != 2 {
		t.Errorf("legacy %+v", plan.legacyKeys)
	}
}

func TestPlanInstallFlagsAndErrors(t *testing.T) {
	ssh := t.TempDir()
	custom := genKey(t, ssh, "work_key", "-t", "ed25519")
	genKey(t, ssh, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	plan, err := planInstall(ssh, nil, []string{custom + ".pub"})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.legacyKeys) != 1 || plan.legacyKeys[0].Path != custom {
		t.Errorf("legacy %+v", plan.legacyKeys)
	}
	if _, err := planInstall(ssh, nil, nil); err == nil {
		t.Error("no legacy id_* key: should fail")
	}
	if _, err := planInstall(ssh, nil, []string{filepath.Join(ssh, "missing")}); err == nil {
		t.Error("missing key: should fail")
	}
}

func TestInstallWritesServiceAndStartsIt(t *testing.T) {
	home := t.TempDir()
	p := paths{home: home}
	self := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(self, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plan := installPlan{
		newKeys:    []keyInfo{{Path: home + "/.ssh/id_ecdsa"}},
		legacyKeys: []keyInfo{{Path: home + "/.ssh/id_ed25519"}, {Path: home + "/.ssh/id_rsa"}},
	}
	calls := fakeLaunchctl(t, 2)
	var readyFor string
	if err := install(p, plan, self, func(s string) error { readyFor = s; return nil }); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p.binary()); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("binary: %v %v", st, err)
	}
	plist, err := os.ReadFile(p.plist())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{label, "<string>run</string>", "<string>" + home + "/.ssh/id_ecdsa</string>",
		"<string>" + home + "/.ssh/id_ed25519," + home + "/.ssh/id_rsa</string>"} {
		if !bytes.Contains(plist, []byte(want)) {
			t.Errorf("plist lacks %q", want)
		}
	}
	if lint, err := exec.LookPath("plutil"); err == nil {
		if out, err := exec.Command(lint, "-lint", p.plist()).CombinedOutput(); err != nil {
			t.Errorf("plutil: %s", out)
		}
	}
	bootstraps := 0
	for _, c := range *calls {
		if strings.HasPrefix(c, "bootstrap") {
			bootstraps++
		}
	}
	if bootstraps != 3 || readyFor != p.socket() {
		t.Errorf("bootstrap tried %d times (want 3, two failures), ready=%q", bootstraps, readyFor)
	}
}

func TestStartServiceGivesUp(t *testing.T) {
	fakeLaunchctl(t, 99)
	if err := startService("/x.plist"); err == nil || !strings.Contains(err.Error(), "Input/output") {
		t.Errorf("%v", err)
	}
}

func TestRenderPlistEscapes(t *testing.T) {
	out := renderPlist([]string{"/a b/<x>&y"}, "/log")
	if !strings.Contains(out, "<string>/a b/&lt;x&gt;&amp;y</string>") {
		t.Errorf("%s", out)
	}
}

func TestLegacyIdentityLines(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "config")
	text := "Host *\n  IdentityFile ~/.ssh/id_rsa\n  IdentityFile \"~/.ssh/id_ecdsa\"\n  identityfile " + home + "/.ssh/id_ed25519\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy := []keyInfo{{Path: home + "/.ssh/id_rsa"}, {Path: home + "/.ssh/id_ed25519"}}
	if got := legacyIdentityLines(cfg, legacy, home); len(got) != 2 {
		t.Errorf("%q", got)
	}
}

func TestPrintNextSteps(t *testing.T) {
	home := t.TempDir()
	var out bytes.Buffer
	printNextSteps(&out, paths{home: home}, installPlan{newKeys: []keyInfo{{Path: home + "/.ssh/id_ecdsa"}}})
	for _, want := range []string{"IdentityFile ~/.ssh/id_ecdsa", "IdentityAgent ~/.ssh/legacy-key-alert.sock"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestPrintUsage(t *testing.T) {
	log := `{"key":"id_rsa (ssh-rsa)","user":"root","host":"web1"}
{"key":"id_rsa (ssh-rsa)","user":"root","host":"web1"}
{"key":"id_ed25519 (ssh-ed25519)","purpose":"signing for git"}
not json
`
	var out bytes.Buffer
	printUsage(&out, strings.NewReader(log))
	if !strings.Contains(out.String(), "2  id_rsa (ssh-rsa)  root@web1") || !strings.Contains(out.String(), "signing for git") {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	printUsage(&out, strings.NewReader(""))
	if !strings.Contains(out.String(), "No legacy key use") {
		t.Errorf("%s", out.String())
	}
}
