package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/service"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

// fakeServiceManager stands in for launchctl or systemctl: queries fail, as
// if nothing were loaded, and everything else succeeds.
func fakeServiceManager(t *testing.T) {
	t.Helper()
	origExec, origSleep := service.Exec, service.Sleep
	service.Exec = func(_ string, args ...string) ([]byte, error) {
		for _, a := range args {
			if a == "print" || a == "is-active" {
				return nil, errors.New("not found")
			}
		}
		return nil, nil
	}
	service.Sleep = func(time.Duration) {}
	t.Cleanup(func() { service.Exec, service.Sleep = origExec, origSleep })
}

func TestPlanInstallDiscoversKeys(t *testing.T) {
	ssh := t.TempDir()
	tu.GenKey(t, ssh, "id_ed25519", "-t", "ed25519")
	tu.GenKey(t, ssh, "id_rsa", "-t", "rsa", "-b", "2048")
	tu.GenKey(t, ssh, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	plan, err := planInstall(ssh, nil, nil, false)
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
	custom := tu.GenKey(t, ssh, "work_key", "-t", "ed25519")
	tu.GenKey(t, ssh, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	plan, err := planInstall(ssh, nil, []string{custom + ".pub"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.legacyKeys) != 1 || plan.legacyKeys[0].Path != custom {
		t.Errorf("legacy %+v", plan.legacyKeys)
	}
	if _, err := planInstall(ssh, nil, nil, false); err == nil {
		t.Error("no legacy id_* key: should fail")
	}
	if _, err := planInstall(ssh, nil, []string{filepath.Join(ssh, "missing")}, false); err == nil {
		t.Error("missing key: should fail")
	}
}

func TestInstallWritesServiceAndStartsIt(t *testing.T) {
	home := t.TempDir()
	p := service.Paths{Home: home}
	self := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(self, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plan := installPlan{
		newKeys:    []sshkeys.KeyInfo{{Path: home + "/.ssh/id_ecdsa"}},
		legacyKeys: []sshkeys.KeyInfo{{Path: home + "/.ssh/id_ed25519"}, {Path: home + "/.ssh/id_rsa"}},
	}
	fakeServiceManager(t)
	var readyFor string
	if err := install(p, plan, self, func(s string) error { readyFor = s; return nil }); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p.Binary()); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("binary: %v %v", st, err)
	}
	unit, err := os.ReadFile(p.ServiceFile())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{p.Binary(), "run", home + "/.ssh/id_ecdsa",
		home + "/.ssh/id_ed25519," + home + "/.ssh/id_rsa"} {
		if !bytes.Contains(unit, []byte(want)) {
			t.Errorf("service file lacks %q", want)
		}
	}
	if readyFor != p.Socket() {
		t.Errorf("waited for %q", readyFor)
	}
}

func TestInstallStandaloneAddsFlag(t *testing.T) {
	home := t.TempDir()
	p := service.Paths{Home: home}
	self := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(self, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeServiceManager(t)
	plan := installPlan{legacyKeys: []sshkeys.KeyInfo{{Path: home + "/.ssh/id_ed25519"}}, standalone: true}
	if err := install(p, plan, self, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	unit, err := os.ReadFile(p.ServiceFile())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(unit, []byte("-standalone")) {
		t.Errorf("service file lacks -standalone:\n%s", unit)
	}
	var out bytes.Buffer
	printPlan(&out, plan)
	if !strings.Contains(out.String(), "standalone agent") {
		t.Errorf("%s", out.String())
	}
}

func TestPrintNextStepsWarnsAboutPostQuantum(t *testing.T) {
	home := t.TempDir()
	var out bytes.Buffer
	plan := installPlan{newKeys: []sshkeys.KeyInfo{{Path: home + "/.ssh/id_mldsa44_ed25519", Type: "ssh-mldsa44-ed25519"}}}
	printNextSteps(&out, service.Paths{Home: home}, plan)
	if !strings.Contains(out.String(), "OpenSSH 10.6+") {
		t.Errorf("%s", out.String())
	}
}

func TestLegacyIdentityLines(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "config")
	text := "Host *\n  IdentityFile ~/.ssh/id_rsa\n  IdentityFile \"~/.ssh/id_ecdsa\"\n  identityfile " + home + "/.ssh/id_ed25519\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy := []sshkeys.KeyInfo{{Path: home + "/.ssh/id_rsa"}, {Path: home + "/.ssh/id_ed25519"}}
	if got := legacyIdentityLines(cfg, legacy, home); len(got) != 2 {
		t.Errorf("%q", got)
	}
}

func TestPrintNextSteps(t *testing.T) {
	home := t.TempDir()
	var out bytes.Buffer
	printNextSteps(&out, service.Paths{Home: home}, installPlan{newKeys: []sshkeys.KeyInfo{{Path: home + "/.ssh/id_ecdsa"}}})
	for _, want := range []string{"IdentityFile ~/.ssh/id_ecdsa", "IdentityAgent ~/.ssh/legacy-key-alert.sock"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestPathHelpers(t *testing.T) {
	home := "/Users/someone"
	if got := tildePath(home, home+"/.ssh/id_ecdsa"); got != "~/.ssh/id_ecdsa" {
		t.Errorf("%q", got)
	}
	if got := tildePath(home, "/etc/x"); got != "/etc/x" {
		t.Errorf("%q", got)
	}
	t.Setenv("HOME", home)
	if got := expandHome("~/.ssh/k"); got != home+"/.ssh/k" {
		t.Errorf("%q", got)
	}
	if got := splitList(" a, ,b,"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("%q", got)
	}
	if got := keyList(home + "/.ssh/a,~/.ssh/b"); len(got) != 2 || got[1] != home+"/.ssh/b" {
		t.Errorf("%q", got)
	}
}
