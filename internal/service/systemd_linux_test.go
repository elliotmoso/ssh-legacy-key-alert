package service

import (
	"errors"
	"strings"
	"testing"
)

func TestRenderUnitQuotes(t *testing.T) {
	out := Render(Paths{}, []string{"/home/a b/bin/x", "run", `-legacy`, `/k/100%$"\`})
	want := `ExecStart="/home/a b/bin/x" "run" "-legacy" "/k/100%%$$\"\\"`
	if !strings.Contains(out, want) || !strings.Contains(out, "WantedBy=default.target") {
		t.Errorf("%s\nwant line: %s", out, want)
	}
}

func TestStartStopState(t *testing.T) {
	var calls []string
	orig := Exec
	t.Cleanup(func() { Exec = orig })
	Exec = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if args[1] == "is-active" {
			return []byte("active\n"), nil
		}
		return nil, nil
	}
	if err := Start(Paths{}); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl --user daemon-reload", "systemctl --user enable " + unitName, "systemctl --user restart " + unitName}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Errorf("%q", calls)
	}
	if s := State(); s != "active" {
		t.Errorf("%q", s)
	}
	Stop(Paths{})
	Exec = func(string, ...string) ([]byte, error) { return []byte("boom"), errors.New("exit 1") }
	if err := Start(Paths{}); err == nil || !strings.Contains(err.Error(), "daemon-reload") {
		t.Errorf("%v", err)
	}
	if s := State(); s != "not loaded" {
		t.Errorf("%q", s)
	}
	Exec = func(string, ...string) ([]byte, error) { return []byte("inactive\n"), errors.New("exit 3") }
	if s := State(); s != "inactive" {
		t.Errorf("%q", s)
	}
}

func TestLinuxPaths(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	p := Paths{Home: "/h"}
	if p.Log() != "/h/.local/state/ssh-legacy-key-alert/ssh-legacy-key-alert.log" {
		t.Error(p.Log())
	}
	if p.ServiceFile() != "/h/.config/systemd/user/ssh-legacy-key-alert.service" {
		t.Error(p.ServiceFile())
	}
	t.Setenv("XDG_STATE_HOME", "/s")
	t.Setenv("XDG_CONFIG_HOME", "/c")
	if p.Log() != "/s/ssh-legacy-key-alert/ssh-legacy-key-alert.log" || p.ServiceFile() != "/c/systemd/user/ssh-legacy-key-alert.service" {
		t.Error(p.Log(), p.ServiceFile())
	}
	if !strings.Contains(LogHint(p), "journalctl") {
		t.Error(LogHint(p))
	}
}
