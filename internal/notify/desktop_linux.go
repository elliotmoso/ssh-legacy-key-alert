package notify

import (
	"log"
	"os/exec"
	"sync"
)

var noNotifier sync.Once

// desktopNotify uses notify-send (libnotify). Without it, for example on a
// server, uses are only logged; that is said once, not on every use.
func desktopNotify(title, msg string) error {
	path, err := exec.LookPath("notify-send")
	if err != nil {
		noNotifier.Do(func() {
			log.Printf("notify-send not found: uses are only logged (install libnotify for desktop notifications)")
		})
		return nil
	}
	return exec.Command(path, "--app-name=ssh-legacy-key-alert", "--urgency=normal", title, msg).Run()
}
