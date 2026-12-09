package main

import "os/exec"

// macNotify passes the text as arguments, never inside the script, so an odd
// host name cannot inject AppleScript.
func macNotify(title, msg string) error {
	return exec.Command("/usr/bin/osascript",
		"-e", "on run argv",
		"-e", `display notification (item 2 of argv) with title (item 1 of argv) sound name "Basso"`,
		"-e", "end run", title, msg).Run()
}
