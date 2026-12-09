package daemon

import "log"

// LoadKeys reads each key and adds it to the agent at sock, in order. ssh tries
// the agent keys listed in IdentityFile before any other agent key, so the new
// keys, which stay in IdentityFile, are offered before the legacy ones. Keys
// with a passphrase are skipped with a hint: there is no keychain to ask.
func LoadKeys(sock string, keys []string) {
	for _, k := range keys {
		if err := addDirect(sock, k); err != nil {
			log.Printf("could not load %s: %v", k, err)
		}
	}
}
