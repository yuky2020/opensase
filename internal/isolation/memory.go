package isolation

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
)

// sessionMemoryBytes is what one session may use (the container's --memory). The agent
// refuses a session while the host has less available (T31).
const sessionMemoryBytes = 1 << 30

// memAvailable returns MemAvailable from /proc/meminfo in bytes; ok is false where it is not
// known (not Linux, or unreadable), and then no session is refused for memory.
func memAvailable() (uint64, bool) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	return parseMemAvailable(b)
}

func parseMemAvailable(b []byte) (uint64, bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if len(f) == 3 && string(f[0]) == "MemAvailable:" && string(f[2]) == "kB" {
			kb, err := strconv.ParseUint(string(f[1]), 10, 64)
			if err != nil || kb > 1<<44 {
				return 0, false
			}
			return kb << 10, true
		}
	}
	return 0, false
}
