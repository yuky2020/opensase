package isolation

import (
	"context"
	"slices"
	"strings"
	"testing"
)

const testID = "0123456789abcdef0123456789abcdef"

func TestRunArgs(t *testing.T) {
	spec := SessionSpec{ID: testID, SocketDir: "/var/lib/x/sessions/" + testID, Image: "opensase/isolation-session:1", Width: 1280, Height: 720}
	got, err := runArgs(spec)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(got, " ")
	for _, want := range []string{
		"run --rm -d --name opensase-iso-" + testID,
		"--label opensase.isolation=1",
		"--network none",
		"--read-only",
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"--memory 1g",
		"--cpus 1",
		"--pids-limit 512",
		"--tmpfs /tmp:size=256m,mode=1777",
		"--tmpfs /home/chrome:size=512m,uid=1000,gid=1000,mode=0700",
		"-v /var/lib/x/sessions/" + testID + ":/run/opensase",
		"-e OPENSASE_WIDTH=1280",
		"-e OPENSASE_HEIGHT=720",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %q", want, line)
		}
	}
	if got[len(got)-1] != spec.Image {
		t.Errorf("image is not the last argument: %q", line)
	}
	if strings.Contains(line, "--runtime") || strings.Contains(line, "seccomp=") || strings.Contains(line, "privileged") {
		t.Errorf("unexpected flags: %q", line)
	}

	spec.Runtime, spec.Seccomp = "runsc", "/etc/opensase/seccomp-chromium.json"
	got, _ = runArgs(spec)
	line = strings.Join(got, " ")
	if !strings.Contains(line, "--runtime runsc") || !strings.Contains(line, "--security-opt seccomp=/etc/opensase/seccomp-chromium.json") {
		t.Errorf("runtime or seccomp missing: %q", line)
	}
	if got[len(got)-1] != spec.Image {
		t.Errorf("image is not the last argument: %q", line)
	}
}

func TestRunArgsRefused(t *testing.T) {
	ok := SessionSpec{ID: testID, SocketDir: "/s", Image: "img"}
	cases := map[string]func(*SessionSpec){
		"bad id":          func(s *SessionSpec) { s.ID = "../x" },
		"upper id":        func(s *SessionSpec) { s.ID = strings.ToUpper(testID) },
		"short id":        func(s *SessionSpec) { s.ID = "abc" },
		"no image":        func(s *SessionSpec) { s.Image = "" },
		"flag image":      func(s *SessionSpec) { s.Image = "--privileged" },
		"no socket":       func(s *SessionSpec) { s.SocketDir = "" },
		"mount injection": func(s *SessionSpec) { s.SocketDir = "/s:/etc" },
	}
	for name, mut := range cases {
		s := ok
		mut(&s)
		if _, err := runArgs(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCLIRuntime(t *testing.T) {
	var calls [][]string
	r := &cliRuntime{Bin: "podman", run: func(_ context.Context, bin string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{bin}, args...))
		if args[0] == "ps" {
			return []byte("opensase-iso-" + testID + "\nother\nopensase-iso-NOTHEX\n"), nil
		}
		return []byte("cid\n"), nil
	}}
	ids, err := r.List(context.Background())
	if err != nil || !slices.Equal(ids, []string{testID}) {
		t.Fatalf("List = %v %v", ids, err)
	}
	if err := r.Stop(context.Background(), testID); err != nil {
		t.Fatal(err)
	}
	if want := []string{"podman", "rm", "-f", "opensase-iso-" + testID}; !slices.Equal(calls[1], want) {
		t.Fatalf("Stop ran %v", calls[1])
	}
	if err := r.Stop(context.Background(), "-rf"); err == nil {
		t.Fatal("Stop accepted an invalid id")
	}
	if _, err := NewCLIRuntime("sh"); err == nil {
		t.Fatal("NewCLIRuntime accepted sh")
	}
}
