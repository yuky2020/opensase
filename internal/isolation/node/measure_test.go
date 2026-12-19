package node

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMeasureSessions measures memory per isolated session (ADR-0057 asked for it before any
// commitment). Run by hand: OPENSASE_MEASURE_URL=https://... go test -run TestMeasureSessions -v.
func TestMeasureSessions(t *testing.T) {
	target := os.Getenv("OPENSASE_MEASURE_URL")
	if target == "" {
		t.Skip("set OPENSASE_MEASURE_URL")
	}
	exe := chromePath(t)
	n, _ := strconv.Atoi(os.Getenv("OPENSASE_MEASURE_N"))
	if n <= 0 {
		n = 4
	}
	q, _ := strconv.ParseInt(os.Getenv("OPENSASE_MEASURE_QUALITY"), 10, 64)
	l, err := NewChromeLauncher(ChromeConfig{Mode: "local", ExecPath: exe, Quality: q})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base := chromeRSS()
	var bs []Browser
	for i := range n {
		b, err := l.Launch(ctx, LaunchOptions{URL: target, Width: 1280, Height: 720})
		if err != nil {
			t.Fatal(err)
		}
		bs = append(bs, b)
		frames := 0
		deadline := time.After(8 * time.Second)
	loop:
		for {
			select {
			case f := <-b.Frames():
				frames++
				_ = f
			case <-deadline:
				break loop
			}
		}
		fmt.Printf("session %d: frames in 8s %d, total chrome RSS %d MiB\n", i+1, frames, (chromeRSS()-base)>>20)
	}
	fmt.Printf("average RSS per session: %d MiB\n", ((chromeRSS()-base)/int64(n))>>20)
	// Scrolling: frames, bandwidth and CPU of the browser processes for 10 s.
	b := bs[0]
	cpu0 := chromeCPU()
	stop := time.After(10 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var bytes, frames int
	dir := 1.0
	i := 0
scroll:
	for {
		select {
		case f := <-b.Frames():
			frames++
			bytes += len(f.JPEG)
		case <-tick.C:
			i++
			if i%30 == 0 {
				dir = -dir
			}
			_ = b.Input(ctx, Input{Kind: "mouse", Event: "wheel", X: 600, Y: 400, DeltaY: 120 * dir})
		case <-stop:
			break scroll
		}
	}
	fmt.Printf("scrolling 10s: %d frames (%.1f fps), %.2f Mbit/s, CPU %.2f cores\n",
		frames, float64(frames)/10, float64(bytes)*8/10/1e6, (chromeCPU()-cpu0)/10)
	for _, b := range bs {
		b.Close()
	}
}

// chromeRSS sums the resident memory of every chrome process, in bytes (PSS would be fairer;
// RSS over-counts shared pages, so this is an upper bound).
func chromeRSS() int64 {
	ents, _ := os.ReadDir("/proc")
	var total int64
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cmd, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if !strings.Contains(string(cmd), "chrome") || !strings.Contains(string(cmd), "remote-debugging") && !strings.Contains(string(cmd), "--type=") {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/smaps_rollup")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Pss:") {
				f := strings.Fields(line)
				kb, _ := strconv.ParseInt(f[1], 10, 64)
				total += kb << 10
			}
		}
	}
	return total
}

// chromeCPU is the CPU time of every chrome process, in seconds.
func chromeCPU() float64 {
	ents, _ := os.ReadDir("/proc")
	var ticks int64
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cmd, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if !strings.Contains(string(cmd), "chrome") {
			continue
		}
		st, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		f := strings.Fields(string(st[strings.LastIndexByte(string(st), ')')+2:]))
		u, _ := strconv.ParseInt(f[11], 10, 64)
		s, _ := strconv.ParseInt(f[12], 10, 64)
		ticks += u + s
	}
	return float64(ticks) / 100
}
