package isolation

import (
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
)

// Safe copies of downloads (ADR-0073). The Edge sends "convert" with a conversion ID; the node
// fetches the file, runs one converter container for it and sends the raw pages back. The node
// neither reads the file nor keeps it.

const (
	convPrefix    = "opensase-conv-"
	convMemory    = "768m"
	convMemBytes  = 768 << 20
	maxConverting = 2
)

// FileConverter is implemented by runtimes that can run converter containers.
type FileConverter interface {
	// ImageExists reports an error when image is not available locally.
	ImageExists(ctx context.Context, image string) error
	// Convert runs one container of image with in as standard input and out as standard
	// output, and removes it. It returns when the container is gone. Reads of in must end when
	// ctx does.
	Convert(ctx context.Context, id, image, ociRuntime string, in io.Reader, out io.Writer) error
}

type converter struct {
	rt         FileConverter
	image      string
	ociRuntime string
	slots      chan struct{}
	timeout    time.Duration
}

func newConverter(ctx context.Context, rt Runtime, image, ociRuntime string) (*converter, error) {
	fc, ok := rt.(FileConverter)
	if !ok {
		return nil, errors.New("the container runtime cannot convert files")
	}
	if err := fc.ImageExists(ctx, image); err != nil {
		return nil, err
	}
	return &converter{rt: fc, image: image, ociRuntime: ociRuntime, slots: make(chan struct{}, maxConverting), timeout: safecopy.Timeout}, nil
}

// convertFile serves one "convert" command. Every failure ends the page stream without a valid
// end, which the Edge takes as a failed conversion.
func (a *agent) convertFile(ctx context.Context, l *edgeLink, id string) {
	c := a.convert
	start := a.now()
	err := func() error {
		select {
		case c.slots <- struct{}{}:
			defer func() { <-c.slots }()
		default:
			return errors.New("too many conversions")
		}
		if avail, ok := a.memFree(); ok && avail < convMemBytes {
			return errors.New("less than 768 MB of memory available")
		}
		ctx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close() }()
		resp, err := l.call(ctx, http.MethodPost, "/v1/isolation/conversions/"+id, pr, http.Header{"Content-Type": {"application/octet-stream"}})
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New(resp.Status)
		}
		// The response stays open until the Edge has the result, so its length says where the
		// file ends.
		if resp.ContentLength <= 0 || resp.ContentLength > safecopy.MaxFile {
			return fmt.Errorf("file of %d bytes", resp.ContentLength)
		}
		z, err := flate.NewWriter(pw, flate.BestSpeed)
		if err != nil {
			return err
		}
		err = c.rt.Convert(ctx, id, c.image, c.ociRuntime, io.LimitReader(resp.Body, resp.ContentLength),
			&limitWriter{w: z, n: safecopy.MaxStream + 64<<10})
		// The converter also exits with an error after a refusal that it reported in the stream,
		// so the stream is always completed: the Edge judges it.
		return errors.Join(err, z.Close(), pw.Close(), drain(resp.Body))
	}()
	if err != nil {
		a.log.Warn("isolation: safe copy failed", "conversion", id, "err", err)
		return
	}
	a.log.Info("isolation: safe copy converted", "conversion", id, "duration", a.now().Sub(start).Round(time.Millisecond).String())
}

// drain reads the response to its end: the Edge closes it once it has read the whole result.
// Leaving earlier would reset the stream and could cut the last pages.
func drain(r io.Reader) error {
	_, err := io.Copy(io.Discard, io.LimitReader(r, safecopy.MaxFile+1))
	return err
}

// limitWriter fails after n bytes: the container is not trusted to stop.
type limitWriter struct {
	w io.Writer
	n int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n -= int64(len(p)); l.n < 0 {
		return 0, errors.New("converter output over the limit")
	}
	return l.w.Write(p)
}

// convertArgs is the command line of a converter container: no network, no mounts, nothing to
// write to but a small tmpfs. Without a log driver the runtime would keep a copy of the pages
// in its log on disk.
func convertArgs(id, image, ociRuntime string) ([]string, error) {
	if !validSessionID(id) {
		return nil, fmt.Errorf("isolation: invalid conversion id %q", id)
	}
	if image == "" || strings.HasPrefix(image, "-") {
		return nil, errors.New("isolation: converter image required")
	}
	a := []string{
		"run", "--rm", "-i",
		"--name", convPrefix + id,
		"--label", "opensase.conversion=1",
		"--pull", "never",
		"--network", "none",
		"--log-driver", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", "65534:65534",
		"--memory", convMemory,
		"--memory-swap", convMemory,
		"--cpus", "1",
		"--pids-limit", "64",
		"--ulimit", "core=0",
		"--tmpfs", "/tmp:size=64m,mode=1777,noexec,nosuid,nodev",
	}
	if ociRuntime != "" {
		a = append(a, "--runtime", ociRuntime)
	}
	return append(a, image), nil
}

func (r *cliRuntime) ImageExists(ctx context.Context, image string) error {
	if strings.HasPrefix(image, "-") {
		return errors.New("isolation: invalid image")
	}
	_, err := r.run(ctx, r.Bin, "image", "inspect", "--format", "{{.Id}}", image)
	return err
}

func (r *cliRuntime) Convert(ctx context.Context, id, image, ociRuntime string, in io.Reader, out io.Writer) error {
	args, err := convertArgs(id, image, ociRuntime)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, r.Bin, args...) //nolint:gosec // G204: bin is podman or docker; args built from a validated ID
	cmd.Stdin, cmd.Stdout = in, out                 // standard error may quote the file: dropped
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil || err != nil {
		// Killing the CLI does not kill the container.
		kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		_, _ = r.run(kctx, r.Bin, "rm", "-f", convPrefix+id)
	}
	return err
}
