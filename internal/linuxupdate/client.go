//go:build linux

package linuxupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

const (
	defaultPollInterval  = 500 * time.Millisecond
	defaultPickupTimeout = 60 * time.Second
	defaultRunTimeout    = 60 * time.Minute
	defaultOpenRCService = "opensase-update"
	defaultRCServicePath = "/sbin/rc-service"
)

// Client triggers the root Linux updater service from opensased and watches
// its state file. It implements desktop.Updater.
type Client struct {
	RequestPath   string           // default: DefaultRequestPath
	StatePath     string           // default: DefaultStatePath
	PollInterval  time.Duration    // default: 500 ms
	PickupTimeout time.Duration    // default: 60 s
	Timeout       time.Duration    // default: 60 min
	Systemd       func() bool      // default: checks /run/systemd/system
	RCServicePath string           // default: /sbin/rc-service
	RunCommand    CommandRunner    // default: fixed-dir exec without a shell
	Now           func() time.Time // default: time.Now
	Logger        *slog.Logger     // default: slog.Default()

	mu      sync.Mutex
	running bool
	state   selfupdate.State
}

// State returns the in-memory state of the current or last Run, or PhaseIdle
// before the first call.
func (c *Client) State() selfupdate.State {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state
	if st.Phase == "" {
		st.Phase = selfupdate.PhaseIdle
	}
	return st
}

// Run writes a request file for the root updater service and polls the state
// file for its outcome. Concurrent calls return selfupdate.ErrInProgress.
func (c *Client) Run(ctx context.Context, up api.ClientUpdate) error {
	now := c.now()

	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return selfupdate.ErrInProgress
	}
	targetVer, ok := version.Parse(up.Version)
	if !ok {
		c.mu.Unlock()
		return errors.New("invalid target version")
	}
	c.running = true
	c.state = selfupdate.State{
		Phase:   selfupdate.PhaseDownloading,
		Version: targetVer,
		At:      now().UTC(),
	}
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.running = false
		c.mu.Unlock()
	}()

	if err := ctx.Err(); err != nil {
		return c.failRaw(targetVer, err)
	}

	requestPath := c.RequestPath
	if requestPath == "" {
		requestPath = DefaultRequestPath
	}
	statePath := c.StatePath
	if statePath == "" {
		statePath = DefaultStatePath
	}
	pollInterval := c.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	pickupTimeout := c.PickupTimeout
	if pickupTimeout <= 0 {
		pickupTimeout = defaultPickupTimeout
	}
	runTimeout := c.Timeout
	if runTimeout <= 0 {
		runTimeout = defaultRunTimeout
	}
	rcServicePath := c.RCServicePath
	if rcServicePath == "" {
		rcServicePath = defaultRCServicePath
	}
	runner := c.RunCommand
	if runner == nil {
		runner = defaultCommandRunner
	}
	log := c.logger()

	reqID, err := newRequestID()
	if err != nil {
		return c.fail(targetVer, err)
	}

	startedAt := now()
	req := installRequest{
		ID:         reqID,
		Version:    targetVer,
		ReleaseURL: up.ReleaseURL,
		CreatedAt:  startedAt.UTC(),
	}
	if err := writeRequest(requestPath, req); err != nil {
		return c.fail(targetVer, fmt.Errorf("write update request: %w", err))
	}

	pickedUp := false
	checkState := func() (done bool, retErr error) {
		st, found, readErr := readState(statePath)
		if readErr != nil || !found || st.ID != reqID {
			return false, nil
		}
		pickedUp = true
		ver := st.Version
		if ver == "" {
			ver = targetVer
		}
		errMsg := ""
		if st.Error != "" {
			errMsg = selfupdate.SanitizeError(errors.New(st.Error))
		}
		c.setState(selfupdate.State{
			Phase:   st.Phase,
			Version: ver,
			Error:   errMsg,
			At:      st.At,
		})
		switch st.Phase {
		case selfupdate.PhaseDone:
			return true, nil
		case selfupdate.PhaseFailed:
			if errMsg == "" {
				errMsg = "update failed"
			}
			return true, errors.New(errMsg)
		default:
			return false, nil
		}
	}

	if !c.isSystemd() {
		if out, zapErr := runner(ctx, fixedEnv(), rcServicePath, defaultOpenRCService, "zap"); zapErr != nil {
			log.Debug("rc-service zap returned error", "err", formatCommandError("rc-service", out, zapErr))
		}
		if out, startErr := runner(ctx, fixedEnv(), rcServicePath, defaultOpenRCService, "start"); startErr != nil {
			if ctx.Err() != nil {
				if done, retErr := checkState(); done {
					return retErr
				}
				if c.State().Phase == selfupdate.PhaseInstalling {
					return nil
				}
				_ = os.Remove(requestPath)
				return c.failRaw(targetVer, ctx.Err())
			}
			_ = os.Remove(requestPath)
			return c.fail(targetVer, formatCommandError("rc-service", out, startErr))
		}
	}

	pickupDeadline := startedAt.Add(pickupTimeout)
	runDeadline := startedAt.Add(runTimeout)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		if done, retErr := checkState(); done {
			return retErr
		}
		cur := now()
		if !pickedUp && !cur.Before(pickupDeadline) {
			_ = os.Remove(requestPath)
			return c.fail(targetVer, errors.New("the update service did not start"))
		}
		if !cur.Before(runDeadline) {
			_ = os.Remove(requestPath)
			return c.fail(targetVer, errors.New("update timed out"))
		}

		select {
		case <-ctx.Done():
			// Re-check once in case the updater just entered installing or done.
			if done, retErr := checkState(); done {
				return retErr
			}
			if c.State().Phase == selfupdate.PhaseInstalling {
				return nil
			}
			_ = os.Remove(requestPath)
			return c.failRaw(targetVer, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (c *Client) now() func() time.Time {
	if c.Now != nil {
		return c.Now
	}
	return time.Now
}

func (c *Client) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.Default()
}

func (c *Client) isSystemd() bool {
	if c.Systemd != nil {
		return c.Systemd()
	}
	info, err := os.Stat(DefaultSystemdPath)
	return err == nil && info.IsDir()
}

func (c *Client) setState(st selfupdate.State) {
	c.mu.Lock()
	c.state = st
	c.mu.Unlock()
}

func (c *Client) fail(ver string, err error) error {
	msg := selfupdate.SanitizeError(err)
	c.setState(selfupdate.State{
		Phase:   selfupdate.PhaseFailed,
		Version: ver,
		Error:   msg,
		At:      c.now()().UTC(),
	})
	return errors.New(msg)
}

func (c *Client) failRaw(ver string, err error) error {
	c.setState(selfupdate.State{
		Phase:   selfupdate.PhaseFailed,
		Version: ver,
		Error:   selfupdate.SanitizeError(err),
		At:      c.now()().UTC(),
	})
	return err
}
