package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

const (
	updateRequestTimeout    = 15 * time.Second
	defaultUpdateRetryFloor = 30 * time.Second
	defaultUpdateRetryCap   = 15 * time.Minute
)

// CONTRACT-CHANGE-REQUEST: document ReportUpdate in mobile/api.go (ADR-0065).

// ReportUpdate parses statusJSON as an api.ClientUpdateStatus, keeps a copy of the
// newest status, and signals the running tunnel to send it. It never accesses the network.
func (e *Engine) ReportUpdate(statusJSON string) error {
	var st api.ClientUpdateStatus
	if err := json.Unmarshal([]byte(statusJSON), &st); err != nil {
		return fmt.Errorf("mobile: report update: invalid JSON: %w", err)
	}
	if strings.TrimSpace(st.Phase) == "" {
		return errors.New("mobile: report update: phase is required")
	}

	e.updateMu.Lock()
	cp := st
	e.updateStatus = &cp
	e.updateSeq++
	e.updateMu.Unlock()

	if rs := e.running.Load(); rs != nil {
		rs.notifyUpdate()
	}
	return nil
}

func (e *Engine) getUpdateStatus() (*api.ClientUpdateStatus, uint64) {
	e.updateMu.Lock()
	defer e.updateMu.Unlock()
	if e.updateStatus == nil {
		return nil, 0
	}
	cp := *e.updateStatus
	return &cp, e.updateSeq
}

func (rs *runState) notifyUpdate() {
	if rs.updateNotify == nil {
		return
	}
	select {
	case rs.updateNotify <- struct{}{}:
	default:
	}
}

// updateStatusLoop sends the newest stored update status to POST /v1/update-status at
// tunnel start and after each change. It retries with backoff on temporary errors, skips a
// status refused with 400, and stops until the next start on 404 or 405.
func (e *Engine) updateStatusLoop(rs *runState) {
	defer rs.wg.Done()
	retryMin := e.updateRetryMin
	if retryMin <= 0 {
		retryMin = defaultUpdateRetryFloor
	}
	retryMax := e.updateRetryMax
	if retryMax <= 0 {
		retryMax = defaultUpdateRetryCap
	}
	if retryMax < retryMin {
		retryMax = retryMin
	}
	bo := backoff{min: retryMin, max: retryMax}

	var sentSeq uint64
	var outageLogged bool

	for {
		if rs.ctx.Err() != nil {
			return
		}
		st, seq := e.getUpdateStatus()
		if st == nil || seq == sentSeq {
			select {
			case <-rs.ctx.Done():
				return
			case <-rs.updateNotify:
				continue
			}
		}

		err := e.sendUpdateStatus(rs.ctx, rs, st)
		if err == nil {
			sentSeq = seq
			bo.reset()
			outageLogged = false
			continue
		}
		if rs.ctx.Err() != nil {
			return
		}

		var he *httpError
		if errors.As(err, &he) && (he.Status == http.StatusNotFound || he.Status == http.StatusMethodNotAllowed) {
			e.log.Info("update status endpoint not supported; stopping reports", "status", he.Status)
			return
		}

		if he != nil && he.Status == http.StatusBadRequest {
			// The same status would be refused again: wait for the next one.
			e.log.Warn("the Control Plane refused the update status", "err", err)
			sentSeq = seq
			continue
		}

		if !outageLogged {
			e.log.Warn("update status report failed", "err", err)
			outageLogged = true
		}
		// A newer status does not wait for the retry: phases change only a few times per update.
		retry := time.NewTimer(bo.next())
		select {
		case <-rs.ctx.Done():
			retry.Stop()
			return
		case <-rs.updateNotify:
			retry.Stop()
		case <-retry.C:
		}
	}
}

func (e *Engine) sendUpdateStatus(ctx context.Context, rs *runState, st *api.ClientUpdateStatus) error {
	u := joinURL(rs.id.resp.ControlURL, "/v1/update-status")
	reqCtx, cancel := context.WithTimeout(ctx, updateRequestTimeout)
	defer cancel()
	_, err := doJSON(reqCtx, rs.id.cp, http.MethodPost, u, nil, st, nil)
	return err
}
