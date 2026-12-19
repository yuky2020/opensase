package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func createNode(t *testing.T, s *Store, id string, edges []string, exp time.Time) []byte {
	t.Helper()
	h := sha256.Sum256([]byte("nkey-" + id))
	if _, err := s.CreateIsolationNode(context.Background(), IsolationNode{ID: id, Name: "node " + id, Edges: edges}, h[:], exp); err != nil {
		t.Fatal(err)
	}
	return h[:]
}

func TestIsolationNodeLifecycle(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now()
	k1 := createNode(t, s, "n1", []string{"edge-1", "edge-2"}, now.Add(time.Hour))
	kExp := createNode(t, s, "n2", []string{"edge-1"}, now.Add(-time.Second))
	h := sha256.Sum256([]byte("x"))
	if _, err := s.CreateIsolationNode(ctx, IsolationNode{ID: "n1", Name: "dup"}, h[:], now); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}

	n, err := s.GetIsolationNode(ctx, "n1")
	if err != nil || n.Name != "node n1" || len(n.Edges) != 2 || n.Edges[1] != "edge-2" || n.Enrolled() || n.Revoked {
		t.Fatalf("get: %+v %v", n, err)
	}
	sign := func(serial string) func(IsolationNode) (string, error) {
		return func(IsolationNode) (string, error) { return serial, nil }
	}
	if _, err := s.EnrollIsolationNode(ctx, kExp, now, sign("9")); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("expired key: %v", err)
	}
	if _, err := s.EnrollIsolationNode(ctx, k1, now, func(IsolationNode) (string, error) { return "", errors.New("bad csr") }); err == nil {
		t.Fatal("sign error ignored")
	}
	n, err = s.EnrollIsolationNode(ctx, k1, now, sign("100"))
	if err != nil || n.ID != "n1" || n.CertSerial != "100" {
		t.Fatalf("enroll: %+v %v", n, err)
	}
	if _, err := s.EnrollIsolationNode(ctx, k1, now, sign("101")); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("key reused: %v", err)
	}
	if err := s.RenewIsolationNodeCert(ctx, "n1", "100", "200"); err != nil {
		t.Fatal(err)
	}
	n, _ = s.GetIsolationNode(ctx, "n1")
	if n.CertSerial != "200" || n.PrevCertSerial != "100" {
		t.Fatalf("after renew: %+v", n)
	}
	if err := s.ForgetPrevIsolationNodeSerial(ctx, "n1", "200"); err != nil {
		t.Fatal(err)
	}

	all, err := s.ListIsolationNodes(ctx, false)
	if err != nil || len(all) != 2 {
		t.Fatalf("list: %v %v", all, err)
	}
	if err := s.RevokeIsolationNode(ctx, "n2"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeIsolationNode(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke unknown: %v", err)
	}
	live, _ := s.ListIsolationNodes(ctx, false)
	withRevoked, _ := s.ListIsolationNodes(ctx, true)
	if len(live) != 1 || live[0].ID != "n1" || len(withRevoked) != 2 {
		t.Fatalf("live=%v all=%v", live, withRevoked)
	}
	if err := s.RenewIsolationNodeCert(ctx, "n2", "x", "y"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("renew revoked: %v", err)
	}
}

func TestEdgeIsolationReports(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now()
	if err := s.ReportEdgeSessions(ctx, "edge-1", nil, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEdgeIsolation(ctx, "edge-1", `[{"nodeId":"n1"}]`); err != nil {
		t.Fatal(err)
	}
	got, err := s.EdgeIsolationSince(ctx, now.Add(-time.Minute))
	if err != nil || got["edge-1"].Report != `[{"nodeId":"n1"}]` || got["edge-1"].At.IsZero() {
		t.Fatalf("got %v %v", got, err)
	}
	if got, _ := s.EdgeIsolationSince(ctx, now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("stale report returned: %v", got)
	}
}
