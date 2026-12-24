package controlplane

import (
	"encoding/hex"
	"slices"
	"strings"

	"github.com/yuky2020/opensase/pkg/api"
)

var (
	flowFileTypes    = []string{"pdf", "png", "jpeg", "gif", "webp"}
	flowFileOutcomes = []string{"delivered", "expired", "unsupported", "too-large", "password", "unscanned", "busy", "failed"}
)

// sanitizeFlowFile keeps the known values of the file part of an Edge's record (ADR-0073), or
// returns nil when the outcome is not one of them.
func sanitizeFlowFile(f *api.FlowFile) *api.FlowFile {
	if !slices.Contains(flowFileOutcomes, f.Outcome) {
		return nil
	}
	out := &api.FlowFile{Outcome: f.Outcome, Size: max(f.Size, 0)}
	if slices.Contains(flowFileTypes, f.Type) {
		out.Type = f.Type
	}
	if b, err := hex.DecodeString(f.SHA256); err == nil && len(b) == 32 {
		out.SHA256 = strings.ToLower(f.SHA256)
	}
	return out
}
