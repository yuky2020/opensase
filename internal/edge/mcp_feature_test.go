package edge

import (
	"slices"
	"testing"
)

func TestFeatures(t *testing.T) {
	tests := []struct {
		name string
		edge *Edge
		want []string
	}{
		{name: "inspection off", edge: &Edge{}},
		{name: "inspection on", edge: &Edge{insp: &inspector{}}, want: []string{"mcp"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.edge.features(); !slices.Equal(got, tc.want) {
				t.Errorf("features() = %v, want %v", got, tc.want)
			}
		})
	}
}
