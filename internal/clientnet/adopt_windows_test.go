//go:build windows

package clientnet

import (
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
)

func TestAdoptExisting(t *testing.T) {
	other := errors.New("access denied")
	tests := []struct {
		name        string
		in          error
		wantAdopted bool
		wantErr     error
	}{
		{"added", nil, false, nil},
		{"left by a killed daemon", windows.ERROR_OBJECT_ALREADY_EXISTS, true, nil},
		{"wrapped", fmt.Errorf("add: %w", windows.ERROR_OBJECT_ALREADY_EXISTS), true, nil},
		{"other error", other, false, other},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adopted, err := adoptExisting(tc.in)
			if adopted != tc.wantAdopted || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("adoptExisting(%v) = %v, %v; want %v, %v", tc.in, adopted, err, tc.wantAdopted, tc.wantErr)
			}
		})
	}
}
