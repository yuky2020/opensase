package attest

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// StatusURL is Google's list of revoked attestation certificates.
const StatusURL = "https://android.googleapis.com/attestation/status"

// StatusList has the serial numbers of revoked attestation certificates. A nil list has none.
type StatusList struct {
	serials map[string]struct{}
}

// ParseStatusList reads the JSON document of StatusURL. Every certificate in it counts as
// revoked, also a suspended one: valid certificates are not listed.
func ParseStatusList(b []byte) (*StatusList, error) {
	var doc struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("attest: status list: %w", err)
	}
	if doc.Entries == nil {
		return nil, errors.New("attest: status list has no entries")
	}
	l := &StatusList{serials: make(map[string]struct{}, len(doc.Entries))}
	for serial := range doc.Entries {
		l.serials[strings.TrimLeft(strings.ToLower(serial), "0")] = struct{}{}
	}
	return l, nil
}

// Len returns the number of listed certificates.
func (l *StatusList) Len() int { return len(l.serials) }

// Revoked reports if the certificate with this serial number is listed. The list writes serial
// numbers in hex without leading zeros.
func (l *StatusList) Revoked(serial *big.Int) bool {
	if l == nil || serial == nil {
		return false
	}
	_, ok := l.serials[serial.Text(16)]
	return ok
}
