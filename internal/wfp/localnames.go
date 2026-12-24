//go:build windows

package wfp

import (
	"encoding/binary"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dnsClientService is the account of the Windows DNS Client service (Dnscache), which sends
// every query of the machine. Its service SID is in the token of the svchost that runs it.
const dnsClientService = `NT SERVICE\Dnscache`

// permitLocalResolvers lets the DNS Client service, and only it, reach the physical network's
// resolvers on port 53 (ADR-0058). The NRPT sends only the local suffixes there; another process
// cannot use those resolvers for arbitrary names because blockDNS still blocks it. With anyAddr
// the service may use every resolver, for the moments without a tunnel during an update.
func permitLocalResolvers(resolvers []netip.Addr, anyAddr bool, session uintptr, baseObjects *baseObjects, weight uint8) error {
	return permitLocalResolversWith(resolvers, anyAddr, session, baseObjects, weight, fwpmFilterAdd0)
}

func permitLocalResolversWith(resolvers []netip.Addr, anyAddr bool, session uintptr, baseObjects *baseObjects, weight uint8, add filterAdder) error {
	sid, _, _, err := windows.LookupSID("", dnsClientService)
	if err != nil {
		return wrapErr(err)
	}
	sd, err := securityDescriptorForSID(sid)
	if err != nil {
		return wrapErr(err)
	}
	sdBlob := wtFwpByteBlob{sd.Length(), (*byte)(unsafe.Pointer(sd))}

	base := []wtFwpmFilterCondition0{
		{
			fieldKey:       cFWPM_CONDITION_IP_REMOTE_PORT,
			matchType:      cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_UINT16, value: uintptr(53)},
		},
		{
			fieldKey:       cFWPM_CONDITION_IP_PROTOCOL,
			matchType:      cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_UINT8, value: uintptr(cIPPROTO_UDP)},
		},
		// Repeat the condition type for logical OR.
		{
			fieldKey:       cFWPM_CONDITION_IP_PROTOCOL,
			matchType:      cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_UINT8, value: uintptr(cIPPROTO_TCP)},
		},
		{
			fieldKey:       cFWPM_CONDITION_ALE_USER_ID,
			matchType:      cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_SECURITY_DESCRIPTOR_TYPE, value: uintptr(unsafe.Pointer(&sdBlob))},
		},
	}
	v4 := append([]wtFwpmFilterCondition0(nil), base...)
	v6 := append([]wtFwpmFilterCondition0(nil), base...)
	var keep []*wtFwpByteArray16
	seen := make(map[netip.Addr]bool, len(resolvers))
	if anyAddr {
		resolvers = nil
	}
	for _, ip := range resolvers {
		ip = ip.Unmap().WithZone("")
		if !ip.IsValid() || seen[ip] {
			continue
		}
		seen[ip] = true
		if ip.Is4() {
			v4 = append(v4, wtFwpmFilterCondition0{
				fieldKey:       cFWPM_CONDITION_IP_REMOTE_ADDRESS,
				matchType:      cFWP_MATCH_EQUAL,
				conditionValue: wtFwpConditionValue0{_type: cFWP_UINT32, value: uintptr(binary.BigEndian.Uint32(ip.AsSlice()))},
			})
			continue
		}
		a := &wtFwpByteArray16{byteArray16: ip.As16()}
		keep = append(keep, a)
		v6 = append(v6, wtFwpmFilterCondition0{
			fieldKey:       cFWPM_CONDITION_IP_REMOTE_ADDRESS,
			matchType:      cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_BYTE_ARRAY16_TYPE, value: uintptr(unsafe.Pointer(a))},
		})
	}

	for _, fam := range []struct {
		conds []wtFwpmFilterCondition0
		layer windows.GUID
		name  string
	}{
		{v4, cFWPM_LAYER_ALE_AUTH_CONNECT_V4, "Permit the DNS Client to the local network's resolvers (IPv4)"},
		{v6, cFWPM_LAYER_ALE_AUTH_CONNECT_V6, "Permit the DNS Client to the local network's resolvers (IPv6)"},
	} {
		if !anyAddr && len(fam.conds) == len(base) {
			continue // no resolver of this family: without an address condition the filter would match any
		}
		displayData, err := createWtFwpmDisplayData0(fam.name, "")
		if err != nil {
			return wrapErr(err)
		}
		filter := wtFwpmFilter0{
			displayData:         *displayData,
			providerKey:         &baseObjects.provider,
			layerKey:            fam.layer,
			subLayerKey:         baseObjects.filters,
			weight:              filterWeight(weight),
			numFilterConditions: uint32(len(fam.conds)),
			filterCondition:     (*wtFwpmFilterCondition0)(unsafe.Pointer(&fam.conds[0])),
			action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
		}
		filterID := uint64(0)
		if err := add(session, &filter, 0, &filterID); err != nil {
			return wrapErr(err)
		}
	}
	runtime.KeepAlive(keep)
	runtime.KeepAlive(&sdBlob)
	runtime.KeepAlive(sd)
	return nil
}
