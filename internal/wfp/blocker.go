//go:build windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package wfp

import (
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

type wfpObjectInstaller func(uintptr) error

// Fundamental OpenSASE specific WFP objects.
type baseObjects struct {
	provider windows.GUID
	filters  windows.GUID
}

var (
	// Fixed GUID literals for OpenSASE WFP provider and sublayer.
	openSASEProviderGUID = windows.GUID{
		Data1: 0x4fa51d02,
		Data2: 0x6e91,
		Data3: 0x4b78,
		Data4: [8]byte{0x92, 0x5a, 0x8a, 0x3d, 0x76, 0xc4, 0x19, 0xb8},
	}
	openSASESublayerGUID = windows.GUID{
		Data1: 0x7e83bc14,
		Data2: 0x241d,
		Data3: 0x47e2,
		Data4: [8]byte{0xbb, 0x93, 0x41, 0x59, 0xd0, 0x82, 0x73, 0x6e},
	}
	// The same objects for HoldForUpdate, in the process that outlives the service.
	updateProviderGUID = windows.GUID{
		Data1: 0x5d3e81b7,
		Data2: 0x0c94,
		Data3: 0x4f2a,
		Data4: [8]byte{0xb1, 0x6d, 0x27, 0xe8, 0x90, 0x4a, 0xd3, 0x15},
	}
	updateSublayerGUID = windows.GUID{
		Data1: 0xe1a94c60,
		Data2: 0x85d7,
		Data3: 0x4b03,
		Data4: [8]byte{0x97, 0xfe, 0x3c, 0x58, 0x12, 0xb6, 0x0e, 0xa9},
	}
	// The same objects for Hold, which exists next to them.
	holdProviderGUID = windows.GUID{
		Data1: 0xc2d7f0a6,
		Data2: 0x1b3e,
		Data3: 0x4d95,
		Data4: [8]byte{0xa4, 0x07, 0x5e, 0xc1, 0x3b, 0x98, 0x62, 0xf4},
	}
	holdSublayerGUID = windows.GUID{
		Data1: 0x9b06e5d3,
		Data2: 0x74c8,
		Data3: 0x4a1f,
		Data4: [8]byte{0x8e, 0x52, 0xd6, 0x2a, 0xf7, 0x40, 0x1c, 0x89},
	}
)

// wfpSession holds the engine handle to the single active dynamic WFP session.
// Closing the session automatically removes all associated filters, sublayers, and providers.
var wfpSession uintptr

// wfpOptions are the options of wfpSession.
var wfpOptions Options

// Options configures the OpenSASE Windows Filtering Platform kill switch.
type Options struct {
	TunLUID    uint64       // the Wintun adapter
	DNSServers []netip.Addr // the tunnel resolver addresses; plain DNS (port 53) elsewhere is blocked
	Bypass     []netip.Addr // Edge and Control Plane addresses reachable outside the tunnel
	// Networks are the local networks kept outside the tunnel (ADR-0054).
	Networks []netip.Prefix
	// LocalResolvers are the physical network's resolvers that the DNS Client service may
	// reach for the local suffixes (ADR-0058). They must lie inside Networks.
	LocalResolvers []netip.Addr
	// ServicePath is the program that is permitted everywhere; empty means this one.
	ServicePath string
	// AnyResolver lets the DNS Client service reach every resolver, not only LocalResolvers.
	AnyResolver bool
}

func createWfpSession() (uintptr, error) {
	sessionDisplayData, err := createWtFwpmDisplayData0("OpenSASE", "OpenSASE dynamic session")
	if err != nil {
		return 0, wrapErr(err)
	}

	session := wtFwpmSession0{
		displayData:          *sessionDisplayData,
		flags:                cFWPM_SESSION_FLAG_DYNAMIC,
		txnWaitTimeoutInMSec: windows.INFINITE,
	}

	sessionHandle := uintptr(0)

	err = fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &session, unsafe.Pointer(&sessionHandle))
	if err != nil {
		return 0, wrapErr(err)
	}

	return sessionHandle, nil
}

func registerBaseObjects(session uintptr, ids baseObjects) (*baseObjects, error) {
	bo := &ids

	//
	// Register provider.
	//
	{
		displayData, err := createWtFwpmDisplayData0("OpenSASE", "OpenSASE provider")
		if err != nil {
			return nil, wrapErr(err)
		}
		provider := wtFwpmProvider0{
			providerKey: bo.provider,
			displayData: *displayData,
		}
		err = fwpmProviderAdd0(session, &provider, 0)
		if err != nil {
			return nil, wrapErr(err)
		}
	}

	//
	// Register filters sublayer.
	//
	{
		displayData, err := createWtFwpmDisplayData0("OpenSASE filters", "Permissive and blocking filters")
		if err != nil {
			return nil, wrapErr(err)
		}
		sublayer := wtFwpmSublayer0{
			subLayerKey: bo.filters,
			displayData: *displayData,
			providerKey: &bo.provider,
			weight:      ^uint16(0),
		}
		err = fwpmSubLayerAdd0(session, &sublayer, 0)
		if err != nil {
			return nil, wrapErr(err)
		}
	}

	return bo, nil
}

// Enable installs all firewall rules in a single transaction. Calling it again replaces the previous set.
func Enable(o Options) error {
	if wfpSession != 0 {
		Disable()
	}
	session, err := install(o, baseObjects{provider: openSASEProviderGUID, filters: openSASESublayerGUID})
	if err != nil {
		return err
	}
	wfpSession, wfpOptions = session, o
	return nil
}

// Hold installs a second copy of the active rules, which stays while Enable or Disable replace
// the first one. The returned function removes it.
func Hold() (release func(), err error) {
	if wfpSession == 0 {
		return nil, errors.New("wfp: no active rules to hold")
	}
	session, err := install(wfpOptions, baseObjects{provider: holdProviderGUID, filters: holdSublayerGUID})
	if err != nil {
		return nil, err
	}
	return func() { fwpmEngineClose0(session) }, nil
}

// Active returns the options of the active rules.
func Active() (Options, bool) { return wfpOptions, wfpSession != 0 }

// HoldForUpdate installs a copy of another process's rules, which stays until the returned
// function runs or this process ends.
func HoldForUpdate(o Options) (release func(), err error) {
	session, err := install(o, baseObjects{provider: updateProviderGUID, filters: updateSublayerGUID})
	if err != nil {
		return nil, err
	}
	return func() { fwpmEngineClose0(session) }, nil
}

// install puts all rules under ids in one transaction of a new dynamic session.
func install(o Options, ids baseObjects) (uintptr, error) {
	session, err := createWfpSession()
	if err != nil {
		return 0, wrapErr(err)
	}

	objectInstaller := func(session uintptr) error {
		baseObjects, err := registerBaseObjects(session, ids)
		if err != nil {
			return wrapErr(err)
		}

		err = permitOpenSASEService(o.ServicePath, session, baseObjects, 15)
		if err != nil {
			return wrapErr(err)
		}

		if len(o.Bypass) > 0 {
			err = permitBypass(o.Bypass, session, baseObjects, 14)
			if err != nil {
				return wrapErr(err)
			}
		}

		if len(o.DNSServers) > 0 {
			err = blockDNS(o.DNSServers, o.TunLUID, session, baseObjects, 15, 14)
			if err != nil {
				return wrapErr(err)
			}
		}

		if o.AnyResolver || len(o.LocalResolvers) > 0 {
			err = permitLocalResolvers(o.LocalResolvers, o.AnyResolver, session, baseObjects, 15)
			if err != nil {
				return wrapErr(err)
			}
		}

		// Above blockDNS: a resolver on this machine is not outside the tunnel, and what it sends
		// to the network is still blocked. Linux allows loopback first too.
		err = permitLoopback(session, baseObjects, 15)
		if err != nil {
			return wrapErr(err)
		}

		err = permitTunInterface(session, baseObjects, 12, o.TunLUID)
		if err != nil {
			return wrapErr(err)
		}

		if len(o.Networks) > 0 {
			err = permitNetworks(o.Networks, session, baseObjects, 12)
			if err != nil {
				return wrapErr(err)
			}
		}

		err = permitDHCPIPv4(session, baseObjects, 12)
		if err != nil {
			return wrapErr(err)
		}

		err = permitDHCPIPv6(session, baseObjects, 12)
		if err != nil {
			return wrapErr(err)
		}

		err = permitNdp(session, baseObjects, 12)
		if err != nil {
			return wrapErr(err)
		}

		err = permitHyperV(session, baseObjects, 12)
		if err != nil {
			return wrapErr(err)
		}

		err = blockAll(session, baseObjects, 0)
		if err != nil {
			return wrapErr(err)
		}

		return nil
	}

	err = runTransaction(session, objectInstaller)
	if err != nil {
		fwpmEngineClose0(session)
		return 0, wrapErr(err)
	}
	return session, nil
}

// Disable removes the dynamic WFP session and all installed filters.
func Disable() {
	if wfpSession != 0 {
		fwpmEngineClose0(wfpSession)
		wfpSession = 0
	}
}
