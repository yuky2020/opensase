//go:build !linux && !windows

package clientnet

import "context"

func physicalGatewaysPlatform(context.Context, string) Gateways { return Gateways{} }

func watchNetworkPlatform(ctx context.Context, _ func()) error {
	<-ctx.Done()
	return nil
}
