//go:build linux

package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/yuky2020/opensase/internal/desktop"
	"github.com/yuky2020/opensase/internal/linuxupdate"
	"github.com/yuky2020/opensase/pkg/version"
)

func runApplyUpdate() int {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	// Keep the signal handler active until Apply returns so SIGTERM does not kill
	// the process while a package manager install is running under WithoutCancel.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err := linuxupdate.Apply(ctx, linuxupdate.Config{
		Current:  version.Release(),
		Verifier: updateVerifier(log),
		Logger:   log,
	})
	if err != nil {
		log.Error("apply-update failed", "err", err)
		return 1
	}
	return 0
}

func newDesktopUpdater(curVer string, log *slog.Logger) desktop.Updater {
	if curVer == "" {
		return nil
	}
	format, ok := linuxupdate.Detect()
	if !ok {
		return nil
	}
	log.Info("linux package self-update enabled", "format", format)
	return &linuxupdate.Client{
		Logger: log,
	}
}
