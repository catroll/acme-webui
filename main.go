// Command acme-webui is a small web panel for the local acme.sh installation.
//
// It lists and issues certificates, keeps a renewal-job history, pushes ntfy
// messages when a certificate is rotated, stores DNS API credentials and shows
// the acme.sh log. The HTTP layer is the standard library; the panel listens on
// loopback and expects authentication to happen at the reverse proxy.
//
// There is no database. The single configuration file is the only persistent
// configuration; job history lives as files under the state directory. The
// default paths depend on the caller (see package config): a normal user gets
// ~/.config/acme-webui/config.yaml and a systemd --user service, root gets
// /etc/acme-webui/config.yaml and a system service. scripts/install.sh chooses
// the right one.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/history"
	"acme-webui/internal/jobs"
	"acme-webui/internal/scheduler"
	"acme-webui/internal/webui"
)

// version is replaced at link time (-X main.version=...).
var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("startup failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath = flag.String("config", "", "path to the YAML config file (default: per-user or /etc/acme-webui)")
		listen     = flag.String("listen", "", "listen address, e.g. 127.0.0.1:8796")
		showVer    = flag.Bool("version", false, "print the version and exit")
		checkOnly  = flag.Bool("check", false, "validate the configuration and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Println(version)
		return nil
	}

	setupLogging("info", "json") // replaced once the config is loaded

	path := *configPath
	if path == "" {
		path = os.Getenv("ACME_WEBUI_CONFIG")
	}
	explicit := path != ""
	if path == "" {
		path = config.DefaultPath()
	}
	cfg, err := config.LoadFile(path, explicit)
	if err != nil {
		return err
	}
	if err := cfg.ApplyEnv(); err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	setupLogging(cfg.Log.Level, cfg.Log.Format)
	logger := slog.Default()

	if *checkOnly {
		slog.Info("configuration is valid",
			"path", path, "listen", cfg.Listen, "state_dir", cfg.StateDir,
			"acme_home", cfg.ACME.Home, "schedule_enabled", cfg.Schedule.EnabledBool(),
			"notify_enabled", cfg.Notify.NotifyEnabled(), "dns_providers", len(cfg.DNSProviders))
		return nil
	}

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	hist, err := history.Open(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("open state dir %s: %w", cfg.StateDir, err)
	}
	timeout, err := cfg.Timeout()
	if err != nil {
		return err
	}

	manager := config.NewManager(cfg, path, explicit, logger)
	client := acme.NewClient(cfg.ACME.Home, cfg.ACME.CommandPath(), cfg.ACME.LogFile, timeout)
	if _, err := os.Stat(client.Command); err != nil {
		return fmt.Errorf("acme.sh not found at %s: %w", client.Command, err)
	}

	if n, err := hist.MarkStale("interrupted by a restart"); err != nil {
		logger.Warn("cannot close stale jobs", "err", err)
	} else if n > 0 {
		logger.Warn("closed jobs left unfinished by the previous run", "count", n)
	}

	notifier := jobs.NewNotifier(hist, manager, logger)
	runner, err := jobs.NewRunner(hist, client, manager, notifier, logger)
	if err != nil {
		return err
	}
	sched := scheduler.New(manager, runner, hist, client, logger)

	web, err := webui.New(manager, hist, client, runner, notifier, sched, webAssets, version, logger)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	runner.Start()
	sched.Start()
	defer sched.Stop()

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           web.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}

	acmeVersion := client.Version(ctx)
	logger.Info("acme-webui started",
		"version", version, "listen", ln.Addr().String(), "config", path, "state_dir", cfg.StateDir,
		"acme_home", cfg.ACME.Home, "acme_version", acmeVersion,
		"identity_header", cfg.Auth.IdentityHeader, "require_identity", cfg.Auth.RequireIdentity(),
		"scheduler_enabled", cfg.Schedule.EnabledBool(), "log_file", cfg.ACME.LogFile)

	serveErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("http shutdown", "err", err)
	}

	// Give a running acme.sh job a moment to finish; otherwise it is marked
	// failed on the next start.
	done := make(chan struct{})
	go func() { runner.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		logger.Warn("a certificate job is still running; it will be marked failed on the next start")
	}
	logger.Info("stopped")
	return nil
}

func setupLogging(level, format string) {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var handler slog.Handler
	if format == "text" {
		handler = slog.NewTextHandler(os.Stdout, opts)
	} else {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	}
	slog.SetDefault(slog.New(handler))
}
