// Command acme-webui is a small web panel for the local acme.sh installation.
//
// It lists and issues certificates, keeps a renewal-job history, pushes ntfy
// messages when a certificate is rotated, stores DNS API credentials and shows
// the acme.sh log. The HTTP layer is the standard library; the panel listens on
// loopback and expects authentication to happen at the reverse proxy.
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
	"path/filepath"
	"syscall"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/jobs"
	"acme-webui/internal/scheduler"
	"acme-webui/internal/secrets"
	"acme-webui/internal/settings"
	"acme-webui/internal/store"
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
		configPath = flag.String("config", "", "path to the YAML config file (default ./acme-webui.yaml)")
		listen     = flag.String("listen", "", "listen address, e.g. 127.0.0.1:8796")
		showVer    = flag.Bool("version", false, "print the version and exit")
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
	cfg, err := config.Load(path)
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

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	st, err := store.Open(filepath.Join(cfg.DataDir, "acme-webui.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	timeout, err := cfg.Timeout()
	if err != nil {
		return err
	}
	sec := secrets.New(cfg.DataDir)
	client := acme.NewClient(cfg.ACME.Home, cfg.ACME.CommandPath(), cfg.ACME.LogFile, timeout)
	if _, err := os.Stat(client.Command); err != nil {
		return fmt.Errorf("acme.sh not found at %s: %w", client.Command, err)
	}

	set := settings.New(&cfg, st, sec)
	notifier := jobs.NewNotifier(st, set, logger)
	runner, err := jobs.NewRunner(st, client, sec, set, notifier, filepath.Join(cfg.DataDir, "logs"), logger)
	if err != nil {
		return err
	}
	sched := scheduler.New(&cfg, set, runner, client, logger)

	web, err := webui.New(&cfg, st, client, sec, set, runner, notifier, sched, webAssets, version, logger)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if n, err := st.MarkStaleJobsFailed(ctx, "interrupted by a restart"); err != nil {
		logger.Warn("cannot close stale jobs", "err", err)
	} else if n > 0 {
		logger.Warn("closed jobs left unfinished by the previous run", "count", n)
	}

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
		BaseContext:       func(net.Listener) context.Context { return context.Background() },
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}

	acmeVersion := client.Version(ctx)
	logger.Info("acme-webui started",
		"version", version, "listen", ln.Addr().String(), "data_dir", cfg.DataDir,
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
