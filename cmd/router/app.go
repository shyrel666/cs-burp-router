package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"cs-burp-router/internal/bridge"
	"cs-burp-router/internal/detector"
	"cs-burp-router/internal/netutil"
	"cs-burp-router/internal/policy"
	"cs-burp-router/internal/socks5"
	"cs-burp-router/internal/tracker"
	"cs-burp-router/internal/web"
)

type Options struct {
	ListenAddr, WebAddr   string
	BurpAddr              string
	BurpExplicit          bool
	BridgeBin, ConfigPath string
	NoBrowser, NoConfig   bool
	Logger                *log.Logger
	// OnReady replaces the console launcher for embedded use. The URL is private.
	OnReady func(socksAddr, launchURL string)
}

// Run serves both loopback listeners until cancellation or a server failure.
func Run(ctx context.Context, opts Options) error {
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = socks5.DefaultListenAddr
	}
	if opts.WebAddr == "" {
		opts.WebAddr = web.DefaultListenAddr
	}
	store, err := loadPolicy(opts.ConfigPath, opts.NoConfig, opts.BurpAddr, opts.BurpExplicit, logger)
	if err != nil {
		return err
	}
	socksLn, err := netutil.ListenLoopback(opts.ListenAddr)
	if err != nil {
		return fmt.Errorf("bind SOCKS5 listener: %w", err)
	}
	defer socksLn.Close()
	webLn, err := netutil.ListenLoopback(opts.WebAddr)
	if err != nil {
		return fmt.Errorf("bind Web UI listener: %w", err)
	}
	defer webLn.Close()
	actualSocksAddr := socksLn.Addr().String()
	actualWebAddr := webLn.Addr().String()

	if netutil.SameLocalEndpoint(store.Snapshot().BurpAddr, actualSocksAddr) || netutil.SameLocalEndpoint(store.Snapshot().BurpAddr, actualWebAddr) {
		return errors.New("Burp address conflicts with a local listener")
	}
	connTracker := tracker.New(store.Snapshot().Capacity)
	bridgeMgr := bridge.NewManager(bridge.ManagerConfig{
		BinaryPath: opts.BridgeBin,
		SocksAddr:  actualSocksAddr,
		Logger:     logger,
	})

	socksSrv := socks5.NewServer(socks5.Config{
		ListenAddr:         actualSocksAddr,
		Policy:             store,
		BypassAddrs:        []string{actualWebAddr},
		ResolveClient:      bridgeMgr.ResolveClient,
		AuthenticateClient: bridgeMgr.AuthenticateClient,
		Logger:             logger,
		Hooks: socks5.LifecycleHooks{
			OnConnStart: func(ev socks5.ConnStartEvent) uint64 {
				return connTracker.Start(tracker.StartEntry{
					Timestamp:   ev.Time,
					ClientAddr:  ev.ClientAddr,
					ProcessName: ev.ProcessName,
					PID:         ev.PID,
					Target:      ev.TargetAddr,
					Protocol:    ev.Protocol,
					Action:      string(ev.Action),
					Reason:      ev.Reason,
					HTTPHost:    ev.HTTPHost,
					Pinned:      ev.Pinned,
					SNI:         ev.SNI,
					TLSVersion:  ev.TLSVersion,
					WeakTLS:     ev.WeakTLS,
				})
			},
			OnConnMetaUpdate: func(id uint64, meta detector.Result) {
				connTracker.UpdateMeta(id, tracker.MetaPatch{Protocol: string(meta.Protocol), SNI: meta.SNI, HTTPHost: meta.HTTPHost, TLSVersion: meta.TLSVersion, WeakTLS: meta.WeakTLS})
			},
			OnConnEndStats: func(id uint64, stats socks5.ConnEndStats) {
				connTracker.FinishWithStats(id, tracker.FinishStats{
					DurationMs: stats.Duration.Milliseconds(),
					BytesUp:    stats.BytesUp,
					BytesDown:  stats.BytesDown,
				}, stats.Err)
			},
		},
		OnDecision: func(ev socks5.DecisionEvent) {
			extra := ""
			if ev.SNI != "" {
				extra += " | sni=" + ev.SNI
			}
			if ev.TLSVersion != "" {
				extra += " | tls=" + ev.TLSVersion
				if ev.WeakTLS {
					extra += "(weak)"
				}
			}
			if ev.Pinned {
				extra += " | pinned=true"
			}
			logger.Printf(
				"ROUTE %s -> %s | proto=%s | action=%s | reason=%s%s",
				ev.ClientAddr,
				ev.TargetAddr,
				ev.Protocol,
				ev.Action,
				ev.Reason,
				extra,
			)
		},
	})

	webSrv := web.NewServer(web.Config{
		ListenAddr:  actualWebAddr,
		Tracker:     connTracker,
		Policy:      store,
		SocksServer: socksSrv,
		Bridge:      bridgeMgr,
		Logger:      logger,
	})

	dashboardURL := "http://" + actualWebAddr
	logger.Printf(
		"version=%s | SOCKS5 listening on %s | Burp target=%s | Web UI=%s | is_admin=%v",
		version,
		actualSocksAddr,
		store.Snapshot().BurpAddr,
		dashboardURL,
		bridge.IsProcessAdmin(),
	)

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Go(func() { errCh <- socksSrv.Serve(socksLn) })
	wg.Go(func() { errCh <- webSrv.Serve(webLn) })
	if opts.OnReady != nil {
		opts.OnReady(actualSocksAddr, webSrv.LaunchURL())
	} else {
		web.LaunchDashboardConsole(webSrv.LaunchURL(), opts.NoBrowser, logger)
	}
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errCh:
	}
	bridgeErr := bridgeMgr.Shutdown()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	webErr := webSrv.Shutdown(shutdownCtx)
	socksErr := socksSrv.Close()
	wg.Wait()
	logger.Printf("shutdown complete")
	return errors.Join(serveErr, bridgeErr, webErr, socksErr)
}

func loadPolicy(path string, disabled bool, burp string, explicit bool, logger *log.Logger) (*policy.Store, error) {
	if disabled {
		path = ""
	} else if path == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(filepath.Dir(exe), policy.DefaultFilename)
	}
	cfg, err := policy.Load(path)
	if err == nil && len(cfg.Bridge.Processes) > 0 {
		cfg.Bridge.Processes, err = bridge.NormalizeProcessList(cfg.Bridge.Processes)
	}
	if err != nil {
		logger.Printf("WARNING: cannot load configuration %q: %v, using defaults", path, err)
		cfg = policy.Defaults()
	}
	if explicit {
		cfg.BurpAddr, err = netutil.ValidateHostPort(burp)
		if err != nil {
			return nil, fmt.Errorf("invalid -burp address %q: %w", burp, err)
		}
	}
	return policy.Open(path, cfg), nil
}
