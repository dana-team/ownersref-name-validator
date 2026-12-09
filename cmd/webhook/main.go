// Command webhook serves validating admission webhooks equivalent to the
// ValidatingAdmissionPolicies in config/vap, for clusters without VAP.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/dana-team/ownersref-name-validator/internal/certs"
	"github.com/dana-team/ownersref-name-validator/internal/webhook"
)

const (
	pathOwnerRefs = "/validate-ownerreference-names"
	pathGCProxy   = "/deny-garbage-collector-proxy"
)

type connStartKey struct{}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr = flag.String("addr", ":9443",
			"HTTPS address for the admission endpoints")
		metricsAddr = flag.String("metrics-addr", ":8080",
			"HTTP address for /metrics, /livez and /readyz")
		certDir = flag.String("cert-dir", "/tls",
			"directory holding tls.crt and tls.key")
		reloadInterval = flag.Duration("cert-reload-interval", 10*time.Second,
			"how often to check the certificate files for rotation")
		modeFlag = flag.String("mode", string(webhook.ModeDeny),
			"owner-reference policy action: deny, warn (admit, warn the client, audit annotation) "+
				"or audit (admit, audit annotation only); violations are always logged and counted")
		gcModeFlag = flag.String("gc-proxy-mode", string(webhook.ModeDeny),
			"garbage-collector proxy policy action: deny, warn or audit")
		gcUsers = flag.String("gc-usernames", strings.Join(webhook.DefaultGCUsernames, ","),
			"comma-separated identities denied CONNECT on pods/services/nodes proxy")
		maxConnAge = flag.Duration("max-connection-age", 2*time.Minute,
			"close keep-alive connections older than this so load rebalances across replicas (0 disables)")
		shutdownDelay = flag.Duration("shutdown-delay", 5*time.Second,
			"on SIGTERM, keep serving while reporting not-ready for this long, so endpoints drain first")
		enableHTTP2 = flag.Bool("enable-http2", false,
			"serve HTTP/2; off by default so the API server spreads load over several HTTP/1.1 connections")
		logLevel = flag.String("log-level", "info",
			"debug, info, warn or error")
	)
	flag.Parse()

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("log-level: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))

	mode, err := webhook.ParseMode(*modeFlag)
	if err != nil {
		return fmt.Errorf("mode: %w", err)
	}
	gcMode, err := webhook.ParseMode(*gcModeFlag)
	if err != nil {
		return fmt.Errorf("gc-proxy-mode: %w", err)
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	reloader, err := certs.NewReloader(filepath.Join(*certDir, "tls.crt"), filepath.Join(*certDir, "tls.key"), reg, log)
	if err != nil {
		return fmt.Errorf("load serving certificate: %w", err)
	}

	metrics := webhook.NewMetrics(reg)
	var users []string
	for u := range strings.SplitSeq(*gcUsers, ",") {
		if u = strings.TrimSpace(u); u != "" {
			users = append(users, u)
		}
	}

	mux := http.NewServeMux()
	mux.Handle(pathOwnerRefs, webhook.Handler("restrict-ownerreference-names",
		webhook.OwnerRefValidator{Mode: mode}, metrics, log))
	mux.Handle(pathGCProxy, webhook.Handler("deny-garbage-collector-proxy",
		webhook.NewGCProxyValidator(users, gcMode), metrics, log))

	// ready gates /readyz; draining makes every response close its connection
	// during shutdown so the API server reconnects to a live replica instead of
	// reusing a keep-alive connection to a terminating one.
	var ready, draining atomic.Bool

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.GetCertificate,
		NextProtos:     []string{"http/1.1"},
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           withConnRecycling(mux, *maxConnAge, &draining),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, connStartKey{}, time.Now())
		},
	}
	if *enableHTTP2 {
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	} else {
		// A non-nil empty map disables the automatic HTTP/2 upgrade.
		srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	}

	opsMux := http.NewServeMux()
	opsMux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{Registry: reg}))
	opsMux.HandleFunc("/livez", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	opsMux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	opsSrv := &http.Server{Addr: *metricsAddr, Handler: opsMux, ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	reloadCtx, cancelReload := context.WithCancel(context.Background())
	defer cancelReload()
	go reloader.Run(reloadCtx, *reloadInterval)

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	errc := make(chan error, 2)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	go func() { errc <- opsSrv.ListenAndServe() }()
	ready.Store(true)
	log.Info("serving", "addr", *addr, "metricsAddr", *metricsAddr,
		"mode", mode, "gcProxyMode", gcMode, "gcUsernames", users, "http2", *enableHTTP2)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	// Graceful shutdown: report not-ready, keep serving while the endpoint is
	// removed from the Service, then drain in-flight requests.
	log.Info("shutting down", "delay", *shutdownDelay)
	ready.Store(false)
	draining.Store(true)
	time.Sleep(*shutdownDelay)
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = errors.Join(srv.Shutdown(sctx), opsSrv.Shutdown(sctx))
	cancelReload()
	return err
}

// withConnRecycling asks the client to close its keep-alive connection when
// the connection is older than maxAge or the server is draining. The API
// server keeps webhook connections open indefinitely and kube-proxy balances
// per connection, so without this new replicas (e.g. after an HPA scale-out)
// would receive little traffic and terminating replicas would keep serving.
func withConnRecycling(next http.Handler, maxAge time.Duration, draining *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if draining.Load() {
			w.Header().Set("Connection", "close")
		} else if maxAge > 0 {
			if start, ok := r.Context().Value(connStartKey{}).(time.Time); ok && time.Since(start) > maxAge {
				w.Header().Set("Connection", "close")
			}
		}
		next.ServeHTTP(w, r)
	})
}
