// Package certs serves a TLS key pair from disk and picks up rotations.
//
// cert-manager renews the serving certificate by rewriting its Secret; the
// kubelet then swaps the mounted files (an atomic symlink flip) within its
// sync period. Polling the files is robust to that symlink dance, unlike
// inotify on the file paths, and costs one small read per interval.
package certs

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Reloader holds the current key pair and swaps it when the files change.
type Reloader struct {
	certFile, keyFile string
	log               *slog.Logger

	cert             atomic.Pointer[tls.Certificate]
	lastCert, lastKy []byte

	notAfter prometheus.Gauge
	reloads  *prometheus.CounterVec
}

// NewReloader loads the key pair once and fails if it is unusable.
func NewReloader(certFile, keyFile string, reg prometheus.Registerer, log *slog.Logger) (*Reloader, error) {
	r := &Reloader{
		certFile: certFile,
		keyFile:  keyFile,
		log:      log,
		notAfter: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "ownersref_validator",
			Name:      "serving_certificate_not_after_timestamp_seconds",
			Help:      "Expiry (NotAfter) of the serving certificate currently in use, as a Unix timestamp.",
		}),
		reloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ownersref_validator",
			Name:      "serving_certificate_reloads_total",
			Help:      "Serving certificate reload attempts after a file change, by result.",
		}, []string{"result"}),
	}
	reg.MustRegister(r.notAfter, r.reloads)
	if _, err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate is a tls.Config.GetCertificate callback.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := r.cert.Load()
	if c == nil {
		return nil, errors.New("no serving certificate loaded")
	}
	return c, nil
}

// Run polls the files every interval until ctx is done.
func (r *Reloader) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			changed, err := r.reload()
			switch {
			case err != nil:
				// Keep serving the previous pair; a half-written rotation is
				// retried on the next tick.
				r.reloads.WithLabelValues("error").Inc()
				r.log.Error("reload serving certificate", "err", err)
			case changed:
				r.reloads.WithLabelValues("success").Inc()
			}
		}
	}
}

// reload reads the files and swaps in the pair if either changed.
func (r *Reloader) reload() (bool, error) {
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return false, err
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return false, err
	}
	if bytes.Equal(certPEM, r.lastCert) && bytes.Equal(keyPEM, r.lastKy) {
		return false, nil
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, fmt.Errorf("parse key pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, fmt.Errorf("parse leaf: %w", err)
	}
	pair.Leaf = leaf

	r.cert.Store(&pair)
	r.lastCert, r.lastKy = certPEM, keyPEM
	r.notAfter.Set(float64(leaf.NotAfter.Unix()))
	r.log.Info("loaded serving certificate",
		"serial", leaf.SerialNumber.String(),
		"dnsNames", leaf.DNSNames,
		"notAfter", leaf.NotAfter,
	)
	return true, nil
}
