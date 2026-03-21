package app

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
	"github.com/ikarpovich/ddns-proxy/internal/httpapi"
	"github.com/ikarpovich/ddns-proxy/internal/ipresolver"
	"github.com/ikarpovich/ddns-proxy/internal/provider"
)

type App struct {
	server *http.Server
}

func New(cfg *appconfig.Config) (*App, error) {
	resolver, err := ipresolver.New(cfg.Server.TrustedProxyCIDRs)
	if err != nil {
		return nil, fmt.Errorf("parse trusted_proxy_cidrs: %w", err)
	}

	updater := provider.NewUpdater()
	h := httpapi.New(cfg, resolver, updater)
	mux := http.NewServeMux()
	h.Register(mux)

	readTimeout := 10 * time.Second
	writeTimeout := 15 * time.Second
	if d, err := time.ParseDuration(cfg.Server.ReadTimeout); err == nil && d > 0 {
		readTimeout = d
	}
	if d, err := time.ParseDuration(cfg.Server.WriteTimeout); err == nil && d > 0 {
		writeTimeout = d
	}

	return &App{server: &http.Server{
		Addr:         cfg.Server.ListenAddr,
		Handler:      mux,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
	}}, nil
}

func (a *App) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		log.Printf("listening on %s", a.server.Addr)
		errCh <- a.server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return a.server.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}
