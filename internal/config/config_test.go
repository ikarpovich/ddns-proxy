package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidate(t *testing.T) {
	cfg := &Config{Clients: []ClientConfig{{
		Name: "node1", Token: "x", Provider: "cloudflare",
		Record: RecordConfig{Domain: "example.com"},
	}}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestValidateRejectDuplicateName(t *testing.T) {
	cfg := &Config{Clients: []ClientConfig{{Name: "node1", Token: "x", Provider: "cloudflare", Record: RecordConfig{Domain: "example.com"}}, {Name: "node1", Token: "y", Provider: "cloudflare", Record: RecordConfig{Domain: "example.com"}}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected duplicate name error")
	}
}

func TestLoad(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "config.yaml")
	payload := []byte(`server:
  listen_addr: ":8080"
clients:
  - name: node1
    token: abc
    provider: cloudflare
    record:
      domain: example.com
`)
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Clients) != 1 {
		t.Fatalf("clients: %d", len(cfg.Clients))
	}
}
