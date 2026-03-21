package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Server  ServerConfig   `yaml:"server"`
	Clients []ClientConfig `yaml:"clients"`
}

type ServerConfig struct {
	ListenAddr        string   `yaml:"listen_addr"`
	TrustedProxyCIDRs []string `yaml:"trusted_proxy_cidrs"`
	ReadTimeout       string   `yaml:"read_timeout"`
	WriteTimeout      string   `yaml:"write_timeout"`
}

type ClientConfig struct {
	Name        string            `yaml:"name"`
	Token       string            `yaml:"token"`
	TokenHash   string            `yaml:"token_hash"`
	Provider    string            `yaml:"provider"`
	Record      RecordConfig      `yaml:"record"`
	Credentials map[string]string `yaml:"credentials"`
}

type RecordConfig struct {
	Domain       string `yaml:"domain"`
	SubDomain    string `yaml:"sub_domain"`
	CustomParams string `yaml:"custom_params"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = ":8080"
	}
	if len(c.Clients) == 0 {
		return errors.New("clients must not be empty")
	}

	seenName := map[string]struct{}{}
	seenTokenIdentity := map[string]struct{}{}
	for i, cl := range c.Clients {
		if cl.Name == "" {
			return fmt.Errorf("clients[%d].name is required", i)
		}
		if _, ok := seenName[cl.Name]; ok {
			return fmt.Errorf("duplicate client name %q", cl.Name)
		}
		seenName[cl.Name] = struct{}{}

		if cl.Provider == "" {
			return fmt.Errorf("clients[%d].provider is required", i)
		}
		if cl.Record.Domain == "" {
			return fmt.Errorf("clients[%d].record.domain is required", i)
		}
		if cl.Token == "" && cl.TokenHash == "" {
			return fmt.Errorf("clients[%d]: token or token_hash is required", i)
		}
		if cl.Token != "" && cl.TokenHash != "" {
			return fmt.Errorf("clients[%d]: token and token_hash are mutually exclusive", i)
		}
		if cl.TokenHash != "" && !validTokenHash(cl.TokenHash) {
			return fmt.Errorf("clients[%d]: unsupported token_hash format", i)
		}

		identity := "raw:" + cl.Token
		if cl.TokenHash != "" {
			identity = "hash:" + cl.TokenHash
		}
		if _, ok := seenTokenIdentity[identity]; ok {
			return fmt.Errorf("duplicate token identity for client %q", cl.Name)
		}
		seenTokenIdentity[identity] = struct{}{}
	}
	return nil
}

func validTokenHash(v string) bool {
	if strings.HasPrefix(v, "sha256:") {
		h := strings.TrimPrefix(v, "sha256:")
		return len(h) == 64
	}
	_, err := bcrypt.Cost([]byte(v))
	return err == nil
}
