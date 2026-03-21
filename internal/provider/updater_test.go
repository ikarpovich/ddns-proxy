package provider

import "testing"

func TestSupportedProvidersIncludesCloudflare(t *testing.T) {
	providers := SupportedProviders()
	found := false
	for _, p := range providers {
		if p == "cloudflare" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected cloudflare in providers")
	}
}
