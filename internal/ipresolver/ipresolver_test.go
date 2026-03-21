package ipresolver

import (
	"net/http/httptest"
	"testing"
)

func TestResolveExplicitIP(t *testing.T) {
	r, _ := New(nil)
	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = "203.0.113.1:1234"
	ip, err := r.Resolve(req, "198.51.100.7")
	if err != nil || ip.String() != "198.51.100.7" {
		t.Fatalf("unexpected ip: %v %v", ip, err)
	}
}

func TestResolveTrustedProxy(t *testing.T) {
	r, _ := New([]string{"10.0.0.0/8"})
	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.9, 10.0.0.2")
	ip, err := r.Resolve(req, "")
	if err != nil || ip.String() != "198.51.100.9" {
		t.Fatalf("unexpected ip: %v %v", ip, err)
	}
}

func TestResolveUntrustedProxy(t *testing.T) {
	r, _ := New([]string{"10.0.0.0/8"})
	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	ip, err := r.Resolve(req, "")
	if err != nil || ip.String() != "203.0.113.10" {
		t.Fatalf("unexpected ip: %v %v", ip, err)
	}
}
