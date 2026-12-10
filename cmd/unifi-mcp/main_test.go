package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mattoddie/unifi-mcp/internal/config"
)

func TestHealthcheck(t *testing.T) {
	t.Setenv("MCP_TRANSPORT", "stdio")
	if err := healthcheck(); err != nil {
		t.Errorf("stdio: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("MCP_TRANSPORT", "http")
	t.Setenv("MCP_HTTP_PORT", port)
	if err := healthcheck(); err != nil {
		t.Errorf("http: %v", err)
	}
	srv.Close()
	if err := healthcheck(); err == nil {
		t.Error("a stopped server passed the health check")
	}
}

func TestServeRefusesHTTPWithoutToken(t *testing.T) {
	t.Setenv("UNIFI_URL", "https://192.0.2.1")
	t.Setenv("UNIFI_API_KEY", "k")
	t.Setenv("MCP_TRANSPORT", "http")
	t.Setenv("MCP_AUTH_TOKEN", "")
	t.Setenv("MCP_ALLOW_UNAUTHENTICATED", "")
	if err := serve(); err == nil || !strings.Contains(err.Error(), "MCP_AUTH_TOKEN is required") {
		t.Errorf("serve: %v", err)
	}
}

// On shutdown, a tool call in flight finishes before serveUntilDone returns.
func TestServeDrainsInFlightRequests(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "done")
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serveUntilDone(ctx, srv, ln, config.HTTP{AuthToken: "x"}, 5*time.Second) }()

	body := make(chan string, 1)
	go func() {
		res, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			body <- "error: " + err.Error()
			return
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		body <- string(b)
	}()
	<-started
	cancel()
	select {
	case err := <-served:
		t.Fatalf("returned with a request in flight: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if b := <-body; b != "done" {
		t.Errorf("in-flight response: %q", b)
	}
}
