package httpx

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestServeShutsDownGracefully(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	log := slog.New(slog.DiscardHandler)
	srv := &http.Server{Addr: addr, Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, srv, "", "", log) }()
	for range 50 {
		if resp, err := http.Get("http://" + addr + "/"); err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	ln2, _ := net.Listen("tcp", addr) // occupy the port
	defer func() { _ = ln2.Close() }()
	busy := &http.Server{Addr: addr, Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	if err := Serve(context.Background(), busy, "", "", log); err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("listen error not returned: %v", err)
	}
	tls := &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	if err := Serve(context.Background(), tls, "/nonexistent.crt", "/nonexistent.key", log); err == nil {
		t.Fatal("missing TLS files accepted")
	}
}

// ServeDrained keeps serving for the drain delay after ctx ends, then shuts down; Ready maps a
// readiness func to 200/503.
func TestServeDrainedAndReady(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	var ready atomic.Bool
	mux := http.NewServeMux()
	mux.Handle("GET /readyz", Ready(ready.Load))
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeDrained(ctx, srv, "", "", 300*time.Millisecond, slog.New(slog.DiscardHandler)) }()
	code := func() int {
		resp, err := http.Get("http://" + addr + "/readyz")
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for range 50 {
		if code() != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code() != 503 {
		t.Fatal("not ready must be 503")
	}
	ready.Store(true)
	if code() != 200 {
		t.Fatal("ready must be 200")
	}
	cancel()
	time.Sleep(100 * time.Millisecond)
	if code() != 200 {
		t.Fatal("stopped serving before the drain delay")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if code() != 0 {
		t.Fatal("still serving after shutdown")
	}
	w := httptest.NewRecorder()
	Ready(nil)(w, httptest.NewRequest("GET", "/readyz", nil))
	if w.Code != 503 {
		t.Fatal("nil readiness must be 503")
	}
}
