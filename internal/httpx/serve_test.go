package httpx

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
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
