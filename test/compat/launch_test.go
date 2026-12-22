//go:build compat

package compat

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// safeBuffer collects a server's output.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) tail(n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.b.String()
	return t[max(0, len(t)-n):]
}

// launch starts the server with a minimal environment, so nothing of the job leaks into
// third-party code, and returns its origin.
func (m mcpServer) launch(t *testing.T, e *serverEnv) (string, error) {
	t.Helper()
	if m.remote != "" {
		return m.remote, nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	e.port = fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	argv := m.command(e)
	cmd := exec.Command(argv[0], argv[1:]...)
	home := t.TempDir()
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "NO_PROXY=127.0.0.1,localhost"}
	if m.env != nil {
		cmd.Env = append(cmd.Env, m.env(e)...)
	}
	if m.tokenEnv != "" { // this server has to reach the internet
		for _, k := range []string{"HTTPS_PROXY", "SSL_CERT_FILE"} {
			if v := os.Getenv(k); v != "" {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
		}
	}
	cmd.Dir = home
	out := &safeBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // so that a browser it starts stops too
	if err := cmd.Start(); err != nil {
		return "", err
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
		if t.Failed() {
			t.Logf("%s output:\n%s", m.key, clean(out.tail(2000)))
		}
	})
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		select {
		case <-exited:
			return "", fmt.Errorf("the server stopped at start: %s", out.tail(200))
		default:
		}
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+e.port, time.Second); err == nil {
			_ = c.Close()
			return "http://127.0.0.1:" + e.port, nil
		}
	}
	return "", fmt.Errorf("the server did not listen within 30 s")
}

// front is the TLS endpoint that the signed manifests name. It counts the tool calls that
// really reach the server and adds the server's own bearer token, which the gateway never sees.
type front struct {
	*httptest.Server
	calls atomic.Int64
}

func newFront(t *testing.T, origin, token string) (*front, error) {
	t.Helper()
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	f := &front{}
	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u) // also sets the Host header the server expects
			if token != "" {
				r.Out.Header.Set("Authorization", "Bearer "+token)
			}
		},
	}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if strings.Contains(string(raw), `"tools/call"`) {
			f.calls.Add(1)
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	return f, nil
}

func (f *front) forwarded() int { return int(f.calls.Load()) }
