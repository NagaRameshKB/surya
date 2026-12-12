package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Kube is a minimal Kubernetes REST client for the sandbox objects (Pods and
// CiliumNetworkPolicies in one namespace): list by label and delete. It reads the
// service-account token from TokenFile on every request, so projected tokens can rotate.
type Kube struct {
	BaseURL   string // https://kubernetes.default.svc
	Namespace string
	TokenFile string
	Client    *http.Client // must trust the cluster CA
}

var (
	resources = map[string]string{
		"Pod":                 "/api/v1/namespaces/%s/pods",
		"CiliumNetworkPolicy": "/apis/cilium.io/v2/namespaces/%s/ciliumnetworkpolicies",
	}
	kinds    = []string{"Pod", "CiliumNetworkPolicy"}
	dns1123  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	labelKey = regexp.MustCompile(`^[a-z0-9.-]{1,253}/[A-Za-z0-9._-]{1,63}$`)
)

// ErrKube wraps API failures.
var ErrKube = errors.New("sandbox: kubernetes api")

func (k *Kube) do(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	tok, err := os.ReadFile(filepath.Clean(k.TokenFile))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: token: %v", ErrKube, err)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(k.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := k.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrKube, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return out, resp.StatusCode, err
}

// List returns the sandbox objects of both kinds that carry labelKey.
func (k *Kube) List(ctx context.Context, key string) ([]Object, error) {
	if !labelKey.MatchString(key) || !dns1123.MatchString(k.Namespace) {
		return nil, fmt.Errorf("%w: invalid label key or namespace", ErrKube)
	}
	var out []Object
	for _, kind := range kinds {
		path := fmt.Sprintf(resources[kind], k.Namespace) + "?labelSelector=" + url.QueryEscape(key)
		raw, status, err := k.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return out, err
		}
		if status != http.StatusOK {
			return out, fmt.Errorf("%w: list %s: status %d", ErrKube, kind, status)
		}
		var list struct {
			Items []struct {
				Metadata struct {
					Name        string            `json:"name"`
					Labels      map[string]string `json:"labels"`
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return out, fmt.Errorf("%w: list %s: %v", ErrKube, kind, err)
		}
		for _, it := range list.Items {
			m := it.Metadata
			out = append(out, Object{Kind: kind, Name: m.Name, Labels: m.Labels, Annots: m.Annotations})
		}
	}
	return out, nil
}

// Delete removes one object immediately; an object that is already gone is not an error.
func (k *Kube) Delete(ctx context.Context, kind, name string) error {
	res, ok := resources[kind]
	if !ok || !dns1123.MatchString(name) || !dns1123.MatchString(k.Namespace) {
		return fmt.Errorf("%w: invalid object %s/%s", ErrKube, kind, name)
	}
	_, status, err := k.do(ctx, http.MethodDelete, fmt.Sprintf(res, k.Namespace)+"/"+name,
		[]byte(`{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0,"propagationPolicy":"Background"}`))
	switch {
	case err != nil:
		return err
	case status == http.StatusOK || status == http.StatusAccepted || status == http.StatusNotFound:
		return nil
	}
	return fmt.Errorf("%w: delete %s/%s: status %d", ErrKube, kind, name, status)
}

// RunReaper reaps expired sandboxes every interval until ctx ends.
func RunReaper(ctx context.Context, c Cluster, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if _, err := Reap(ctx, c, now, func(string) bool { return true }); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}
