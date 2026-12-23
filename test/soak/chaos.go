//go:build soak

package soak

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// docker runs a docker command and returns its trimmed output.
func docker(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 G702 -- the soak's own docker commands; values come from the driver and the stack
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func container(service string, n int) string { return fmt.Sprintf("%s-%s-%d", project, service, n) }

// killable are the replicas the driver may restart. Replica 1 of each gateway is never
// restarted: it is the memory reference, and runs for the whole soak.
func killable() []string {
	return []string{container("surya-gw", 2), container("surya-agentgw", 2), container("surya-gw", 3), container("surya-agentgw", 3)}
}

// restartReplica kills the n-th killable replica in turn (no drain, like a node loss) and
// starts it again; going round the list alternates surya-gw and surya-agentgw.
func restartReplica(ctx context.Context, n int) (string, error) {
	ks := killable()
	name := ks[n%len(ks)]
	_, err := docker(ctx, "restart", "--time", "0", name)
	return name, err
}

// postgresOutage stops PostgreSQL for d, starts it again and waits until it is healthy.
func postgresOutage(ctx context.Context, d time.Duration) error {
	pg := container("postgres", 1)
	if _, err := docker(ctx, "stop", pg); err != nil {
		return err
	}
	// Start it again even when the soak is ending, so the checks have a database.
	defer func() { _, _ = docker(context.WithoutCancel(ctx), "start", pg) }()
	if err := sleep(ctx, d); err != nil {
		return err
	}
	if _, err := docker(ctx, "start", pg); err != nil {
		return err
	}
	for i := 0; i < 60; i++ {
		if st, _ := docker(ctx, "inspect", "-f", "{{.State.Health.Status}}", pg); st == "healthy" {
			return nil
		}
		if err := sleep(ctx, 2*time.Second); err != nil {
			return err
		}
	}
	return fmt.Errorf("postgres not healthy 2 minutes after the outage")
}

// memSample is one working-set reading of one container.
type memSample struct {
	At    time.Time `json:"at"`
	Bytes uint64    `json:"bytes"`
}

// sampleMemory reads the working set of every gateway container (docker stats, which
// excludes reclaimable page cache).
func sampleMemory(ctx context.Context) (map[string]uint64, error) {
	out, err := docker(ctx, "stats", "--no-stream", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	m := map[string]uint64{}
	for _, line := range strings.Split(out, "\n") {
		var s struct{ Name, MemUsage string }
		if json.Unmarshal([]byte(line), &s) != nil || !strings.HasPrefix(s.Name, project+"-surya-") {
			continue
		}
		used, _, _ := strings.Cut(s.MemUsage, "/")
		if b, err := parseBytes(used); err == nil {
			m[s.Name] = b
		}
	}
	return m, nil
}

// parseBytes reads docker's sizes: "123.4MiB", "1.2GiB", "512KiB", "900B".
func parseBytes(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		mult   float64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}, {"kB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"B", 1}}
	for _, u := range units {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			f, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
			if err != nil || f < 0 {
				return 0, fmt.Errorf("size %q", s)
			}
			return uint64(f * u.mult), nil
		}
	}
	return 0, fmt.Errorf("size %q", s)
}

// startedAt is when the container's current process started; a change means it restarted.
func startedAt(ctx context.Context, name string) (string, error) {
	return docker(ctx, "inspect", "-f", "{{.State.StartedAt}}", name)
}
