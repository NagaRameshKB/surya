// Package sandbox generates the per-task execution sandbox: a Kubernetes Pod pinned to a
// gVisor or Kata runtime class (no host mounts, no service-account token, read-only root,
// all capabilities dropped, seccomp RuntimeDefault, non-root, deadline = lease TTL) and a
// default-deny CiliumNetworkPolicy whose only egress is DNS plus the tool manifest's
// egress_allow list. A reaper deletes sandboxes that outlive their deadline. M3 delivers the
// specification and its tests; running it needs gVisor/Kata nodes (M5 deploy). (M3)
package sandbox
