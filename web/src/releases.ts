import type { Release } from "./api.ts";

// currentDigests are the digests in force: each pack of the environment has its own current
// release, so the newest entry of the history is not the only one.
export function currentDigests(releases: Release[]): Set<string> {
  return new Set(releases.filter((r) => r.current).map((r) => r.digest));
}
