// Pure helpers for the Governance Studio's draft editing (no DOM).

export type RiskField = "access_mode" | "destructive" | "requires_hitl";

// setTopLevel rewrites one top-level scalar key of a YAML manifest ("key: value" at column 0),
// appending it if absent. Only the three risk keys are ever edited, and only in a local draft.
export function setTopLevel(yaml: string, key: RiskField, value: string): string {
  const re = new RegExp(`^${key}:[^\\n]*$`, "m");
  if (re.test(yaml)) return yaml.replace(re, `${key}: ${value}`);
  return yaml.replace(/\n?$/, `\n${key}: ${value}\n`);
}

export function getTopLevel(yaml: string, key: string): string | undefined {
  const m = new RegExp(`^${key}:\\s*([^#\\n]*)`, "m").exec(yaml);
  return m ? m[1].trim() : undefined;
}

// findManifest returns the draft path of the tool manifest named name.
export function findManifest(files: Record<string, string>, name: string): string | undefined {
  return Object.keys(files).find((p) => p.startsWith("tools/") && getTopLevel(files[p], "name") === name);
}

// collect keeps the pack's files (relative to packPath) and the repository's CODEOWNERS
// (GitHub lookup order) from a picked repository folder.
export function collect(picked: Record<string, string>, packPath: string): Record<string, string> {
  const root = packPath.replace(/^\.?\/+|\/+$/g, "");
  const out: Record<string, string> = {};
  for (const [p, c] of Object.entries(picked)) {
    if (root && !p.startsWith(root + "/")) continue;
    const rel = root ? p.slice(root.length + 1) : p;
    if (/\.(ya?ml|md|json)$/.test(rel) && !rel.split("/").some((s) => s.startsWith("."))) out[rel] = c;
  }
  for (const c of [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"]) {
    if (picked[c] !== undefined) {
      out["CODEOWNERS"] = picked[c];
      break;
    }
  }
  return out;
}

// changed lists draft paths whose content differs from the original.
export function changed(orig: Record<string, string>, draft: Record<string, string>): string[] {
  return Object.keys(draft)
    .filter((p) => orig[p] !== draft[p])
    .sort();
}
