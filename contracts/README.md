# contracts/ — canonical, versioned contracts (source of truth)

| Dir | Format | Contents (M1) |
|---|---|---|
| `proto/surya/v1/` | Protobuf (buf) | Agent, DomainPack, Environment, ToolManifest, TraceEvent, AuditRecord, services |
| `jsonschema/` | JSON Schema 2020-12 | domain-pack manifest, tool manifest, agent spec (Git-authored YAML) |
| `openapi/` | OpenAPI 3.1 | **generated** from proto — never hand-edited |

Breaking changes require a new major package (`v2`); `buf breaking` runs in CI from M1.
