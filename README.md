# `kit` (`bonjoski/kit`)

[![CI](https://github.com/bonjoski/kit/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/kit/actions/workflows/ci.yml)
[![Paved-Road](https://github.com/bonjoski/kit/actions/workflows/paved-road.yml/badge.svg)](https://github.com/bonjoski/kit/actions/workflows/paved-road.yml)
[![CodeQL](https://github.com/bonjoski/kit/actions/workflows/codeql.yml/badge.svg)](https://github.com/bonjoski/kit/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/bonjoski/kit?color=blue)](https://github.com/bonjoski/kit/releases)
[![Go Version](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg?logo=go)](https://golang.org)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Sigstore Cosign](https://img.shields.io/badge/Signed_with-Sigstore_Cosign-blueviolet.svg)](https://docs.sigstore.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero-Deps](https://img.shields.io/badge/Dependencies-Zero_(stdlib_only)-success.svg)](#security--operational-guarantees)

> [!NOTE]
> **Developer Tooling & Safe Harbor Scope:** `kit` is a 100% local, zero-dependency Go standard-library utility module with zero cloud backends, zero network telemetry, and zero external transitive dependencies in its root module.

---

## Overview & Architecture

`github.com/bonjoski/kit` consolidates security-critical Go plumbing into **16 stdlib-only root packages** plus an optional isolated sub-module (`github.com/bonjoski/kit/uds`, isolating `golang.org/x/sys` only) so every CLI and local daemon shares identical fail-closed guarantees without copy-paste drift.

```mermaid
flowchart BT
    App["Your Go CLI / Local Daemon"]
    App --> Core["Control & Network:<br/>epvp, proc, safehttp, resilience"]
    App --> Sec["Identity & PQC:<br/>identity, redact, pqc"]
    App --> SC["Supply Chain:<br/>dsse, integrity"]
    App --> Ops["Forensics, FS & MCP:<br/>logging, auditlog, mcpstdio, fsconfine"]
    App --> Gov["CLI & Testing:<br/>ux, buildinfo, testkit"]
    App -.-> UDS["Optional Sub-Module:<br/>kit/uds (golang.org/x/sys)"]
```

## Install

```bash
go get github.com/bonjoski/kit@latest

# Optional isolated Unix Domain Socket + flock sub-module:
go get github.com/bonjoski/kit/uds@latest
```

Root `github.com/bonjoski/kit` (`CGO_ENABLED=0`, Go `1.27.5+`) has zero `require` directives in `go.mod`.

## 💡 Core Use Cases & Recipes

See the full end-to-end walkthrough in [`docs/use-cases/01-hardened-go-service-baseline.md`](docs/use-cases/01-hardened-go-service-baseline.md).

### 1. SSRF-Hardened HTTP Client & 5-Timeout Server (`safehttp` + `resilience`)
```go
client, err := safehttp.NewClient(safehttp.WithTimeout(10 * time.Second))
lbClient := safehttp.NewLoopbackClient(5 * time.Second)

breaker, _ := resilience.NewBreaker(resilience.BreakerConfig{FailureThreshold: 5})
err = resilience.Retry(ctx, resilience.RetryConfig{MaxAttempts: 3}, isTransient, func(ctx context.Context) error {
    return breaker.Do(ctx, func(ctx context.Context) error {
        req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
        if err != nil {
            return err
        }
        resp, err := client.Do(req)
        if err != nil {
            return err
        }
        defer safehttp.DrainAndClose(resp.Body, 4096)
        _, err = safehttp.ReadBounded(resp.Body, 1<<20)
        return err
    })
})
```

### 2. Automatic Secret Redaction (`redact` + `logging`)
```go
token := redact.NewSecret("sk-proj-example-secret-token-value-123456")
logger := logging.NewStdioMCPLogger(slog.LevelInfo) // JSON strictly on os.Stderr
logger.Info("client initialized", "token", token)   // logs {"token":"[REDACTED]"}
```

### 3. Symlink-Safe Atomic File Write & Hash-Chained Audit Log (`fsconfine` + `auditlog`)
```go
if err := fsconfine.WriteAtomic(stateDir, "config.json", payload, 0o600); err != nil {
    return err
}
logWriter, err := auditlog.Open(filepath.Join(stateDir, "audit.jsonl"), auditlog.Options{})
if err == nil {
    defer logWriter.Close()
    _, _ = logWriter.Append(ctx, auditlog.Record{
        EventType: "config", Actor: "cli", Action: "write", Outcome: "allow",
    })
}
```

### 4. CNSA 2.0 Post-Quantum DSSE Attestations & 3-Layer Provenance (`pqc` + `dsse` + `integrity`)
```go
priv, _ := pqc.GenerateMLDSA87()
vk, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
env, _ := dsse.SignStatementMLDSA87(stmt, priv, "")
_ = dsse.WriteReceiptAtomic(receiptDir, "build.intoto.jsonl", env, 0o600)
res, err := integrity.VerifyBinaryProvenance(integrity.BinaryProvenanceConfig{
    BinaryPath:         binPath,
    RequireAttestation: true,
    ReceiptPath:        filepath.Join(receiptDir, "build.intoto.jsonl"),
    TrustedKeys:        []pqc.VerifyingKey{vk},
    StrictCNSA2:        true,
})
```

### 5. Hardened Local UDS Server & Bounded MCP Stdio (`uds` + `mcpstdio`)
```go
ln, err := uds.Listen(ctx, filepath.Join(runDir, "daemon.sock"))
srv, err := uds.NewServer(uds.ServerConfig{MaxConns: 32, FrameTimeout: 5 * time.Second, Handler: handleConn})
```

## Security & Operational Guarantees

| Guarantee | Mechanism |
| :--- | :--- |
| **Zero Supply-Chain Bloat** | Root `go.mod` has zero external `require` entries; `uds/go.mod` isolates `golang.org/x/sys` only; CI fails if any other dep is added. |
| **Zero Runtime Hop Tax** | Compiled in-process Go library (`0.00ms` IPC overhead). |
| **Concurrency Safety ($N=8+$)** | Zero mutable package globals, zero `init()` side effects; verified with `go test -race -count=1 ./...`. |
| **Fail-Closed Defaults** | `os.OpenRoot` symlink rejection, `io.LimitReader(r, max+1)`, SSRF IP pinning + `Dialer.Control`, TLS 1.3 CNSA 2.0 curves (zero P-256), ML-DSA-87 + SHA-512 verification, `0600`/`0700` UDS with `LOCAL_PEERCRED`/`SO_PEERCRED`. |
| **Clean Error Output** | Never echoes raw env values or secrets; strips ANSI/OSC/DCS/C1/Unicode bidi control sequences from CLI output. |

## License

Apache License 2.0 — see [LICENSE](LICENSE).
