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
> **Developer Tooling & Safe Harbor Scope:** `kit` is a 100% local, zero-dependency Go standard-library utility module with zero cloud backends, zero network telemetry, and zero external transitive dependencies.

---

## Overview & Architecture

`github.com/bonjoski/kit` consolidates security-critical Go plumbing into small, composable, stdlib-only packages so every CLI and local daemon shares identical fail-closed guarantees without copy-paste drift.

```mermaid
flowchart BT
    App["Your Go CLI / Local Daemon"]
    App --> UX["ux & buildinfo<br/>(FixForwardError, CLI I/O, Resolve)"]
    App --> EPVP["epvp<br/>(Fail-Closed Policy Validator)"]
    App --> Obs["logging & redact<br/>(Secret[T], ScrubString, Stdio MCP slog)"]
    App --> FS["fsconfine<br/>(os.OpenRoot Atomic & Bounded IO)"]
    App --> Proc["proc<br/>(exec.CommandContext, Env Allowlist, Caps)"]
    Test["go test -race"] --> TK["testkit<br/>(Symlink, Oversized, Slowloris, Concurrency)"]
```

## Install

```bash
go get github.com/bonjoski/kit@latest
```

`kit` is a library-only Go module (`CGO_ENABLED=0`, Go `1.27.5+`) with zero `require` directives in `go.mod`.

## 💡 Core Use Cases & Recipes

See the full end-to-end walkthrough in [`docs/use-cases/01-hardened-go-service-baseline.md`](docs/use-cases/01-hardened-go-service-baseline.md).

### 1. Automatic Secret Redaction (`redact` + `logging`)
```go
token := redact.NewSecret("sk-proj-example-secret-token-value-123456")
logger := logging.NewStdioMCPLogger(slog.LevelInfo) // JSON strictly on os.Stderr
logger.Info("client initialized", "token", token)   // logs {"token":"[REDACTED]"}
```

### 2. Symlink-Safe Atomic File Write & Bounded Read (`fsconfine`)
```go
if err := fsconfine.WriteAtomic(stateDir, "config.json", payload, 0o600); err != nil {
    return err
}
data, err := fsconfine.ReadRegularBounded(stateDir, "config.json", 64<<10)
```

### 3. Allowlisted, Bounded Subprocess Execution (`proc`)
```go
res, err := proc.Run(ctx, "git", []string{"status", "--short"}, proc.Options{
    Timeout:        5 * time.Second,
    Setpgid:        true,
    MaxStdoutBytes: 1 << 20,
})
```

### 4. Fail-Closed Policy Envelope Validation (`epvp`)
```go
validator, err := epvp.NewValidator("myapp", embeddedManifestJSON)
if err != nil {
    return err
}
set, err := validator.LoadEnvInto(&cfg)
```

### 5. Calm, Injection-Safe CLI Errors (`ux`)
```go
ferr := &ux.FixForwardError{
    Tool:           "myapp",
    Code:           "MYAPP_BAD_CONFIG",
    Summary:        "configuration failed validation",
    RemediationCmd: "myapp init",
    WhyOneLiner:    "Explicit config prevents silent drift.",
    ExitCode:       2,
}
_ = ferr.Render(streams.Stderr, asJSON, showWhy)
```

## Security & Operational Guarantees

| Guarantee | Mechanism |
| :--- | :--- |
| **Zero Supply-Chain Bloat** | Root `go.mod` has zero external `require` entries; CI fails if any is added. |
| **Zero Runtime Hop Tax** | Compiled in-process Go library (`0.00ms` IPC overhead). |
| **Concurrency Safety ($N=8+$)** | Zero mutable package globals, zero `init()` side effects; verified with `go test -race -count=1 ./...`. |
| **Fail-Closed Defaults** | `os.OpenRoot` symlink rejection, `io.LimitReader(r, max+1)`, `DisallowUnknownFields()`, recursive duplicate JSON key rejection, `cmd.Cancel` + `cmd.WaitDelay`, allowlisted `cmd.Env`. |
| **Clean Error Output** | Never echoes raw env values; strips ANSI/OSC/DCS/C1/Unicode bidi control sequences from CLI output. |

## License

Apache License 2.0 — see [LICENSE](LICENSE).
