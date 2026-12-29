# `kit` AI Agent Guidelines

> **Repository:** `bonjoski/kit` (`PUBLIC_OSS` Safe Harbor)  
> **Scope:** `bonjoski/kit` (`.coppermind.yaml`)  
> **Module:** `github.com/bonjoski/kit` (`go 1.27.5`, zero external dependencies)

## Architectural Invariants

1. **Zero External Dependencies in Root Module:** Root `go.mod` MUST contain zero `require` directives — standard library only (`CGO_ENABLED=0`).
2. **Public/Private Zero-Reference Hygiene:** Strictly `PUBLIC_OSS` Safe Harbor. Never reference private repositories, internal policies, or employer names in code, tests, docs, or metadata.
3. **No `init()` Side Effects, No `panic()`, No `os.Exit`:** Library constructors return explicit errors; types avoid mutable package-level globals and are safe for concurrent use (`-race`, `t.Parallel()`).
4. **Fail-Closed Security Defaults:**
   - `epvp`: `64 KiB` cap, recursive duplicate JSON key rejection, nesting depth cap, exact lowercase envelope keys, `DisallowUnknownFields()`, trailing-data rejection, redacted errors (never echo raw env values).
   - `fsconfine`: Go 1.24+ `os.OpenRoot` ancestor-to-leaf descent rejecting symlinks and non-regular files, `O_CREATE|O_EXCL` sibling temp file + `Chmod` + `Sync` + `Close` + `Rename`, bounded reads (`io.LimitReader(f, max+1)`).
   - `proc`: Always `exec.CommandContext`, `cmd.Cancel` (`SIGTERM` on process group when `Setpgid`), `cmd.WaitDelay`, allowlisted `cmd.Env`, NUL-byte validation, bounded stdout/stderr writers.
   - `redact` & `logging`: `Secret[T]` implements `slog.LogValuer`, `Stringer`, `GoStringer`, `encoding.TextMarshaler`, and `json.Marshaler` returning `[REDACTED]`; `NewStdioMCPLogger` writes strictly to `os.Stderr`.
   - `ux`: ANSI/OSC/DCS/C1/Unicode bidi sanitization and allowlisted `ValidateRemediationToken`.
5. **Testing & Verification:** Run `go vet ./...`, `golangci-lint run ./...`, `go test -race -count=1 ./...`, and `make check-zero-deps` before committing. Every package includes `adversarial_test.go` covering boundary/injection/concurrency cases.
6. **Commit & Signing:** Never commit without user approval; sign commits with `git commit -S` (`7BB5B44244E586B0`) and include the `Coppermind-Lenses:` trailer.
