.PHONY: build test vet lint vulncheck check-zero-deps clean

build:
	CGO_ENABLED=0 go build ./...

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

lint:
	golangci-lint run ./...

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

check-zero-deps:
	@OUT="$$(go list -f '{{if not .Main}}{{.Path}}{{end}}' -m all)"; test -z "$$OUT" || (echo "ERROR: root go.mod has external deps: $$OUT" >&2; exit 1)
	@go mod edit -json | python3 -c 'import json,sys; m=json.load(sys.stdin); bad=[k for k in ("Require","Replace","Exclude","Tool") if m.get(k)]; sys.exit(f"ERROR: disallowed go.mod directives: {bad}") if bad else None'

clean:
	rm -rf dist coverage.txt *.test *.out
