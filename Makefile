export GOMAXPROCS = 4
export GOFLAGS += -p=2

ACTIONLINT := github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
ZIZMOR := zizmor@1.33.1
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
YAMLLINT := yamllint@1.38.0
GOLICENSES := github.com/google/go-licenses/v2@v2.0.1

.PHONY: gate

gate:
	golangci-lint run --allow-parallel-runners --config .config/golangci.yml ./...
	golangci-lint fmt --config .config/golangci.yml --diff
	go test -race -count=1 ./...
	go mod tidy -diff
	go run $(GOVULNCHECK) ./...
	GOFLAGS="$(subst -trimpath,,$(GOFLAGS))" go run $(GOLICENSES) check ./... --allowed_licenses=Apache-2.0,MIT,BSD-2-Clause,BSD-3-Clause,ISC,MPL-2.0
	markdownlint-cli2 --config .config/markdownlint.jsonc "**/*.md"
	typos --config .config/typos.toml
	uvx $(YAMLLINT) -s -c .config/yamllint.yml .
	go run $(ACTIONLINT) -shellcheck= .github/workflows/*.yml
	uvx $(ZIZMOR) --pedantic .github/workflows