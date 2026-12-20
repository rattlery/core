export GOMAXPROCS = 4
export GOFLAGS += -p=2

ACTIONLINT := github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
ZIZMOR := zizmor@1.33.1
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
YAMLLINT := yamllint@1.38.0

.PHONY: gate hooks

HQ ?= ..

gate:
	golangci-lint run --allow-parallel-runners --config .config/golangci.yml ./...
	golangci-lint fmt --config .config/golangci.yml --diff
	go test -race ./...
	python -I testdata/accept/derive.py
	python -I testdata/read/derive.py
	python -I testdata/trust/derive.py
	python -I testdata/log/derive.py
	python -I testdata/ledger/derive.py
	go mod tidy -diff
	go run $(GOVULNCHECK) ./...
	markdownlint-cli2 --config .config/markdownlint.jsonc "**/*.md"
	typos --config .config/typos.toml
	uvx $(YAMLLINT) -s -c .config/yamllint.yml .
	go run $(ACTIONLINT) -shellcheck= .github/workflows/*.yml
	uvx $(ZIZMOR) --pedantic .github/workflows

hooks:
	$(MAKE) -C $(HQ) hooks
