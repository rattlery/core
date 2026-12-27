export GOMAXPROCS = 4
export GOFLAGS += -p=2

ACTIONLINT := github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
ZIZMOR := zizmor@1.33.1
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
YAMLLINT := yamllint@1.38.0
GOLICENSES := github.com/google/go-licenses/v2@v2.0.1

.PHONY: gate text markdown typos yaml actionlint zizmor fmt tidy lint audit vuln licences test

gate:
	$(MAKE) -j8 --output-sync=target text fmt tidy
	$(MAKE) lint
	$(MAKE) -j2 --output-sync=target audit
	$(MAKE) test

text: markdown typos yaml actionlint zizmor

markdown:
	markdownlint-cli2 --config .config/markdownlint.jsonc "**/*.md"

typos:
	typos --config .config/typos.toml

yaml:
	uvx $(YAMLLINT) -s -c .config/yamllint.yml .

actionlint:
	go run $(ACTIONLINT) -shellcheck= .github/workflows/*.yml

zizmor:
	uvx $(ZIZMOR) --pedantic .github/workflows

fmt:
	golangci-lint fmt --config .config/golangci.yml --diff

tidy:
	go mod tidy -diff

lint:
	golangci-lint run --allow-parallel-runners --config .config/golangci.yml ./...

audit: vuln licences

vuln:
	go run $(GOVULNCHECK) ./...

licences:
	GOFLAGS="$(subst -trimpath,,$(GOFLAGS))" go run $(GOLICENSES) check ./... --allowed_licenses=Apache-2.0,MIT,BSD-2-Clause,BSD-3-Clause,ISC,MPL-2.0

test:
	go test -race $(COUNT) ./...