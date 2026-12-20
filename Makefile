GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
YAMLLINT := yamllint@1.38.0

.PHONY: gate

gate:
	golangci-lint run --allow-parallel-runners --config .config/golangci.yml ./...
	golangci-lint fmt --config .config/golangci.yml --diff
	go test -race ./...
	python -I testdata/accept/derive.py
	python -I testdata/log/derive.py
	python -I testdata/ledger/derive.py
	python -I testdata/trust/derive.py
	python -I testdata/read/derive.py
	go mod tidy -diff
	go run $(GOVULNCHECK) ./...
	markdownlint-cli2 --config .config/markdownlint.jsonc "**/*.md"
	typos --config .config/typos.toml
	uvx $(YAMLLINT) -s -c .config/yamllint.yml .
