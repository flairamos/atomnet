BIN := bin
GO  ?= go

.PHONY: all build test vet fmt clean

all: build

build:
	$(GO) build -trimpath -o $(BIN)/relayd ./relayd/cmd/relayd
	$(GO) build -trimpath -o $(BIN)/atomnet-cli ./cmd/atomnet-cli

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

clean:
	rm -rf $(BIN)
