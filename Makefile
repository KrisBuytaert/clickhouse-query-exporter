# Define the Go source files
GO_SOURCE_FILES=$(wildcard *.go)

# Define the binary name
BINARY_NAME=clickhouse-exporter

# Default target
all: build

# Build the Go project with CGO enabled
build: $(GO_SOURCE_FILES)
	CGO_ENABLED=0 go build -o $(BINARY_NAME)

# Run the application
run: build
	./$(BINARY_NAME)

# Clean the project by removing the binary
clean:
	rm -f $(BINARY_NAME)


.PHONY: all build run test clean install

