# Makefile for Auth Gateway

# Variables
APP_NAME = auth-gateway
VERSION ?= 1.0.0
BUILD_DIR = bin
GO_FILES = $(shell find . -name "*.go" -type f)



# Default target
.PHONY: all
all: clean build

# Build the application
.PHONY: build
build:
	@echo "Building $(APP_NAME)..."
	@mkdir -p $(BUILD_DIR)
	go build -ldflags="-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(APP_NAME) ./cmd/gateway

# Clean build artifacts
.PHONY: clean
clean:
	@echo "Cleaning..."
	@rm -rf $(BUILD_DIR)
	go clean

# Run the application
.PHONY: run
run: build
	@echo "Running $(APP_NAME)..."
	./$(BUILD_DIR)/$(APP_NAME)

# Run with development settings
.PHONY: dev
dev:
	@echo "Running in development mode..."
	JWT_SECRET=dev-secret-key-32-characters-long \
	LOG_LEVEL=debug \
	LOG_FORMAT=text \
	SERVER_PORT=8080 \
	METRICS_PORT=9090 \
	go run ./cmd/gateway

# Run tests
.PHONY: test
test:
	@echo "Running tests..."
	go test -v ./...

# Run tests with coverage
.PHONY: test-coverage
test-coverage:
	@echo "Running tests with coverage..."
	go test -v -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

# Run benchmarks
.PHONY: bench
bench:
	@echo "Running benchmarks..."
	go test -bench=. -benchmem ./...

# Lint the code
.PHONY: lint
lint:
	@echo "Linting code..."
	golangci-lint run

# Format the code
.PHONY: fmt
fmt:
	@echo "Formatting code..."
	go fmt ./...
	goimports -w .

# Check for vulnerabilities
.PHONY: vuln-check
vuln-check:
	@echo "Checking for vulnerabilities..."
	go list -json -m all | nancy sleuth

# Download dependencies
.PHONY: deps
deps:
	@echo "Downloading dependencies..."
	go mod download
	go mod tidy

# Update dependencies
.PHONY: deps-update
deps-update:
	@echo "Updating dependencies..."
	go get -u ./...
	go mod tidy

# Generate certificates for development
.PHONY: certs
certs:
	@echo "Generating development certificates..."
	@mkdir -p certs
	@if [ ! -f certs/ca.key ]; then \
		openssl genrsa -out certs/ca.key 4096; \
		openssl req -new -x509 -key certs/ca.key -sha256 -subj "/C=US/ST=CA/O=AuthGateway/CN=AuthGateway CA" -days 3650 -out certs/ca.crt; \
	fi
	@if [ ! -f certs/server.key ]; then \
		openssl genrsa -out certs/server.key 4096; \
		openssl req -new -key certs/server.key -out certs/server.csr -subj "/C=US/ST=CA/O=AuthGateway/CN=localhost"; \
		openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -out certs/server.crt -days 365 -sha256; \
		rm certs/server.csr; \
	fi
	@echo "Certificates generated in certs/ directory"

# Docker targets
.PHONY: docker-build
docker-build:
	@echo "Building Docker image..."
	docker build -t $(APP_NAME):$(VERSION) -t $(APP_NAME):latest .

.PHONY: docker-run
docker-run:
	@echo "Running Docker container..."
	docker run -p 8080:8080 -p 9090:9090 \
		-e JWT_SECRET=dev-secret-key-32-characters-long \
		-e LOG_LEVEL=info \
		$(APP_NAME):latest

# Load testing
.PHONY: load-test
load-test:
	@echo "Running load tests..."
	@if command -v ab >/dev/null 2>&1; then \
		echo "Testing token generation endpoint..."; \
		ab -n 1000 -c 10 -H "Content-Type: application/json" \
			-p test/token-request.json \
			http://localhost:8080/api/v1/auth/token; \
	else \
		echo "Apache Bench (ab) not found. Install apache2-utils to run load tests."; \
	fi

# Create test data
.PHONY: test-data
test-data:
	@echo "Creating test data files..."
	@mkdir -p test
	@echo '{"service_id":"user-service","api_key":"user-api-key-123"}' > test/token-request.json
	@echo '{"service_id":"user-service","resource":"users/123","action":"read"}' > test/auth-request.json

# Security scan
.PHONY: security-scan
security-scan:
	@echo "Running security scan..."
	@if command -v gosec >/dev/null 2>&1; then \
		gosec ./...; \
	else \
		echo "gosec not found. Install with: go install github.com/securecodewarrior/gosec/v2/cmd/gosec@latest"; \
	fi

# Help
.PHONY: help
help:
	@echo "Available targets:"
	@echo "  build          - Build the application"
	@echo "  clean          - Clean build artifacts"
	@echo "  run            - Build and run the application"
	@echo "  dev            - Run in development mode with debug settings"
	@echo "  test           - Run tests"
	@echo "  test-coverage  - Run tests with coverage report"
	@echo "  bench          - Run benchmarks"
	@echo "  lint           - Lint the code"
	@echo "  fmt            - Format the code"
	@echo "  deps           - Download dependencies"
	@echo "  deps-update    - Update dependencies"
	@echo "  certs          - Generate development certificates"
	@echo "  docker-build   - Build Docker image"
	@echo "  docker-run     - Run Docker container"
	@echo "  load-test      - Run load tests"
	@echo "  test-data      - Create test data files"
	@echo "  security-scan  - Run security scan"
	@echo "  help           - Show this help message"