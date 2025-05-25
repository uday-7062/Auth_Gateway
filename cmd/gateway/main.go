package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/handlers"
	"github.com/gorilla/mux"
	"github.com/harishrao17/auth-gateway/internal/auth"
	"github.com/harishrao17/auth-gateway/internal/config"
	authHandlers "github.com/harishrao17/auth-gateway/internal/handlers"
	"github.com/harishrao17/auth-gateway/internal/middleware"
	"github.com/harishrao17/auth-gateway/internal/models"
	"github.com/harishrao17/auth-gateway/pkg/logger"
	"github.com/harishrao17/auth-gateway/pkg/metrics"
)

// Application holds all application dependencies
type Application struct {
	config        *config.Config
	logger        *logger.Logger
	jwtManager    *auth.JWTManager
	authzEngine   *auth.AuthorizationEngine
	rateLimiter   *middleware.RateLimiter
	authHandler   *authHandlers.AuthHandler
	server        *http.Server
	metricsServer *http.Server
}

func main() {
	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		fmt.Printf("Failed to load config: %v\n", err)
		os.Exit(1)
	}

	// Initialize logger
	log := logger.New(cfg.Logging.Level, cfg.Logging.Format)
	log.Info("Starting Auth Gateway...")

	// Initialize application
	app, err := NewApplication(cfg, log)
	if err != nil {
		log.WithError(err).Fatal("Failed to initialize application")
	}

	// Start the application
	if err := app.Start(); err != nil {
		log.WithError(err).Fatal("Failed to start application")
	}
}

// NewApplication creates a new application instance
func NewApplication(cfg *config.Config, log *logger.Logger) (*Application, error) {
	// Initialize JWT manager
	jwtManager, err := auth.NewJWTManager(cfg.Auth.JWTSecret, cfg.Auth.TokenIssuer, cfg.Auth.JWTExpirationTime)
	if err != nil {
		return nil, fmt.Errorf("failed to create JWT manager: %w", err)
	}

	// Initialize authorization engine with sample policies
	authzEngine := auth.NewAuthorizationEngine()
	loadSamplePolicies(authzEngine, log)

	// Initialize rate limiter
	rateLimiter := middleware.NewRateLimiter(cfg.Auth.RateLimitPerMinute, cfg.Auth.RateLimitPerMinute/4, log)

	// Initialize handlers
	authHandler := authHandlers.NewAuthHandler(jwtManager, authzEngine, log)

	app := &Application{
		config:      cfg,
		logger:      log,
		jwtManager:  jwtManager,
		authzEngine: authzEngine,
		rateLimiter: rateLimiter,
		authHandler: authHandler,
	}

	return app, nil
}

// Start starts the application servers
func (app *Application) Start() error {
	// Setup HTTP server
	app.setupHTTPServer()

	// Setup metrics server if enabled
	if app.config.Metrics.Enabled {
		app.setupMetricsServer()
	}

	// Start cleanup workers
	app.startBackgroundWorkers()

	// Start servers
	app.startServers()

	// Wait for shutdown signal
	app.waitForShutdown()

	return nil
}

// setupHTTPServer configures the main HTTP server
func (app *Application) setupHTTPServer() {
	router := mux.NewRouter()

	// Add global middleware
	router.Use(app.loggingMiddleware)
	router.Use(app.rateLimiter.Middleware())
	router.Use(app.corsMiddleware)
	router.Use(app.securityHeaders)

	// Health check endpoint (no auth required)
	router.HandleFunc("/health", app.healthCheck).Methods("GET")
	router.HandleFunc("/ready", app.readinessCheck).Methods("GET")

	// API v1 routes
	api := router.PathPrefix("/api/v1").Subrouter()

	// Authentication endpoints
	api.HandleFunc("/auth/token", app.authHandler.GenerateToken).Methods("POST")
	api.HandleFunc("/auth/validate", app.authHandler.ValidateToken).Methods("POST")
	api.HandleFunc("/auth/authorize", app.authHandler.Authorize).Methods("POST")
	api.HandleFunc("/auth/refresh", app.authHandler.RefreshToken).Methods("POST")
	api.HandleFunc("/auth/public-key", app.authHandler.GetPublicKey).Methods("GET")

	// Create HTTP server
	app.server = &http.Server{
		Addr:         fmt.Sprintf("%s:%d", app.config.Server.Host, app.config.Server.Port),
		Handler:      router,
		ReadTimeout:  app.config.Server.ReadTimeout,
		WriteTimeout: app.config.Server.WriteTimeout,
		IdleTimeout:  app.config.Server.IdleTimeout,
	}

	app.logger.WithFields(map[string]interface{}{
		"host": app.config.Server.Host,
		"port": app.config.Server.Port,
	}).Info("HTTP server configured")
}

// setupMetricsServer configures the metrics server
func (app *Application) setupMetricsServer() {
	metricsRouter := mux.NewRouter()
	metricsRouter.Handle(app.config.Metrics.Path, metrics.Handler())

	app.metricsServer = &http.Server{
		Addr:    fmt.Sprintf(":%d", app.config.Metrics.Port),
		Handler: metricsRouter,
	}

	app.logger.WithField("port", app.config.Metrics.Port).Info("Metrics server configured")
}

// startBackgroundWorkers starts background maintenance tasks
func (app *Application) startBackgroundWorkers() {
	// Start rate limiter cleanup worker
	app.rateLimiter.StartCleanupWorker(5 * time.Minute)

	app.logger.Info("Background workers started")
}

// startServers starts all HTTP servers
func (app *Application) startServers() {
	// Start main server
	go func() {
		app.logger.WithField("addr", app.server.Addr).Info("Starting HTTP server")
		if err := app.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			app.logger.WithError(err).Fatal("HTTP server failed")
		}
	}()

	// Start metrics server if enabled
	if app.config.Metrics.Enabled {
		go func() {
			app.logger.WithField("addr", app.metricsServer.Addr).Info("Starting metrics server")
			if err := app.metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				app.logger.WithError(err).Error("Metrics server failed")
			}
		}()
	}
}

// waitForShutdown waits for shutdown signal and gracefully shuts down
func (app *Application) waitForShutdown() {
	// Create channel to receive OS signals
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	// Wait for signal
	sig := <-quit
	app.logger.WithField("signal", sig.String()).Info("Received shutdown signal")

	// Create context with timeout for graceful shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Shutdown HTTP server
	if err := app.server.Shutdown(ctx); err != nil {
		app.logger.WithError(err).Error("HTTP server shutdown failed")
	}

	// Shutdown metrics server
	if app.metricsServer != nil {
		if err := app.metricsServer.Shutdown(ctx); err != nil {
			app.logger.WithError(err).Error("Metrics server shutdown failed")
		}
	}

	app.logger.Info("Application shutdown complete")
}

// Middleware functions

func (app *Application) loggingMiddleware(next http.Handler) http.Handler {
	return handlers.CombinedLoggingHandler(os.Stdout, next)
}

func (app *Application) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Service-ID")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (app *Application) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

		next.ServeHTTP(w, r)
	})
}

// Health check handlers

func (app *Application) healthCheck(w http.ResponseWriter, r *http.Request) {
	health := &models.HealthCheck{
		Status:      "healthy",
		Timestamp:   time.Now(),
		Version:     "1.0.0",
		Environment: "development",
		Services: map[string]string{
			"jwt_manager":  "healthy",
			"authz_engine": "healthy",
			"rate_limiter": "healthy",
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if err := json.NewEncoder(w).Encode(health); err != nil {
		app.logger.WithError(err).Error("Failed to encode health check response")
	}
}

func (app *Application) readinessCheck(w http.ResponseWriter, r *http.Request) {
	// In production, check database connections, external services, etc.
	ready := map[string]interface{}{
		"ready":     true,
		"timestamp": time.Now(),
		"checks": map[string]string{
			"configuration": "ok",
			"jwt_keys":      "ok",
			"policies":      "ok",
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if err := json.NewEncoder(w).Encode(ready); err != nil {
		app.logger.WithError(err).Error("Failed to encode readiness check response")
	}
}

// loadSamplePolicies loads some sample authorization policies
func loadSamplePolicies(engine *auth.AuthorizationEngine, log *logger.Logger) {
	policies := []models.AuthPolicy{
		{
			ID:         "allow-user-service-read",
			ServiceID:  "user-service",
			Resource:   "users/*",
			Action:     "read",
			Effect:     "ALLOW",
			Conditions: `{"roles": ["user", "admin"]}`,
			IsActive:   true,
		},
		{
			ID:         "allow-admin-all",
			ServiceID:  "*",
			Resource:   "*",
			Action:     "*",
			Effect:     "ALLOW",
			Conditions: `{"roles": ["admin"]}`,
			IsActive:   true,
		},
		{
			ID:         "deny-sensitive-data",
			ServiceID:  "*",
			Resource:   "*/sensitive/*",
			Action:     "*",
			Effect:     "DENY",
			Conditions: `{"roles": ["user"]}`,
			IsActive:   true,
		},
		{
			ID:         "allow-service-basic",
			ServiceID:  "order-service",
			Resource:   "orders/*",
			Action:     "read",
			Effect:     "ALLOW",
			Conditions: `{}`,
			IsActive:   true,
		},
	}

	engine.LoadPolicies(policies)
	log.WithField("policy_count", len(policies)).Info("Sample policies loaded")
}
