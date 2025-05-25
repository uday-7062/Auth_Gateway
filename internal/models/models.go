package models

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Service represents a service in our system
type Service struct {
	ID          string    `json:"id" db:"id"`
	Name        string    `json:"name" db:"name"`
	Description string    `json:"description" db:"description"`
	APIKey      string    `json:"api_key" db:"api_key"`
	IsActive    bool      `json:"is_active" db:"is_active"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" db:"updated_at"`
}

// User represents a user in our system
type User struct {
	ID        string    `json:"id" db:"id"`
	Username  string    `json:"username" db:"username"`
	Email     string    `json:"email" db:"email"`
	IsActive  bool      `json:"is_active" db:"is_active"`
	Roles     []string  `json:"roles" db:"roles"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}

// AuthPolicy represents an authorization policy
type AuthPolicy struct {
	ID         string    `json:"id" db:"id"`
	ServiceID  string    `json:"service_id" db:"service_id"`
	Resource   string    `json:"resource" db:"resource"`
	Action     string    `json:"action" db:"action"`
	Effect     string    `json:"effect" db:"effect"`         // ALLOW or DENY
	Conditions string    `json:"conditions" db:"conditions"` // JSON string
	IsActive   bool      `json:"is_active" db:"is_active"`
	CreatedAt  time.Time `json:"created_at" db:"created_at"`
	UpdatedAt  time.Time `json:"updated_at" db:"updated_at"`
}

// AuthRequest represents an authentication request
type AuthRequest struct {
	ServiceID string            `json:"service_id"`
	Resource  string            `json:"resource"`
	Action    string            `json:"action"`
	Context   map[string]string `json:"context,omitempty"`
	ClientIP  string            `json:"client_ip,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	RequestID string            `json:"request_id,omitempty"`
}

// AuthResponse represents an authentication response
type AuthResponse struct {
	Allowed   bool              `json:"allowed"`
	Reason    string            `json:"reason,omitempty"`
	Token     string            `json:"token,omitempty"`
	ExpiresAt *time.Time        `json:"expires_at,omitempty"`
	Context   map[string]string `json:"context,omitempty"`
}

// TokenRequest represents a token request
type TokenRequest struct {
	ServiceID string `json:"service_id" validate:"required"`
	APIKey    string `json:"api_key" validate:"required"`
	Resource  string `json:"resource,omitempty"`
	TTL       int    `json:"ttl,omitempty"` // Time to live in seconds
}

// TokenResponse represents a token response
type TokenResponse struct {
	Token     string    `json:"token"`
	TokenType string    `json:"token_type"`
	ExpiresAt time.Time `json:"expires_at"`
	IssuedAt  time.Time `json:"issued_at"`
}

// CustomClaims represents our JWT claims
type CustomClaims struct {
	ServiceID string   `json:"service_id"`
	Roles     []string `json:"roles,omitempty"`
	UserID    string   `json:"user_id,omitempty"`
	jwt.RegisteredClaims
}

// RateLimitInfo represents rate limiting information
type RateLimitInfo struct {
	Key       string    `json:"key"`
	Limit     int       `json:"limit"`
	Remaining int       `json:"remaining"`
	ResetTime time.Time `json:"reset_time"`
}

// HealthCheck represents system health status
type HealthCheck struct {
	Status      string            `json:"status"`
	Timestamp   time.Time         `json:"timestamp"`
	Version     string            `json:"version"`
	Environment string            `json:"environment"`
	Services    map[string]string `json:"services"`
}

// ServiceStatus represents individual service status
type ServiceStatus struct {
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	LastCheck time.Time `json:"last_check"`
	Error     string    `json:"error,omitempty"`
}

// AuditLog represents an audit log entry
type AuditLog struct {
	ID        string            `json:"id" db:"id"`
	Event     string            `json:"event" db:"event"`
	ServiceID string            `json:"service_id" db:"service_id"`
	UserID    string            `json:"user_id" db:"user_id"`
	Resource  string            `json:"resource" db:"resource"`
	Action    string            `json:"action" db:"action"`
	Result    string            `json:"result" db:"result"`
	ClientIP  string            `json:"client_ip" db:"client_ip"`
	UserAgent string            `json:"user_agent" db:"user_agent"`
	Metadata  map[string]string `json:"metadata" db:"metadata"`
	CreatedAt time.Time         `json:"created_at" db:"created_at"`
}

// MetricsData represents metrics data for monitoring
type MetricsData struct {
	RequestCount   int64     `json:"request_count"`
	SuccessCount   int64     `json:"success_count"`
	ErrorCount     int64     `json:"error_count"`
	AverageLatency float64   `json:"average_latency_ms"`
	RateLimitHits  int64     `json:"rate_limit_hits"`
	ActiveServices int       `json:"active_services"`
	CacheHitRate   float64   `json:"cache_hit_rate"`
	LastUpdated    time.Time `json:"last_updated"`
}

// ErrorResponse represents a standard error response
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Code    int    `json:"code"`
	TraceID string `json:"trace_id,omitempty"`
}

// Validate validates an auth request
func (ar *AuthRequest) Validate() error {
	if ar.ServiceID == "" {
		return NewValidationError("service_id is required")
	}
	if ar.Resource == "" {
		return NewValidationError("resource is required")
	}
	if ar.Action == "" {
		return NewValidationError("action is required")
	}
	return nil
}

// Custom error types
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

func NewValidationError(message string) *ValidationError {
	return &ValidationError{Message: message}
}

type AuthenticationError struct {
	Message string
}

func (e *AuthenticationError) Error() string {
	return e.Message
}

func NewAuthenticationError(message string) *AuthenticationError {
	return &AuthenticationError{Message: message}
}

type AuthorizationError struct {
	Message string
}

func (e *AuthorizationError) Error() string {
	return e.Message
}

func NewAuthorizationError(message string) *AuthorizationError {
	return &AuthorizationError{Message: message}
}
