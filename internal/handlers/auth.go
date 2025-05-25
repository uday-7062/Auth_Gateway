package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/harishrao17/auth-gateway/internal/auth"
	"github.com/harishrao17/auth-gateway/internal/models"
	"github.com/harishrao17/auth-gateway/pkg/logger"
)

// AuthHandler handles authentication requests
type AuthHandler struct {
	jwtManager  *auth.JWTManager
	authzEngine *auth.AuthorizationEngine
	logger      *logger.Logger
}

// NewAuthHandler creates a new authentication handler
func NewAuthHandler(jwtManager *auth.JWTManager, authzEngine *auth.AuthorizationEngine, logger *logger.Logger) *AuthHandler {
	return &AuthHandler{
		jwtManager:  jwtManager,
		authzEngine: authzEngine,
		logger:      logger,
	}
}

// GenerateToken handles token generation requests
func (h *AuthHandler) GenerateToken(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.New().String()
	h.logger.WithRequestID(requestID).Info("Token generation request received")

	// Parse request
	var req models.TokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeErrorResponse(w, "Invalid request body", http.StatusBadRequest, requestID)
		return
	}

	// Validate request
	if req.ServiceID == "" {
		h.writeErrorResponse(w, "service_id is required", http.StatusBadRequest, requestID)
		return
	}

	if req.APIKey == "" {
		h.writeErrorResponse(w, "api_key is required", http.StatusBadRequest, requestID)
		return
	}

	// Authenticate service (in production, validate against database)
	if !h.authenticateService(req.ServiceID, req.APIKey) {
		h.logger.WithRequestID(requestID).WithFields(map[string]interface{}{
			"service_id": req.ServiceID,
			"client_ip":  getClientIP(r),
		}).Warn("Authentication failed")

		h.writeErrorResponse(w, "Invalid service credentials", http.StatusUnauthorized, requestID)
		return
	}

	// Generate token (using default expiration from JWT manager for now)
	// In production, you could modify GenerateToken to accept custom TTL
	token, expiresAt, err := h.jwtManager.GenerateToken(req.ServiceID, []string{"service"}, "")
	if err != nil {
		h.logger.WithRequestID(requestID).WithError(err).Error("Failed to generate token")
		h.writeErrorResponse(w, "Failed to generate token", http.StatusInternalServerError, requestID)
		return
	}

	// Create response
	response := models.TokenResponse{
		Token:     token,
		TokenType: "Bearer",
		ExpiresAt: expiresAt,
		IssuedAt:  time.Now(),
	}

	// Log successful token generation
	h.logger.WithRequestID(requestID).WithFields(map[string]interface{}{
		"service_id": req.ServiceID,
		"expires_at": expiresAt,
		"client_ip":  getClientIP(r),
	}).Info("Token generated successfully")

	h.writeJSONResponse(w, response, http.StatusOK)
}

// ValidateToken handles token validation requests
func (h *AuthHandler) ValidateToken(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.New().String()
	h.logger.WithRequestID(requestID).Info("Token validation request received")

	// Extract token from Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		h.writeErrorResponse(w, "Authorization header is required", http.StatusBadRequest, requestID)
		return
	}

	tokenString := strings.TrimPrefix(authHeader, "Bearer ")
	if tokenString == authHeader {
		h.writeErrorResponse(w, "Bearer token is required", http.StatusBadRequest, requestID)
		return
	}

	// Validate token
	claims, err := h.jwtManager.ValidateToken(tokenString)
	if err != nil {
		h.logger.WithRequestID(requestID).WithError(err).Warn("Token validation failed")
		h.writeErrorResponse(w, "Invalid token", http.StatusUnauthorized, requestID)
		return
	}

	// Create validation response
	response := map[string]interface{}{
		"valid":      true,
		"service_id": claims.ServiceID,
		"user_id":    claims.UserID,
		"roles":      claims.Roles,
		"expires_at": claims.ExpiresAt.Time,
		"issued_at":  claims.IssuedAt.Time,
	}

	h.logger.WithRequestID(requestID).WithFields(map[string]interface{}{
		"service_id": claims.ServiceID,
		"user_id":    claims.UserID,
		"client_ip":  getClientIP(r),
	}).Info("Token validated successfully")

	h.writeJSONResponse(w, response, http.StatusOK)
}

// Authorize handles authorization requests
func (h *AuthHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.New().String()
	h.logger.WithRequestID(requestID).Info("Authorization request received")

	// Extract and validate token
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		h.writeErrorResponse(w, "Authorization header is required", http.StatusBadRequest, requestID)
		return
	}

	tokenString := strings.TrimPrefix(authHeader, "Bearer ")
	claims, err := h.jwtManager.ValidateToken(tokenString)
	if err != nil {
		h.writeErrorResponse(w, "Invalid token", http.StatusUnauthorized, requestID)
		return
	}

	// Parse authorization request
	var authReq models.AuthRequest
	if err := json.NewDecoder(r.Body).Decode(&authReq); err != nil {
		h.writeErrorResponse(w, "Invalid request body", http.StatusBadRequest, requestID)
		return
	}

	// Set request metadata
	authReq.ClientIP = getClientIP(r)
	authReq.UserAgent = r.Header.Get("User-Agent")
	authReq.RequestID = requestID

	// Validate request
	if err := authReq.Validate(); err != nil {
		h.writeErrorResponse(w, err.Error(), http.StatusBadRequest, requestID)
		return
	}

	// Perform authorization
	authResp, err := h.authzEngine.Authorize(&authReq, claims)
	if err != nil {
		h.logger.WithRequestID(requestID).WithError(err).Error("Authorization check failed")
		h.writeErrorResponse(w, "Authorization check failed", http.StatusInternalServerError, requestID)
		return
	}

	// Log authorization result
	h.logger.WithRequestID(requestID).WithFields(map[string]interface{}{
		"service_id": claims.ServiceID,
		"resource":   authReq.Resource,
		"action":     authReq.Action,
		"allowed":    authResp.Allowed,
		"reason":     authResp.Reason,
		"client_ip":  authReq.ClientIP,
	}).Info("Authorization check completed")

	h.writeJSONResponse(w, authResp, http.StatusOK)
}

// RefreshToken handles token refresh requests
func (h *AuthHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.New().String()
	h.logger.WithRequestID(requestID).Info("Token refresh request received")

	// Extract token from Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		h.writeErrorResponse(w, "Authorization header is required", http.StatusBadRequest, requestID)
		return
	}

	tokenString := strings.TrimPrefix(authHeader, "Bearer ")

	// Refresh token
	newToken, expiresAt, err := h.jwtManager.RefreshToken(tokenString)
	if err != nil {
		h.logger.WithRequestID(requestID).WithError(err).Warn("Token refresh failed")
		h.writeErrorResponse(w, "Token refresh failed", http.StatusBadRequest, requestID)
		return
	}

	// Create response
	response := models.TokenResponse{
		Token:     newToken,
		TokenType: "Bearer",
		ExpiresAt: expiresAt,
		IssuedAt:  time.Now(),
	}

	h.logger.WithRequestID(requestID).WithField("expires_at", expiresAt).Info("Token refreshed successfully")

	h.writeJSONResponse(w, response, http.StatusOK)
}

// GetPublicKey returns the JWT public key for token verification
func (h *AuthHandler) GetPublicKey(w http.ResponseWriter, r *http.Request) {
	publicKeyPEM, err := h.jwtManager.GetPublicKeyPEM()
	if err != nil {
		h.writeErrorResponse(w, "Failed to get public key", http.StatusInternalServerError, "")
		return
	}

	response := map[string]string{
		"public_key": publicKeyPEM,
		"algorithm":  "RS256",
	}

	h.writeJSONResponse(w, response, http.StatusOK)
}

// authenticateService validates service credentials (mock implementation)
func (h *AuthHandler) authenticateService(serviceID, apiKey string) bool {
	// In production, this would query your database
	// For demo purposes, we'll use some hardcoded values
	validServices := map[string]string{
		"user-service":    "user-api-key-123",
		"order-service":   "order-api-key-456",
		"payment-service": "payment-api-key-789",
		"gateway-service": "gateway-api-key-000",
	}

	expectedKey, exists := validServices[serviceID]
	return exists && expectedKey == apiKey
}

// Helper functions

func (h *AuthHandler) writeJSONResponse(w http.ResponseWriter, data interface{}, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(data)
}

func (h *AuthHandler) writeErrorResponse(w http.ResponseWriter, message string, statusCode int, traceID string) {
	errorResp := models.ErrorResponse{
		Error:   http.StatusText(statusCode),
		Message: message,
		Code:    statusCode,
		TraceID: traceID,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(errorResp)
}

func getClientIP(r *http.Request) string {
	// Check X-Forwarded-For header first (for load balancers/proxies)
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded != "" {
		// Take the first IP in case of multiple
		if commaIdx := strings.Index(forwarded, ","); commaIdx > 0 {
			return strings.TrimSpace(forwarded[:commaIdx])
		}
		return strings.TrimSpace(forwarded)
	}

	// Check X-Real-IP header
	realIP := r.Header.Get("X-Real-IP")
	if realIP != "" {
		return realIP
	}

	// Fall back to RemoteAddr
	return r.RemoteAddr
}
