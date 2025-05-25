package middleware

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/harishrao17/auth-gateway/internal/models"
	"github.com/harishrao17/auth-gateway/pkg/logger"
)

// RateLimiter handles rate limiting for requests
type RateLimiter struct {
	limiters map[string]*rate.Limiter
	mu       sync.RWMutex
	rate     rate.Limit
	burst    int
	logger   *logger.Logger
}

// NewRateLimiter creates a new rate limiter
func NewRateLimiter(requestsPerMinute int, burst int, log *logger.Logger) *RateLimiter {
	return &RateLimiter{
		limiters: make(map[string]*rate.Limiter),
		rate:     rate.Limit(float64(requestsPerMinute) / 60.0), // Convert per minute to per second
		burst:    burst,
		logger:   log,
	}
}

// getLimiter gets or creates a rate limiter for a specific key
func (rl *RateLimiter) getLimiter(key string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	limiter, exists := rl.limiters[key]
	if !exists {
		limiter = rate.NewLimiter(rl.rate, rl.burst)
		rl.limiters[key] = limiter
	}

	return limiter
}

// Allow checks if a request should be allowed
func (rl *RateLimiter) Allow(key string) bool {
	limiter := rl.getLimiter(key)
	return limiter.Allow()
}

// GetRateLimitInfo gets current rate limit information for a key
func (rl *RateLimiter) GetRateLimitInfo(key string) *models.RateLimitInfo {
	limiter := rl.getLimiter(key)

	// Calculate remaining tokens (approximate)
	tokens := int(limiter.Tokens())
	remaining := tokens
	if remaining < 0 {
		remaining = 0
	}

	return &models.RateLimitInfo{
		Key:       key,
		Limit:     rl.burst,
		Remaining: remaining,
		ResetTime: time.Now().Add(time.Minute), // Approximate reset time
	}
}

// Middleware returns HTTP middleware for rate limiting
func (rl *RateLimiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Generate rate limit key based on client IP and service ID
			key := rl.generateKey(r)

			if !rl.Allow(key) {
				rl.handleRateLimitExceeded(w, r, key)
				return
			}

			// Add rate limit headers
			info := rl.GetRateLimitInfo(key)
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(info.Limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(info.Remaining))
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(info.ResetTime.Unix(), 10))

			next.ServeHTTP(w, r)
		})
	}
}

// generateKey generates a unique key for rate limiting
func (rl *RateLimiter) generateKey(r *http.Request) string {
	// Use client IP as primary key
	clientIP := getClientIP(r)

	// Add service ID if available in headers
	serviceID := r.Header.Get("X-Service-ID")
	if serviceID != "" {
		return fmt.Sprintf("%s:%s", clientIP, serviceID)
	}

	return clientIP
}

// handleRateLimitExceeded handles when rate limit is exceeded
func (rl *RateLimiter) handleRateLimitExceeded(w http.ResponseWriter, r *http.Request, key string) {
	info := rl.GetRateLimitInfo(key)

	// Log rate limit hit
	rl.logger.WithFields(map[string]interface{}{
		"client_ip":  getClientIP(r),
		"service_id": r.Header.Get("X-Service-ID"),
		"path":       r.URL.Path,
		"key":        key,
		"limit":      info.Limit,
		"remaining":  info.Remaining,
	}).Warn("Rate limit exceeded")

	// Set rate limit headers
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(info.Limit))
	w.Header().Set("X-RateLimit-Remaining", "0")
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(info.ResetTime.Unix(), 10))
	w.Header().Set("Retry-After", "60") // Tell client to retry after 60 seconds

	// Return 429 Too Many Requests
	http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
}

// getClientIP extracts the client IP from the request
func getClientIP(r *http.Request) string {
	// Check X-Forwarded-For header first (for load balancers/proxies)
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded != "" {
		// Take the first IP in case of multiple
		if idx := len(forwarded); idx > 0 {
			if commaIdx := 0; commaIdx < idx {
				for i, char := range forwarded {
					if char == ',' {
						commaIdx = i
						break
					}
				}
				if commaIdx > 0 {
					return forwarded[:commaIdx]
				}
			}
			return forwarded
		}
	}

	// Check X-Real-IP header
	realIP := r.Header.Get("X-Real-IP")
	if realIP != "" {
		return realIP
	}

	// Fall back to RemoteAddr
	return r.RemoteAddr
}

// CleanupStaleEntries removes old limiters to prevent memory leaks
func (rl *RateLimiter) CleanupStaleEntries() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	// In a production system, you'd want to track last access time
	// and remove limiters that haven't been used recently
	// For now, we'll implement a simple cleanup based on tokens
	for key, limiter := range rl.limiters {
		// If limiter has been idle and has full tokens, consider removing it
		if limiter.Tokens() >= float64(rl.burst) {
			// This is a simplified cleanup - in production, use proper timestamp tracking
			delete(rl.limiters, key)
		}
	}
}

// StartCleanupWorker starts a background worker to clean up stale entries
func (rl *RateLimiter) StartCleanupWorker(interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			rl.CleanupStaleEntries()
		}
	}()
}
