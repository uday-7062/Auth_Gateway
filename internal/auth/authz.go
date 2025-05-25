package auth

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/harishrao17/auth-gateway/internal/models"
)

// AuthorizationEngine handles policy-based access control
type AuthorizationEngine struct {
	policies []models.AuthPolicy
}

// NewAuthorizationEngine creates a new authorization engine
func NewAuthorizationEngine() *AuthorizationEngine {
	return &AuthorizationEngine{
		policies: make([]models.AuthPolicy, 0),
	}
}

// LoadPolicies loads authorization policies
func (a *AuthorizationEngine) LoadPolicies(policies []models.AuthPolicy) {
	a.policies = policies
}

// Authorize checks if a request is authorized based on loaded policies
func (a *AuthorizationEngine) Authorize(req *models.AuthRequest, claims *models.CustomClaims) (*models.AuthResponse, error) {
	// Find matching policies
	matchingPolicies := a.findMatchingPolicies(req, claims)

	if len(matchingPolicies) == 0 {
		return &models.AuthResponse{
			Allowed: false,
			Reason:  "No matching policies found",
		}, nil
	}

	// Evaluate policies (DENY takes precedence over ALLOW)
	for _, policy := range matchingPolicies {
		if policy.Effect == "DENY" {
			// Check if conditions match
			if a.evaluateConditions(policy, req, claims) {
				return &models.AuthResponse{
					Allowed: false,
					Reason:  fmt.Sprintf("Access denied by policy: %s", policy.ID),
				}, nil
			}
		}
	}

	// Check for ALLOW policies
	for _, policy := range matchingPolicies {
		if policy.Effect == "ALLOW" {
			// Check if conditions match
			if a.evaluateConditions(policy, req, claims) {
				return &models.AuthResponse{
					Allowed: true,
					Reason:  fmt.Sprintf("Access granted by policy: %s", policy.ID),
				}, nil
			}
		}
	}

	return &models.AuthResponse{
		Allowed: false,
		Reason:  "No ALLOW policies matched",
	}, nil
}

// findMatchingPolicies finds policies that match the request
func (a *AuthorizationEngine) findMatchingPolicies(req *models.AuthRequest, claims *models.CustomClaims) []models.AuthPolicy {
	var matching []models.AuthPolicy

	for _, policy := range a.policies {
		// Check if policy is active
		if !policy.IsActive {
			continue
		}

		// Check service ID match
		if policy.ServiceID != "*" && policy.ServiceID != claims.ServiceID {
			continue
		}

		// Check resource match (supports wildcards)
		if !a.matchPattern(policy.Resource, req.Resource) {
			continue
		}

		// Check action match (supports wildcards)
		if !a.matchPattern(policy.Action, req.Action) {
			continue
		}

		matching = append(matching, policy)
	}

	return matching
}

// evaluateConditions evaluates policy conditions
func (a *AuthorizationEngine) evaluateConditions(policy models.AuthPolicy, req *models.AuthRequest, claims *models.CustomClaims) bool {
	if policy.Conditions == "" {
		return true // No conditions means always match
	}

	var conditions map[string]interface{}
	if err := json.Unmarshal([]byte(policy.Conditions), &conditions); err != nil {
		// If conditions are malformed, assume they don't match
		return false
	}

	return a.evaluateConditionMap(conditions, req, claims)
}

// evaluateConditionMap evaluates a map of conditions
func (a *AuthorizationEngine) evaluateConditionMap(conditions map[string]interface{}, req *models.AuthRequest, claims *models.CustomClaims) bool {
	for key, value := range conditions {
		switch key {
		case "roles":
			if !a.evaluateRoleCondition(value, claims.Roles) {
				return false
			}
		case "time_range":
			if !a.evaluateTimeCondition(value) {
				return false
			}
		case "client_ip":
			if !a.evaluateIPCondition(value, req.ClientIP) {
				return false
			}
		case "context":
			if !a.evaluateContextCondition(value, req.Context) {
				return false
			}
		default:
			// Unknown condition, skip
			continue
		}
	}

	return true
}

// evaluateRoleCondition checks if user has required roles
func (a *AuthorizationEngine) evaluateRoleCondition(condition interface{}, userRoles []string) bool {
	switch v := condition.(type) {
	case string:
		// Single role requirement
		return a.hasRole(userRoles, v)
	case []interface{}:
		// Multiple roles requirement (OR logic)
		for _, role := range v {
			if roleStr, ok := role.(string); ok {
				if a.hasRole(userRoles, roleStr) {
					return true
				}
			}
		}
		return false
	case map[string]interface{}:
		// Complex role logic
		if op, exists := v["operator"]; exists {
			roles, hasRoles := v["roles"].([]interface{})
			if !hasRoles {
				return false
			}

			switch op {
			case "AND":
				return a.hasAllRoles(userRoles, roles)
			case "OR":
				return a.hasAnyRole(userRoles, roles)
			}
		}
	}

	return false
}

// evaluateTimeCondition checks if current time is within allowed range
func (a *AuthorizationEngine) evaluateTimeCondition(condition interface{}) bool {
	// For now, always allow (implement time-based access control)
	// This would check business hours, maintenance windows, etc.
	return true
}

// evaluateIPCondition checks if client IP is allowed
func (a *AuthorizationEngine) evaluateIPCondition(condition interface{}, clientIP string) bool {
	switch v := condition.(type) {
	case string:
		// Simple IP or CIDR check
		return a.matchIP(v, clientIP)
	case []interface{}:
		// Multiple IPs/CIDRs
		for _, ip := range v {
			if ipStr, ok := ip.(string); ok {
				if a.matchIP(ipStr, clientIP) {
					return true
				}
			}
		}
	}

	return false
}

// evaluateContextCondition checks context values
func (a *AuthorizationEngine) evaluateContextCondition(condition interface{}, context map[string]string) bool {
	conditionMap, ok := condition.(map[string]interface{})
	if !ok {
		return false
	}

	for key, expectedValue := range conditionMap {
		actualValue, exists := context[key]
		if !exists {
			return false
		}

		if expectedValueStr, ok := expectedValue.(string); ok {
			if !a.matchPattern(expectedValueStr, actualValue) {
				return false
			}
		}
	}

	return true
}

// Helper functions

func (a *AuthorizationEngine) hasRole(userRoles []string, requiredRole string) bool {
	for _, role := range userRoles {
		if role == requiredRole {
			return true
		}
	}
	return false
}

func (a *AuthorizationEngine) hasAllRoles(userRoles []string, requiredRoles []interface{}) bool {
	for _, role := range requiredRoles {
		if roleStr, ok := role.(string); ok {
			if !a.hasRole(userRoles, roleStr) {
				return false
			}
		}
	}
	return true
}

func (a *AuthorizationEngine) hasAnyRole(userRoles []string, requiredRoles []interface{}) bool {
	for _, role := range requiredRoles {
		if roleStr, ok := role.(string); ok {
			if a.hasRole(userRoles, roleStr) {
				return true
			}
		}
	}
	return false
}

func (a *AuthorizationEngine) matchPattern(pattern, value string) bool {
	// Simple wildcard matching
	if pattern == "*" {
		return true
	}

	// Exact match
	if pattern == value {
		return true
	}

	// Prefix wildcard: "resource/*"
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(value, prefix)
	}

	// Suffix wildcard: "*/resource"
	if strings.HasPrefix(pattern, "*") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(value, suffix)
	}

	return false
}

func (a *AuthorizationEngine) matchIP(pattern, clientIP string) bool {
	// Simple IP matching (in production, use proper CIDR matching)
	if pattern == "*" || pattern == clientIP {
		return true
	}

	// Basic subnet matching (implement proper CIDR logic)
	if strings.Contains(pattern, "/") {
		// This is a simplified version - use net.ParseCIDR in production
		return strings.HasPrefix(clientIP, strings.Split(pattern, "/")[0][:3])
	}

	return false
}

// AddPolicy adds a new authorization policy
func (a *AuthorizationEngine) AddPolicy(policy models.AuthPolicy) {
	a.policies = append(a.policies, policy)
}

// RemovePolicy removes a policy by ID
func (a *AuthorizationEngine) RemovePolicy(policyID string) {
	for i, policy := range a.policies {
		if policy.ID == policyID {
			a.policies = append(a.policies[:i], a.policies[i+1:]...)
			break
		}
	}
}

// GetPolicies returns all loaded policies
func (a *AuthorizationEngine) GetPolicies() []models.AuthPolicy {
	return a.policies
}
