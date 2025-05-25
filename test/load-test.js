// test/load-test.js
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

// Custom metrics
const errorRate = new Rate('errors');
const tokenGenerationTime = new Trend('token_generation_time');
const authorizationTime = new Trend('authorization_time');

// Test configuration
export const options = {
  stages: [
    { duration: '30s', target: 10 },   // Ramp up to 10 users
    { duration: '1m', target: 50 },    // Stay at 50 users
    { duration: '30s', target: 100 },  // Ramp up to 100 users
    { duration: '2m', target: 100 },   // Stay at 100 users
    { duration: '30s', target: 0 },    // Ramp down to 0 users
  ],
  thresholds: {
    http_req_duration: ['p(95)<500'], // 95% of requests must be below 500ms
    http_req_failed: ['rate<0.1'],    // Error rate must be below 10%
    errors: ['rate<0.1'],
  },
};

const BASE_URL = 'http://auth-gateway:8080/api/v1';

// Test data
const services = [
  { id: 'user-service', key: 'user-api-key-123' },
  { id: 'order-service', key: 'order-api-key-456' },
  { id: 'payment-service', key: 'payment-api-key-789' },
];

export function setup() {
  // Health check to ensure service is ready
  const healthResponse = http.get('http://auth-gateway:8080/health');
  check(healthResponse, {
    'health check status is 200': (r) => r.status === 200,
  });
  
  console.log('Load test setup complete');
  return { services };
}

export default function (data) {
  // Select random service
  const service = data.services[Math.floor(Math.random() * data.services.length)];
  
  // Test 1: Generate Token
  const tokenPayload = JSON.stringify({
    service_id: service.id,
    api_key: service.key,
  });

  const tokenParams = {
    headers: {
      'Content-Type': 'application/json',
    },
  };

  const tokenStart = Date.now();
  const tokenResponse = http.post(`${BASE_URL}/auth/token`, tokenPayload, tokenParams);
  const tokenDuration = Date.now() - tokenStart;
  
  tokenGenerationTime.add(tokenDuration);

  const tokenSuccess = check(tokenResponse, {
    'token generation status is 200': (r) => r.status === 200,
    'token is present': (r) => JSON.parse(r.body).token !== undefined,
  });

  if (!tokenSuccess) {
    errorRate.add(1);
    return;
  }

  const token = JSON.parse(tokenResponse.body).token;

  // Test 2: Validate Token
  const validateParams = {
    headers: {
      'Authorization': `Bearer ${token}`,
    },
  };

  const validateResponse = http.post(`${BASE_URL}/auth/validate`, '', validateParams);
  
  check(validateResponse, {
    'token validation status is 200': (r) => r.status === 200,
    'token is valid': (r) => JSON.parse(r.body).valid === true,
  });

  // Test 3: Authorization Check
  const resources = ['users/123', 'orders/456', 'payments/789', 'reports/sensitive'];
  const actions = ['read', 'write', 'delete'];
  
  const authPayload = JSON.stringify({
    service_id: service.id,
    resource: resources[Math.floor(Math.random() * resources.length)],
    action: actions[Math.floor(Math.random() * actions.length)],
  });

  const authParams = {
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${token}`,
    },
  };

  const authStart = Date.now();
  const authResponse = http.post(`${BASE_URL}/auth/authorize`, authPayload, authParams);
  const authDuration = Date.now() - authStart;
  
  authorizationTime.add(authDuration);

  const authSuccess = check(authResponse, {
    'authorization status is 200': (r) => r.status === 200,
    'authorization response has allowed field': (r) => 
      JSON.parse(r.body).allowed !== undefined,
  });

  if (!authSuccess) {
    errorRate.add(1);
  }

  // Test 4: Refresh Token (occasionally)
  if (Math.random() < 0.1) { // 10% of requests
    const refreshResponse = http.post(`${BASE_URL}/auth/refresh`, '', validateParams);
    
    check(refreshResponse, {
      'token refresh status is 200 or 400': (r) => 
        r.status === 200 || r.status === 400, // 400 is expected if token is not ready for refresh
    });
  }

  // Test 5: Health Check (occasionally)
  if (Math.random() < 0.05) { // 5% of requests
    const healthResponse = http.get('http://auth-gateway:8080/health');
    
    check(healthResponse, {
      'health check status is 200': (r) => r.status === 200,
    });
  }

  // Test 6: Metrics Endpoint (occasionally)
  if (Math.random() < 0.02) { // 2% of requests
    const metricsResponse = http.get('http://auth-gateway:9090/metrics');
    
    check(metricsResponse, {
      'metrics status is 200': (r) => r.status === 200,
    });
  }

  // Small delay between requests
  sleep(Math.random() * 0.5);
}

export function teardown(data) {
  console.log('Load test completed');
  console.log(`Tested ${data.services.length} different services`);
}

// Rate limiting test
export function rateLimitTest() {
  const service = services[0];
  const payload = JSON.stringify({
    service_id: service.id,
    api_key: service.key,
  });

  const params = {
    headers: {
      'Content-Type': 'application/json',
    },
  };

  console.log('Testing rate limiting...');
  
  // Make rapid requests to trigger rate limiting
  for (let i = 0; i < 200; i++) {
    const response = http.post(`${BASE_URL}/auth/token`, payload, params);
    
    if (response.status === 429) {
      console.log(`Rate limit triggered after ${i + 1} requests`);
      check(response, {
        'rate limit header present': (r) => r.headers['X-Ratelimit-Limit'] !== undefined,
        'retry after header present': (r) => r.headers['Retry-After'] !== undefined,
      });
      break;
    }
  }
}