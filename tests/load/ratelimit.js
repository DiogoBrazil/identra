// Grafana k6 local load & rate-limiting validation script for Identra behind Caddy
// (2 Identra replicas + PostgreSQL 19). Run exclusively against a local/authorized topology:
//
//   k6 run --insecure-skip-tls-verify \
//     -e BASE_URL=https://sso.identra.test:8443 \
//     -e REALM=<provisioned-realm-slug> \
//     tests/load/ratelimit.js

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';

const BASE_URL = __ENV.BASE_URL || 'https://sso.identra.test:8443';
const REALM = __ENV.REALM || 'demo';

const rateLimited429 = new Counter('identra_429_responses');
const validRetryAfter = new Rate('identra_429_valid_retry_after');
const serverErrors5xx = new Counter('identra_5xx_responses');
const globalBruteBlocked = new Counter('identra_global_bruteforce_429');

const discoveryDuration = new Trend('identra_discovery_duration', true);
const tokenDuration = new Trend('identra_token_duration', true);
const loginDuration = new Trend('identra_login_duration', true);

export const options = {
  // Include med (p50), p(95) and p(99) explicitly in the k6 summary output.
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max', 'count'],
  scenarios: {
    // 1. Public OIDC discovery steady load (verifies generous public.read & low p50/p95/p99).
    public_discovery: {
      executor: 'constant-arrival-rate',
      rate: 30,
      timeUnit: '1s',
      duration: '20s',
      preAllocatedVUs: 10,
      maxVUs: 40,
      exec: 'publicDiscovery',
    },
    // 2. OIDC /token ramp pushing above aggregate 2-instance IP/client rate (100 req/s, 600 burst)
    //    to verify HTTP 429 + dynamic Retry-After >= 1 and smooth recovery as traffic eases.
    token_ramp: {
      executor: 'ramping-arrival-rate',
      startRate: 40,
      timeUnit: '1s',
      preAllocatedVUs: 40,
      maxVUs: 120,
      stages: [
        { target: 240, duration: '8s' },
        { target: 240, duration: '10s' },
        { target: 30, duration: '8s' },
      ],
      exec: 'tokenEndpointProbe',
    },
    // 3. Global PostgreSQL 19 login-failure enforcement across 2 round-robin Identra instances:
    //    8 sequential bad attempts against one identifier -> first 5 reach verification, 6..8 hit 429.
    global_bruteforce_shared: {
      executor: 'per-vu-iterations',
      vus: 1,
      iterations: 8,
      startTime: '2s',
      exec: 'globalBruteForceProbe',
    },
    // 4. NAT/CGNAT distinct-user login traffic sharing the same client IP while scenario 3 is blocked:
    //    proves distinct identifiers on the same NAT IP are NOT falsely blocked by scenario 3.
    nat_distinct_users: {
      executor: 'constant-arrival-rate',
      rate: 4,
      timeUnit: '1s',
      duration: '15s',
      startTime: '4s',
      preAllocatedVUs: 8,
      maxVUs: 24,
      exec: 'natDistinctUserLogin',
    },
  },
  thresholds: {
    identra_5xx_responses: ['count==0'],
    identra_429_responses: ['count>0'],
    identra_429_valid_retry_after: ['rate==1.0'],
    identra_global_bruteforce_429: ['count==3'],
    identra_discovery_duration: ['p(95)<150', 'p(99)<300'],
    identra_token_duration: ['p(95)<250', 'p(99)<500'],
  },
};

function extractCSRF(html) {
  const m = html.match(/name="_csrf"\s+value="([^"]+)"/);
  return m ? m[1] : '';
}

export function publicDiscovery() {
  const res = http.get(`${BASE_URL}/realms/${REALM}/.well-known/openid-configuration`);
  discoveryDuration.add(res.timings.duration);
  if (res.status >= 500) {
    serverErrors5xx.add(1);
  }
  check(res, {
    'discovery status 200': (r) => r.status === 200,
  });
}

export function tokenEndpointProbe() {
  const res = http.post(
    `${BASE_URL}/realms/${REALM}/token`,
    'grant_type=client_credentials',
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
  );
  tokenDuration.add(res.timings.duration);
  if (res.status >= 500) {
    serverErrors5xx.add(1);
  }
  if (res.status === 429) {
    rateLimited429.add(1);
    const ra = parseInt(res.headers['Retry-After'] || '0', 10);
    validRetryAfter.add(ra >= 1);
    check(res, {
      'token 429 includes Retry-After >= 1': () => ra >= 1,
      'token 429 OAuth error temporarily_unavailable': (r) => r.body.includes('temporarily_unavailable'),
    });
  }
}

const bruteTarget = `k6-brute-${Date.now()}@load.test`;

export function globalBruteForceProbe() {
  const loginURL = `${BASE_URL}/realms/${REALM}/login`;
  const page = http.get(loginURL);
  if (page.status >= 500) {
    serverErrors5xx.add(1);
    return;
  }
  const csrf = extractCSRF(page.body);
  const res = http.post(
    loginURL,
    { _csrf: csrf, identifier: bruteTarget, password: 'wrong-password-k6-12345' },
    { redirects: 0 },
  );
  loginDuration.add(res.timings.duration);
  if (res.status >= 500) {
    serverErrors5xx.add(1);
  }
  if (res.status === 429) {
    globalBruteBlocked.add(1);
    rateLimited429.add(1);
    const ra = parseInt(res.headers['Retry-After'] || '0', 10);
    validRetryAfter.add(ra >= 1);
    check(res, {
      'login 429 includes Retry-After >= 1': () => ra >= 1,
    });
  }
  sleep(0.05);
}

export function natDistinctUserLogin() {
  const loginURL = `${BASE_URL}/realms/${REALM}/login`;
  const page = http.get(loginURL);
  if (page.status >= 500) {
    serverErrors5xx.add(1);
    return;
  }
  const csrf = extractCSRF(page.body);
  const uniq = `nat-user-${__VU}-${__ITER}@load.test`;
  const res = http.post(
    loginURL,
    { _csrf: csrf, identifier: uniq, password: 'some-password-123456' },
    { redirects: 0 },
  );
  loginDuration.add(res.timings.duration);
  if (res.status >= 500) {
    serverErrors5xx.add(1);
  }
  check(res, {
    'NAT distinct user NOT blocked by 429': (r) => r.status !== 429 && r.status < 500,
  });
}
