#!/usr/bin/env bash
set -euo pipefail
BASE_URL="${BASE_URL:-http://localhost:8080}"
PASSWORD="${DEMO_PASSWORD:-Hogsmeade123!}"

request_code() {
  curl -sS -o /tmp/hogsmeade_test_response.json -w '%{http_code}' "$@"
}
expect() {
  local expected="$1"; shift
  local got
  got="$(request_code "$@")"
  if [[ "$got" != "$expected" ]]; then
    echo "Expected HTTP $expected, got $got"
    cat /tmp/hogsmeade_test_response.json
    exit 1
  fi
}

expect 200 "$BASE_URL/api/v1/health"
expect 200 "$BASE_URL/api/v1/sections"
expect 200 "$BASE_URL/api/v1/items"

# Log in a demo customer, then verify account and order-list endpoints.
expect 200 -X POST "$BASE_URL/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"ivanov@hogsshop.example\",\"password\":\"$PASSWORD\"}"
USER_ID="11111111-1111-4111-8111-111111111103"
expect 200 "$BASE_URL/api/v1/account" -H "X-User-Id: $USER_ID"
expect 200 "$BASE_URL/api/v1/orders/my" -H "X-User-Id: $USER_ID"

# Place and cancel a small order; stock must be restored by cancellation.
expect 201 -X POST "$BASE_URL/api/v1/orders" -H 'Content-Type: application/json' \
  -H "X-User-Id: $USER_ID" \
  -d '{"itemId":"33333333-3333-4333-8333-333333333301","quantity":1}'
ORDER_ID="$(python3 -c 'import json; print(json.load(open("/tmp/hogsmeade_test_response.json"))["data"]["id"])')"
expect 200 -X POST "$BASE_URL/api/v1/orders/$ORDER_ID/cancel" -H "X-User-Id: $USER_ID"

# Operator can list all orders and move a new order through the allowed statuses.
expect 200 -X POST "$BASE_URL/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"operator@hogsshop.example\",\"password\":\"$PASSWORD\"}"
OPERATOR_ID="11111111-1111-4111-8111-111111111102"
expect 200 "$BASE_URL/api/v1/orders" -H "X-User-Id: $OPERATOR_ID"
expect 201 -X POST "$BASE_URL/api/v1/orders" -H 'Content-Type: application/json' \
  -H "X-User-Id: $OPERATOR_ID" \
  -d "{\"itemId\":\"33333333-3333-4333-8333-333333333301\",\"quantity\":1,\"accountId\":\"$USER_ID\"}"
ORDER_FOR_STATUS="$(python3 -c 'import json; print(json.load(open("/tmp/hogsmeade_test_response.json"))["data"]["id"])')"
expect 200 -X PATCH "$BASE_URL/api/v1/orders/$ORDER_FOR_STATUS/status" -H 'Content-Type: application/json' \
  -H "X-User-Id: $OPERATOR_ID" -d '{"status":"READY"}'
expect 200 -X PATCH "$BASE_URL/api/v1/orders/$ORDER_FOR_STATUS/status" -H 'Content-Type: application/json' \
  -H "X-User-Id: $OPERATOR_ID" -d '{"status":"COMPLETED"}'
expect 200 -X POST "$BASE_URL/api/v1/auth/logout" -H "X-User-Id: $OPERATOR_ID"

# Admin can see the operator list.
expect 200 -X POST "$BASE_URL/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"admin@hogsshop.example\",\"password\":\"$PASSWORD\"}"
ADMIN_ID="11111111-1111-4111-8111-111111111101"
expect 200 "$BASE_URL/api/v1/operators" -H "X-User-Id: $ADMIN_ID"
expect 200 -X POST "$BASE_URL/api/v1/auth/logout" -H "X-User-Id: $ADMIN_ID"

# Log out the customer to leave demo data in a clean session state.
expect 200 -X POST "$BASE_URL/api/v1/auth/logout" -H "X-User-Id: $USER_ID"

# Middleware: API-key protection and rate limiting.
expect 403 "$BASE_URL/api/v1/admin/test"
RATE_LIMIT_SEEN=0
for _ in $(seq 1 70); do
  CODE="$(request_code "$BASE_URL/api/v1/health")"
  if [[ "$CODE" == "429" ]]; then RATE_LIMIT_SEEN=1; break; fi
done
if [[ "$RATE_LIMIT_SEEN" != "1" ]]; then
  echo 'Expected HTTP 429 from rate limiter, but it was not observed.'
  exit 1
fi
echo 'Hogsmeade smoke tests passed.'
