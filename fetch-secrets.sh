#!/bin/bash
# Usage: source ./fetch-secrets.sh <environment>

ENV=$1
API_URL=${API_URL:-"http://localhost:8000"}
API_KEY=${API_KEY:-"my-readonly-secret"}

if [ -z "$ENV" ]; then
    echo "Usage: source ./fetch-secrets.sh <development|staging|production>"
    return 1 2>/dev/null || exit 1
fi

RESPONSE=$(curl -s -w "\n%{http_code}" -H "X-API-Key: $API_KEY" "$API_URL/secrets?environment=$ENV")
BODY=$(echo "$RESPONSE" | head -n -1)
STATUS=$(echo "$RESPONSE" | tail -n 1)

if [ "$STATUS" -ne 200 ]; then
    echo "Failed to fetch secrets. HTTP Status: $STATUS"
    return 1 2>/dev/null || exit 1
fi

# Extract key/value using jq and export them
while IFS="=" read -r key value; do
    export "$key=$value"
    echo "Exported $key"
done < <(echo "$BODY" | jq -r '.[] | "\(.key)=\(.value)"')
