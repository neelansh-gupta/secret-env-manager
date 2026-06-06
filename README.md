# .env Secrets Manager

A secure REST API replacing `.env` files with encrypted-at-rest secrets, environment isolation, and role-based access control.

## Setup & Running

1. **Generate a Master Encryption Key:**
   ```bash
   openssl rand -base64 32
   ```
2. **Update Configuration:**
   Place the generated key in `docker-compose.yml` under `MASTER_ENCRYPTION_KEY`. Ensure `jq` is installed on your machine if you plan to use the `fetch-secrets.sh` script.
3. **Build and Start:**
   ```bash
   docker-compose up --build -d
   ```
   *(Note: The database will automatically initialize, and API keys will be seeded on startup).*

### Seeding Custom API Keys
The application uses a `seed.py` script that runs automatically on startup. It looks for the following environment variables in `docker-compose.yml` to seed the initial database:
- `SEED_READONLY_KEY`
- `SEED_READWRITE_KEY`
- `SEED_ADMIN_KEY`

You can change these values in the `docker-compose.yml` file before your first run to securely set your own starting keys.

## Interactive API Documentation
Once the server is running, you can view the auto-generated interactive Swagger UI by visiting:
👉 **http://localhost:8000/docs**

Here you can view all endpoint schemas and test API calls directly from your browser (click "Authorize" at the top right to input an API key).

## Example API Usage

**1. Create a Secret (Requires `readwrite` or `admin`)**
```bash
curl -X POST http://localhost:8000/secrets \
  -H "X-API-Key: my-readwrite-secret" \
  -H "Content-Type: application/json" \
  -d '{"key": "DB_PASSWORD", "value": "s3cr3t", "environment": "production"}'
```

**2. Retrieve a Secret (Requires `readonly`, `readwrite`, or `admin`)**
```bash
curl -X GET "http://localhost:8000/secrets/DB_PASSWORD?environment=production" \
  -H "X-API-Key: my-readonly-secret"
```

**3. Delete a Secret**
```bash
curl -X DELETE "http://localhost:8000/secrets/DB_PASSWORD?environment=production" \
  -H "X-API-Key: my-readwrite-secret"
```

**4. View Audit Logs (Requires `admin`)**
```bash
curl -X GET http://localhost:8000/admin/audit \
  -H "X-API-Key: my-admin-secret"
```

**5. Rotate Master Key (Requires `admin`)**
```bash
curl -X POST http://localhost:8000/admin/rotate-master-key \
  -H "X-API-Key: my-admin-secret" \
  -H "Content-Type: application/json" \
  -d '{"new_master_key": "<NEW_32_BYTE_BASE64_KEY>"}'
```

## Exporting Secrets to the Shell (Replacing .env)
The project includes a bash script to fetch secrets for a specific environment and export them directly into your active terminal session.

1. Make the script executable (one-time setup):
   ```bash
   chmod +x fetch-secrets.sh
   ```
2. Run the script using `source` to apply variables to your current session:
   ```bash
   source ./fetch-secrets.sh development
   ```
3. Verify the secrets are loaded:
   ```bash
   echo $DB_PASSWORD
   ```
