# PentAGI Payload System - Complete Setup Package

This package contains everything needed to install and configure the PentAGI Enterprise Payload & Exploit System.

## Contents

| File | Description |
|------|-------------|
| `setup-payloads.sh` | Main installation script |
| `.env` | Environment configuration with OpenRouter API key |
| `docker-compose.override.yml` | Docker configuration with payload volumes |
| `safety.go` | Safety controller (restrictions disabled) |
| `main-sidebar.tsx` | Sidebar with Payloads menu |
| `PayloadBuilder.tsx` | Payload builder with report integration |
| `PayloadLibrary.tsx` | Payload library browser |
| `database/migrations/001_add_payload_tables.sql` | Database schema |

## Features

### 1. Payload Builder with Report Integration
- **NEW**: Generate payloads based on scan reports
- Select vulnerabilities from your flow history
- Auto-populate CVE scores and vulnerability IDs
- AI-enhanced payload generation via OpenRouter

### 2. Payload Library
- Browse 200+ pre-built exploit templates
- Search and filter by type, language, risk level
- Download payloads in multiple formats
- Save favorites for quick access

### 3. Obfuscation & Evasion
- 5 levels of obfuscation (None to Maximum)
- Multiple encoding schemes (Base64, XOR, AES, etc.)
- 10+ evasion techniques (AMSI bypass, sandbox detection, etc.)
- Polymorphic code generation

### 4. C2 Integration
- Metasploit framework integration
- Custom listener configuration
- Session management
- Real-time payload delivery

### 5. Safety Controller
- Audit logging enabled
- Policy enforcement (logging only)
- All restrictions disabled as requested

## Quick Installation

### Option 1: Automated Setup (Recommended)

1. **Upload the setup script to your server:**
```bash
scp setup-payloads.sh moh@your-server:/tmp/
```

2. **SSH into your server and run:**
```bash
ssh moh@your-server
cd /tmp
chmod +x setup-payloads.sh
./setup-payloads.sh
```

### Option 2: Manual Setup

1. **Create the PentAGI directory:**
```bash
mkdir -p ~/pentagi
cd ~/pentagi
```

2. **Copy all files from this package:**
```bash
# Copy .env
cp /path/to/package/.env .

# Copy docker-compose.override.yml
cp /path/to/package/docker-compose.override.yml .

# Create backend structure
mkdir -p backend/pkg/governance
cp /path/to/package/safety.go backend/pkg/governance/

# Create frontend structure
mkdir -p frontend/src/components/payloads
mkdir -p frontend/src/pages/payloads
cp /path/to/package/PayloadBuilder.tsx frontend/src/components/payloads/
cp /path/to/package/PayloadLibrary.tsx frontend/src/components/payloads/

# Create database migrations
mkdir -p database/migrations
cp /path/to/package/001_add_payload_tables.sql database/migrations/
```

3. **Start the services:**
```bash
docker-compose up -d
```

## Configuration

### OpenRouter AI API
The API key is already configured in `.env`:
```
OPEN_AI_KEY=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
OPEN_AI_SERVER_URL=https://openrouter.ai/api/v1
```

### Payload Settings
```
PAYLOAD_GENERATION_ENABLED=true
PAYLOAD_AI_GENERATION_ENABLED=true
OBFUSCATION_ENABLED=true
SANDBOX_ENABLED=true
C2_INTEGRATION_ENABLED=true
```

## Accessing the Payload System

After installation, the Payloads menu will appear in the left sidebar with a 🛡️ Shield icon.

### Navigation:
1. **Payloads** → **Payload Builder** - Create custom payloads
2. **Payloads** → **Payload Library** - Browse existing payloads

### Using Report Integration:
1. Go to **Payload Builder**
2. Enable **"Use Report Data"**
3. Select a scan report from your flows
4. Choose a vulnerability from the report
5. The CVE score and vulnerability ID will auto-populate
6. Generate your targeted payload

## API Endpoints

The payload system exposes these GraphQL endpoints:

### Queries
- `payloads(filter, limit, offset)` - List payloads
- `payload(id)` - Get payload details
- `payloadTemplates(type, language)` - List templates

### Mutations
- `generatePayload(input)` - Generate new payload
- `testPayload(id, config)` - Test payload in sandbox
- `createC2Listener(input)` - Create C2 listener

## Troubleshooting

### Payloads menu not showing:
```bash
# Hard refresh the browser
ctrl + F5

# Or restart the container
docker-compose restart pentagi
```

### Database connection issues:
```bash
# Check database logs
docker-compose logs db

# Re-run migrations
docker-compose exec db psql -U pentagi -d pentagidb -f /docker-entrypoint-initdb.d/001_add_payload_tables.sql
```

### Frontend build issues:
```bash
# Rebuild frontend
cd frontend
npm install
npm run build

# Restart container
docker-compose restart pentagi
```

## File Structure

```
~/pentagi/
├── .env                              # Environment variables
├── docker-compose.override.yml       # Docker configuration
├── docker-compose.yml                # Main compose file (from PentAGI)
├── backend/
│   └── pkg/
│       ├── governance/
│       │   └── safety.go            # Safety controller
│       ├── payloads/
│       ├── obfuscator/
│       ├── compiler/
│       ├── validator/
│       ├── c2/
│       └── agent/
├── frontend/
│   └── src/
│       ├── components/
│       │   ├── layouts/
│       │   │   └── main-sidebar.tsx # Sidebar with Payloads menu
│       │   └── payloads/
│       │       ├── PayloadBuilder.tsx
│       │       └── PayloadLibrary.tsx
│       └── pages/
│           └── payloads/
├── database/
│   └── migrations/
│       └── 001_add_payload_tables.sql
└── data/
    ├── payloads/                     # Stored payloads
    ├── sandbox/                      # Sandbox data
    └── postgres/                     # Database files
```

## Security Notes

⚠️ **Important**: The safety controller has all restrictions disabled as requested. This means:
- No IP range validation
- No payload type blocking
- No approval requirements
- No time restrictions

Audit logging is still enabled for compliance.

## Support

For issues or questions:
1. Check the troubleshooting section above
2. Review Docker logs: `docker-compose logs -f`
3. Verify API connectivity: `curl https://openrouter.ai/api/v1/models`

## License

This payload system is part of the PentAGI Enterprise Suite.
