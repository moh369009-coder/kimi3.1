# PentAGI Enterprise Payload & Exploit System

## Overview

This document describes the enterprise-grade payload generation and exploit capabilities added to PentAGI. The system provides automated payload generation, obfuscation, compilation, sandbox testing, and C2 integration similar to commercial tools like Penligent.ai and Cobalt Strike.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         PENTAGI ENTERPRISE                               │
├─────────────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌─────────────┐ │
│  │   Payload    │  │  Obfuscation │  │   Compiler   │  │   Sandbox   │ │
│  │  Generator   │──│    Engine    │──│   (Docker)   │──│   Testing   │ │
│  └──────────────┘  └──────────────┘  └──────────────┘  └─────────────┘ │
│         │                 │                 │                 │         │
│         └─────────────────┴─────────────────┴─────────────────┘         │
│                                    │                                    │
│                           ┌────────┴────────┐                          │
│                           │  C2 Integration │                          │
│                           │  (Metasploit,   │                          │
│                           │   Sliver, CS)   │                          │
│                           └─────────────────┘                          │
│                                    │                                    │
│                           ┌────────┴────────┐                          │
│                           │ Safety & Audit  │                          │
│                           │   Controller    │                          │
│                           └─────────────────┘                          │
└─────────────────────────────────────────────────────────────────────────┘
```

## Components

### 1. Database Schema (`backend/migrations/001_add_payload_tables.sql`)

**Tables Created:**
- `payloads` - Stores generated payloads with full context
- `payload_templates` - Reusable payload templates
- `c2_listeners` - C2 framework listener configurations
- `c2_implants` - Active implant sessions
- `sandbox_tests` - Sandbox test results
- `payload_audit_log` - Immutable audit trail
- `safety_policies` - Configurable safety policies

**Key Features:**
- UUID-based primary keys
- JSONB for flexible metadata
- GIN indexes for efficient queries
- Partitioning support for audit logs
- Trigger-based updated_at timestamps

### 2. Payload Generation Engine (`backend/pkg/payloads/`)

**Core Components:**

#### `generator.go`
- Main payload generation orchestrator
- LLM integration for code generation
- Template-based generation
- Async generation support
- Risk level calculation

```go
// Generate a payload
payload, err := generator.Generate(ctx, payloads.GenerateRequest{
    Vulnerability: vuln,
    Target: target,
    PayloadType: models.PayloadTypeReverseShell,
    Language: models.LanguagePython,
    ObfuscationLevel: models.ObfuscationMedium,
    ListenerHost: "10.0.0.1",
    ListenerPort: 4444,
})
```

#### `templates.go`
- Database-backed template storage
- Built-in templates for common payloads:
  - Bash/Python/PowerShell reverse shells
  - Web shells (PHP, JSP, ASPX)
  - Bind shells
  - C2 implants
- Template rendering with variable substitution

#### `prompts/generation.go`
- Sophisticated LLM prompts for payload generation
- Context-aware prompt engineering
- Language-specific optimizations
- Evasion technique integration

### 3. Obfuscation & Evasion Engine (`backend/pkg/obfuscator/`)

#### `engine.go`
Multi-level obfuscation system:

**Basic Level:**
- Variable name randomization
- Comment removal
- Whitespace obfuscation
- Basic string encoding

**Medium Level:**
- String encryption (AES-GCM)
- Dead code insertion
- Control flow flattening

**Advanced Level:**
- AMSI bypass (Windows)
- ETW bypass (Windows)
- Sleep obfuscation
- Sandbox evasion
- NTDLL unhooking
- Direct syscalls

#### `languages.go`
Language-specific obfuscators:
- Python obfuscator
- PowerShell obfuscator
- Bash obfuscator

### 4. Compilation & Weaponization (`backend/pkg/compiler/`)

#### `compiler.go`
Docker-based cross-compilation:
- Go (all platforms)
- C/C++ (GCC/Clang)
- C# (.NET)
- Rust

**Features:**
- Static linking
- Binary stripping
- UPX packing
- Cross-platform builds

#### `weaponizer.go`
Complete weaponization pipeline:
- Source code generation
- Obfuscation
- Cross-compilation
- Packaging (ZIP with README)
- Stager generation
- Dropper generation

### 5. Sandbox Validation (`backend/pkg/validator/`)

#### `sandbox.go`
Isolated testing environment:
- Docker-based sandbox containers
- Network isolation
- Process monitoring
- Network activity logging
- EDR detection analysis
- Callback verification

**Supported Profiles:**
- Ubuntu 20.04/22.04
- Debian 11
- CentOS 8
- Alpine Linux
- Windows Server 2019
- Windows 10 with Defender
- Windows with CrowdStrike

### 6. C2 Integration (`backend/pkg/c2/`)

#### `manager.go`
Unified C2 framework interface:
- Metasploit (via RPC)
- Sliver (via gRPC)
- Cobalt Strike (Aggressor scripts)
- Custom HTTPS

**Features:**
- Listener management
- Implant generation
- Session tracking
- Webhook catch-and-log

### 7. Safety & Governance (`backend/pkg/governance/`)

#### `safety.go`
Safety controller with policies:
- IP whitelist/blacklist
- Payload type blocking
- Time restrictions
- Risk-based approval
- CVSS threshold enforcement

#### Audit Logging
Comprehensive audit trail:
- All payload operations logged
- Immutable storage
- Compliance reporting
- Query and filtering

### 8. GraphQL API (`backend/pkg/graph/schema_extensions.graphqls`)

**Queries:**
- `payloads` - List payloads with filters
- `payload` - Get single payload
- `c2Listeners` - List C2 listeners
- `sandboxTests` - Get test results
- `auditLogs` - Query audit logs

**Mutations:**
- `generatePayload` - Generate new payload
- `testPayload` - Test in sandbox
- `obfuscatePayload` - Apply obfuscation
- `compilePayload` - Compile to binary
- `createC2Listener` - Create C2 listener

**Subscriptions:**
- `payloadGenerationProgress` - Real-time generation updates
- `sandboxTestProgress` - Test progress streaming
- `c2SessionUpdates` - Session events

### 9. Frontend Components (`frontend/src/components/payloads/`)

#### `PayloadLibrary.tsx`
- Grid view of payloads
- Filtering by type, OS, status
- Download buttons
- Test status indicators
- Quick actions menu

#### `PayloadBuilder.tsx`
- Step-by-step wizard:
  1. Select vulnerability
  2. Configure target
  3. Choose payload type
  4. Review & generate
- Obfuscation level slider
- Evasion technique selection
- C2 framework integration
- Business justification

### 10. Docker Infrastructure

#### `docker-compose.enterprise.yml`
Services:
- `pentagi` - Main application
- `postgres` - Database
- `neo4j` - Knowledge graph
- `payload-sandbox` - Isolated testing
- `cross-compiler` - Build environment
- `metasploit` - C2 framework
- `sliver` - C2 framework
- `c2-https` - Custom C2
- `webhook-catcher` - Callback handler

#### `docker/sandbox/`
- Dockerfile for sandbox environment
- `monitor.py` - Execution monitoring
- Network isolation
- Resource limits

## Usage

### Starting the Enterprise Stack

```bash
# Start core services
docker-compose up -d

# Start enterprise features
docker-compose -f docker-compose.enterprise.yml --profile enterprise up -d

# Start with C2 frameworks
docker-compose -f docker-compose.enterprise.yml --profile c2 up -d
```

### Generating a Payload

```graphql
mutation GeneratePayload {
  generatePayload(input: {
    vulnerabilityId: "CVE-2021-44228"
    targetId: "target-123"
    payloadType: REVERSE_SHELL
    language: "python"
    obfuscationLevel: MEDIUM
    listenerHost: "10.0.0.1"
    listenerPort: 4444
    evasionRequirements: [SLEEP_OBFUSCATION]
    justification: "Authorized penetration test for client XYZ"
  }) {
    id
    status
    riskLevel
  }
}
```

### Testing a Payload

```graphql
mutation TestPayload {
  testPayload(
    id: "payload-uuid"
    profile: "ubuntu-20.04"
    edrType: "defender"
  ) {
    id
    status
    detectedByEdr
    callbackReceived
  }
}
```

### Creating a C2 Listener

```graphql
mutation CreateListener {
  createC2Listener(input: {
    name: "HTTPS Listener"
    framework: CUSTOM
    type: "https"
    host: "0.0.0.0"
    port: 8443
  }) {
    id
    status
    stagerCode
  }
}
```

## Security Considerations

### Safety Controls
1. **IP Whitelisting** - Only allow private IP ranges
2. **Payload Type Blocking** - Worm payloads disabled
3. **Risk Approval** - Critical exploits require approval
4. **Audit Logging** - All actions logged immutably
5. **Sandbox Isolation** - Tests run in isolated containers

### Best Practices
- Always provide business justification
- Test payloads in sandbox before use
- Use appropriate obfuscation for target environment
- Monitor audit logs regularly
- Keep C2 frameworks updated

## Testing Scenarios

### 1. Reverse Shell Generation
```bash
# Generate Python reverse shell
curl -X POST http://localhost:8080/graphql \
  -H "Content-Type: application/json" \
  -d '{
    "query": "mutation { generatePayload(input: {vulnerabilityId: \"CVE-2021-44228\", targetId: \"test\", payloadType: REVERSE_SHELL, language: \"python\", obfuscationLevel: BASIC, listenerHost: \"10.0.0.1\", listenerPort: 4444, justification: \"Test\"}) { id status } }"
  }'
```

### 2. Sandbox Testing
```bash
# Test generated payload
curl -X POST http://localhost:8080/graphql \
  -H "Content-Type: application/json" \
  -d '{
    "query": "mutation { testPayload(id: \"payload-id\", profile: \"ubuntu-20.04\") { id status detectedByEdr callbackReceived } }"
  }'
```

### 3. Obfuscation Levels
- **None** - Raw code, easily detected
- **Basic** - Variable renaming, comment removal
- **Medium** - String encryption, dead code
- **Advanced** - AMSI/ETW bypass, direct syscalls

## Development

### Adding a New Payload Template

1. Create template in database:
```sql
INSERT INTO payload_templates (
  name, description, payload_type, language,
  template_code, variables, supported_os, tags
) VALUES (
  'custom_reverse_shell',
  'Custom reverse shell',
  'reverse_shell',
  'python',
  '#!/usr/bin/env python3\nimport socket...',
  '["LHOST", "LPORT"]',
  ARRAY['linux', 'windows'],
  ARRAY['custom', 'python']
);
```

### Adding a New Evasion Technique

1. Add technique to `obfuscator/engine.go`:
```go
func (e *Engine) addCustomEvasion(code string) (string, error) {
    // Implementation
    return code, nil
}
```

2. Register in `AddEvasion` method

### Adding C2 Integration

1. Implement `Integration` interface in `c2/`:
```go
type CustomC2 struct{}

func (c *CustomC2) GenerateListener(config ListenerConfig) (string, error) {
    // Implementation
}
```

2. Register in manager

## Troubleshooting

### Common Issues

**Payload generation fails:**
- Check LLM API connectivity
- Verify template exists
- Review logs: `docker logs pentagi`

**Sandbox test timeout:**
- Increase timeout in config
- Check sandbox container resources
- Verify network connectivity

**C2 listener fails:**
- Check port availability
- Verify framework credentials
- Review framework logs

## License

This extension follows the same license as PentAGI. Use responsibly and only for authorized security testing.

## Support

For issues and feature requests, please use the GitHub issue tracker.
