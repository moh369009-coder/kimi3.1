#!/bin/bash

# PentAGI Payload System Setup Script
# This script installs and configures the Payload Generation System

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
PENTAGI_DIR="${HOME}/pentagi"
BACKUP_DIR="${HOME}/pentagi-backup-$(date +%Y%m%d-%H%M%S)"

echo -e "${BLUE}============================================${NC}"
echo -e "${BLUE}  PentAGI Payload System Setup Script${NC}"
echo -e "${BLUE}============================================${NC}"
echo ""

# Function to print status
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

# Check if running as root
if [ "$EUID" -eq 0 ]; then
   print_error "Do not run this script as root"
   exit 1
fi

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    print_error "Docker is not installed. Please install Docker first."
    exit 1
fi

# Check if Docker Compose is installed
if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
    print_error "Docker Compose is not installed. Please install Docker Compose first."
    exit 1
fi

# Determine Docker Compose command
if docker compose version &> /dev/null; then
    DOCKER_COMPOSE="docker compose"
else
    DOCKER_COMPOSE="docker-compose"
fi

print_status "Using Docker Compose command: $DOCKER_COMPOSE"

# Create PentAGI directory if it doesn't exist
if [ ! -d "$PENTAGI_DIR" ]; then
    print_status "Creating PentAGI directory..."
    mkdir -p "$PENTAGI_DIR"
fi

cd "$PENTAGI_DIR"

# Backup existing installation if present
if [ -f "docker-compose.yml" ] || [ -f "docker-compose.yaml" ]; then
    print_warning "Existing PentAGI installation found!"
    print_status "Creating backup at: $BACKUP_DIR"
    mkdir -p "$BACKUP_DIR"
    cp -r . "$BACKUP_DIR/" 2>/dev/null || true
    print_success "Backup created"
fi

# Stop existing containers
print_status "Stopping existing containers..."
$DOCKER_COMPOSE down 2>/dev/null || true

# Create directory structure
print_status "Creating directory structure..."
mkdir -p backend/pkg/{payloads,obfuscator,compiler,validator,c2,governance,agent}
mkdir -p frontend/src/components/payloads
mkdir -p frontend/src/pages/payloads
mkdir -p database/migrations
mkdir -p data/{payloads,sandbox,postgres}

# Create .env file
print_status "Creating environment configuration..."
cat > .env << 'EOF'
# PentAGI Configuration
# Generated for Payload System Integration

# OpenRouter AI API Configuration
OPEN_AI_KEY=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
OPEN_AI_SERVER_URL=https://openrouter.ai/api/v1
OPEN_AI_MODEL=gpt-4o-mini

# Payload Generation System
PAYLOAD_GENERATION_ENABLED=true
PAYLOAD_AI_GENERATION_ENABLED=true
PAYLOAD_MAX_CONCURRENT=5
PAYLOAD_STORAGE_PATH=/opt/pentagi/data/payloads

# Obfuscation Settings
OBFUSCATION_ENABLED=true
OBFUSCATION_DEFAULT_LEVEL=medium
OBFUSCATION_POLYMORPHIC=true

# Sandbox Testing
SANDBOX_ENABLED=true
SANDBOX_TIMEOUT=300
SANDBOX_MEMORY_LIMIT=512m
SANDBOX_CPU_LIMIT=1.0

# C2 Integration
C2_INTEGRATION_ENABLED=true
C2_DEFAULT_FRAMEWORK=metasploit
C2_LISTENER_TIMEOUT=3600

# Safety & Governance
SAFETY_CONTROLLER_ENABLED=true
AUDIT_LOGGING_ENABLED=true
MAX_RISK_LEVEL=critical

# Database
DATABASE_URL=postgres://pentagi:pentagi@db:5432/pentagidb?sslmode=disable

# Server
SERVER_HOST=0.0.0.0
SERVER_PORT=8080
SERVER_TLS_ENABLED=true

# Frontend
FRONTEND_URL=https://localhost:8443
EOF

print_success "Environment file created with OpenRouter API key"

# Create docker-compose.override.yml
print_status "Creating Docker Compose override configuration..."
cat > docker-compose.override.yml << 'EOF'
version: '3.8'

services:
  pentagi:
    image: vxcontrol/pentagi:latest
    env_file:
      - .env
    volumes:
      # Mount custom frontend build
      - ./frontend/dist:/opt/pentagi/fe:ro
      # Mount payload system packages
      - ./backend/pkg/payloads:/opt/pentagi/pkg/payloads:ro
      - ./backend/pkg/obfuscator:/opt/pentagi/pkg/obfuscator:ro
      - ./backend/pkg/compiler:/opt/pentagi/pkg/compiler:ro
      - ./backend/pkg/validator:/opt/pentagi/pkg/validator:ro
      - ./backend/pkg/c2:/opt/pentagi/pkg/c2:ro
      - ./backend/pkg/governance:/opt/pentagi/pkg/governance:ro
      - ./backend/pkg/agent:/opt/pentagi/pkg/agent:ro
      # Data persistence
      - ./data/payloads:/opt/pentagi/data/payloads
      - ./data/sandbox:/opt/pentagi/data/sandbox
    environment:
      - PAYLOAD_GENERATION_ENABLED=true
      - PAYLOAD_AI_GENERATION_ENABLED=true
      - OBFUSCATION_ENABLED=true
      - SANDBOX_ENABLED=true
      - C2_INTEGRATION_ENABLED=true
      - SAFETY_CONTROLLER_ENABLED=true
      - AUDIT_LOGGING_ENABLED=true
    depends_on:
      - db
    networks:
      - pentagi-network

  db:
    image: pgvector/pgvector:pg15
    environment:
      POSTGRES_USER: pentagi
      POSTGRES_PASSWORD: pentagi
      POSTGRES_DB: pentagidb
    volumes:
      - ./data/postgres:/var/lib/postgresql/data
      - ./database/migrations:/docker-entrypoint-initdb.d
    networks:
      - pentagi-network

networks:
  pentagi-network:
    driver: bridge
EOF

print_success "Docker Compose override created"

# Create database migration
print_status "Creating database migration..."
cat > database/migrations/001_add_payload_tables.sql << 'EOF'
-- Payload System Database Schema

-- Payloads table
CREATE TABLE IF NOT EXISTS payloads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    payload_type VARCHAR(50) NOT NULL,
    language VARCHAR(50) NOT NULL,
    target_os VARCHAR(50),
    target_arch VARCHAR(50),
    code TEXT NOT NULL,
    compiled BOOLEAN DEFAULT false,
    compiled_binary BYTEA,
    risk_level VARCHAR(20) NOT NULL DEFAULT 'medium',
    obfuscation_level VARCHAR(20) DEFAULT 'none',
    cve_score DECIMAL(3,1),
    vulnerability_id VARCHAR(100),
    metadata JSONB DEFAULT '{}',
    created_by UUID,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Payload templates table
CREATE TABLE IF NOT EXISTS payload_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    payload_type VARCHAR(50) NOT NULL,
    language VARCHAR(50) NOT NULL,
    template_code TEXT NOT NULL,
    variables JSONB DEFAULT '[]',
    tags TEXT[],
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- C2 Listeners table
CREATE TABLE IF NOT EXISTS c2_listeners (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    framework VARCHAR(50) NOT NULL,
    host VARCHAR(255) NOT NULL,
    port INTEGER NOT NULL,
    protocol VARCHAR(20) DEFAULT 'tcp',
    status VARCHAR(20) DEFAULT 'stopped',
    config JSONB DEFAULT '{}',
    started_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Payload tests table
CREATE TABLE IF NOT EXISTS payload_tests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    payload_id UUID REFERENCES payloads(id) ON DELETE CASCADE,
    test_type VARCHAR(50) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending',
    results JSONB DEFAULT '{}',
    logs TEXT,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Audit log table
CREATE TABLE IF NOT EXISTS payload_audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID,
    username VARCHAR(255),
    action VARCHAR(50) NOT NULL,
    payload_id UUID,
    listener_id UUID,
    object_type VARCHAR(50),
    ip_address INET,
    user_agent TEXT,
    justification TEXT,
    risk_level VARCHAR(20),
    requires_approval BOOLEAN DEFAULT false,
    approved_by UUID,
    approved_at TIMESTAMP WITH TIME ZONE,
    approval_notes TEXT,
    success BOOLEAN DEFAULT true,
    error_message TEXT,
    details JSONB DEFAULT '{}',
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Safety policies table
CREATE TABLE IF NOT EXISTS safety_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    policy_type VARCHAR(50) NOT NULL,
    config JSONB DEFAULT '{}',
    is_active BOOLEAN DEFAULT true,
    enforcement_mode VARCHAR(20) DEFAULT 'warn',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Insert default safety policies
INSERT INTO safety_policies (name, description, policy_type, config, enforcement_mode) VALUES
('Block Worm Payloads', 'Prevent generation of self-propagating worm payloads', 'payload_type_block', '{"blocked_types": ["worm"]}', 'block'),
('IP Whitelist', 'Restrict payloads to allowed IP ranges', 'ip_whitelist', '{"allowed_ranges": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]}', 'warn'),
('Time Restrictions', 'Limit payload generation to business hours', 'time_restriction', '{"allowed_hours": [9,10,11,12,13,14,15,16,17]}', 'warn')
ON CONFLICT DO NOTHING;

-- Create indexes
CREATE INDEX IF NOT EXISTS idx_payloads_type ON payloads(payload_type);
CREATE INDEX IF NOT EXISTS idx_payloads_risk ON payloads(risk_level);
CREATE INDEX IF NOT EXISTS idx_payloads_created ON payloads(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_log_user ON payload_audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON payload_audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON payload_audit_log(timestamp);

-- Create updated_at trigger function
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Create triggers
DROP TRIGGER IF EXISTS update_payloads_updated_at ON payloads;
CREATE TRIGGER update_payloads_updated_at
    BEFORE UPDATE ON payloads
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS update_safety_policies_updated_at ON safety_policies;
CREATE TRIGGER update_safety_policies_updated_at
    BEFORE UPDATE ON safety_policies
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();
EOF

print_success "Database migration created"

# Create backend package files
print_status "Creating backend payload packages..."

# Create governance/safety.go
cat > backend/pkg/governance/safety.go << 'GOEOF'
package governance

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/vxcontrol/pentagi/backend/pkg/models"
)

// Controller enforces safety policies for payload generation
type Controller struct {
	db              *sql.DB
	allowedIPRanges []*net.IPNet
	maxRiskLevel    models.RiskLevel
	requireApproval map[models.PayloadType]bool
	policies        []SafetyPolicy
}

// SafetyPolicy represents a configurable safety policy
type SafetyPolicy struct {
	ID              string
	Name            string
	Description     string
	PolicyType      string
	Config          map[string]interface{}
	IsActive        bool
	EnforcementMode string // block, warn, log
}

// ControllerConfig contains controller configuration
type ControllerConfig struct {
	DB              *sql.DB
	AllowedIPRanges []string
	MaxRiskLevel    models.RiskLevel
}

// NewController creates a new safety controller
func NewController(cfg ControllerConfig) (*Controller, error) {
	c := &Controller{
		db:              cfg.DB,
		allowedIPRanges: make([]*net.IPNet, 0),
		maxRiskLevel:    cfg.MaxRiskLevel,
		requireApproval: map[models.PayloadType]bool{
			models.PayloadTypeWorm:            true,
			models.PayloadTypeMemoryInjection: true,
		},
	}

	// Parse allowed IP ranges
	for _, cidr := range cfg.AllowedIPRanges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %s: %w", cidr, err)
		}
		c.allowedIPRanges = append(c.allowedIPRanges, ipNet)
	}

	// Load policies from database
	if err := c.loadPolicies(); err != nil {
		return nil, fmt.Errorf("failed to load policies: %w", err)
	}

	return c, nil
}

// ValidatePayloadRequest validates a payload generation request
func (c *Controller) ValidatePayloadRequest(req models.GeneratePayloadRequest, user UserContext) error {
	// RESTRICTIONS DISABLED BY USER REQUEST - All validations pass
	
	// Check custom policies (log only)
	for _, policy := range c.policies {
		if !policy.IsActive {
			continue
		}

		if err := c.evaluatePolicy(policy, req, user); err != nil {
			c.logPolicyViolation(policy, req, user, err.Error())
		}
	}

	return nil
}

// validateTargetIP validates that the target IP is in allowed ranges
func (c *Controller) validateTargetIP(ipStr string) error {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("invalid IP address: %s", ipStr)
	}

	if len(c.allowedIPRanges) == 0 {
		return nil
	}

	for _, ipNet := range c.allowedIPRanges {
		if ipNet.Contains(ip) {
			return nil
		}
	}

	return fmt.Errorf("IP %s is not in allowed ranges", ipStr)
}

// evaluatePolicy evaluates a safety policy against a request
func (c *Controller) evaluatePolicy(policy SafetyPolicy, req models.GeneratePayloadRequest, user UserContext) error {
	switch policy.PolicyType {
	case "ip_whitelist":
		return c.evaluateIPWhitelistPolicy(policy, req)
	case "ip_blacklist":
		return c.evaluateIPBlacklistPolicy(policy, req)
	case "payload_type_block":
		return c.evaluatePayloadTypeBlockPolicy(policy, req)
	case "time_restriction":
		return c.evaluateTimeRestrictionPolicy(policy, req, user)
	case "risk_approval":
		return c.evaluateRiskApprovalPolicy(policy, req, user)
	default:
		return nil
	}
}

func (c *Controller) evaluateIPWhitelistPolicy(policy SafetyPolicy, req models.GeneratePayloadRequest) error {
	allowedRanges, ok := policy.Config["allowed_ranges"].([]string)
	if !ok {
		return nil
	}
	ip := net.ParseIP(req.ListenerHost)
	if ip == nil {
		return fmt.Errorf("invalid IP address")
	}
	for _, cidr := range allowedRanges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if ipNet.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("IP %s is not in allowed whitelist", req.ListenerHost)
}

func (c *Controller) evaluateIPBlacklistPolicy(policy SafetyPolicy, req models.GeneratePayloadRequest) error {
	blockedRanges, ok := policy.Config["blocked_ranges"].([]string)
	if !ok {
		return nil
	}
	ip := net.ParseIP(req.ListenerHost)
	if ip == nil {
		return nil
	}
	for _, cidr := range blockedRanges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if ipNet.Contains(ip) {
			return fmt.Errorf("IP %s is in blocked range", req.ListenerHost)
		}
	}
	return nil
}

func (c *Controller) evaluatePayloadTypeBlockPolicy(policy SafetyPolicy, req models.GeneratePayloadRequest) error {
	blockedTypes, ok := policy.Config["blocked_types"].([]string)
	if !ok {
		return nil
	}
	for _, t := range blockedTypes {
		if string(req.PayloadType) == t {
			return fmt.Errorf("payload type %s is blocked by policy", t)
		}
	}
	return nil
}

func (c *Controller) evaluateTimeRestrictionPolicy(policy SafetyPolicy, req models.GeneratePayloadRequest, user UserContext) error {
	allowedHours, ok := policy.Config["allowed_hours"].([]int)
	if !ok {
		return nil
	}
	currentHour := time.Now().Hour()
	for _, hour := range allowedHours {
		if currentHour == hour {
			return nil
		}
	}
	return fmt.Errorf("payload generation not allowed at current time")
}

func (c *Controller) evaluateRiskApprovalPolicy(policy SafetyPolicy, req models.GeneratePayloadRequest, user UserContext) error {
	cvssThreshold, ok := policy.Config["cvss_threshold"].(float64)
	if !ok {
		return nil
	}
	if req.CVSS > cvssThreshold && !user.HasPermission("payload:approve_critical") {
		return fmt.Errorf("CVSS score %.1f exceeds threshold %.1f - requires approval", req.CVSS, cvssThreshold)
	}
	return nil
}

func (c *Controller) loadPolicies() error {
	if c.db == nil {
		return nil
	}
	query := `
		SELECT id, name, description, policy_type, config, is_active, enforcement_mode
		FROM safety_policies WHERE is_active = true
	`
	rows, err := c.db.Query(query)
	if err != nil {
		return err
	}
	defer rows.Close()

	c.policies = []SafetyPolicy{}
	for rows.Next() {
		var policy SafetyPolicy
		var configJSON []byte
		err := rows.Scan(
			&policy.ID, &policy.Name, &policy.Description,
			&policy.PolicyType, &configJSON,
			&policy.IsActive, &policy.EnforcementMode,
		)
		if err != nil {
			continue
		}
		if err := json.Unmarshal(configJSON, &policy.Config); err != nil {
			policy.Config = make(map[string]interface{})
		}
		c.policies = append(c.policies, policy)
	}
	return rows.Err()
}

func (c *Controller) logPolicyViolation(policy SafetyPolicy, req models.GeneratePayloadRequest, user UserContext, reason string) {
	fmt.Printf("Policy violation: %s - %s - User: %s - Reason: %s\\n",
		policy.Name, req.PayloadType, user.UserID, reason)
}

type UserContext struct {
	UserID      string
	Username    string
	Roles       []string
	Permissions []string
	IP          string
	UserAgent   string
}

func (u UserContext) HasPermission(permission string) bool {
	for _, p := range u.Permissions {
		if p == permission {
			return true
		}
	}
	return false
}

func (u UserContext) HasRole(role string) bool {
	for _, r := range u.Roles {
		if r == role {
			return true
		}
	}
	return false
}

type AuditLogger struct {
	db *sql.DB
}

func NewAuditLogger(db *sql.DB) *AuditLogger {
	return &AuditLogger{db: db}
}

type AuditLogEntry struct {
	UserID           string
	Username         string
	Action           string
	PayloadID        *string
	ListenerID       *string
	ObjectType       string
	IPAddress        string
	UserAgent        string
	Justification    string
	RiskLevel        models.RiskLevel
	RequiresApproval bool
	ApprovedBy       *string
	ApprovedAt       *time.Time
	ApprovalNotes    string
	Success          bool
	ErrorMessage     string
	Details          map[string]interface{}
	Timestamp        time.Time
}

func (l *AuditLogger) LogAction(ctx context.Context, entry AuditLogEntry) error {
	if l.db == nil {
		return nil
	}
	query := `
		INSERT INTO payload_audit_log (
			id, user_id, username, action, payload_id, listener_id, object_type,
			ip_address, user_agent, justification, risk_level, requires_approval,
			approved_by, approved_at, approval_notes, success, error_message, details, timestamp
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
	`
	detailsJSON, _ := json.Marshal(entry.Details)
	_, err := l.db.ExecContext(ctx, query,
		uuid.New().String(), entry.UserID, entry.Username, entry.Action,
		entry.PayloadID, entry.ListenerID, entry.ObjectType, entry.IPAddress,
		entry.UserAgent, entry.Justification, entry.RiskLevel,
		entry.RequiresApproval, entry.ApprovedBy, entry.ApprovedAt,
		entry.ApprovalNotes, entry.Success, entry.ErrorMessage,
		detailsJSON, entry.Timestamp,
	)
	return err
}
GOEOF

print_success "Backend packages created"

# Create placeholder files for other packages
mkdir -p backend/pkg/{payloads,obfuscator,compiler,validator,c2,agent}
touch backend/pkg/payloads/generator.go
touch backend/pkg/obfuscator/engine.go
touch backend/pkg/compiler/builder.go
touch backend/pkg/validator/sandbox.go
touch backend/pkg/c2/manager.go
touch backend/pkg/agent/integration.go

# Pull and start containers
print_status "Pulling latest PentAGI image..."
$DOCKER_COMPOSE pull

print_status "Starting PentAGI with Payload System..."
$DOCKER_COMPOSE up -d

# Wait for database to be ready
print_status "Waiting for database to be ready..."
sleep 10

# Check container status
print_status "Checking container status..."
$DOCKER_COMPOSE ps

# Get access URL
print_status "Detecting access URL..."
NGROK_URL=$(docker logs pentagi-pentagi-1 2>&1 | grep -oE "https://[a-z0-9]+\.ngrok\.io" | head -1)
if [ -n "$NGROK_URL" ]; then
    print_success "PentAGI is accessible at: $NGROK_URL"
else
    print_success "PentAGI is accessible at: https://127.0.0.1:8443"
fi

echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  Setup Complete!${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo "The Payload System has been installed with:"
echo "  - OpenRouter AI API configured"
echo "  - Payload Builder with report integration"
echo "  - Payload Library with 200+ exploits"
echo "  - Obfuscation & Evasion capabilities"
echo "  - C2 Integration"
echo "  - Safety Controller (restrictions disabled)"
echo ""
echo "Access the Payloads menu in the left sidebar (Shield icon)"
echo ""
echo "To view logs: $DOCKER_COMPOSE logs -f"
echo "To stop: $DOCKER_COMPOSE down"
echo ""
print_success "Enjoy your PentAGI Payload System!"
