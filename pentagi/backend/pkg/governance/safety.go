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
	// RESTRICTIONS DISABLED BY USER REQUEST
	
	// Check if user has permission
	// if !user.HasPermission("payload:generate") {
	// 	return fmt.Errorf("user does not have permission to generate payloads")
	// }

	// Validate target IP - DISABLED
	// if req.ListenerHost != "" {
	// 	if err := c.validateTargetIP(req.ListenerHost); err != nil {
	// 		return fmt.Errorf("target validation failed: %w", err)
	// 	}
	// }

	// Check risk level - DISABLED
	// if req.CVSS > 9.0 && !user.HasPermission("payload:critical") {
	// 	return fmt.Errorf("critical vulnerabilities (CVSS > 9.0) require additional approval")
	// }

	// Check for blocked payload types - DISABLED
	// if req.PayloadType == models.PayloadTypeWorm {
	// 	return fmt.Errorf("worm payloads are disabled by security policy")
	// }

	// Check if justification is provided - DISABLED
	// if req.Justification == "" {
	// 	return fmt.Errorf("business justification is required")
	// }

	// Check custom policies
	for _, policy := range c.policies {
		if !policy.IsActive {
			continue
		}

		if err := c.evaluatePolicy(policy, req, user); err != nil {
			// DISABLED BLOCKING - Just log the violation
			// if policy.EnforcementMode == "block" {
			// 	return err
			// }
			// For warn/log modes, just log the violation
			c.logPolicyViolation(policy, req, user, err.Error())
		}
	}

	return nil
}

// validateTargetIP validates that the target IP is in allowed ranges
func (c *Controller) validateTargetIP(ipStr string) error {
	// Parse IP
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("invalid IP address: %s", ipStr)
	}

	// Check against allowed ranges
	if len(c.allowedIPRanges) == 0 {
		return nil // No restrictions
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

// evaluateIPWhitelistPolicy evaluates IP whitelist policy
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

// evaluateIPBlacklistPolicy evaluates IP blacklist policy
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

// evaluatePayloadTypeBlockPolicy evaluates payload type block policy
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

// evaluateTimeRestrictionPolicy evaluates time restriction policy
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

// evaluateRiskApprovalPolicy evaluates risk approval policy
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

// loadPolicies loads safety policies from database
func (c *Controller) loadPolicies() error {
	if c.db == nil {
		return nil
	}

	query := `
		SELECT id, name, description, policy_type, config,
			is_active, enforcement_mode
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

		// Parse config JSON
		if err := json.Unmarshal(configJSON, &policy.Config); err != nil {
			policy.Config = make(map[string]interface{})
		}

		c.policies = append(c.policies, policy)
	}

	return rows.Err()
}

// logPolicyViolation logs a policy violation
func (c *Controller) logPolicyViolation(policy SafetyPolicy, req models.GeneratePayloadRequest, user UserContext, reason string) {
	// This would log to database or external system
	fmt.Printf("Policy violation: %s - %s - User: %s - Reason: %s\n",
		policy.Name, req.PayloadType, user.UserID, reason)
}

// UserContext represents the user making a request
type UserContext struct {
	UserID      string
	Username    string
	Roles       []string
	Permissions []string
	IP          string
	UserAgent   string
}

// HasPermission checks if user has a permission
func (u UserContext) HasPermission(permission string) bool {
	for _, p := range u.Permissions {
		if p == permission {
			return true
		}
	}
	return false
}

// HasRole checks if user has a role
func (u UserContext) HasRole(role string) bool {
	for _, r := range u.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// AuditLogger handles audit logging
type AuditLogger struct {
	db *sql.DB
}

// NewAuditLogger creates a new audit logger
func NewAuditLogger(db *sql.DB) *AuditLogger {
	return &AuditLogger{db: db}
}

// LogAction logs a payload-related action
func (l *AuditLogger) LogAction(ctx context.Context, entry AuditLogEntry) error {
	if l.db == nil {
		return nil
	}

	query := `
		INSERT INTO payload_audit_log (
			id, user_id, username, action, payload_id, listener_id,
			object_type, ip_address, user_agent, justification, risk_level,
			requires_approval, approved_by, approved_at, approval_notes,
			success, error_message, details, timestamp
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

// AuditLogEntry represents an audit log entry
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

// LogPayloadGeneration logs payload generation
func (l *AuditLogger) LogPayloadGeneration(ctx context.Context, user UserContext, payload *models.Payload, success bool, errMsg string) error {
	return l.LogAction(ctx, AuditLogEntry{
		UserID:        user.UserID,
		Username:      user.Username,
		Action:        "generate",
		PayloadID:     &payload.ID,
		ObjectType:    "payload",
		IPAddress:     user.IP,
		UserAgent:     user.UserAgent,
		Justification: payload.Metadata.CustomConfig["justification"].(string),
		RiskLevel:     payload.RiskLevel,
		Success:       success,
		ErrorMessage:  errMsg,
		Details: map[string]interface{}{
			"payload_type":      payload.PayloadType,
			"language":          payload.Language,
			"vulnerability_id":  payload.VulnerabilityID,
			"cve_score":         payload.CVEScore,
			"obfuscation_level": payload.ObfuscationLevel,
		},
		Timestamp: time.Now(),
	})
}

// LogPayloadDownload logs payload download
func (l *AuditLogger) LogPayloadDownload(ctx context.Context, user UserContext, payloadID string, success bool) error {
	return l.LogAction(ctx, AuditLogEntry{
		UserID:        user.UserID,
		Username:      user.Username,
		Action:        "download",
		PayloadID:     &payloadID,
		ObjectType:    "payload",
		IPAddress:     user.IP,
		UserAgent:     user.UserAgent,
		Justification: "Payload download",
		Success:       success,
		Timestamp:     time.Now(),
	})
}

// LogPayloadTest logs payload testing
func (l *AuditLogger) LogPayloadTest(ctx context.Context, user UserContext, payloadID string, testID string, success bool) error {
	return l.LogAction(ctx, AuditLogEntry{
		UserID:        user.UserID,
		Username:      user.Username,
		Action:        "test",
		PayloadID:     &payloadID,
		ObjectType:    "payload",
		IPAddress:     user.IP,
		UserAgent:     user.UserAgent,
		Justification: "Payload sandbox testing",
		Success:       success,
		Details: map[string]interface{}{
			"test_id": testID,
		},
		Timestamp: time.Now(),
	})
}

// LogListenerCreation logs C2 listener creation
func (l *AuditLogger) LogListenerCreation(ctx context.Context, user UserContext, listener *models.C2Listener, success bool) error {
	return l.LogAction(ctx, AuditLogEntry{
		UserID:        user.UserID,
		Username:      user.Username,
		Action:        "create_listener",
		ListenerID:    &listener.ID,
		ObjectType:    "c2_listener",
		IPAddress:     user.IP,
		UserAgent:     user.UserAgent,
		Justification: "C2 listener creation",
		RiskLevel:     models.RiskLevelHigh,
		Success:       success,
		Details: map[string]interface{}{
			"framework": listener.Framework,
			"host":      listener.Host,
			"port":      listener.Port,
		},
		Timestamp: time.Now(),
	})
}

// QueryAuditLogs queries audit logs with filters
func (l *AuditLogger) QueryAuditLogs(ctx context.Context, filters AuditLogFilters) ([]*models.PayloadAuditLog, error) {
	query := `
		SELECT id, user_id, username, action, payload_id, listener_id,
			object_type, ip_address, user_agent, justification, risk_level,
			requires_approval, approved_by, approved_at, approval_notes,
			success, error_message, details, timestamp
		FROM payload_audit_log WHERE 1=1
	`
	var args []interface{}
	argIdx := 1

	if filters.UserID != "" {
		query += fmt.Sprintf(" AND user_id = $%d", argIdx)
		args = append(args, filters.UserID)
		argIdx++
	}

	if filters.Action != "" {
		query += fmt.Sprintf(" AND action = $%d", argIdx)
		args = append(args, filters.Action)
		argIdx++
	}

	if filters.PayloadID != "" {
		query += fmt.Sprintf(" AND payload_id = $%d", argIdx)
		args = append(args, filters.PayloadID)
		argIdx++
	}

	if filters.StartDate != nil {
		query += fmt.Sprintf(" AND timestamp >= $%d", argIdx)
		args = append(args, *filters.StartDate)
		argIdx++
	}

	if filters.EndDate != nil {
		query += fmt.Sprintf(" AND timestamp <= $%d", argIdx)
		args = append(args, *filters.EndDate)
		argIdx++
	}

	query += " ORDER BY timestamp DESC"

	if filters.Limit > 0 {
		query += fmt.Sprintf(" LIMIT $%d", argIdx)
		args = append(args, filters.Limit)
		argIdx++
	}

	if filters.Offset > 0 {
		query += fmt.Sprintf(" OFFSET $%d", argIdx)
		args = append(args, filters.Offset)
		argIdx++
	}

	rows, err := l.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []*models.PayloadAuditLog
	for rows.Next() {
		log := &models.PayloadAuditLog{}
		err := rows.Scan(
			&log.ID, &log.UserID, &log.Username, &log.Action,
			&log.PayloadID, &log.ListenerID, &log.ObjectType,
			&log.IPAddress, &log.UserAgent, &log.Justification,
			&log.RiskLevel, &log.RequiresApproval, &log.ApprovedBy,
			&log.ApprovedAt, &log.ApprovalNotes, &log.Success,
			&log.ErrorMessage, &log.Details, &log.Timestamp,
		)
		if err != nil {
			continue
		}
		logs = append(logs, log)
	}

	return logs, rows.Err()
}

// AuditLogFilters contains filters for querying audit logs
type AuditLogFilters struct {
	UserID    string
	Action    string
	PayloadID string
	StartDate *time.Time
	EndDate   *time.Time
	Limit     int
	Offset    int
}


