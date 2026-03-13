package c2

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/vxcontrol/pentagi/backend/pkg/models"
)

// Integration defines the interface for C2 framework integrations
type Integration interface {
	Name() string
	GenerateListener(config ListenerConfig) (string, error)
	StartListener(listenerID string) error
	StopListener(listenerID string) error
	DeleteListener(listenerID string) error
	GetListenerStatus(listenerID string) (string, error)
	GenerateImplant(payload *models.Payload) (*ImplantConfig, error)
	GetPayloadStager(lhost string, lport int) string
	GetConnectedSessions() ([]Session, error)
}

// ListenerConfig contains C2 listener configuration
type ListenerConfig struct {
	Name         string
	Type         string // http, https, tcp, dns, smb
	Host         string
	Port         int
	SSLCert      string
	SSLKey       string
	UserAgent    string
	Headers      map[string]string
	URIs         []string
	CustomConfig map[string]interface{}
}

// ImplantConfig contains implant configuration
type ImplantConfig struct {
	ID           string
	ListenerID   string
	PayloadHash  string
	Config       map[string]interface{}
	DownloadURL  string
}

// Session represents an active C2 session
type Session struct {
	ID             string
	ImplantID      string
	ListenerID     string
	ExternalID     string
	TargetIP       string
	TargetHostname string
	TargetOS       string
	TargetUser     string
	Privilege      string
	LastSeen       time.Time
	ConnectedAt    time.Time
}

// Manager manages C2 framework integrations
type Manager struct {
	db           *sql.DB
	integrations map[string]Integration
}

// NewManager creates a new C2 manager
func NewManager(db *sql.DB) *Manager {
	return &Manager{
		db:           db,
		integrations: make(map[string]Integration),
	}
}

// RegisterIntegration registers a C2 integration
func (m *Manager) RegisterIntegration(name string, integration Integration) {
	m.integrations[name] = integration
}

// GetIntegration returns a C2 integration by name
func (m *Manager) GetIntegration(name string) (Integration, error) {
	integration, exists := m.integrations[name]
	if !exists {
		return nil, fmt.Errorf("C2 integration not found: %s", name)
	}
	return integration, nil
}

// ListIntegrations returns available C2 integrations
func (m *Manager) ListIntegrations() []string {
	names := make([]string, 0, len(m.integrations))
	for name := range m.integrations {
		names = append(names, name)
	}
	return names
}

// CreateListener creates a new C2 listener
func (m *Manager) CreateListener(ctx context.Context, req CreateListenerRequest) (*models.C2Listener, error) {
	// Get the C2 integration
	integration, err := m.GetIntegration(req.Framework)
	if err != nil {
		return nil, err
	}

	// Create listener config
	config := ListenerConfig{
		Name:         req.Name,
		Type:         req.Type,
		Host:         req.Host,
		Port:         req.Port,
		SSLCert:      req.SSLCert,
		SSLKey:       req.SSLKey,
		UserAgent:    req.UserAgent,
		Headers:      req.Headers,
		URIs:         req.URIs,
		CustomConfig: req.CustomConfig,
	}

	// Generate listener in C2 framework
	externalID, err := integration.GenerateListener(config)
	if err != nil {
		return nil, fmt.Errorf("failed to generate listener: %w", err)
	}

	// Create listener record
	listener := &models.C2Listener{
		ID:           uuid.New().String(),
		Name:         req.Name,
		Framework:    models.C2Framework(req.Framework),
		ListenerType: req.Type,
		Host:         req.Host,
		Port:         req.Port,
		ExternalID:   externalID,
		Status:       "stopped",
		Config:       models.JSONB(req.CustomConfig),
		SSLCertPath:  req.SSLCert,
		SSLKeyPath:   req.SSLKey,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}

	// Save to database
	if err := m.saveListener(ctx, listener); err != nil {
		return nil, fmt.Errorf("failed to save listener: %w", err)
	}

	// Start the listener
	if err := integration.StartListener(externalID); err != nil {
		// Log but don't fail
		fmt.Printf("Warning: failed to start listener: %v\n", err)
	} else {
		listener.Status = "running"
		listener.StartedAt = func() *time.Time { t := time.Now(); return &t }()
		m.updateListenerStatus(ctx, listener.ID, listener.Status, listener.StartedAt)
	}

	return listener, nil
}

// StartListener starts a C2 listener
func (m *Manager) StartListener(ctx context.Context, listenerID string) error {
	listener, err := m.GetListener(ctx, listenerID)
	if err != nil {
		return err
	}

	integration, err := m.GetIntegration(string(listener.Framework))
	if err != nil {
		return err
	}

	if err := integration.StartListener(listener.ExternalID); err != nil {
		return fmt.Errorf("failed to start listener: %w", err)
	}

	now := time.Now()
	return m.updateListenerStatus(ctx, listenerID, "running", &now)
}

// StopListener stops a C2 listener
func (m *Manager) StopListener(ctx context.Context, listenerID string) error {
	listener, err := m.GetListener(ctx, listenerID)
	if err != nil {
		return err
	}

	integration, err := m.GetIntegration(string(listener.Framework))
	if err != nil {
		return err
	}

	if err := integration.StopListener(listener.ExternalID); err != nil {
		return fmt.Errorf("failed to stop listener: %w", err)
	}

	return m.updateListenerStatus(ctx, listenerID, "stopped", nil)
}

// DeleteListener deletes a C2 listener
func (m *Manager) DeleteListener(ctx context.Context, listenerID string) error {
	listener, err := m.GetListener(ctx, listenerID)
	if err != nil {
		return err
	}

	integration, err := m.GetIntegration(string(listener.Framework))
	if err != nil {
		return err
	}

	if err := integration.DeleteListener(listener.ExternalID); err != nil {
		return fmt.Errorf("failed to delete listener: %w", err)
	}

	return m.deleteListener(ctx, listenerID)
}

// GetListener retrieves a listener by ID
func (m *Manager) GetListener(ctx context.Context, listenerID string) (*models.C2Listener, error) {
	query := `
		SELECT id, name, framework, listener_type, host, port, external_id,
			status, payload_count, config, ssl_cert_path, ssl_key_path,
			auth_token, created_at, updated_at, started_at, created_by
		FROM c2_listeners WHERE id = $1
	`

	listener := &models.C2Listener{}
	err := m.db.QueryRowContext(ctx, query, listenerID).Scan(
		&listener.ID, &listener.Name, &listener.Framework, &listener.ListenerType,
		&listener.Host, &listener.Port, &listener.ExternalID, &listener.Status,
		&listener.PayloadCount, &listener.Config, &listener.SSLCertPath,
		&listener.SSLKeyPath, &listener.AuthToken, &listener.CreatedAt,
		&listener.UpdatedAt, &listener.StartedAt, &listener.CreatedBy,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to get listener: %w", err)
	}

	return listener, nil
}

// ListListeners retrieves all C2 listeners
func (m *Manager) ListListeners(ctx context.Context) ([]*models.C2Listener, error) {
	query := `
		SELECT id, name, framework, listener_type, host, port, external_id,
			status, payload_count, created_at, started_at
		FROM c2_listeners ORDER BY created_at DESC
	`

	rows, err := m.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list listeners: %w", err)
	}
	defer rows.Close()

	var listeners []*models.C2Listener
	for rows.Next() {
		listener := &models.C2Listener{}
		err := rows.Scan(
			&listener.ID, &listener.Name, &listener.Framework, &listener.ListenerType,
			&listener.Host, &listener.Port, &listener.ExternalID, &listener.Status,
			&listener.PayloadCount, &listener.CreatedAt, &listener.StartedAt,
		)
		if err != nil {
			continue
		}
		listeners = append(listeners, listener)
	}

	return listeners, rows.Err()
}

// GenerateImplant generates an implant for a payload
func (m *Manager) GenerateImplant(ctx context.Context, payload *models.Payload) (*ImplantConfig, error) {
	integration, err := m.GetIntegration(string(payload.C2Framework))
	if err != nil {
		return nil, err
	}

	return integration.GenerateImplant(payload)
}

// GetPayloadStager generates a stager for payload delivery
func (m *Manager) GetPayloadStager(ctx context.Context, framework string, lhost string, lport int) (string, error) {
	integration, err := m.GetIntegration(framework)
	if err != nil {
		return "", err
	}

	return integration.GetPayloadStager(lhost, lport), nil
}

// GetSessions retrieves active C2 sessions
func (m *Manager) GetSessions(ctx context.Context, listenerID string) ([]*models.C2Implant, error) {
	query := `
		SELECT id, payload_id, listener_id, implant_uuid, session_id,
			target_ip, target_hostname, target_os, target_arch, target_user,
			target_privilege, status, last_seen, checkin_interval, jitter_percent,
			created_at, connected_at
		FROM c2_implants
		WHERE ($1 = '' OR listener_id = $1)
		ORDER BY last_seen DESC
	`

	rows, err := m.db.QueryContext(ctx, query, listenerID)
	if err != nil {
		return nil, fmt.Errorf("failed to get sessions: %w", err)
	}
	defer rows.Close()

	var implants []*models.C2Implant
	for rows.Next() {
		implant := &models.C2Implant{}
		err := rows.Scan(
			&implant.ID, &implant.PayloadID, &implant.ListenerID, &implant.ImplantUUID,
			&implant.SessionID, &implant.TargetIP, &implant.TargetHostname,
			&implant.TargetOS, &implant.TargetArch, &implant.TargetUser,
			&implant.TargetPrivilege, &implant.Status, &implant.LastSeen,
			&implant.CheckinInterval, &implant.JitterPercent,
			&implant.CreatedAt, &implant.ConnectedAt,
		)
		if err != nil {
			continue
		}
		implants = append(implants, implant)
	}

	return implants, rows.Err()
}

// saveListener saves a listener to the database
func (m *Manager) saveListener(ctx context.Context, listener *models.C2Listener) error {
	query := `
		INSERT INTO c2_listeners (
			id, name, framework, listener_type, host, port, external_id,
			status, payload_count, config, ssl_cert_path, ssl_key_path,
			auth_token, created_at, updated_at, created_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
	`

	_, err := m.db.ExecContext(ctx, query,
		listener.ID, listener.Name, listener.Framework, listener.ListenerType,
		listener.Host, listener.Port, listener.ExternalID, listener.Status,
		listener.PayloadCount, listener.Config, listener.SSLCertPath,
		listener.SSLKeyPath, listener.AuthToken, listener.CreatedAt,
		listener.UpdatedAt, listener.CreatedBy,
	)

	return err
}

// updateListenerStatus updates listener status
func (m *Manager) updateListenerStatus(ctx context.Context, listenerID, status string, startedAt *time.Time) error {
	query := `UPDATE c2_listeners SET status = $1, started_at = $2, updated_at = NOW() WHERE id = $3`
	_, err := m.db.ExecContext(ctx, query, status, startedAt, listenerID)
	return err
}

// deleteListener deletes a listener from the database
func (m *Manager) deleteListener(ctx context.Context, listenerID string) error {
	query := `DELETE FROM c2_listeners WHERE id = $1`
	_, err := m.db.ExecContext(ctx, query, listenerID)
	return err
}

// CreateListenerRequest contains parameters for creating a listener
type CreateListenerRequest struct {
	Name         string
	Framework    string
	Type         string
	Host         string
	Port         int
	SSLCert      string
	SSLKey       string
	UserAgent    string
	Headers      map[string]string
	URIs         []string
	CustomConfig map[string]interface{}
}

// WebhookListener provides a simple HTTP webhook for catch-and-log
type WebhookListener struct {
	port     int
	host     string
	handlers map[string]WebhookHandler
}

// WebhookHandler handles webhook callbacks
type WebhookHandler func(data []byte) error

// NewWebhookListener creates a new webhook listener
func NewWebhookListener(host string, port int) *WebhookListener {
	return &WebhookListener{
		host:     host,
		port:     port,
		handlers: make(map[string]WebhookHandler),
	}
}

// RegisterHandler registers a webhook handler
func (w *WebhookListener) RegisterHandler(path string, handler WebhookHandler) {
	w.handlers[path] = handler
}

// Start starts the webhook listener
func (w *WebhookListener) Start() error {
	// This would start an HTTP server
	// Placeholder implementation
	return nil
}

// Stop stops the webhook listener
func (w *WebhookListener) Stop() error {
	return nil
}
