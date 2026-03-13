package models

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"
)

// ============================================
// ENUM TYPE DEFINITIONS
// ============================================

// PayloadType represents the type of payload
type PayloadType string

const (
	PayloadTypeReverseShell       PayloadType = "reverse_shell"
	PayloadTypeBindShell          PayloadType = "bind_shell"
	PayloadTypeC2Implant          PayloadType = "c2_implant"
	PayloadTypeMemoryInjection    PayloadType = "memory_injection"
	PayloadTypePrivilegeEscalation PayloadType = "privilege_escalation"
	PayloadTypeWebShell           PayloadType = "web_shell"
	PayloadTypeCmdExecution       PayloadType = "cmd_execution"
	PayloadTypeWorm               PayloadType = "worm"
)

// IsValid checks if the payload type is valid
func (pt PayloadType) IsValid() bool {
	switch pt {
	case PayloadTypeReverseShell, PayloadTypeBindShell, PayloadTypeC2Implant,
		PayloadTypeMemoryInjection, PayloadTypePrivilegeEscalation,
		PayloadTypeWebShell, PayloadTypeCmdExecution, PayloadTypeWorm:
		return true
	}
	return false
}

// ObfuscationLevel represents the level of obfuscation to apply
type ObfuscationLevel string

const (
	ObfuscationNone     ObfuscationLevel = "none"
	ObfuscationBasic    ObfuscationLevel = "basic"
	ObfuscationMedium   ObfuscationLevel = "medium"
	ObfuscationAdvanced ObfuscationLevel = "advanced"
)

// IsValid checks if the obfuscation level is valid
func (ol ObfuscationLevel) IsValid() bool {
	switch ol {
	case ObfuscationNone, ObfuscationBasic, ObfuscationMedium, ObfuscationAdvanced:
		return true
	}
	return false
}

// PayloadStatus represents the current status of a payload
type PayloadStatus string

const (
	PayloadStatusPending      PayloadStatus = "pending"
	PayloadStatusGenerating   PayloadStatus = "generating"
	PayloadStatusGenerated    PayloadStatus = "generated"
	PayloadStatusObfuscating  PayloadStatus = "obfuscating"
	PayloadStatusCompiling    PayloadStatus = "compiling"
	PayloadStatusReady        PayloadStatus = "ready"
	PayloadStatusTesting      PayloadStatus = "testing"
	PayloadStatusTested       PayloadStatus = "tested"
	PayloadStatusFailed       PayloadStatus = "failed"
	PayloadStatusBlocked      PayloadStatus = "blocked"
)

// RiskLevel represents the risk level of a payload or action
type RiskLevel string

const (
	RiskLevelLow      RiskLevel = "low"
	RiskLevelMedium   RiskLevel = "medium"
	RiskLevelHigh     RiskLevel = "high"
	RiskLevelCritical RiskLevel = "critical"
)

// IsValid checks if the risk level is valid
func (rl RiskLevel) IsValid() bool {
	switch rl {
	case RiskLevelLow, RiskLevelMedium, RiskLevelHigh, RiskLevelCritical:
		return true
	}
	return false
}

// C2Framework represents supported C2 frameworks
type C2Framework string

const (
	C2FrameworkMetasploit  C2Framework = "metasploit"
	C2FrameworkSliver      C2Framework = "sliver"
	C2FrameworkCobaltStrike C2Framework = "cobalt_strike"
	C2FrameworkCustomHTTPS C2Framework = "custom"
)

// Language represents supported programming languages
type Language string

const (
	LanguagePython     Language = "python"
	LanguageBash       Language = "bash"
	LanguagePowerShell Language = "powershell"
	LanguageCSharp     Language = "csharp"
	LanguageGo         Language = "go"
	LanguageC          Language = "c"
	LanguageCpp        Language = "cpp"
	LanguageJava       Language = "java"
	LanguagePHP        Language = "php"
	LanguageJSP        Language = "jsp"
	LanguageASPX       Language = "aspx"
	LanguageRuby       Language = "ruby"
	LanguagePerl       Language = "perl"
	LanguageJavaScript Language = "javascript"
)

// TargetOS represents supported operating systems
type TargetOS string

const (
	TargetOSLinux   TargetOS = "linux"
	TargetOSWindows TargetOS = "windows"
	TargetOSDarwin  TargetOS = "darwin"
)

// TargetArch represents supported architectures
type TargetArch string

const (
	TargetArchAMD64 TargetArch = "amd64"
	TargetArchARM64 TargetArch = "arm64"
	TargetArch386   TargetArch = "386"
	TargetArchARM   TargetArch = "arm"
)

// EvasionTag represents evasion technique tags
type EvasionTag string

const (
	EvasionTagAMSIBypass       EvasionTag = "amsi_bypass"
	EvasionTagETWBypass        EvasionTag = "etw_bypass"
	EvasionTagSleepObfuscation EvasionTag = "sleep_obfuscation"
	EvasionTagSandboxEvasion   EvasionTag = "sandbox_evasion"
	EvasionTagAMSI patching    EvasionTag = "amsi_patching"
	EvasionTagETW patching     EvasionTag = "etw_patching"
	EvasionTagUnhooking        EvasionTag = "unhooking"
	EvasionTagDirectSyscalls   EvasionTag = "direct_syscalls"
)

// Protocol represents network protocols
type Protocol string

const (
	ProtocolTCP   Protocol = "tcp"
	ProtocolUDP   Protocol = "udp"
	ProtocolHTTPS Protocol = "https"
	ProtocolDNS   Protocol = "dns"
	ProtocolSMB   Protocol = "smb"
	ProtocolICMP  Protocol = "icmp"
)

// ============================================
// MAIN PAYLOAD MODEL
// ============================================

// Payload represents a generated exploit payload
type Payload struct {
	ID          string    `json:"id" db:"id"`
	ActionID    *string   `json:"action_id,omitempty" db:"action_id"`
	FlowID      int       `json:"flow_id" db:"flow_id"`
	SubTaskID   *string   `json:"subtask_id,omitempty" db:"subtask_id"`
	CreatedBy   *string   `json:"created_by,omitempty" db:"created_by"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" db:"updated_at"`
	GeneratedAt *time.Time `json:"generated_at,omitempty" db:"generated_at"`
	TestedAt    *time.Time `json:"tested_at,omitempty" db:"tested_at"`

	// Vulnerability Context
	VulnerabilityID          string   `json:"vulnerability_id" db:"vulnerability_id"`
	CVEScore                 float64  `json:"cve_score" db:"cve_score"`
	VulnerabilityDescription string   `json:"vulnerability_description" db:"vulnerability_description"`

	// Classification
	PayloadType PayloadType `json:"payload_type" db:"payload_type"`
	Status      PayloadStatus `json:"status" db:"status"`
	RiskLevel   RiskLevel   `json:"risk_level" db:"risk_level"`

	// Technical Specifications
	Language          Language          `json:"language" db:"language"`
	Code              string            `json:"code" db:"code"`
	ObfuscatedCode    string            `json:"obfuscated_code,omitempty" db:"obfuscated_code"`
	CompiledPath      string            `json:"compiled_path,omitempty" db:"compiled_path"`
	ObfuscationLevel  ObfuscationLevel  `json:"obfuscation_level" db:"obfuscation_level"`

	// Target Information
	TargetOS     TargetOS   `json:"target_os" db:"target_os"`
	TargetArch   TargetArch `json:"target_arch" db:"target_arch"`
	TargetIP     string     `json:"target_ip,omitempty" db:"target_ip"`
	TargetHostname string   `json:"target_hostname,omitempty" db:"target_hostname"`

	// Evasion
	EvasionTags []EvasionTag `json:"evasion_tags,omitempty" db:"evasion_tags"`
	EDRType     string       `json:"edr_type,omitempty" db:"edr_type"`

	// Listener Configuration
	ListenerHost string   `json:"listener_host" db:"listener_host"`
	ListenerPort int      `json:"listener_port" db:"listener_port"`
	Protocol     Protocol `json:"protocol" db:"protocol"`

	// C2 Integration
	C2Framework   C2Framework `json:"c2_framework,omitempty" db:"c2_framework"`
	C2ListenerID  string      `json:"c2_listener_id,omitempty" db:"c2_listener_id"`
	ImplantID     string      `json:"implant_id,omitempty" db:"implant_id"`

	// Testing
	SuccessRate    float64       `json:"success_rate" db:"success_rate"`
	Tested         bool          `json:"tested" db:"tested"`
	TestResults    PayloadTestResults `json:"test_results,omitempty" db:"test_results"`
	DetectionRate  float64       `json:"detection_rate" db:"detection_rate"`

	// Metadata
	Metadata PayloadMetadata `json:"metadata,omitempty" db:"metadata"`
}

// PayloadTestResults represents the results of payload testing
type PayloadTestResults struct {
	Success       bool          `json:"success"`
	Message       string        `json:"message,omitempty"`
	ExecutionTime int           `json:"execution_time_ms,omitempty"`
	DetectedByEDR bool          `json:"detected_by_edr"`
	EDRName       string        `json:"edr_name,omitempty"`
	NetworkLogs   []NetworkLog  `json:"network_logs,omitempty"`
	ScreenshotURL string        `json:"screenshot_url,omitempty"`
	SandboxID     string        `json:"sandbox_id,omitempty"`
	Timestamp     time.Time     `json:"timestamp,omitempty"`
}

// NetworkLog represents a network connection log
type NetworkLog struct {
	Protocol   string    `json:"protocol"`
	LocalAddr  string    `json:"local_addr"`
	RemoteAddr string    `json:"remote_addr"`
	Status     string    `json:"status"`
	Timestamp  time.Time `json:"timestamp"`
}

// PayloadMetadata contains additional payload configuration
type PayloadMetadata struct {
	SleepTime       int               `json:"sleep_time,omitempty"`
	Jitter          int               `json:"jitter,omitempty"`
	UserAgent       string            `json:"user_agent,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	ProxyURL        string            `json:"proxy_url,omitempty"`
	KillDate        time.Time         `json:"kill_date,omitempty"`
	MaxRetries      int               `json:"max_retries,omitempty"`
	RetryInterval   int               `json:"retry_interval,omitempty"`
	CustomConfig    map[string]interface{} `json:"custom_config,omitempty"`
}

// Value implements the driver.Valuer interface for JSONB
func (m PayloadMetadata) Value() (driver.Value, error) {
	return json.Marshal(m)
}

// Scan implements the sql.Scanner interface for JSONB
func (m *PayloadMetadata) Scan(value interface{}) error {
	if value == nil {
		*m = PayloadMetadata{}
		return nil
	}
	bytes, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("type assertion to []byte failed for PayloadMetadata")
	}
	return json.Unmarshal(bytes, m)
}

// Value implements the driver.Valuer interface for JSONB
func (t PayloadTestResults) Value() (driver.Value, error) {
	return json.Marshal(t)
}

// Scan implements the sql.Scanner interface for JSONB
func (t *PayloadTestResults) Scan(value interface{}) error {
	if value == nil {
		*t = PayloadTestResults{}
		return nil
	}
	bytes, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("type assertion to []byte failed for PayloadTestResults")
	}
	return json.Unmarshal(bytes, t)
}

// ============================================
// PAYLOAD TEMPLATE MODEL
// ============================================

// PayloadTemplate represents a reusable payload template
type PayloadTemplate struct {
	ID          string    `json:"id" db:"id"`
	Name        string    `json:"name" db:"name"`
	Description string    `json:"description" db:"description"`
	PayloadType PayloadType `json:"payload_type" db:"payload_type"`
	Language    Language    `json:"language" db:"language"`
	
	TemplateCode string   `json:"template_code" db:"template_code"`
	Variables    []string `json:"variables" db:"variables"`
	
	SupportedOS     []TargetOS   `json:"supported_os" db:"supported_os"`
	SupportedArch   []TargetArch `json:"supported_arch" db:"supported_arch"`
	
	SupportsEvasion   bool     `json:"supports_evasion" db:"supports_evasion"`
	EvasionTechniques []string `json:"evasion_techniques,omitempty" db:"evasion_techniques"`
	
	Author    string    `json:"author,omitempty" db:"author"`
	Version   string    `json:"version" db:"version"`
	Tags      []string  `json:"tags,omitempty" db:"tags"`
	IsBuiltin bool      `json:"is_builtin" db:"is_builtin"`
	IsActive  bool      `json:"is_active" db:"is_active"`
	
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
	CreatedBy *string   `json:"created_by,omitempty" db:"created_by"`
}

// ============================================
// C2 LISTENER MODEL
// ============================================

// C2Listener represents a C2 framework listener
type C2Listener struct {
	ID          string    `json:"id" db:"id"`
	Name        string    `json:"name" db:"name"`
	Framework   C2Framework `json:"framework" db:"framework"`
	ListenerType string     `json:"listener_type" db:"listener_type"`
	
	Host string `json:"host" db:"host"`
	Port int    `json:"port" db:"port"`
	
	ExternalID  string `json:"external_id,omitempty" db:"external_id"`
	Status      string `json:"status" db:"status"`
	PayloadCount int   `json:"payload_count" db:"payload_count"`
	
	Config JSONB `json:"config,omitempty" db:"config"`
	
	SSLCertPath string `json:"ssl_cert_path,omitempty" db:"ssl_cert_path"`
	SSLKeyPath  string `json:"ssl_key_path,omitempty" db:"ssl_key_path"`
	AuthToken   string `json:"auth_token,omitempty" db:"auth_token"`
	
	CreatedAt  time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at" db:"updated_at"`
	StartedAt  *time.Time `json:"started_at,omitempty" db:"started_at"`
	CreatedBy  *string    `json:"created_by,omitempty" db:"created_by"`
}

// ListenerConfig represents framework-specific listener configuration
type ListenerConfig struct {
	URI          string            `json:"uri,omitempty"`
	UserAgent    string            `json:"user_agent,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Cookies      map[string]string `json:"cookies,omitempty"`
	ProxyEnabled bool              `json:"proxy_enabled,omitempty"`
	ProxyURL     string            `json:"proxy_url,omitempty"`
	CustomOptions map[string]interface{} `json:"custom_options,omitempty"`
}

// ============================================
// C2 IMPLANT MODEL
// ============================================

// C2Implant represents an active C2 implant/session
type C2Implant struct {
	ID          string    `json:"id" db:"id"`
	PayloadID   *string   `json:"payload_id,omitempty" db:"payload_id"`
	ListenerID  *string   `json:"listener_id,omitempty" db:"listener_id"`
	
	ImplantUUID string `json:"implant_uuid,omitempty" db:"implant_uuid"`
	SessionID   string `json:"session_id,omitempty" db:"session_id"`
	
	TargetIP       string `json:"target_ip,omitempty" db:"target_ip"`
	TargetHostname string `json:"target_hostname,omitempty" db:"target_hostname"`
	TargetOS       string `json:"target_os,omitempty" db:"target_os"`
	TargetArch     string `json:"target_arch,omitempty" db:"target_arch"`
	TargetUser     string `json:"target_user,omitempty" db:"target_user"`
	TargetPrivilege string `json:"target_privilege,omitempty" db:"target_privilege"`
	
	Status    string     `json:"status" db:"status"`
	LastSeen  *time.Time `json:"last_seen,omitempty" db:"last_seen"`
	
	CheckinInterval int `json:"checkin_interval" db:"checkin_interval"`
	JitterPercent   int `json:"jitter_percent" db:"jitter_percent"`
	
	Metadata JSONB `json:"metadata,omitempty" db:"metadata"`
	
	CreatedAt      time.Time  `json:"created_at" db:"created_at"`
	ConnectedAt    *time.Time `json:"connected_at,omitempty" db:"connected_at"`
	DisconnectedAt *time.Time `json:"disconnected_at,omitempty" db:"disconnected_at"`
}

// ============================================
// SANDBOX TEST MODEL
// ============================================

// SandboxTest represents a sandbox test execution
type SandboxTest struct {
	ID          string    `json:"id" db:"id"`
	PayloadID   string    `json:"payload_id" db:"payload_id"`
	
	SandboxProfile string `json:"sandbox_profile" db:"sandbox_profile"`
	EDRType        string `json:"edr_type,omitempty" db:"edr_type"`
	
	Status string `json:"status" db:"status"`
	
	Executed        bool `json:"executed" db:"executed"`
	ExecutionSuccess bool `json:"execution_success" db:"execution_success"`
	ExecutionTimeMs  int  `json:"execution_time_ms" db:"execution_time_ms"`
	
	DetectedByEDR    bool `json:"detected_by_edr" db:"detected_by_edr"`
	DetectionDetails JSONB `json:"detection_details,omitempty" db:"detection_details"`
	
	NetworkConnections JSONB `json:"network_connections,omitempty" db:"network_connections"`
	DNSQueries         JSONB `json:"dns_queries,omitempty" db:"dns_queries"`
	
	FileCreations     JSONB `json:"file_creations,omitempty" db:"file_creations"`
	FileModifications JSONB `json:"file_modifications,omitempty" db:"file_modifications"`
	
	ProcessSpawns JSONB `json:"process_spawns,omitempty" db:"process_spawns"`
	
	CallbackReceived bool       `json:"callback_received" db:"callback_received"`
	CallbackTime     *time.Time `json:"callback_time,omitempty" db:"callback_time"`
	
	ScreenshotPath string `json:"screenshot_path,omitempty" db:"screenshot_path"`
	PcapPath       string `json:"pcap_path,omitempty" db:"pcap_path"`
	LogPath        string `json:"log_path,omitempty" db:"log_path"`
	
	Stdout string `json:"stdout,omitempty" db:"stdout"`
	Stderr string `json:"stderr,omitempty" db:"stderr"`
	
	Summary         string   `json:"summary,omitempty" db:"summary"`
	Recommendations []string `json:"recommendations,omitempty" db:"recommendations"`
	
	CreatedAt   time.Time  `json:"created_at" db:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty" db:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty" db:"completed_at"`
}

// ============================================
// AUDIT LOG MODEL
// ============================================

// PayloadAuditLog represents an audit log entry
type PayloadAuditLog struct {
	ID          string    `json:"id" db:"id"`
	UserID      *string   `json:"user_id,omitempty" db:"user_id"`
	Username    string    `json:"username,omitempty" db:"username"`
	
	Action     string  `json:"action" db:"action"`
	PayloadID  *string `json:"payload_id,omitempty" db:"payload_id"`
	ListenerID *string `json:"listener_id,omitempty" db:"listener_id"`
	ObjectType string  `json:"object_type,omitempty" db:"object_type"`
	
	IPAddress   string `json:"ip_address,omitempty" db:"ip_address"`
	UserAgent   string `json:"user_agent,omitempty" db:"user_agent"`
	
	Justification string `json:"justification" db:"justification"`
	
	RiskLevel RiskLevel `json:"risk_level,omitempty" db:"risk_level"`
	
	RequiresApproval bool       `json:"requires_approval" db:"requires_approval"`
	ApprovedBy       *string    `json:"approved_by,omitempty" db:"approved_by"`
	ApprovedAt       *time.Time `json:"approved_at,omitempty" db:"approved_at"`
	ApprovalNotes    string     `json:"approval_notes,omitempty" db:"approval_notes"`
	
	Success      bool   `json:"success" db:"success"`
	ErrorMessage string `json:"error_message,omitempty" db:"error_message"`
	
	Details JSONB `json:"details,omitempty" db:"details"`
	
	Timestamp time.Time `json:"timestamp" db:"timestamp"`
}

// ============================================
// SAFETY POLICY MODEL
// ============================================

// SafetyPolicy represents a configurable safety policy
type SafetyPolicy struct {
	ID          string    `json:"id" db:"id"`
	Name        string    `json:"name" db:"name"`
	Description string    `json:"description,omitempty" db:"description"`
	
	PolicyType string `json:"policy_type" db:"policy_type"`
	Config     JSONB  `json:"config" db:"config"`
	
	IsActive        bool   `json:"is_active" db:"is_active"`
	EnforcementMode string `json:"enforcement_mode" db:"enforcement_mode"`
	
	AppliesToUsers  []string `json:"applies_to_users,omitempty" db:"applies_to_users"`
	AppliesToGroups []string `json:"applies_to_groups,omitempty" db:"applies_to_groups"`
	
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
	CreatedBy *string   `json:"created_by,omitempty" db:"created_by"`
}

// ============================================
// REQUEST/RESPONSE MODELS
// ============================================

// GeneratePayloadRequest represents a request to generate a payload
type GeneratePayloadRequest struct {
	VulnerabilityID      string           `json:"vulnerability_id" binding:"required"`
	TargetID             string           `json:"target_id" binding:"required"`
	PayloadType          PayloadType      `json:"payload_type" binding:"required"`
	Language             Language         `json:"language,omitempty"`
	ObfuscationLevel     ObfuscationLevel `json:"obfuscation_level"`
	ListenerHost         string           `json:"listener_host" binding:"required"`
	ListenerPort         int              `json:"listener_port" binding:"required,min=1,max=65535"`
	Protocol             Protocol         `json:"protocol,omitempty"`
	C2Framework          C2Framework      `json:"c2_framework,omitempty"`
	EvasionRequirements  []EvasionTag     `json:"evasion_requirements,omitempty"`
	NeedsBinary          bool             `json:"needs_binary,omitempty"`
	Metadata             PayloadMetadata  `json:"metadata,omitempty"`
	Justification        string           `json:"justification" binding:"required"`
}

// Validate validates the generate payload request
func (r *GeneratePayloadRequest) Validate() error {
	if !r.PayloadType.IsValid() {
		return fmt.Errorf("invalid payload type: %s", r.PayloadType)
	}
	if r.ObfuscationLevel != "" && !r.ObfuscationLevel.IsValid() {
		return fmt.Errorf("invalid obfuscation level: %s", r.ObfuscationLevel)
	}
	if r.ListenerPort < 1 || r.ListenerPort > 65535 {
		return fmt.Errorf("invalid listener port: %d", r.ListenerPort)
	}
	if r.Justification == "" {
		return fmt.Errorf("justification is required")
	}
	return nil
}

// CreateC2ListenerRequest represents a request to create a C2 listener
type CreateC2ListenerRequest struct {
	Name         string          `json:"name" binding:"required"`
	Framework    C2Framework     `json:"framework" binding:"required"`
	ListenerType string          `json:"listener_type,omitempty"`
	Host         string          `json:"host" binding:"required"`
	Port         int             `json:"port" binding:"required,min=1,max=65535"`
	Config       ListenerConfig  `json:"config,omitempty"`
	SSLCertPath  string          `json:"ssl_cert_path,omitempty"`
	SSLKeyPath   string          `json:"ssl_key_path,omitempty"`
}

// TestPayloadRequest represents a request to test a payload
type TestPayloadRequest struct {
	PayloadID      string `json:"payload_id" binding:"required"`
	SandboxProfile string `json:"sandbox_profile" binding:"required"`
	EDRType        string `json:"edr_type,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// ObfuscatePayloadRequest represents a request to obfuscate a payload
type ObfuscatePayloadRequest struct {
	PayloadID        string           `json:"payload_id" binding:"required"`
	ObfuscationLevel ObfuscationLevel `json:"obfuscation_level" binding:"required"`
	EvasionTags      []EvasionTag     `json:"evasion_tags,omitempty"`
}

// CompilePayloadRequest represents a request to compile a payload
type CompilePayloadRequest struct {
	PayloadID string `json:"payload_id" binding:"required"`
	Strip     bool   `json:"strip,omitempty"`
	UPXPack   bool   `json:"upx_pack,omitempty"`
}

// JSONB is a helper type for JSONB database fields
type JSONB map[string]interface{}

// Value implements the driver.Valuer interface
func (j JSONB) Value() (driver.Value, error) {
	if j == nil {
		return nil, nil
	}
	return json.Marshal(j)
}

// Scan implements the sql.Scanner interface
func (j *JSONB) Scan(value interface{}) error {
	if value == nil {
		*j = nil
		return nil
	}
	bytes, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("type assertion to []byte failed for JSONB")
	}
	return json.Unmarshal(bytes, j)
}

// ============================================
// STATISTICS MODELS
// ============================================

// PayloadStatistics represents aggregated payload statistics
type PayloadStatistics struct {
	PayloadType      PayloadType      `json:"payload_type"`
	Language         Language         `json:"language"`
	TargetOS         TargetOS         `json:"target_os"`
	ObfuscationLevel ObfuscationLevel `json:"obfuscation_level"`
	TotalCount       int              `json:"total_count"`
	AvgSuccessRate   float64          `json:"avg_success_rate"`
	TestedCount      int              `json:"tested_count"`
	SuccessfulCount  int              `json:"successful_count"`
}

// AuditSummary represents daily audit summary
type AuditSummary struct {
	Date         string    `json:"date"`
	Action       string    `json:"action"`
	RiskLevel    RiskLevel `json:"risk_level"`
	Count        int       `json:"count"`
	SuccessCount int       `json:"success_count"`
}
