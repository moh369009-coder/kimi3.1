package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/vxcontrol/pentagi/backend/pkg/models"
	"github.com/vxcontrol/pentagi/backend/pkg/payloads"
)

// PayloadGenAgent is a specialized agent for payload generation
type PayloadGenAgent struct {
	flowID       int
	taskID       int
	generator    *payloads.Generator
	orchestrator Orchestrator
	config       PayloadGenConfig
}

// PayloadGenConfig contains agent configuration
type PayloadGenConfig struct {
	AutoTest          bool
	DefaultObfuscation models.ObfuscationLevel
	AutoCompile       bool
	MaxPayloadsPerTask int
}

// Orchestrator defines the interface for task orchestration
type Orchestrator interface {
	CreateSubTask(ctx context.Context, subtask models.SubTask) error
	UpdateSubTask(ctx context.Context, subtask models.SubTask) error
	CompleteSubTask(ctx context.Context, subtaskID string, result interface{}) error
	FailSubTask(ctx context.Context, subtaskID string, err error) error
}

// NewPayloadGenAgent creates a new payload generation agent
func NewPayloadGenAgent(flowID, taskID int, generator *payloads.Generator, orchestrator Orchestrator, config PayloadGenConfig) *PayloadGenAgent {
	if config.MaxPayloadsPerTask == 0 {
		config.MaxPayloadsPerTask = 5
	}

	return &PayloadGenAgent{
		flowID:       flowID,
		taskID:       taskID,
		generator:    generator,
		orchestrator: orchestrator,
		config:       config,
	}
}

// HandleVulnerability handles a discovered vulnerability and generates payloads
func (a *PayloadGenAgent) HandleVulnerability(ctx context.Context, vuln models.Vulnerability, target models.Target) error {
	// Analyze vulnerability for exploitability
	exploitability := a.analyzeExploitability(vuln, target)

	if !exploitability.Exploitable {
		return fmt.Errorf("vulnerability %s is not exploitable in this context", vuln.CVE)
	}

	// Generate payloads for each recommended type
	for i, payloadType := range exploitability.RecommendedPayloads {
		if i >= a.config.MaxPayloadsPerTask {
			break
		}

		// Create subtask for payload generation
		subtask := models.SubTask{
			FlowID:  a.flowID,
			TaskID:  a.taskID,
			Type:    models.SubTaskTypePayloadGen,
			Input:   fmt.Sprintf("Generate %s payload for %s", payloadType, vuln.CVE),
			Context: map[string]interface{}{
				"vulnerability": vuln,
				"target":        target,
				"payload_type":  payloadType,
			},
		}

		if err := a.orchestrator.CreateSubTask(ctx, subtask); err != nil {
			return fmt.Errorf("failed to create payload generation subtask: %w", err)
		}

		// Generate the payload
		req := payloads.GenerateRequest{
			Vulnerability:       vuln,
			Target:              target,
			PayloadType:         payloadType,
			Language:            models.Language(exploitability.RecommendedLanguage),
			ObfuscationLevel:    a.config.DefaultObfuscation,
			ListenerHost:        target.ListenerHost,
			ListenerPort:        target.ListenerPort,
			EvasionRequirements: exploitability.EvasionRecommendations,
			FlowID:              a.flowID,
			Justification:       fmt.Sprintf("Auto-generated for vulnerability %s", vuln.CVE),
		}

		payload, err := a.generator.Generate(ctx, req)
		if err != nil {
			// Log error but continue with other payload types
			fmt.Printf("Failed to generate %s payload: %v\n", payloadType, err)
			continue
		}

		// Auto-test if enabled
		if a.config.AutoTest {
			if err := a.scheduleTest(ctx, payload); err != nil {
				fmt.Printf("Failed to schedule test: %v\n", err)
			}
		}

		// Complete subtask
		if err := a.orchestrator.CompleteSubTask(ctx, subtask.ID, payload); err != nil {
			return fmt.Errorf("failed to complete subtask: %w", err)
		}
	}

	return nil
}

// GeneratePayload generates a single payload based on request
func (a *PayloadGenAgent) GeneratePayload(ctx context.Context, req payloads.GenerateRequest) (*models.Payload, error) {
	// Update subtask status
	subtask := models.SubTask{
		FlowID: a.flowID,
		TaskID: a.taskID,
		Type:   models.SubTaskTypePayloadGen,
		Input:  fmt.Sprintf("Generate %s payload", req.PayloadType),
	}

	if err := a.orchestrator.UpdateSubTask(ctx, subtask); err != nil {
		return nil, fmt.Errorf("failed to update subtask: %w", err)
	}

	// Generate payload
	payload, err := a.generator.Generate(ctx, req)
	if err != nil {
		a.orchestrator.FailSubTask(ctx, subtask.ID, err)
		return nil, err
	}

	// Complete subtask
	a.orchestrator.CompleteSubTask(ctx, subtask.ID, payload)

	return payload, nil
}

// scheduleTest schedules a sandbox test for the payload
func (a *PayloadGenAgent) scheduleTest(ctx context.Context, payload *models.Payload) error {
	testSubtask := models.SubTask{
		FlowID: a.flowID,
		TaskID: a.taskID,
		Type:   models.SubTaskTypePayloadTest,
		Input:  fmt.Sprintf("Test payload %s", payload.ID),
		Context: map[string]interface{}{
			"payload_id": payload.ID,
			"profile":    "ubuntu-20.04",
		},
	}

	return a.orchestrator.CreateSubTask(ctx, testSubtask)
}

// analyzeExploitability analyzes vulnerability exploitability
type ExploitabilityAnalysis struct {
	Exploitable           bool
	Confidence            float64
	Prerequisites         []string
	RecommendedPayloads   []models.PayloadType
	RecommendedLanguage   string
	EvasionRecommendations []models.EvasionTag
	Notes                 string
}

// analyzeExploitability analyzes if a vulnerability is exploitable
func (a *PayloadGenAgent) analyzeExploitability(vuln models.Vulnerability, target models.Target) ExploitabilityAnalysis {
	analysis := ExploitabilityAnalysis{
		Exploitable:  false,
		Confidence:   0.0,
		Prerequisites: []string{},
		RecommendedPayloads: []models.PayloadType{},
		EvasionRecommendations: []models.EvasionTag{},
	}

	// Check CVSS score
	if vuln.CVSS < 4.0 {
		analysis.Notes = "CVSS score too low for reliable exploitation"
		return analysis
	}

	analysis.Exploitable = true
	analysis.Confidence = vuln.CVSS / 10.0

	// Determine payload types based on vulnerability
	switch {
	case contains(vuln.Description, "remote code execution"),
		 contains(vuln.Description, "RCE"),
		 contains(vuln.CVE, "RCE"):
		analysis.RecommendedPayloads = append(analysis.RecommendedPayloads,
			models.PayloadTypeReverseShell,
			models.PayloadTypeCmdExecution,
		)

	case contains(vuln.Description, "command injection"),
		 contains(vuln.Description, "CMDi"):
		analysis.RecommendedPayloads = append(analysis.RecommendedPayloads,
			models.PayloadTypeCmdExecution,
		)

	case contains(vuln.Description, "sql injection"),
		 contains(vuln.Description, "SQLi"):
		analysis.RecommendedPayloads = append(analysis.RecommendedPayloads,
			models.PayloadTypeCmdExecution,
		)

	case contains(vuln.Description, "file upload"),
		 contains(vuln.Description, "unrestricted upload"):
		analysis.RecommendedPayloads = append(analysis.RecommendedPayloads,
			models.PayloadTypeWebShell,
		)

	case contains(vuln.Description, "deserialization"),
		 contains(vuln.Description, "unserialize"):
		analysis.RecommendedPayloads = append(analysis.RecommendedPayloads,
			models.PayloadTypeReverseShell,
			models.PayloadTypeCmdExecution,
		)

	case contains(vuln.Description, "privilege escalation"),
		 contains(vuln.Description, "privesc"):
		analysis.RecommendedPayloads = append(analysis.RecommendedPayloads,
			models.PayloadTypePrivilegeEscalation,
		)

	default:
		analysis.RecommendedPayloads = append(analysis.RecommendedPayloads,
			models.PayloadTypeReverseShell,
		)
	}

	// Determine language based on target
	switch target.OS {
	case models.TargetOSLinux:
		analysis.RecommendedLanguage = "bash"
		if len(analysis.RecommendedPayloads) > 0 && analysis.RecommendedPayloads[0] == models.PayloadTypeWebShell {
			analysis.RecommendedLanguage = "php"
		}

	case models.TargetOSWindows:
		analysis.RecommendedLanguage = "powershell"

	default:
		analysis.RecommendedLanguage = "python"
	}

	// Add evasion recommendations if EDR is detected
	if target.EDRType != "" {
		analysis.EvasionRecommendations = append(analysis.EvasionRecommendations,
			models.EvasionTagAMSIBypass,
			models.EvasionTagETWBypass,
		)
	}

	return analysis
}

// contains checks if a string contains a substring (case-insensitive)
func contains(s, substr string) bool {
	return len(s) > 0 && len(substr) > 0 && 
		   (s == substr || 
		    len(s) > len(substr) && 
		    (s[:len(substr)] == substr || s[len(s)-len(substr):] == substr || 
		     findSubstring(s, substr)))
}

// findSubstring finds a substring in a string
func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// PentesterAgentIntegration integrates with the pentester agent
type PentesterAgentIntegration struct {
	payloadGenAgent *PayloadGenAgent
	config          PentesterIntegrationConfig
}

// PentesterIntegrationConfig contains integration configuration
type PentesterIntegrationConfig struct {
	AutoGeneratePayloads bool
	MinCVSSForAutoGen    float64
}

// NewPentesterAgentIntegration creates a new integration
func NewPentesterAgentIntegration(payloadGenAgent *PayloadGenAgent, config PentesterIntegrationConfig) *PentesterAgentIntegration {
	if config.MinCVSSForAutoGen == 0 {
		config.MinCVSSForAutoGen = 7.0
	}

	return &PentesterAgentIntegration{
		payloadGenAgent: payloadGenAgent,
		config:          config,
	}
}

// OnVulnerabilityFound is called when a vulnerability is found
func (i *PentesterAgentIntegration) OnVulnerabilityFound(ctx context.Context, vuln models.Vulnerability, target models.Target) error {
	// Check if auto-generation is enabled
	if !i.config.AutoGeneratePayloads {
		return nil
	}

	// Check CVSS threshold
	if vuln.CVSS < i.config.MinCVSSForAutoGen {
		return nil
	}

	// Check if vulnerability is exploitable
	if !vuln.Exploitable {
		return nil
	}

	// Trigger payload generation
	return i.payloadGenAgent.HandleVulnerability(ctx, vuln, target)
}

// SubTaskType constants
const (
	SubTaskTypePayloadGen  = "payload_generation"
	SubTaskTypePayloadTest = "payload_testing"
	SubTaskTypeC2Setup     = "c2_setup"
)


