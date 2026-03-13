package validator

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/google/uuid"
	"github.com/vxcontrol/pentagi/backend/pkg/models"
)

// Sandbox provides isolated testing environment for payloads
type Sandbox struct {
	dockerClient *client.Client
	db           *sql.DB
	networkName  string
	imagesDir    string
	resultsDir   string
}

// SandboxConfig contains sandbox configuration
type SandboxConfig struct {
	DockerClient *client.Client
	DB           *sql.DB
	NetworkName  string
	ImagesDir    string
	ResultsDir   string
}

// NewSandbox creates a new sandbox instance
func NewSandbox(cfg SandboxConfig) (*Sandbox, error) {
	if cfg.DockerClient == nil {
		cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
		if err != nil {
			return nil, fmt.Errorf("failed to create Docker client: %w", err)
		}
		cfg.DockerClient = cli
	}

	if cfg.NetworkName == "" {
		cfg.NetworkName = "pentagi-sandbox-network"
	}

	if cfg.ImagesDir == "" {
		cfg.ImagesDir = "/tmp/pentagi-sandbox/images"
	}

	if cfg.ResultsDir == "" {
		cfg.ResultsDir = "/tmp/pentagi-sandbox/results"
	}

	// Create directories
	os.MkdirAll(cfg.ImagesDir, 0755)
	os.MkdirAll(cfg.ResultsDir, 0755)

	s := &Sandbox{
		dockerClient: cfg.DockerClient,
		db:           cfg.DB,
		networkName:  cfg.NetworkName,
		imagesDir:    cfg.ImagesDir,
		resultsDir:   cfg.ResultsDir,
	}

	// Create sandbox network
	if err := s.createNetwork(); err != nil {
		return nil, fmt.Errorf("failed to create sandbox network: %w", err)
	}

	return s, nil
}

// createNetwork creates the isolated sandbox network
func (s *Sandbox) createNetwork() error {
	ctx := context.Background()

	// Check if network exists
	networks, err := s.dockerClient.NetworkList(ctx, types.NetworkListOptions{})
	if err != nil {
		return err
	}

	for _, net := range networks {
		if net.Name == s.networkName {
			return nil // Network already exists
		}
	}

	// Create new isolated network
	_, err = s.dockerClient.NetworkCreate(ctx, s.networkName, types.NetworkCreate{
		Driver: "bridge",
		Internal: true, // No external access
		Options: map[string]string{
			"com.docker.network.bridge.name": s.networkName,
		},
	})

	return err
}

// TestPayload tests a payload in the sandbox
func (s *Sandbox) TestPayload(ctx context.Context, payload *models.Payload, targetProfile string) (*models.SandboxTest, error) {
	// Create test record
	test := &models.SandboxTest{
		ID:             uuid.New().String(),
		PayloadID:      payload.ID,
		SandboxProfile: targetProfile,
		EDRType:        payload.EDRType,
		Status:         "pending",
		CreatedAt:      time.Now(),
	}

	// Save test record
	if err := s.saveTest(ctx, test); err != nil {
		return nil, fmt.Errorf("failed to save test record: %w", err)
	}

	// Get sandbox image for profile
	image := s.getSandboxImage(targetProfile)

	// Create test configuration
	testConfig := &TestConfig{
		Payload:       payload,
		TestID:        test.ID,
		Image:         image,
		Profile:       targetProfile,
		ListenerHost:  payload.ListenerHost,
		ListenerPort:  payload.ListenerPort,
		Timeout:       5 * time.Minute,
	}

	// Execute test
	result, err := s.executeTest(ctx, testConfig)
	if err != nil {
		test.Status = "failed"
		s.updateTestStatus(ctx, test.ID, test.Status, err.Error())
		return test, err
	}

	// Update test with results
	test.Status = "completed"
	test.Executed = result.Executed
	test.ExecutionSuccess = result.ExecutionSuccess
	test.ExecutionTimeMs = result.ExecutionTimeMs
	test.DetectedByEDR = result.DetectedByEDR
	test.DetectionDetails = result.DetectionDetails
	test.NetworkConnections = result.NetworkConnections
	test.DNSQueries = result.DNSQueries
	test.CallbackReceived = result.CallbackReceived
	test.CallbackTime = result.CallbackTime
	test.Stdout = result.Stdout
	test.Stderr = result.Stderr
	test.Summary = result.Summary
	test.Recommendations = result.Recommendations
	test.CompletedAt = func() *time.Time { t := time.Now(); return &t }()

	// Save updated test
	if err := s.updateTest(ctx, test); err != nil {
		return test, fmt.Errorf("failed to update test: %w", err)
	}

	return test, nil
}

// TestConfig contains test execution configuration
type TestConfig struct {
	Payload      *models.Payload
	TestID       string
	Image        string
	Profile      string
	ListenerHost string
	ListenerPort int
	Timeout      time.Duration
}

// TestResult contains test execution results
type TestResult struct {
	Executed           bool
	ExecutionSuccess   bool
	ExecutionTimeMs    int
	DetectedByEDR      bool
	DetectionDetails   models.JSONB
	NetworkConnections models.JSONB
	DNSQueries         models.JSONB
	CallbackReceived   bool
	CallbackTime       *time.Time
	Stdout             string
	Stderr             string
	Summary            string
	Recommendations    []string
}

// executeTest executes the payload test in a sandbox container
func (s *Sandbox) executeTest(ctx context.Context, cfg *TestConfig) (*TestResult, error) {
	result := &TestResult{}

	// Create temporary directory for test files
	testDir, err := os.MkdirTemp(s.resultsDir, cfg.TestID+"-")
	if err != nil {
		return nil, fmt.Errorf("failed to create test directory: %w", err)
	}
	defer os.RemoveAll(testDir)

	// Write payload to test directory
	payloadPath := filepath.Join(testDir, "payload")
	codeToTest := cfg.Payload.ObfuscatedCode
	if codeToTest == "" {
		codeToTest = cfg.Payload.Code
	}

	if err := os.WriteFile(payloadPath, []byte(codeToTest), 0755); err != nil {
		return nil, fmt.Errorf("failed to write payload: %w", err)
	}

	// Start listener for callback verification
	listener, listenerPort, err := s.startListener()
	if err != nil {
		return nil, fmt.Errorf("failed to start listener: %w", err)
	}
	defer listener.Close()

	// Create container configuration
	containerConfig := &container.Config{
		Image: cfg.Image,
		Cmd:   s.buildTestCommand(cfg),
		Env: []string{
			fmt.Sprintf("PAYLOAD_PATH=/test/payload"),
			fmt.Sprintf("LISTENER_HOST=%s", cfg.ListenerHost),
			fmt.Sprintf("LISTENER_PORT=%d", cfg.ListenerPort),
			fmt.Sprintf("TEST_ID=%s", cfg.TestID),
		},
	}

	hostConfig := &container.HostConfig{
		Binds: []string{
			fmt.Sprintf("%s:/test", testDir),
		},
		NetworkMode: container.NetworkMode(s.networkName),
		AutoRemove:  true,
		Resources: container.Resources{
			Memory:     512 * 1024 * 1024, // 512MB
			MemorySwap: 512 * 1024 * 1024,
			CPUQuota:   50000, // 50%% of CPU
		},
	}

	networkConfig := &network.NetworkingConfig{
		EndpointsConfig: map[string]*network.EndpointSettings{
			s.networkName: {},
		},
	}

	// Create and start container
	resp, err := s.dockerClient.ContainerCreate(ctx, containerConfig, hostConfig, networkConfig, nil, "")
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}

	// Update test status
	s.updateTestStatus(ctx, cfg.TestID, "running", "")

	// Start container
	if err := s.dockerClient.ContainerStart(ctx, resp.ID, types.ContainerStartOptions{}); err != nil {
		return nil, fmt.Errorf("failed to start container: %w", err)
	}

	// Set up result collection
	testCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	// Wait for callback or timeout
	callbackCh := make(chan bool, 1)
	go s.waitForCallback(listener, callbackCh)

	// Wait for container completion
	statusCh, errCh := s.dockerClient.ContainerWait(testCtx, resp.ID, container.WaitConditionNotRunning)

	select {
	case err := <-errCh:
		if err != nil {
			result.Summary = fmt.Sprintf("Container error: %v", err)
		}

	case status := <-statusCh:
		result.Executed = true
		result.ExecutionSuccess = status.StatusCode == 0
		result.ExecutionTimeMs = int(cfg.Timeout.Milliseconds()) // Approximate

		// Get container logs
		stdout, stderr, _ := s.getContainerLogs(ctx, resp.ID)
		result.Stdout = stdout
		result.Stderr = stderr

	case callback := <-callbackCh:
		result.CallbackReceived = callback
		if callback {
			now := time.Now()
			result.CallbackTime = &now
		}

	case <-testCtx.Done():
		// Timeout - kill container
		s.dockerClient.ContainerKill(ctx, resp.ID, "SIGKILL")
		result.Summary = "Test timed out"
	}

	// Collect network logs
	networkLogs := s.collectNetworkLogs(resp.ID)
	result.NetworkConnections = networkLogs

	// Analyze results
	result.DetectedByEDR = s.analyzeEDRDetection(result.Stdout, result.Stderr)
	result.Summary = s.generateSummary(result)
	result.Recommendations = s.generateRecommendations(result, cfg.Payload)

	return result, nil
}

// buildTestCommand builds the test execution command
func (s *Sandbox) buildTestCommand(cfg *TestConfig) []string {
	// Determine how to execute based on payload type and language
	switch cfg.Payload.Language {
	case models.LanguagePython:
		return []string{"python3", "/test/payload"}
	case models.LanguageBash:
		return []string{"bash", "/test/payload"}
	case models.LanguagePowerShell:
		return []string{"pwsh", "-File", "/test/payload"}
	case models.LanguagePHP:
		return []string{"php", "/test/payload"}
	case models.LanguageGo, models.LanguageC, models.LanguageCpp, models.LanguageCSharp:
		// Compiled binary
		return []string{"/test/payload"}
	default:
		return []string{"bash", "/test/payload"}
	}
}

// startListener starts a TCP listener for callback verification
func (s *Sandbox) startListener() (net.Listener, int, error) {
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return nil, 0, err
	}

	port := listener.Addr().(*net.TCPAddr).Port
	return listener, port, nil
}

// waitForCallback waits for a callback connection
func (s *Sandbox) waitForCallback(listener net.Listener, ch chan<- bool) {
	// Set timeout
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))

	conn, err := listener.Accept()
	if err != nil {
		ch <- false
		return
	}
	defer conn.Close()

	// Read and verify callback data
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if n > 0 {
		ch <- true
	} else {
		ch <- false
	}
}

// getContainerLogs retrieves container stdout and stderr
func (s *Sandbox) getContainerLogs(ctx context.Context, containerID string) (string, string, error) {
	options := types.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
	}

	reader, err := s.dockerClient.ContainerLogs(ctx, containerID, options)
	if err != nil {
		return "", "", err
	}
	defer reader.Close()

	// Docker multiplexes stdout and stderr
	// Format: [8-byte header][payload]
	// Header: [1 byte stream type][3 bytes padding][4 bytes size]

	var stdout, stderr bytes.Buffer
	buf := make([]byte, 8192)

	for {
		n, err := reader.Read(buf)
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}

		// Parse multiplexed output
		for i := 0; i < n; {
			if i+8 > n {
				break
			}

			streamType := buf[i]
			size := int(buf[i+4])<<24 | int(buf[i+5])<<16 | int(buf[i+6])<<8 | int(buf[i+7])

			if i+8+size > n {
				break
			}

			data := buf[i+8 : i+8+size]
			if streamType == 1 {
				stdout.Write(data)
			} else if streamType == 2 {
				stderr.Write(data)
			}

			i += 8 + size
		}
	}

	return stdout.String(), stderr.String(), nil
}

// collectNetworkLogs collects network activity logs
func (s *Sandbox) collectNetworkLogs(containerID string) models.JSONB {
	// This would collect network logs from the container
	// Placeholder implementation
	return models.JSONB{
		"connections": []map[string]interface{}{},
		"dns_queries": []string{},
	}
}

// analyzeEDRDetection analyzes logs for EDR detection indicators
func (s *Sandbox) analyzeEDRDetection(stdout, stderr string) bool {
	// Look for common EDR detection indicators
	edrIndicators := []string{
		"Windows Defender",
		"CrowdStrike",
		"Carbon Black",
		"SentinelOne",
		"Malware detected",
		"Threat found",
		"Quarantined",
		"Blocked",
		"AMSI",
		"ETW",
	}

	combined := strings.ToLower(stdout + stderr)
	for _, indicator := range edrIndicators {
		if strings.Contains(combined, strings.ToLower(indicator)) {
			return true
		}
	}

	return false
}

// generateSummary generates a test summary
func (s *Sandbox) generateSummary(result *TestResult) string {
	parts := []string{}

	if result.Executed {
		parts = append(parts, "Payload executed successfully")
	} else {
		parts = append(parts, "Payload did not execute")
	}

	if result.CallbackReceived {
		parts = append(parts, "Callback received from payload")
	} else {
		parts = append(parts, "No callback received")
	}

	if result.DetectedByEDR {
		parts = append(parts, "EDR detection observed")
	} else {
		parts = append(parts, "No EDR detection")
	}

	return strings.Join(parts, ". ")
}

// generateRecommendations generates recommendations based on test results
func (s *Sandbox) generateRecommendations(result *TestResult, payload *models.Payload) []string {
	recommendations := []string{}

	if !result.CallbackReceived {
		recommendations = append(recommendations, "Verify listener configuration and network connectivity")
	}

	if result.DetectedByEDR {
		recommendations = append(recommendations, "Consider increasing obfuscation level")
		recommendations = append(recommendations, "Add evasion techniques for detected EDR")
	}

	if !result.ExecutionSuccess {
		recommendations = append(recommendations, "Review payload code for errors")
		recommendations = append(recommendations, "Verify target OS and architecture compatibility")
	}

	if payload.ObfuscationLevel == models.ObfuscationNone {
		recommendations = append(recommendations, "Consider applying obfuscation to reduce detection")
	}

	return recommendations
}

// getSandboxImage returns the Docker image for a sandbox profile
func (s *Sandbox) getSandboxImage(profile string) string {
	// Map profiles to Docker images
	profileImages := map[string]string{
		"ubuntu-20.04":           "ubuntu:20.04",
		"ubuntu-22.04":           "ubuntu:22.04",
		"debian-11":              "debian:11",
		"centos-8":               "centos:8",
		"alpine-latest":          "alpine:latest",
		"windows-2019":           "mcr.microsoft.com/windows/servercore:ltsc2019",
		"windows-10-defender":    "pentagi/windows-10-defender:latest",
		"windows-2019-crowdstrike": "pentagi/windows-2019-crowdstrike:latest",
	}

	if image, exists := profileImages[profile]; exists {
		return image
	}

	return "ubuntu:20.04" // Default
}

// saveTest saves a test record to the database
func (s *Sandbox) saveTest(ctx context.Context, test *models.SandboxTest) error {
	if s.db == nil {
		return nil // Skip if no database
	}

	query := `
		INSERT INTO sandbox_tests (
			id, payload_id, sandbox_profile, edr_type, status,
			created_at, started_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
	`

	_, err := s.db.ExecContext(ctx, query,
		test.ID, test.PayloadID, test.SandboxProfile, test.EDRType,
		test.Status, test.CreatedAt, test.CreatedAt,
	)

	return err
}

// updateTest updates a test record in the database
func (s *Sandbox) updateTest(ctx context.Context, test *models.SandboxTest) error {
	if s.db == nil {
		return nil
	}

	query := `
		UPDATE sandbox_tests SET
			status = $1, executed = $2, execution_success = $3,
			execution_time_ms = $4, detected_by_edr = $5, detection_details = $6,
			network_connections = $7, dns_queries = $8, callback_received = $9,
			callback_time = $10, stdout = $11, stderr = $12, summary = $13,
			recommendations = $14, completed_at = $15
		WHERE id = $16
	`

	recommendationsJSON, _ := json.Marshal(test.Recommendations)

	_, err := s.db.ExecContext(ctx, query,
		test.Status, test.Executed, test.ExecutionSuccess,
		test.ExecutionTimeMs, test.DetectedByEDR, test.DetectionDetails,
		test.NetworkConnections, test.DNSQueries, test.CallbackReceived,
		test.CallbackTime, test.Stdout, test.Stderr, test.Summary,
		recommendationsJSON, test.CompletedAt, test.ID,
	)

	return err
}

// updateTestStatus updates only the test status
func (s *Sandbox) updateTestStatus(ctx context.Context, testID, status, errorMsg string) error {
	if s.db == nil {
		return nil
	}

	query := `UPDATE sandbox_tests SET status = $1, stderr = $2 WHERE id = $3`
	_, err := s.db.ExecContext(ctx, query, status, errorMsg, testID)
	return err
}

// GetTest retrieves a test by ID
func (s *Sandbox) GetTest(ctx context.Context, testID string) (*models.SandboxTest, error) {
	if s.db == nil {
		return nil, fmt.Errorf("no database connection")
	}

	query := `
		SELECT id, payload_id, sandbox_profile, edr_type, status,
			executed, execution_success, execution_time_ms, detected_by_edr,
			detection_details, network_connections, dns_queries, callback_received,
			callback_time, screenshot_path, pcap_path, log_path, stdout, stderr,
			summary, recommendations, created_at, started_at, completed_at
		FROM sandbox_tests WHERE id = $1
	`

	test := &models.SandboxTest{}
	var recommendationsJSON []byte

	err := s.db.QueryRowContext(ctx, query, testID).Scan(
		&test.ID, &test.PayloadID, &test.SandboxProfile, &test.EDRType, &test.Status,
		&test.Executed, &test.ExecutionSuccess, &test.ExecutionTimeMs, &test.DetectedByEDR,
		&test.DetectionDetails, &test.NetworkConnections, &test.DNSQueries, &test.CallbackReceived,
		&test.CallbackTime, &test.ScreenshotPath, &test.PcapPath, &test.LogPath,
		&test.Stdout, &test.Stderr, &test.Summary, &recommendationsJSON,
		&test.CreatedAt, &test.StartedAt, &test.CompletedAt,
	)

	if err != nil {
		return nil, err
	}

	json.Unmarshal(recommendationsJSON, &test.Recommendations)

	return test, nil
}

// ListTests retrieves tests for a payload
func (s *Sandbox) ListTests(ctx context.Context, payloadID string) ([]*models.SandboxTest, error) {
	if s.db == nil {
		return nil, fmt.Errorf("no database connection")
	}

	query := `
		SELECT id, payload_id, sandbox_profile, edr_type, status,
			executed, execution_success, execution_time_ms, detected_by_edr,
			callback_received, summary, created_at, completed_at
		FROM sandbox_tests WHERE payload_id = $1
		ORDER BY created_at DESC
	`

	rows, err := s.db.QueryContext(ctx, query, payloadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tests []*models.SandboxTest
	for rows.Next() {
		test := &models.SandboxTest{}
		err := rows.Scan(
			&test.ID, &test.PayloadID, &test.SandboxProfile, &test.EDRType, &test.Status,
			&test.Executed, &test.ExecutionSuccess, &test.ExecutionTimeMs, &test.DetectedByEDR,
			&test.CallbackReceived, &test.Summary, &test.CreatedAt, &test.CompletedAt,
		)
		if err != nil {
			continue
		}
		tests = append(tests, test)
	}

	return tests, rows.Err()
}

// Cleanup removes old test results
func (s *Sandbox) Cleanup(maxAge time.Duration) error {
	return filepath.Walk(s.resultsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() && path != s.resultsDir {
			if time.Since(info.ModTime()) > maxAge {
				return os.RemoveAll(path)
			}
		}

		return nil
	})
}

// GetAvailableProfiles returns available sandbox profiles
func (s *Sandbox) GetAvailableProfiles() []string {
	return []string{
		"ubuntu-20.04",
		"ubuntu-22.04",
		"debian-11",
		"centos-8",
		"alpine-latest",
		"windows-2019",
		"windows-10-defender",
		"windows-2019-crowdstrike",
	}
}
