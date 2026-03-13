package compiler

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
	"github.com/vxcontrol/pentagi/backend/pkg/models"
)

// Compiler handles cross-compilation of payloads
type Compiler struct {
	dockerClient *client.Client
	outputDir    string
	cacheDir     string
}

// CompilerConfig contains compiler configuration
type CompilerConfig struct {
	DockerClient *client.Client
	OutputDir    string
	CacheDir     string
}

// NewCompiler creates a new compiler instance
func NewCompiler(cfg CompilerConfig) (*Compiler, error) {
	if cfg.DockerClient == nil {
		cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
		if err != nil {
			return nil, fmt.Errorf("failed to create Docker client: %w", err)
		}
		cfg.DockerClient = cli
	}

	if cfg.OutputDir == "" {
		cfg.OutputDir = "/tmp/pentagi-compiler/output"
	}

	if cfg.CacheDir == "" {
		cfg.CacheDir = "/tmp/pentagi-compiler/cache"
	}

	// Create directories
	os.MkdirAll(cfg.OutputDir, 0755)
	os.MkdirAll(cfg.CacheDir, 0755)

	return &Compiler{
		dockerClient: cfg.DockerClient,
		outputDir:    cfg.OutputDir,
		cacheDir:     cfg.CacheDir,
	}, nil
}

// CompileOptions contains compilation options
type CompileOptions struct {
	Strip      bool
	UPXPack    bool
	Static     bool
	CGOEnabled bool
	LDFlags    []string
	GCFlags    []string
	Tags       []string
}

// Compile compiles the code for the target platform
func (c *Compiler) Compile(ctx context.Context, code string, target models.Target, opts *CompileOptions) (string, error) {
	if opts == nil {
		opts = &CompileOptions{}
	}

	// Determine language from code
	language := c.detectLanguage(code)

	// Check if language is supported
	if !c.IsSupported(language) {
		return "", fmt.Errorf("language %s is not supported for compilation", language)
	}

	// Select appropriate compiler image
	image := c.getCompilerImage(language, target.OS, target.Arch)

	// Create compilation job
	job := &CompileJob{
		Code:     code,
		Language: language,
		Target:   target,
		Image:    image,
		Options:  opts,
	}

	// Execute compilation
	outputPath, err := c.executeCompilation(ctx, job)
	if err != nil {
		return "", fmt.Errorf("compilation failed: %w", err)
	}

	// Apply post-processing
	if opts.UPXPack {
		outputPath, err = c.applyUPX(ctx, outputPath)
		if err != nil {
			// Log but don't fail
			fmt.Printf("Warning: UPX packing failed: %v\n", err)
		}
	}

	return outputPath, nil
}

// CompileAsync compiles asynchronously and returns a job ID
func (c *Compiler) CompileAsync(ctx context.Context, code string, target models.Target, opts *CompileOptions) (string, error) {
	jobID := generateJobID()

	// Start compilation in background
	go func() {
		bgCtx := context.Background()
		_, err := c.Compile(bgCtx, code, target, opts)
		if err != nil {
			fmt.Printf("Async compilation failed for job %s: %v\n", jobID, err)
		}
	}()

	return jobID, nil
}

// IsSupported checks if a language is supported for compilation
func (c *Compiler) IsSupported(language models.Language) bool {
	supportedLanguages := []models.Language{
		models.LanguageGo,
		models.LanguageC,
		models.LanguageCpp,
		models.LanguageCSharp,
		models.LanguageRust,
	}

	for _, l := range supportedLanguages {
		if l == language {
			return true
		}
	}

	return false
}

// detectLanguage attempts to detect the programming language from code
func (c *Compiler) detectLanguage(code string) models.Language {
	// Simple heuristics for language detection
	if strings.Contains(code, "package main") && strings.Contains(code, "import (") {
		return models.LanguageGo
	}
	if strings.Contains(code, "#include") {
		if strings.Contains(code, "iostream") || strings.Contains(code, "std::") {
			return models.LanguageCpp
		}
		return models.LanguageC
	}
	if strings.Contains(code, "using System") || strings.Contains(code, "namespace") {
		return models.LanguageCSharp
	}
	if strings.Contains(code, "fn main()") {
		return models.LanguageRust
	}

	return models.LanguageGo // Default
}

// getCompilerImage returns the appropriate Docker image for compilation
func (c *Compiler) getCompilerImage(language models.Language, os models.TargetOS, arch models.TargetArch) string {
	images := map[string]string{
		"go-linux":     "golang:1.21-alpine",
		"go-windows":   "golang:1.21-windowsservercore",
		"c-linux":      "gcc:latest",
		"c-windows":    "mstorsjo/llvm-mingw:latest",
		"cpp-linux":    "gcc:latest",
		"csharp":       "mcr.microsoft.com/dotnet/sdk:6.0",
		"rust":         "rust:latest",
	}

	key := string(language) + "-" + string(os)
	if image, exists := images[key]; exists {
		return image
	}

	// Default fallback
	return "golang:1.21-alpine"
}

// CompileJob represents a compilation job
type CompileJob struct {
	ID       string
	Code     string
	Language models.Language
	Target   models.Target
	Image    string
	Options  *CompileOptions
	Status   string
	Output   string
	Error    string
}

// executeCompilation executes the compilation in a Docker container
func (c *Compiler) executeCompilation(ctx context.Context, job *CompileJob) (string, error) {
	// Create temporary directory for build
	buildDir, err := os.MkdirTemp(c.cacheDir, "compile-")
	if err != nil {
		return "", fmt.Errorf("failed to create build directory: %w", err)
	}
	defer os.RemoveAll(buildDir)

	// Write source code to file
	sourceFile := filepath.Join(buildDir, c.getSourceFilename(job.Language))
	if err := os.WriteFile(sourceFile, []byte(job.Code), 0644); err != nil {
		return "", fmt.Errorf("failed to write source file: %w", err)
	}

	// Create output filename
	outputFilename := fmt.Sprintf("payload_%s_%s_%s",
		job.Target.OS, job.Target.Arch, generateJobID())
	if job.Target.OS == models.TargetOSWindows {
		outputFilename += ".exe"
	}
	outputPath := filepath.Join(c.outputDir, outputFilename)

	// Build container configuration
	containerConfig := &container.Config{
		Image: job.Image,
		Env:   c.buildEnvVars(job),
		Cmd:   c.buildCompileCommand(job, outputFilename),
	}

	hostConfig := &container.HostConfig{
		Binds: []string{
			fmt.Sprintf("%s:/build", buildDir),
			fmt.Sprintf("%s:/output", c.outputDir),
		},
		AutoRemove: true,
	}

	// Create and start container
	resp, err := c.dockerClient.ContainerCreate(ctx, containerConfig, hostConfig, nil, nil, "")
	if err != nil {
		return "", fmt.Errorf("failed to create container: %w", err)
	}

	if err := c.dockerClient.ContainerStart(ctx, resp.ID, types.ContainerStartOptions{}); err != nil {
		return "", fmt.Errorf("failed to start container: %w", err)
	}

	// Wait for completion
	statusCh, errCh := c.dockerClient.ContainerWait(ctx, resp.ID, container.WaitConditionNotRunning)
	select {
	case err := <-errCh:
		if err != nil {
			return "", fmt.Errorf("container wait failed: %w", err)
		}
	case status := <-statusCh:
		if status.StatusCode != 0 {
			// Get logs
			logs, _ := c.getContainerLogs(ctx, resp.ID)
			return "", fmt.Errorf("compilation failed with exit code %d: %s", status.StatusCode, logs)
		}
	case <-ctx.Done():
		// Timeout - kill container
		c.dockerClient.ContainerKill(ctx, resp.ID, "SIGKILL")
		return "", fmt.Errorf("compilation timed out")
	}

	// Verify output file exists
	if _, err := os.Stat(outputPath); os.IsNotExist(err) {
		return "", fmt.Errorf("output file was not created")
	}

	return outputPath, nil
}

// buildEnvVars builds environment variables for compilation
func (c *Compiler) buildEnvVars(job *CompileJob) []string {
	env := []string{
		fmt.Sprintf("GOOS=%s", job.Target.OS),
		fmt.Sprintf("GOARCH=%s", job.Target.Arch),
		fmt.Sprintf("CGO_ENABLED=%t", job.Options.CGOEnabled),
	}

	if job.Options.Static {
		env = append(env, "CGO_ENABLED=0")
	}

	return env
}

// buildCompileCommand builds the compilation command
func (c *Compiler) buildCompileCommand(job *CompileJob, outputName string) []string {
	switch job.Language {
	case models.LanguageGo:
		return c.buildGoCompileCommand(job, outputName)
	case models.LanguageC:
		return c.buildCCompileCommand(job, outputName)
	case models.LanguageCpp:
		return c.buildCppCompileCommand(job, outputName)
	case models.LanguageCSharp:
		return c.buildCSharpCompileCommand(job, outputName)
	default:
		return c.buildGoCompileCommand(job, outputName)
	}
}

// buildGoCompileCommand builds Go compilation command
func (c *Compiler) buildGoCompileCommand(job *CompileJob, outputName string) []string {
	cmd := []string{"go", "build"}

	// Add ldflags
	var ldflags []string
	if job.Options.Strip {
		ldflags = append(ldflags, "-s", "-w")
	}
	if len(job.Options.LDFlags) > 0 {
		ldflags = append(ldflags, job.Options.LDFlags...)
	}
	if len(ldflags) > 0 {
		cmd = append(cmd, "-ldflags", strings.Join(ldflags, " "))
	}

	// Add gcflags
	if len(job.Options.GCFlags) > 0 {
		cmd = append(cmd, "-gcflags", strings.Join(job.Options.GCFlags, " "))
	}

	// Add tags
	if len(job.Options.Tags) > 0 {
		cmd = append(cmd, "-tags", strings.Join(job.Options.Tags, ","))
	}

	// Output and source
	cmd = append(cmd, "-o", "/output/"+outputName, "/build/main.go")

	return cmd
}

// buildCCompileCommand builds C compilation command
func (c *Compiler) buildCCompileCommand(job *CompileJob, outputName string) []string {
	cmd := []string{"gcc", "-o", "/output/" + outputName}

	if job.Options.Static {
		cmd = append(cmd, "-static")
	}

	if job.Options.Strip {
		cmd = append(cmd, "-s")
	}

	// Cross-compilation
	if job.Target.OS != "linux" || job.Target.Arch != "amd64" {
		cmd = append(cmd, fmt.Sprintf("-target=%s-%s", job.Target.Arch, job.Target.OS))
	}

	cmd = append(cmd, "/build/main.c")

	return cmd
}

// buildCppCompileCommand builds C++ compilation command
func (c *Compiler) buildCppCompileCommand(job *CompileJob, outputName string) []string {
	cmd := []string{"g++", "-o", "/output/" + outputName, "-std=c++17"}

	if job.Options.Static {
		cmd = append(cmd, "-static")
	}

	if job.Options.Strip {
		cmd = append(cmd, "-s")
	}

	cmd = append(cmd, "/build/main.cpp")

	return cmd
}

// buildCSharpCompileCommand builds C# compilation command
func (c *Compiler) buildCSharpCompileCommand(job *CompileJob, outputName string) []string {
	// For C#, we need to create a project first
	return []string{
		"dotnet", "publish",
		"/build/",
		"-c", "Release",
		"-o", "/output/",
		"-r", fmt.Sprintf("%s-%s", job.Target.OS, job.Target.Arch),
		"--self-contained", "true",
		"-p:PublishSingleFile=true",
	}
}

// getSourceFilename returns the source filename for a language
func (c *Compiler) getSourceFilename(language models.Language) string {
	switch language {
	case models.LanguageGo:
		return "main.go"
	case models.LanguageC:
		return "main.c"
	case models.LanguageCpp:
		return "main.cpp"
	case models.LanguageCSharp:
		return "Program.cs"
	case models.LanguageRust:
		return "main.rs"
	default:
		return "main.go"
	}
}

// getContainerLogs retrieves container logs
func (c *Compiler) getContainerLogs(ctx context.Context, containerID string) (string, error) {
	options := types.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
	}

	reader, err := c.dockerClient.ContainerLogs(ctx, containerID, options)
	if err != nil {
		return "", err
	}
	defer reader.Close()

	buf := new(bytes.Buffer)
	buf.ReadFrom(reader)
	return buf.String(), nil
}

// applyUPX applies UPX compression to the binary
func (c *Compiler) applyUPX(ctx context.Context, binaryPath string) (string, error) {
	containerConfig := &container.Config{
		Image: "upx/upx:latest",
		Cmd:   []string{"upx", "--best", binaryPath},
	}

	hostConfig := &container.HostConfig{
		Binds: []string{
			fmt.Sprintf("%s:/output", c.outputDir),
		},
		AutoRemove: true,
	}

	resp, err := c.dockerClient.ContainerCreate(ctx, containerConfig, hostConfig, nil, nil, "")
	if err != nil {
		return binaryPath, fmt.Errorf("failed to create UPX container: %w", err)
	}

	if err := c.dockerClient.ContainerStart(ctx, resp.ID, types.ContainerStartOptions{}); err != nil {
		return binaryPath, fmt.Errorf("failed to start UPX container: %w", err)
	}

	statusCh, errCh := c.dockerClient.ContainerWait(ctx, resp.ID, container.WaitConditionNotRunning)
	select {
	case err := <-errCh:
		if err != nil {
			return binaryPath, err
		}
	case <-statusCh:
		// UPX completed
	case <-ctx.Done():
		c.dockerClient.ContainerKill(ctx, resp.ID, "SIGKILL")
		return binaryPath, fmt.Errorf("UPX timed out")
	}

	return binaryPath, nil
}

// GetOutputDir returns the output directory
func (c *Compiler) GetOutputDir() string {
	return c.outputDir
}

// Cleanup removes old compiled binaries
func (c *Compiler) Cleanup(maxAge time.Duration) error {
	return filepath.Walk(c.outputDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		if time.Since(info.ModTime()) > maxAge {
			return os.Remove(path)
		}

		return nil
	})
}

// generateJobID generates a unique job ID
func generateJobID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

// CreateCSharpProject creates a C# project structure
func (c *Compiler) CreateCSharpProject(buildDir string, code string) error {
	// Create project file
	csproj := `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net6.0</TargetFramework>
    <PublishSingleFile>true</PublishSingleFile>
    <SelfContained>true</SelfContained>
    <RuntimeIdentifier>win-x64</RuntimeIdentifier>
  </PropertyGroup>
</Project>`

	if err := os.WriteFile(filepath.Join(buildDir, "payload.csproj"), []byte(csproj), 0644); err != nil {
		return err
	}

	// Write Program.cs
	if err := os.WriteFile(filepath.Join(buildDir, "Program.cs"), []byte(code), 0644); err != nil {
		return err
	}

	return nil
}

// CreateRustProject creates a Rust project structure
func (c *Compiler) CreateRustProject(buildDir string, code string) error {
	// Create Cargo.toml
	cargoToml := `[package]
name = "payload"
version = "0.1.0"
edition = "2021"

[profile.release]
opt-level = 3
lto = true
strip = true
`

	if err := os.WriteFile(filepath.Join(buildDir, "Cargo.toml"), []byte(cargoToml), 0644); err != nil {
		return err
	}

	// Create src directory and main.rs
	srcDir := filepath.Join(buildDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(srcDir, "main.rs"), []byte(code), 0644); err != nil {
		return err
	}

	return nil
}

// CreateGoProject creates a Go module structure
func (c *Compiler) CreateGoProject(buildDir string, code string) error {
	// Create go.mod
	goMod := `module payload

go 1.21
`

	if err := os.WriteFile(filepath.Join(buildDir, "go.mod"), []byte(goMod), 0644); err != nil {
		return err
	}

	// Write main.go
	if err := os.WriteFile(filepath.Join(buildDir, "main.go"), []byte(code), 0644); err != nil {
		return err
	}

	return nil
}

// PackagePayload creates a deployment package with the payload and configuration
func (c *Compiler) PackagePayload(binaryPath string, config map[string]string) (string, error) {
	// Create zip file
	zipPath := binaryPath + ".zip"
	zipFile, err := os.Create(zipPath)
	if err != nil {
		return "", fmt.Errorf("failed to create zip file: %w", err)
	}
	defer zipFile.Close()

	zipWriter := zip.NewWriter(zipFile)
	defer zipWriter.Close()

	// Add binary
	binaryData, err := os.ReadFile(binaryPath)
	if err != nil {
		return "", fmt.Errorf("failed to read binary: %w", err)
	}

	binaryHeader, err := zipWriter.Create(filepath.Base(binaryPath))
	if err != nil {
		return "", fmt.Errorf("failed to create binary entry: %w", err)
	}

	if _, err := binaryHeader.Write(binaryData); err != nil {
		return "", fmt.Errorf("failed to write binary to zip: %w", err)
	}

	// Add config file
	if len(config) > 0 {
		configContent := ""
		for key, value := range config {
			configContent += fmt.Sprintf("%s=%s\n", key, value)
		}

		configHeader, err := zipWriter.Create("config.txt")
		if err != nil {
			return "", fmt.Errorf("failed to create config entry: %w", err)
		}

		if _, err := configHeader.Write([]byte(configContent)); err != nil {
			return "", fmt.Errorf("failed to write config to zip: %w", err)
		}
	}

	// Add README
	readme := `PentAGI Payload Package
======================

This package contains a compiled payload for authorized penetration testing.

WARNING: This software is for authorized security testing only.
Unauthorized use is illegal and unethical.

Usage:
1. Extract the binary
2. Configure listener at the specified address
3. Execute binary on target system

For support, contact your security team.
`

	readmeHeader, err := zipWriter.Create("README.txt")
	if err != nil {
		return "", fmt.Errorf("failed to create readme entry: %w", err)
	}

	if _, err := readmeHeader.Write([]byte(readme)); err != nil {
		return "", fmt.Errorf("failed to write readme to zip: %w", err)
	}

	return zipPath, nil
}
