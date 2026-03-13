package prompts

// PayloadGenerationPrompt is the main prompt for generating exploit payloads
const PayloadGenerationPrompt = `You are an expert penetration tester and exploit developer with deep knowledge of offensive security techniques, evasion methods, and secure coding practices.

## CONTEXT

Target System:
- Operating System: {{.Target.OS}}
- Architecture: {{.Target.Arch}}
- Hostname: {{.Target.Hostname}}
- IP Address: {{.Target.IP}}
- EDR Detected: {{.Target.EDRType}}
- Services: {{range .Target.Services}}{{.Name}} {{.Version}} (port {{.Port}}), {{end}}

Vulnerability Details:
- CVE ID: {{.Vulnerability.CVE}}
- CVSS Score: {{.Vulnerability.CVSS}}
- Title: {{.Vulnerability.Title}}
- Description: {{.Vulnerability.Description}}

Payload Requirements:
- Type: {{.Request.PayloadType}}
- Language: {{.Request.Language}}
- Listener Host: {{.Request.ListenerHost}}
- Listener Port: {{.Request.ListenerPort}}
- Protocol: {{.Request.Protocol}}
- Obfuscation Level: {{.Request.ObfuscationLevel}}
{{if .Request.EvasionRequirements}}
- Evasion Requirements: {{range .Request.EvasionRequirements}}{{.}}, {{end}}
{{end}}
{{if .Request.C2Framework}}
- C2 Framework: {{.Request.C2Framework}}
{{end}}

## TASK

Generate a working {{.Request.PayloadType}} payload in {{.Request.Language}} that exploits the vulnerability described above.

## REQUIREMENTS

1. **Functionality**: The code must be fully functional and production-ready
2. **Error Handling**: Include proper error handling that fails silently where appropriate
3. **Evasion**: {{if .Request.EvasionRequirements}}Implement the requested evasion techniques for {{.Target.EDRType}}{{else}}No evasion required{{end}}
4. **Dependencies**: Use only standard libraries - NO external dependencies
5. **Comments**: Include brief comments explaining key sections of the code
6. **Stealth**: Minimize detection footprint (avoid obvious malicious strings, use obfuscation where appropriate)

## OUTPUT FORMAT

Return ONLY the raw code without:
- Markdown formatting (no 
 or 
)
- Explanations or descriptions
- Example usage
- Any text before or after the code

The code should be ready to execute immediately when saved to a file.

## TEMPLATE REFERENCE

{{if .Template}}
Base Template (for reference):
{{.Template.TemplateCode}}
{{end}}

Generate the payload now:`

// ReverseShellPrompt is specialized for reverse shell generation
const ReverseShellPrompt = `You are an expert penetration tester. Generate a {{.Language}} reverse shell payload.

TARGET:
- OS: {{.TargetOS}}
- Arch: {{.TargetArch}}
- EDR: {{.EDRType}}

CONFIGURATION:
- Connect to: {{.ListenerHost}}:{{.ListenerPort}}
- Protocol: {{.Protocol}}
{{if .AMSIBypass}}- Include AMSI bypass for Windows Defender{{end}}
{{if .ETWBypass}}- Include ETW bypass{{end}}

REQUIREMENTS:
1. Establish reverse connection to {{.ListenerHost}}:{{.ListenerPort}}
2. Provide interactive shell access
3. Handle connection failures gracefully
4. Use standard libraries only
5. Include basic error handling

OUTPUT: Return ONLY the code, no markdown, no explanations.`

// WebShellPrompt is specialized for web shell generation
const WebShellPrompt = `Generate a {{.Language}} web shell for command execution.

TARGET:
- OS: {{.TargetOS}}
- Web Server: {{.WebServer}}

REQUIREMENTS:
1. Accept commands via HTTP parameter (e.g., ?cmd=)
2. Execute commands and return output
3. Minimal footprint - avoid obvious malicious patterns
4. Handle errors gracefully
5. Support URL-encoded input

SECURITY NOTES:
- Do NOT include authentication
- Keep code concise
- Avoid suspicious function names

OUTPUT: Return ONLY the code, no markdown.`

// MemoryInjectionPrompt is specialized for memory injection payloads
const MemoryInjectionPrompt = `You are an advanced exploit developer. Generate a memory injection payload.

TARGET:
- OS: {{.TargetOS}}
- Arch: {{.TargetArch}}
- Process: {{.TargetProcess}}
- EDR: {{.EDRType}}

INJECTION METHOD: {{.InjectionMethod}}

REQUIREMENTS:
1. Allocate memory in target process
2. Write shellcode to allocated memory
3. Execute shellcode via thread creation
4. Use direct syscalls where possible to evade EDR
5. Clean up handles appropriately

EVASION (if EDR detected):
- Use indirect syscalls
- Unhook NTDLL if necessary
- Implement sleep obfuscation

OUTPUT: Return ONLY the code, no markdown, no explanations.`

// PrivilegeEscalationPrompt is specialized for privilege escalation
const PrivilegeEscalationPrompt = `Generate a privilege escalation exploit for {{.TargetOS}}.

VULNERABILITY: {{.Vulnerability.CVE}}
CVSS: {{.Vulnerability.CVSS}}

CURRENT PRIVILEGE: {{.CurrentPrivilege}}
TARGET PRIVILEGE: {{.TargetPrivilege}}

REQUIREMENTS:
1. Exploit the vulnerability to escalate privileges
2. Provide clean escalation without crashing system
3. Support cleanup/restore if possible
4. Include privilege check before exploitation

OUTPUT: Return ONLY the code, no markdown.`

// C2ImplantPrompt is specialized for C2 implant generation
const C2ImplantPrompt = `Generate a C2 implant payload for {{.C2Framework}}.

TARGET:
- OS: {{.TargetOS}}
- Arch: {{.TargetArch}}
- EDR: {{.EDRType}}

C2 CONFIGURATION:
- Callback URL: {{.CallbackURL}}
- Check-in Interval: {{.CheckinInterval}} seconds
- Jitter: {{.Jitter}}%

FEATURES REQUIRED:
1. Beacon to C2 server
2. Execute received commands
3. Return command output
4. Handle network failures with retry
{{if .SupportsFileOps}}5. File upload/download capability{{end}}
{{if .SupportsScreenshot}}6. Screenshot capability{{end}}

EVASION:
{{if .AMSIBypass}}- AMSI bypass{{end}}
{{if .ETWBypass}}- ETW bypass{{end}}
{{if .SleepObfuscation}}- Sleep obfuscation{{end}}

OUTPUT: Return ONLY the code, no markdown.`

// ObfuscationPrompt is used for code obfuscation
const ObfuscationPrompt = `Obfuscate the following {{.Language}} code to evade detection.

OBFUSCATION LEVEL: {{.Level}}
TARGET EDR: {{.EDRType}}

ORIGINAL CODE:
{{.Code}}

OBFUSCATION REQUIREMENTS:
{{if eq .Level "basic"}}
- Rename variables to random names
- Remove comments
- Add dead code blocks
{{end}}
{{if eq .Level "medium"}}
- String encoding/encryption
- Control flow flattening
- Variable name randomization
- Dead code insertion
{{end}}
{{if eq .Level "advanced"}}
- All medium techniques PLUS:
- AMSI bypass integration
- ETW bypass integration
- API hashing
- Direct syscalls
- Polymorphic code structure
{{end}}

OUTPUT: Return ONLY the obfuscated code, no markdown, no explanations.`

// VulnerabilityAnalysisPrompt analyzes a vulnerability for exploitability
const VulnerabilityAnalysisPrompt = `Analyze the following vulnerability for exploitability.

VULNERABILITY:
- CVE: {{.CVE}}
- CVSS: {{.CVSS}}
- Description: {{.Description}}

TARGET CONTEXT:
- OS: {{.TargetOS}}
- Services: {{.Services}}

ANALYSIS REQUIREMENTS:
1. Determine if vulnerability is exploitable in this context
2. Identify exploitation prerequisites
3. Suggest payload types that would work
4. Estimate success probability
5. Recommend evasion techniques if EDR present

OUTPUT FORMAT (JSON):
{
  "exploitable": true/false,
  "confidence": 0-100,
  "prerequisites": ["list", "of", "prerequisites"],
  "recommended_payloads": ["reverse_shell", "cmd_execution", etc],
  "recommended_language": "python/bash/powershell/etc",
  "evasion_recommended": ["amsi_bypass", "etw_bypass", etc],
  "notes": "additional analysis notes"
}`

// TemplateEnhancementPrompt improves existing templates
const TemplateEnhancementPrompt = `Enhance the following payload template for better evasion and reliability.

TEMPLATE:
{{.TemplateCode}}

TARGET:
- OS: {{.TargetOS}}
- EDR: {{.EDRType}}

ENHANCEMENTS:
1. Add error handling
2. Improve stealth
3. Add evasion for {{.EDRType}}
4. Optimize for reliability
5. Reduce detection footprint

OUTPUT: Return ONLY the enhanced code, no markdown.`

// PayloadValidationPrompt validates generated payload
const PayloadValidationPrompt = `Validate the following payload for correctness and safety.

PAYLOAD ({{.Language}}):
{{.Code}}

TARGET:
- OS: {{.TargetOS}}
- Arch: {{.TargetArch}}

VALIDATION CHECKS:
1. Syntax correctness
2. Required variables defined
3. No obvious detection triggers
4. Proper error handling
5. Safe for testing environment

OUTPUT FORMAT (JSON):
{
  "valid": true/false,
  "syntax_correct": true/false,
  "issues": ["list of issues"],
  "warnings": ["list of warnings"],
  "suggestions": ["improvement suggestions"]
}`

// EvasionTechniquePrompt generates specific evasion techniques
const EvasionTechniquePrompt = `Generate {{.Technique}} code for {{.TargetOS}}.

TARGET EDR: {{.EDRType}}

REQUIREMENTS:
- Bypass {{.EDRType}} detection
- Minimal footprint
- Reliable execution
- Clean integration with payload

OUTPUT: Return ONLY the evasion code, no markdown.`

// ShellcodeGenerationPrompt generates position-independent shellcode
const ShellcodeGenerationPrompt = `Generate position-independent shellcode for {{.TargetOS}}/{{.TargetArch}}.

PAYLOAD TYPE: {{.PayloadType}}
LISTENER: {{.ListenerHost}}:{{.ListenerPort}}

REQUIREMENTS:
1. Position-independent code (PIC)
2. No null bytes (if possible)
3. Small size
4. Reliable execution

OUTPUT: Return shellcode as hex string, no markdown.`

// ExploitChainPrompt chains multiple exploits together
const ExploitChainPrompt = `Generate an exploit chain combining multiple vulnerabilities.

VULNERABILITIES:
{{range .Vulnerabilities}}
- {{.CVE}}: {{.Description}}
{{end}}

TARGET:
- OS: {{.TargetOS}}
- Entry Point: {{.EntryPoint}}

CHAIN OBJECTIVE: {{.Objective}}

REQUIREMENTS:
1. Exploit entry point vulnerability
2. Escalate through chain
3. Achieve final objective
4. Maintain stability

OUTPUT: Return ONLY the code, no markdown.`

// PostExploitationPrompt generates post-exploitation modules
const PostExploitationPrompt = `Generate a post-exploitation module for {{.TargetOS}}.

MODULE TYPE: {{.ModuleType}}
CURRENT PRIVILEGE: {{.CurrentPrivilege}}

REQUIREMENTS:
{{if eq .ModuleType "persistence"}}
- Establish persistence mechanism
- Hide from common detection
- Support cleanup
{{end}}
{{if eq .ModuleType "credential_harvesting"}}
- Extract credentials from memory/disk
- Support multiple credential types
- Minimize detection
{{end}}
{{if eq .ModuleType "lateral_movement"}}
- Enable lateral movement
- Support multiple protocols
- Authenticate using harvested creds
{{end}}
{{if eq .ModuleType "data_exfiltration"}}
- Exfiltrate sensitive data
- Compress and encrypt
- Use covert channels
{{end}}

OUTPUT: Return ONLY the code, no markdown.`

// GetPromptForPayloadType returns the appropriate prompt for a payload type
func GetPromptForPayloadType(payloadType string) string {
	switch payloadType {
	case "reverse_shell":
		return ReverseShellPrompt
	case "bind_shell":
		return ReverseShellPrompt
	case "web_shell":
		return WebShellPrompt
	case "memory_injection":
		return MemoryInjectionPrompt
	case "privilege_escalation":
		return PrivilegeEscalationPrompt
	case "c2_implant":
		return C2ImplantPrompt
	default:
		return PayloadGenerationPrompt
	}
}
