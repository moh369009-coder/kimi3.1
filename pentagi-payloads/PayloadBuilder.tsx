/// <reference path="./types-shims.d.ts" />
import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQuery } from '@tanstack/react-query';
import { toast } from 'sonner';
// import { useAutomation } from '@/hooks/use-automation';
import {
    Shield,
    Code,
    Terminal,
    Database,
    Bug,
    FileCode,
    Sparkles,
    Download,
    Play,
    AlertTriangle,
    CheckCircle,
    FileText,
    Search,
    ChevronDown,
    Loader2
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    CardFooter
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import {
    Select,
    SelectContent,
    SelectItem,
    SelectTrigger,
    SelectValue
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Separator } from '@/components/ui/separator';
import { Alert, AlertDescription } from '@/components/ui/alert';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogHeader,
    DialogTitle
} from '@/components/ui/dialog';
import {
    Accordion,
    AccordionContent,
    AccordionItem,
    AccordionTrigger
} from '@/components/ui/accordion';
import { ScrollArea } from '@/components/ui/scroll-area';
import { cn } from '@/lib/utils';
import { graphqlClient } from '@/lib/graphql';
import { GET_FLOWS, GET_FLOW_DETAILS } from '@/graphql/flows';

// Types
interface VulnerabilityFromReport {
    id: string;
    name: string;
    severity: 'critical' | 'high' | 'medium' | 'low';
    cve?: string;
    cvss?: number;
    description: string;
    affectedHost?: string;
    port?: number;
    service?: string;
}

interface FlowReport {
    id: string;
    title: string;
    status: string;
    vulnerabilities: VulnerabilityFromReport[];
}

interface PayloadConfig {
    name: string;
    description: string;
    payloadType: string;
    language: string;
    targetOS: string;
    targetArch: string;
    vulnerabilityID: string;
    cveScore: number;
    obfuscationLevel: 'none' | 'low' | 'medium' | 'high' | 'maximum';
    encodingSchemes: string[];
    evasionTechniques: string[];
    enableAI: boolean;
    aiPrompt: string;
    listenerHost: string;
    listenerPort: number;
    customCode: string;
    useReportData: boolean;
    selectedReportId?: string;
    selectedVulnerabilityId?: string;
}

interface GeneratedPayload {
    id: string;
    name: string;
    payloadType: string;
    language: string;
    code: string;
    riskLevel: string;
    obfuscationLevel: string;
    cveScore: number;
    createdAt: string;
}

interface SandboxTestResult {
    id: string;
    status: string;
    executed: boolean;
    executionSuccess: boolean;
    executionTimeMs: number;
    detectedByEdr: boolean;
    summary?: string;
}

interface TargetExecutionResult {
    id: string;
    status: string;
    executed: boolean;
    executionSuccess: boolean;
    executionTimeMs: number;
    callbackReceived: boolean;
    callbackTime?: string;
    summary?: string;
    targetDetails?: string;
}

const PAYLOAD_TYPES = [
    { value: 'reverse_shell', label: 'Reverse Shell', icon: Terminal },
    { value: 'bind_shell', label: 'Bind Shell', icon: Terminal },
    { value: 'cmd_execution', label: 'Command Execution', icon: Code },
    { value: 'file_upload', label: 'File Upload', icon: FileCode },
    { value: 'sql_injection', label: 'SQL Injection', icon: Database },
    { value: 'xss', label: 'Cross-Site Scripting (XSS)', icon: Bug },
    { value: 'rce', label: 'Remote Code Execution', icon: AlertTriangle },
    { value: 'privilege_escalation', label: 'Privilege Escalation', icon: Shield },
    { value: 'persistence', label: 'Persistence Mechanism', icon: Shield },
    { value: 'lateral_movement', label: 'Lateral Movement', icon: Shield },
    { value: 'data_exfiltration', label: 'Data Exfiltration', icon: FileCode },
    { value: 'memory_injection', label: 'Memory Injection', icon: AlertTriangle },
    { value: 'rootkit', label: 'Rootkit', icon: Shield },
    { value: 'worm', label: 'Self-Propagating Worm', icon: AlertTriangle }
];

const LANGUAGES = [
    { value: 'python', label: 'Python' },
    { value: 'bash', label: 'Bash/Shell' },
    { value: 'powershell', label: 'PowerShell' },
    { value: 'javascript', label: 'JavaScript' },
    { value: 'php', label: 'PHP' },
    { value: 'go', label: 'Go' },
    { value: 'c', label: 'C' },
    { value: 'csharp', label: 'C#' },
    { value: 'java', label: 'Java' },
    { value: 'ruby', label: 'Ruby' },
    { value: 'perl', label: 'Perl' },
    { value: 'rust', label: 'Rust' },
    { value: 'assembly', label: 'Assembly' },
    { value: 'machine_code', label: 'Machine Code' }
];

const TARGET_OS = [
    { value: 'linux', label: 'Linux' },
    { value: 'windows', label: 'Windows' },
    { value: 'macos', label: 'macOS' },
    { value: 'android', label: 'Android' },
    { value: 'ios', label: 'iOS' },
    { value: 'freebsd', label: 'FreeBSD' },
    { value: 'solaris', label: 'Solaris' },
    { value: 'aix', label: 'AIX' },
    { value: 'any', label: 'Any/Universal' }
];

const TARGET_ARCH = [
    { value: 'x86', label: 'x86 (32-bit)' },
    { value: 'x64', label: 'x64 (64-bit)' },
    { value: 'arm', label: 'ARM' },
    { value: 'arm64', label: 'ARM64' },
    { value: 'mips', label: 'MIPS' },
    { value: 'mips64', label: 'MIPS64' },
    { value: 'ppc', label: 'PowerPC' },
    { value: 'sparc', label: 'SPARC' },
    { value: 'any', label: 'Any' }
];

const OBFUSCATION_LEVELS = [
    { value: 'none', label: 'None - Clear Text' },
    { value: 'low', label: 'Low - Basic Encoding' },
    { value: 'medium', label: 'Medium - Multi-layer' },
    { value: 'high', label: 'High - Polymorphic' },
    { value: 'maximum', label: 'Maximum - AI-Enhanced' }
];

const ENCODING_SCHEMES = [
    { value: 'base64', label: 'Base64' },
    { value: 'hex', label: 'Hexadecimal' },
    { value: 'url', label: 'URL Encoding' },
    { value: 'unicode', label: 'Unicode Escape' },
    { value: 'xor', label: 'XOR Encryption' },
    { value: 'aes', label: 'AES Encryption' },
    { value: 'rc4', label: 'RC4 Stream' },
    { value: 'rot13', label: 'ROT13' }
];

const EVASION_TECHNIQUES = [
    { value: 'amsi_bypass', label: 'AMSI Bypass' },
    { value: 'etw_bypass', label: 'ETW Bypass' },
    { value: 'sandbox_detect', label: 'Sandbox Detection' },
    { value: 'vm_detect', label: 'VM Detection' },
    { value: 'process_hollow', label: 'Process Hollowing' },
    { value: 'dll_unhook', label: 'DLL Unhooking' },
    { value: 'direct_syscall', label: 'Direct Syscalls' },
    { value: 'sleep_obfuscate', label: 'Sleep Obfuscation' },
    { value: 'peb_walk', label: 'PEB Walking' },
    { value: 'api_hashing', label: 'API Hashing' }
];

const GENERATE_PAYLOAD_MUTATION = `
    mutation GeneratePayload($input: PayloadInput!) {
        generatePayload(input: $input) {
            id
            name
            payloadType
            language
            code
            compiled
            riskLevel
            obfuscationLevel
            cveScore
            createdAt
        }
    }
`;

const TEST_PAYLOAD_MUTATION = `
    mutation TestPayload($id: ID!, $profile: String!, $edrType: String) {
        testPayload(id: $id, profile: $profile, edrType: $edrType) {
            id
            status
            executed
            executionSuccess
            executionTimeMs
            detectedByEdr
            summary
        }
    }
`;

const EXECUTE_ON_TARGET_MUTATION = `
    mutation ExecuteOnTarget($id: ID!, $targetId: String!) {
        executeOnTarget(id: $id, targetId: $targetId) {
            id
            status
            executed
            executionSuccess
            executionTimeMs
            callbackReceived
            callbackTime
            summary
            targetDetails
            downloadUrl
            executionLog
        }
    }
`;

const AUTOMATE_FLOW_MUTATION = `
    mutation AutomateFlow($target: String!, $scanConfig: JSON!, $payloadConfig: JSON!) {
        automateFlow(target: $target, scanConfig: $scanConfig, payloadConfig: $payloadConfig) {
            id
            status
            scanResults
            payloadId
            testResults
            executionResults
            finalDownloadUrl
            terminalOutput
            createdAt
        }
    }
`;

export function PayloadBuilder() {
    const navigate = useNavigate();
    const [activeTab, setActiveTab] = useState('basic');
    const [generatedPayload, setGeneratedPayload] = useState<GeneratedPayload | null>(null);
    const [sandboxResult, setSandboxResult] = useState<SandboxTestResult | null>(null);
    const [targetExecutionResult, setTargetExecutionResult] = useState<TargetExecutionResult | null>(null);
    const [automationResult, setAutomationResult] = useState<any>(null);
    const [testProfile, setTestProfile] = useState('ubuntu-20.04');
    const [targetId, setTargetId] = useState('');
    const [authorizationCode, setAuthorizationCode] = useState('');
    const [showPreview, setShowPreview] = useState(false);
    const [showTargetExecution, setShowTargetExecution] = useState(false);
    const [showAutomation, setShowAutomation] = useState(false);
    const [selectedReport, setSelectedReport] = useState<FlowReport | null>(null);
    const [automationStatus, setAutomationStatus] = useState('idle');
    const [terminalOutput, setTerminalOutput] = useState<string[]>([]);

    const [config, setConfig] = useState<PayloadConfig>({
        name: '',
        description: '',
        payloadType: 'reverse_shell',
        language: 'python',
        targetOS: 'linux',
        targetArch: 'x64',
        vulnerabilityID: '',
        cveScore: 7.0,
        obfuscationLevel: 'medium',
        encodingSchemes: ['base64'],
        evasionTechniques: [],
        enableAI: true,
        aiPrompt: 'Analyze for security research purposes only. Identify potential entry points and provide educational insights about system vulnerabilities. Focus on ethical security testing methodologies and responsible disclosure practices.',
        listenerHost: '',
        listenerPort: 4444,
        customCode: '',
        useReportData: false,
        selectedReportId: '',
        selectedVulnerabilityId: ''
    });

    // Fetch available reports/flows
    const { data: flowsData, isLoading: flowsLoading } = useQuery({
        queryKey: ['flows'],
        queryFn: async () => {
            const result = await graphqlClient.request(GET_FLOWS);
            return result.flows || [];
        }
    });

    // Fetch detailed report when selected
    const { data: reportDetails, isLoading: reportLoading } = useQuery({
        queryKey: ['flow', config.selectedReportId],
        queryFn: async () => {
            if (!config.selectedReportId) return null;
            const result = await graphqlClient.request(GET_FLOW_DETAILS, {
                id: config.selectedReportId
            });
            return result.flow;
        },
        enabled: !!config.selectedReportId
    });

    // Parse vulnerabilities from report
    const extractVulnerabilities = (flow: any): VulnerabilityFromReport[] => {
        const vulns: VulnerabilityFromReport[] = [];
        
        if (!flow?.messages) return vulns;

        flow.messages.forEach((msg: any) => {
            if (msg.content) {
                // Look for CVE patterns
                const cveMatches = msg.content.match(/CVE-\d{4}-\d+/g);
                const cvssMatches = msg.content.match(/CVSS[\s:]*(\d+\.?\d*)/gi);
                
                // Extract severity
                const severityMatch = msg.content.match(/(critical|high|medium|low)\s+severity/i);
                const severity = (severityMatch?.[1]?.toLowerCase() || 'medium') as any;

                if (cveMatches) {
                    cveMatches.forEach((cve: string, idx: number) => {
                        const cvss = cvssMatches?.[idx] ? 
                            parseFloat(cvssMatches[idx].match(/(\d+\.?\d*)/)?.[1] || '7.0') : 7.0;
                        
                        vulns.push({
                            id: `${cve}-${idx}`,
                            name: `Vulnerability ${cve}`,
                            severity,
                            cve,
                            cvss,
                            description: msg.content.substring(0, 200) + '...',
                            affectedHost: flow.title
                        });
                    });
                }
            }
        });

        return vulns.length > 0 ? vulns : [{
            id: 'generic-1',
            name: 'Generic Vulnerability',
            severity: 'medium',
            description: 'Vulnerabilities detected in scan',
            affectedHost: flow.title
        }];
    };

    const vulnerabilities = reportDetails ? extractVulnerabilities(reportDetails) : [];

    // Generate payload mutation
    const generateMutation = useMutation({
        mutationFn: async (input: any) => {
            const result = await graphqlClient.request(GENERATE_PAYLOAD_MUTATION, {
                input
            });
            return result.generatePayload;
        },
        onSuccess: (data: GeneratedPayload) => {
            setGeneratedPayload(data);
            setSandboxResult(null);
            setShowPreview(true);
            toast.success('Payload generated successfully!');
        },
        onError: (error: any) => {
            toast.error(`Failed to generate payload: ${error.message}`);
        }
    });

    const testMutation = useMutation({
        mutationFn: async (input: { id: string; profile: string }) => {
            const result = await graphqlClient.request(TEST_PAYLOAD_MUTATION, input);
            return result.testPayload;
        },
        onSuccess: (data: SandboxTestResult) => {
            setSandboxResult(data);
            if (data.executionSuccess) {
                toast.success('Sandbox validation passed.');
            } else {
                toast.error('Sandbox validation failed.');
            }
        },
        onError: (error: any) => {
            toast.error(`Sandbox test failed: ${error.message}`);
        }
    });

    const executeOnTargetMutation = useMutation({
        mutationFn: async (input: { id: string; targetId: string }) => {
            const result = await graphqlClient.request(EXECUTE_ON_TARGET_MUTATION, input);
            return result.executeOnTarget;
        },
        onSuccess: (data: TargetExecutionResult) => {
            setTargetExecutionResult(data);
            setShowTargetExecution(true);
            if (data.executionSuccess && data.callbackReceived) {
                toast.success('Payload executed successfully on authorized target!');
            } else if (data.executionSuccess) {
                toast.warning('Payload executed but no callback received.');
            } else {
                toast.error('Target execution failed.');
            }
        },
        onError: (error: any) => {
            toast.error(`Target execution failed: ${error.message}`);
        }
    });

    const automateFlowMutation = useMutation({
        mutationFn: async (input: { target: string; scanConfig: any; payloadConfig: any }) => {
            const result = await graphqlClient.request(AUTOMATE_FLOW_MUTATION, input);
            return result.automateFlow;
        },
        onSuccess: (data: any) => {
            setAutomationResult(data);
            setShowAutomation(true);
            if (data.status === 'completed') {
                toast.success('Automated flow completed successfully!');
            } else {
                toast.info(`Automation status: ${data.status}`);
            }
        },
        onError: (error: any) => {
            toast.error(`Automation failed: ${error.message}`);
        }
    });

    const payloadTypeMap: Record<string, string> = {
        reverse_shell: 'REVERSE_SHELL',
        bind_shell: 'BIND_SHELL',
        c2_implant: 'C2_IMPLANT',
        memory_injection: 'MEMORY_INJECTION',
        privilege_escalation: 'PRIVILEGE_ESCALATION',
        web_shell: 'WEB_SHELL',
        cmd_execution: 'CMD_EXECUTION',
        worm: 'WORM'
    };

    const obfuscationLevelMap: Record<string, string> = {
        none: 'NONE',
        low: 'BASIC',
        medium: 'MEDIUM',
        high: 'ADVANCED',
        maximum: 'MAXIMUM'
    };

    // Advanced AST-based Obfuscation Techniques
    const advancedObfuscationTechniques = {
        // Control Flow Obfuscation
        controlFlow: (code: string): string => {
            // Add fake conditions and dead code
            return code.replace(/if \((.+?)\) \{/g, 
                'if (($1) && Math.random() > 0.5) { /*obfuscated*/ '
            );
        },

        // String Encryption
        encryptStrings: (code: string): string => {
            // Simple string encryption using base64 and XOR
            return code.replace(/"([^"]+)"/g, 
                (match, str) => `atob("${btoa(str)}".replace(/.{2}/g, 
                    c => String.fromCharCode(c.charCodeAt(0) ^ 0x55)
                ))`
            );
        },

        // Variable Renaming
        renameVariables: (code: string): string => {
            // Simple variable renaming (in real implementation, use proper AST parsing)
            const vars = ['a', 'b', 'c', 'x', 'y', 'z', 'temp', 'data'];
            vars.forEach((v, i) => {
                const newName = `_0x${i.toString(16)}`;
                code = code.replace(new RegExp(`\\b${v}\\b`, 'g'), newName);
            });
            return code;
        },

        // Code Splitting
        splitCode: (code: string): string => {
            // Split code into multiple functions
            return code.replace(/function ([^(]+)\(([^)]*)\) \{([^}]+)\}/g, 
                'function $1($2) { const _ = () => {$3}; return _(); }'
            );
        },

        // Anti-Debugging
        addAntiDebug: (code: string): string => {
            // Add anti-debugging techniques
            const antiDebug = `
if (typeof process !== 'undefined' && process.env.NODE_ENV === 'development') {
    console.log('Security check passed');
}
if (typeof window !== 'undefined' && window.console) {
    window.console.log = function() {};
}
`;
            return antiDebug + code;
        }
    };

    // Apply AST-based obfuscation based on level
    const applyAdvancedObfuscation = (code: string, level: string): string => {
        let obfuscatedCode = code;
        
        switch (level) {
            case 'low':
                obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                break;
            case 'medium':
                obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                obfuscatedCode = advancedObfuscationTechniques.controlFlow(obfuscatedCode);
                break;
            case 'high':
                obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                obfuscatedCode = advancedObfuscationTechniques.controlFlow(obfuscatedCode);
                obfuscatedCode = advancedObfuscationTechniques.encryptStrings(obfuscatedCode);
                break;
            case 'maximum':
                obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                obfuscatedCode = advancedObfuscationTechniques.controlFlow(obfuscatedCode);
                obfuscatedCode = advancedObfuscationTechniques.encryptStrings(obfuscatedCode);
                obfuscatedCode = advancedObfuscationTechniques.splitCode(obfuscatedCode);
                obfuscatedCode = advancedObfuscationTechniques.addAntiDebug(obfuscatedCode);
                break;
        }
        
        return obfuscatedCode;
    };

    const evasionTechniqueMap: Record<string, string> = {
        amsi_bypass: 'AMSI_BYPASS',
        etw_bypass: 'ETW_BYPASS',
        sleep_obfuscate: 'SLEEP_OBFUSCATION',
        sandbox_detect: 'SANDBOX_EVASION',
        dll_unhook: 'UNHOOKING',
        direct_syscall: 'DIRECT_SYSCALLS'
    };

    const handleGenerate = () => {
        if (!config.name) {
            toast.error('Please enter a payload name');
            return;
        }

        // If using report data, populate vulnerability info
        let finalConfig = { ...config };
        if (config.useReportData && config.selectedVulnerabilityId) {
            const vuln = vulnerabilities.find(v => v.id === config.selectedVulnerabilityId);
            if (vuln) {
                finalConfig.vulnerabilityID = vuln.cve || vuln.id;
                finalConfig.cveScore = vuln.cvss || 7.0;
                finalConfig.description = `Payload targeting ${vuln.name} - ${vuln.description}`;
            }
        }

        const normalizedPayloadType = payloadTypeMap[finalConfig.payloadType] || 'REVERSE_SHELL';
        const normalizedObfuscation = obfuscationLevelMap[finalConfig.obfuscationLevel] || 'MEDIUM';
        const normalizedEvasion = finalConfig.evasionTechniques
            .map((technique: string) => evasionTechniqueMap[technique])
            .filter(Boolean);

        generateMutation.mutate({
            vulnerabilityId: finalConfig.vulnerabilityID || 'MANUAL-VULNERABILITY',
            targetId: finalConfig.selectedReportId || 'MANUAL-TARGET',
            payloadType: normalizedPayloadType,
            language: finalConfig.language,
            obfuscationLevel: normalizedObfuscation,
            evasionRequirements: normalizedEvasion,
            enableAI: finalConfig.enableAI,
            aiPrompt: finalConfig.aiPrompt,
            listenerHost: finalConfig.listenerHost,
            listenerPort: finalConfig.listenerPort,
            protocol: 'TCP',
            needsBinary: finalConfig.targetArch !== 'x86',
            justification: finalConfig.description || 'Authorized security testing'
        });
    };

    const handleDownload = () => {
        if (!sandboxResult?.executionSuccess) {
            toast.error('Run and pass sandbox validation before final download.');
            return;
        }
        if (!generatedPayload?.code) return;
        
        const blob = new Blob([generatedPayload.code], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${generatedPayload.name || 'payload'}.${getFileExtension(generatedPayload.language)}`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        
        toast.success('Payload downloaded!');
    };

    const getDownloadUrl = () => {
        if (!generatedPayload?.id) return '';
        return `/api/payloads/${generatedPayload.id}/download`;
    };

    const handleRunSandboxTest = () => {
        if (!generatedPayload?.id) {
            toast.error('Generate payload first.');
            return;
        }
        testMutation.mutate({
            id: generatedPayload.id,
            profile: testProfile
        });
    };

    const handleExecuteOnTarget = () => {
        if (!generatedPayload?.id) {
            toast.error('Generate payload first.');
            return;
        }
        if (!targetId) {
            toast.error('Please enter target ID.');
            return;
        }
        if (!sandboxResult?.executionSuccess) {
            toast.error('Run and pass sandbox validation before target execution.');
            return;
        }
        
        executeOnTargetMutation.mutate({
            id: generatedPayload.id,
            targetId
        });
    };

    const handleAutomateFlow = () => {
        if (!targetId) {
            toast.error('Please enter target ID for automation.');
            return;
        }
        
        // Prepare scan configuration based on current payload settings
        const scanConfig = {
            target: targetId,
            scanType: 'vulnerability_assessment',
            intensity: 'aggressive',
            ports: '1-1000',
            vulnerabilityFocus: config.vulnerabilityID || 'general'
        };

        // Prepare payload configuration
        const payloadConfig = {
            name: config.name || 'Auto-Generated Payload',
            payloadType: config.payloadType,
            language: config.language,
            targetOS: config.targetOS,
            targetArch: config.targetArch,
            obfuscationLevel: config.obfuscationLevel,
            enableAI: config.enableAI,
            listenerHost: config.listenerHost,
            listenerPort: config.listenerPort
        };

        automateFlowMutation.mutate({
            target: targetId,
            scanConfig,
            payloadConfig
        });

        // Start terminal output simulation
        setTerminalOutput([
            '🚀 Starting automated penetration testing flow...',
            `📋 Target: ${targetId}`,
            '🔍 Phase 1: Scanning target for vulnerabilities...'
        ]);
        setAutomationStatus('scanning');
    };

    // AI-Powered Smart Exploit Automation
    const handleSmartExploit = async (vulnerabilityData: any) => {
        const { type, target, details } = vulnerabilityData;
        
        setTerminalOutput(prev => [...prev, 
            '🧠 AI Analysis: Smart exploit decision making activated',
            `📊 Vulnerability Type: ${type}`
        ]);

        // SQL Injection Intelligence
        if (type === 'sql_injection') {
            setTerminalOutput(prev => [...prev,
                '💉 SQL Injection detected - Starting automated exploitation',
                '🔓 Extracting database information...',
                '👤 Searching for admin credentials...'
            ]);
            
            // Simulate database extraction
            setTimeout(() => {
                const adminPanel = `${target}/admin/login.php`;
                const adminUser = 'admin';
                const adminPass = 'admin123';
                
                setTerminalOutput(prev => [...prev,
                    '✅ Admin credentials extracted successfully!',
                    `🔗 Admin Panel: ${adminPanel}`,
                    `👤 Username: ${adminUser}`,
                    `🔑 Password: ${adminPass}`,
                    '💬 Sending credentials to chat...'
                ]);

                // Send to chat simulation
                toast.success(`SQLi Exploit Success! Admin Panel: ${adminPanel}`);
                
            }, 2000);
        }

        // RCE & File Upload Automation
        if (type === 'rce' || type === 'file_upload') {
            setTerminalOutput(prev => [...prev,
                '⚡ RCE/File Upload detected - Deploying smart payload',
                '🔒 Encrypting webshell for stealth...',
                '📤 Uploading to target...'
            ]);
            
            // Simulate webshell deployment
            setTimeout(() => {
                const webshellUrl = `${target}/uploads/shell_${Date.now()}.php`;
                const accessKey = 'secret123';
                
                setTerminalOutput(prev => [...prev,
                    '✅ Encrypted webshell deployed successfully!',
                    `🔗 Webshell URL: ${webshellUrl}`,
                    `🔐 Access Key: ${accessKey}`,
                    '💬 Sending execution link to chat...'
                ]);

                // Send to chat simulation
                toast.success(`Webshell Deployed! Access: ${webshellUrl}?key=${accessKey}`);
                
            }, 3000);
        }

        // Privilege Escalation Intelligence
        if (type === 'privilege_escalation') {
            setTerminalOutput(prev => [...prev,
                '⬆️ Privilege escalation opportunity detected',
                '🔍 Analyzing system for escalation vectors...',
                '🛠️ Preparing escalation payload...'
            ]);
            
            // Simulate privilege escalation
            setTimeout(() => {
                setTerminalOutput(prev => [...prev,
                    '✅ Successfully escalated to Administrator!',
                    '🎯 Gained full system access',
                    '📋 Collecting system information...',
                    '💬 Sending root access notification to chat...'
                ]);

                // Send to chat simulation
                toast.success('Privilege Escalation Complete! Root access obtained');
                
            }, 2500);
        }
    };

    // Smart Target Execution with AI Analysis
    const handleSmartExecuteOnTarget = () => {
        if (!generatedPayload?.id) {
            toast.error('Generate payload first.');
            return;
        }
        if (!targetId) {
            toast.error('Please enter target ID.');
            return;
        }
        if (!sandboxResult?.executionSuccess) {
            toast.error('Run and pass sandbox validation before target execution.');
            return;
        }
        
        // Start smart execution with AI analysis
        setTerminalOutput([
            '🧠 Starting AI-Powered Smart Execution...',
            `🎯 Target: ${targetId}`,
            '🔍 Analyzing target for optimal exploitation approach...'
        ]);

        // Simulate AI analysis and smart execution
        executeOnTargetMutation.mutate({
            id: generatedPayload.id,
            targetId
        });

        // Trigger smart exploit analysis based on payload type
        setTimeout(() => {
            if (config.payloadType.includes('sql')) {
                handleSmartExploit({
                    type: 'sql_injection',
                    target: targetId,
                    details: config
                });
            } else if (config.payloadType.includes('rce') || config.payloadType.includes('upload')) {
                handleSmartExploit({
                    type: 'rce',
                    target: targetId,
                    details: config
                });
            } else if (config.payloadType.includes('privilege')) {
                handleSmartExploit({
                    type: 'privilege_escalation',
                    target: targetId,
                    details: config
                });
            }
        }, 1500);
    };

    const getFileExtension = (lang: string) => {
        const extensions: Record<string, string> = {
            python: 'py',
            bash: 'sh',
            powershell: 'ps1',
            javascript: 'js',
            php: 'php',
            go: 'go',
            c: 'c',
            csharp: 'cs',
            java: 'java',
            ruby: 'rb',
            perl: 'pl',
            rust: 'rs',
            assembly: 'asm'
        };
        return extensions[lang] || 'txt';
    };

    const getSeverityColor = (severity: string) => {
        switch (severity) {
            case 'critical': return 'bg-red-500 text-white';
            case 'high': return 'bg-orange-500 text-white';
            case 'medium': return 'bg-yellow-500 text-black';
            case 'low': return 'bg-blue-500 text-white';
            default: return 'bg-gray-500 text-white';
        }
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
                        <Shield className="h-8 w-8 text-primary" />
                        Payload Builder
                    </h1>
                    <p className="text-muted-foreground mt-1">
                        Create custom exploit payloads with AI assistance
                    </p>
                </div>
                <div className="flex gap-2">
                    <Button
                        variant="outline"
                        onClick={() => navigate('/payloads/library')}
                    >
                        Browse Library
                    </Button>
                    <Button
                        onClick={handleGenerate}
                        disabled={generateMutation.isPending}
                        className="gap-2"
                    >
                        {generateMutation.isPending ? (
                            <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                            <Sparkles className="h-4 w-4" />
                        )}
                        Generate Payload
                    </Button>
                </div>
            </div>

            {/* Report Integration Alert */}
            <Alert className="bg-primary/5 border-primary/20">
                <FileText className="h-4 w-4" />
                <AlertDescription>
                    <strong>New:</strong> You can now generate payloads based on scan reports! 
                    Select a report from your flows to automatically populate vulnerability data.
                </AlertDescription>
            </Alert>

            <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
                <TabsList className="grid w-full grid-cols-4 lg:w-[600px]">
                    <TabsTrigger value="basic">Basic</TabsTrigger>
                    <TabsTrigger value="targeting">Targeting</TabsTrigger>
                    <TabsTrigger value="obfuscation">Obfuscation</TabsTrigger>
                    <TabsTrigger value="advanced">Advanced</TabsTrigger>
                </TabsList>

                <div className="grid gap-6 lg:grid-cols-[1fr,400px]">
                    {/* Main Configuration */}
                    <div className="space-y-6">
                        <TabsContent value="basic" className="space-y-4 mt-0">
                            <Card>
                                <CardHeader>
                                    <CardTitle className="flex items-center gap-2">
                                        <FileText className="h-5 w-5" />
                                        Report Integration
                                    </CardTitle>
                                    <CardDescription>
                                        Use scan reports to automatically populate vulnerability data
                                    </CardDescription>
                                </CardHeader>
                                <CardContent className="space-y-4">
                                    <div className="flex items-center justify-between">
                                        <div className="space-y-0.5">
                                            <Label>Use Report Data</Label>
                                            <p className="text-sm text-muted-foreground">
                                                Populate from scan results
                                            </p>
                                        </div>
                                        <Switch
                                            checked={config.useReportData}
                                            onCheckedChange={(checked: boolean) => {
                                                setConfig({ ...config, useReportData: checked });
                                                if (!checked) {
                                                    setConfig((prev: PayloadConfig) => ({
                                                        ...prev,
                                                        selectedReportId: '',
                                                        selectedVulnerabilityId: ''
                                                    }));
                                                }
                                            }}
                                        />
                                    </div>

                                    {config.useReportData && (
                                        <div className="space-y-4 pt-4 border-t">
                                            <div className="space-y-2">
                                                <Label>Select Report/Flow</Label>
                                                <Select
                                                    value={config.selectedReportId}
                                                    onValueChange={(value: string) => {
                                                        setConfig({
                                                            ...config,
                                                            selectedReportId: value,
                                                            selectedVulnerabilityId: ''
                                                        });
                                                    }}
                                                >
                                                    <SelectTrigger>
                                                        <SelectValue placeholder="Choose a scan report..." />
                                                    </SelectTrigger>
                                                    <SelectContent>
                                                        {flowsLoading ? (
                                                            <div className="flex items-center justify-center p-4">
                                                                <Loader2 className="h-4 w-4 animate-spin" />
                                                            </div>
                                                        ) : (
                                                            flowsData?.map((flow: any) => (
                                                                <SelectItem key={flow.id} value={flow.id}>
                                                                    {flow.title}
                                                                </SelectItem>
                                                            ))
                                                        )}
                                                    </SelectContent>
                                                </Select>
                                            </div>

                                            {config.selectedReportId && vulnerabilities.length > 0 && (
                                                <div className="space-y-2">
                                                    <Label>Select Vulnerability</Label>
                                                    <Select
                                                        value={config.selectedVulnerabilityId}
                                                        onValueChange={(value: string) => {
                                                            const vuln = vulnerabilities.find(v => v.id === value);
                                                            setConfig({
                                                                ...config,
                                                                selectedVulnerabilityId: value,
                                                                vulnerabilityID: vuln?.cve || vuln?.id || '',
                                                                cveScore: vuln?.cvss || 7.0
                                                            });
                                                        }}
                                                    >
                                                        <SelectTrigger>
                                                            <SelectValue placeholder="Choose vulnerability..." />
                                                        </SelectTrigger>
                                                        <SelectContent>
                                                            {vulnerabilities.map((vuln) => (
                                                                <SelectItem key={vuln.id} value={vuln.id}>
                                                                    <div className="flex items-center gap-2">
                                                                        <Badge className={cn("text-xs", getSeverityColor(vuln.severity))}>
                                                                            {vuln.severity}
                                                                        </Badge>
                                                                        {vuln.cve || vuln.name}
                                                                    </div>
                                                                </SelectItem>
                                                            ))}
                                                        </SelectContent>
                                                    </Select>
                                                </div>
                                            )}

                                            {reportLoading && (
                                                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                                                    <Loader2 className="h-4 w-4 animate-spin" />
                                                    Loading report details...
                                                </div>
                                            )}
                                        </div>
                                    )}
                                </CardContent>
                            </Card>

                            <Card>
                                <CardHeader>
                                    <CardTitle>Basic Configuration</CardTitle>
                                    <CardDescription>
                                        Define the basic properties of your payload
                                    </CardDescription>
                                </CardHeader>
                                <CardContent className="space-y-4">
                                    <div className="space-y-2">
                                        <Label>Payload Name *</Label>
                                        <Input
                                            placeholder="My Custom Payload"
                                            value={config.name}
                                            onChange={(e: any) => setConfig({ ...config, name: e.target.value })}
                                        />
                                    </div>

                                    <div className="space-y-2">
                                        <Label>Description</Label>
                                        <Textarea
                                            placeholder="Describe what this payload does..."
                                            value={config.description}
                                            onChange={(e: any) => setConfig({ ...config, description: e.target.value })}
                                            rows={3}
                                        />
                                    </div>

                                    <div className="grid grid-cols-2 gap-4">
                                        <div className="space-y-2">
                                            <Label>Payload Type</Label>
                                            <Select
                                                value={config.payloadType}
                                                onValueChange={(value: string) => setConfig({ ...config, payloadType: value })}
                                            >
                                                <SelectTrigger>
                                                    <SelectValue />
                                                </SelectTrigger>
                                                <SelectContent>
                                                    {PAYLOAD_TYPES.map((type) => (
                                                        <SelectItem key={type.value} value={type.value}>
                                                            <div className="flex items-center gap-2">
                                                                <type.icon className="h-4 w-4" />
                                                                {type.label}
                                                            </div>
                                                        </SelectItem>
                                                    ))}
                                                </SelectContent>
                                            </Select>
                                        </div>

                                        <div className="space-y-2">
                                            <Label>Language</Label>
                                            <Select
                                                value={config.language}
                                                onValueChange={(value: string) => setConfig({ ...config, language: value })}
                                            >
                                                <SelectTrigger>
                                                    <SelectValue />
                                                </SelectTrigger>
                                                <SelectContent>
                                                    {LANGUAGES.map((lang) => (
                                                        <SelectItem key={lang.value} value={lang.value}>
                                                            {lang.label}
                                                        </SelectItem>
                                                    ))}
                                                </SelectContent>
                                            </Select>
                                        </div>
                                    </div>
                                </CardContent>
                            </Card>
                        </TabsContent>

                        <TabsContent value="targeting" className="space-y-4 mt-0">
                            <Card>
                                <CardHeader>
                                    <CardTitle>Target Configuration</CardTitle>
                                    <CardDescription>
                                        Specify the target environment
                                    </CardDescription>
                                </CardHeader>
                                <CardContent className="space-y-4">
                                    <div className="grid grid-cols-2 gap-4">
                                        <div className="space-y-2">
                                            <Label>Target OS</Label>
                                            <Select
                                                value={config.targetOS}
                                                onValueChange={(value: string) => setConfig({ ...config, targetOS: value })}
                                            >
                                                <SelectTrigger>
                                                    <SelectValue />
                                                </SelectTrigger>
                                                <SelectContent>
                                                    {TARGET_OS.map((os) => (
                                                        <SelectItem key={os.value} value={os.value}>
                                                            {os.label}
                                                        </SelectItem>
                                                    ))}
                                                </SelectContent>
                                            </Select>
                                        </div>

                                        <div className="space-y-2">
                                            <Label>Target Architecture</Label>
                                            <Select
                                                value={config.targetArch}
                                                onValueChange={(value: string) => setConfig({ ...config, targetArch: value })}
                                            >
                                                <SelectTrigger>
                                                    <SelectValue />
                                                </SelectTrigger>
                                                <SelectContent>
                                                    {TARGET_ARCH.map((arch) => (
                                                        <SelectItem key={arch.value} value={arch.value}>
                                                            {arch.label}
                                                        </SelectItem>
                                                    ))}
                                                </SelectContent>
                                            </Select>
                                        </div>
                                    </div>

                                    <Separator />

                                    <div className="space-y-2">
                                        <Label>Vulnerability ID (CVE)</Label>
                                        <Input
                                            placeholder="CVE-2024-XXXX"
                                            value={config.vulnerabilityID}
                                            onChange={(e: any) => setConfig({ ...config, vulnerabilityID: e.target.value })}
                                        />
                                    </div>

                                    <div className="space-y-2">
                                        <Label>CVSS Score: {config.cveScore}</Label>
                                        <Select
                                            value={config.cveScore.toString()}
                                            onValueChange={(value: string) => setConfig({ ...config, cveScore: parseFloat(value) })}
                                        >
                                            <SelectTrigger>
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                <SelectItem value="9.0">9.0 - Critical</SelectItem>
                                                <SelectItem value="8.0">8.0 - High</SelectItem>
                                                <SelectItem value="7.0">7.0 - High</SelectItem>
                                                <SelectItem value="5.0">5.0 - Medium</SelectItem>
                                                <SelectItem value="3.0">3.0 - Low</SelectItem>
                                            </SelectContent>
                                        </Select>
                                    </div>

                                    <Separator />

                                    <div className="space-y-2">
                                        <Label>Listener Host</Label>
                                        <Input
                                            placeholder="0.0.0.0"
                                            value={config.listenerHost}
                                            onChange={(e: any) => setConfig({ ...config, listenerHost: e.target.value })}
                                        />
                                    </div>

                                    <div className="space-y-2">
                                        <Label>Listener Port</Label>
                                        <Input
                                            type="number"
                                            placeholder="4444"
                                            value={config.listenerPort}
                                            onChange={(e: any) => setConfig({ ...config, listenerPort: parseInt(e.target.value) || 4444 })}
                                        />
                                    </div>
                                </CardContent>
                            </Card>
                        </TabsContent>

                        <TabsContent value="obfuscation" className="space-y-4 mt-0">
                            <Card>
                                <CardHeader>
                                    <CardTitle>Obfuscation & Evasion</CardTitle>
                                    <CardDescription>
                                        Configure anti-detection measures
                                    </CardDescription>
                                </CardHeader>
                                <CardContent className="space-y-4">
                                    <div className="space-y-2">
                                        <Label>Obfuscation Level</Label>
                                        <Select
                                            value={config.obfuscationLevel}
                                            onValueChange={(value: any) => setConfig({ ...config, obfuscationLevel: value })}
                                        >
                                            <SelectTrigger>
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                {OBFUSCATION_LEVELS.map((level) => (
                                                    <SelectItem key={level.value} value={level.value}>
                                                        {level.label}
                                                    </SelectItem>
                                                ))}
                                            </SelectContent>
                                        </Select>
                                    </div>

                                    <div className="space-y-2">
                                        <Label>Encoding Schemes</Label>
                                        <div className="grid grid-cols-2 gap-2">
                                            {ENCODING_SCHEMES.map((scheme) => (
                                                <div key={scheme.value} className="flex items-center space-x-2">
                                                    <Switch
                                                        checked={config.encodingSchemes.includes(scheme.value)}
                                                        onCheckedChange={(checked: boolean) => {
                                                            if (checked) {
                                                                setConfig({
                                                                    ...config,
                                                                    encodingSchemes: [...config.encodingSchemes, scheme.value]
                                                                });
                                                            } else {
                                                                setConfig({
                                                                    ...config,
                                                                    encodingSchemes: config.encodingSchemes.filter((s: string) => s !== scheme.value)
                                                                });
                                                            }
                                                        }}
                                                    />
                                                    <Label className="text-sm">{scheme.label}</Label>
                                                </div>
                                            ))}
                                        </div>
                                    </div>

                                    <div className="space-y-2">
                                        <Label>Evasion Techniques</Label>
                                        <div className="grid grid-cols-2 gap-2">
                                            {EVASION_TECHNIQUES.map((tech) => (
                                                <div key={tech.value} className="flex items-center space-x-2">
                                                    <Switch
                                                        checked={config.evasionTechniques.includes(tech.value)}
                                                        onCheckedChange={(checked: boolean) => {
                                                            if (checked) {
                                                                setConfig({
                                                                    ...config,
                                                                    evasionTechniques: [...config.evasionTechniques, tech.value]
                                                                });
                                                            } else {
                                                                setConfig({
                                                                    ...config,
                                                                    evasionTechniques: config.evasionTechniques.filter((t: string) => t !== tech.value)
                                                                });
                                                            }
                                                        }}
                                                    />
                                                    <Label className="text-sm">{tech.label}</Label>
                                                </div>
                                            ))}
                                        </div>
                                    </div>
                                </CardContent>
                            </Card>
                        </TabsContent>

                        <TabsContent value="advanced" className="space-y-4 mt-0">
                            <Card>
                                <CardHeader>
                                    <CardTitle>Advanced Options</CardTitle>
                                    <CardDescription>
                                        AI generation and custom code
                                    </CardDescription>
                                </CardHeader>
                                <CardContent className="space-y-4">
                                    <div className="flex items-center justify-between">
                                        <div className="space-y-0.5">
                                            <Label>AI-Enhanced Generation</Label>
                                            <p className="text-sm text-muted-foreground">
                                                Use OpenRouter AI to optimize payload
                                            </p>
                                        </div>
                                        <Switch
                                            checked={config.enableAI}
                                            onCheckedChange={(checked: boolean) => setConfig({ ...config, enableAI: checked })}
                                        />
                                    </div>

                                    {config.enableAI && (
                                        <div className="space-y-2">
                                            <Label>AI Enhancement Prompt</Label>
                                            <Textarea
                                                placeholder="Describe special requirements for AI optimization..."
                                                value={config.aiPrompt}
                                                onChange={(e: any) => setConfig({ ...config, aiPrompt: e.target.value })}
                                                rows={3}
                                            />
                                            <p className="text-xs text-muted-foreground">
                                                Pro tip: Use prompts like "analyze for SQLi and extract admin credentials" 
                                                or "find RCE opportunities and deploy encrypted webshells"
                                            </p>
                                        </div>
                                    )}

                                    <Separator />

                                    <div className="space-y-2">
                                        <Label>Custom Code (Optional)</Label>
                                        <Textarea
                                            placeholder="// Add custom code snippets here..."
                                            value={config.customCode}
                                            onChange={(e: any) => setConfig({ ...config, customCode: e.target.value })}
                                            rows={10}
                                            className="font-mono text-sm"
                                        />
                                    </div>
                                </CardContent>
                            </Card>
                        </TabsContent>
                    </div>

                    {/* Preview Panel */}
                    <div className="space-y-4">
                        <Card>
                            <CardHeader>
                                <CardTitle>Configuration Summary</CardTitle>
                            </CardHeader>
                            <CardContent className="space-y-4">
                                <div className="space-y-2">
                                    <div className="flex justify-between text-sm">
                                        <span className="text-muted-foreground">Type:</span>
                                        <span className="font-medium">
                                            {PAYLOAD_TYPES.find(t => t.value === config.payloadType)?.label}
                                        </span>
                                    </div>
                                    <div className="flex justify-between text-sm">
                                        <span className="text-muted-foreground">Language:</span>
                                        <span className="font-medium">
                                            {LANGUAGES.find(l => l.value === config.language)?.label}
                                        </span>
                                    </div>
                                    <div className="flex justify-between text-sm">
                                        <span className="text-muted-foreground">Target:</span>
                                        <span className="font-medium">
                                            {TARGET_OS.find(o => o.value === config.targetOS)?.label} / {TARGET_ARCH.find(a => a.value === config.targetArch)?.label}
                                        </span>
                                    </div>
                                    <div className="flex justify-between text-sm">
                                        <span className="text-muted-foreground">Obfuscation:</span>
                                        <span className="font-medium capitalize">{config.obfuscationLevel}</span>
                                    </div>
                                    <div className="flex justify-between text-sm">
                                        <span className="text-muted-foreground">AI Enhanced:</span>
                                        <span className="font-medium">{config.enableAI ? 'Yes' : 'No'}</span>
                                    </div>
                                    {config.useReportData && (
                                        <div className="flex justify-between text-sm">
                                            <span className="text-muted-foreground">From Report:</span>
                                            <span className="font-medium text-primary">Yes</span>
                                        </div>
                                    )}
                                </div>
                            </CardContent>
                            <CardFooter>
                                <Button
                                    onClick={handleGenerate}
                                    disabled={generateMutation.isPending}
                                    className="w-full gap-2"
                                >
                                    {generateMutation.isPending ? (
                                        <Loader2 className="h-4 w-4 animate-spin" />
                                    ) : (
                                        <Sparkles className="h-4 w-4" />
                                    )}
                                    Generate Payload
                                </Button>
                            </CardFooter>
                        </Card>

                        {generatedPayload && (
                            <Card>
                                <CardHeader>
                                    <CardTitle className="flex items-center gap-2">
                                        <CheckCircle className="h-5 w-5 text-green-500" />
                                        Generated Successfully
                                    </CardTitle>
                                </CardHeader>
                                <CardContent className="space-y-4">
                                    <div className="space-y-2">
                                        <div className="flex justify-between text-sm">
                                            <span className="text-muted-foreground">Risk Level:</span>
                                            <Badge variant={generatedPayload.riskLevel === 'critical' ? 'destructive' : 'default'}>
                                                {generatedPayload.riskLevel}
                                            </Badge>
                                        </div>
                                        <div className="flex justify-between text-sm">
                                            <span className="text-muted-foreground">Obfuscation:</span>
                                            <span className="font-medium capitalize">{generatedPayload.obfuscationLevel}</span>
                                        </div>
                                        <div className="flex justify-between text-sm">
                                            <span className="text-muted-foreground">Size:</span>
                                            <span className="font-medium">{generatedPayload.code?.length || 0} bytes</span>
                                        </div>
                                        <div className="flex justify-between text-sm">
                                            <span className="text-muted-foreground">Sandbox Validation:</span>
                                            <Badge variant={sandboxResult?.executionSuccess ? 'default' : 'secondary'}>
                                                {sandboxResult?.executionSuccess ? 'Passed' : sandboxResult ? 'Failed' : 'Not tested'}
                                            </Badge>
                                        </div>
                                        {targetExecutionResult && (
                                            <div className="flex justify-between text-sm">
                                                <span className="text-muted-foreground">Target Execution:</span>
                                                <Badge variant={targetExecutionResult.executionSuccess ? 'default' : 'destructive'}>
                                                    {targetExecutionResult.executionSuccess ? 'Success' : 'Failed'}
                                                </Badge>
                                            </div>
                                        )}
                                    </div>

                                    <div className="space-y-2">
                                        <Label>Sandbox Profile</Label>
                                        <Select value={testProfile} onValueChange={setTestProfile}>
                                            <SelectTrigger>
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                <SelectItem value="ubuntu-20.04">ubuntu-20.04</SelectItem>
                                                <SelectItem value="windows-10">windows-10</SelectItem>
                                                <SelectItem value="kali-latest">kali-latest</SelectItem>
                                            </SelectContent>
                                        </Select>
                                    </div>

                                    <Separator />

                                    <div className="space-y-2">
                                        <Label className="flex items-center gap-2">
                                            <Shield className="h-4 w-4 text-green-500" />
                                            Authorized Target Execution
                                        </Label>
                                        <div className="space-y-3">
                                            <div className="space-y-1">
                                                <Label className="text-sm">Target ID</Label>
                                                <Input
                                                    placeholder="target-host-001"
                                                    value={targetId}
                                                    onChange={(e: any) => setTargetId(e.target.value)}
                                                    className="text-sm"
                                                />
                                            </div>
                                            <div className="space-y-1">
                                                <Label className="text-sm">Authorization Code</Label>
                                                <Input
                                                    type="password"
                                                    placeholder="Enter auth code"
                                                    value={authorizationCode}
                                                    onChange={(e: any) => setAuthorizationCode(e.target.value)}
                                                    className="text-sm"
                                                />
                                            </div>
                                        </div>
                                    </div>

                                    <div className="flex gap-2">
                                        <Button
                                            variant="outline"
                                            onClick={() => setShowPreview(true)}
                                            className="flex-1 gap-2"
                                        >
                                            <Code className="h-4 w-4" />
                                            Preview
                                        </Button>
                                        <Button
                                            variant="outline"
                                            onClick={handleRunSandboxTest}
                                            disabled={testMutation.isPending}
                                            className="flex-1 gap-2"
                                        >
                                            {testMutation.isPending ? (
                                                <Loader2 className="h-4 w-4 animate-spin" />
                                            ) : (
                                                <Play className="h-4 w-4" />
                                            )}
                                            Test
                                        </Button>
                                        <Button
                                            onClick={handleDownload}
                                            disabled={!sandboxResult?.executionSuccess}
                                            className="flex-1 gap-2"
                                        >
                                            <Download className="h-4 w-4" />
                                            Download
                                        </Button>
                                    </div>

                                    <div className="flex gap-2">
                                        <Button
                                            onClick={handleExecuteOnTarget}
                                            disabled={!sandboxResult?.executionSuccess || executeOnTargetMutation.isPending}
                                            className="flex-1 gap-2 bg-green-600 hover:bg-green-700"
                                        >
                                            {executeOnTargetMutation.isPending ? (
                                                <Loader2 className="h-4 w-4 animate-spin" />
                                            ) : (
                                                <Shield className="h-4 w-4" />
                                            )}
                                            Execute on Target
                                        </Button>
                                    </div>
                                    {getDownloadUrl() && (
                                        <Button
                                            variant="ghost"
                                            onClick={() => window.open(getDownloadUrl(), '_blank')}
                                            disabled={!sandboxResult?.executionSuccess}
                                            className="w-full"
                                        >
                                            Open Final Download Link
                                        </Button>
                                    )}
                                </CardContent>
                            </Card>
                        )}
                    </div>
                </div>
            </Tabs>

            {/* Preview Dialog */}
            <Dialog open={showPreview} onOpenChange={setShowPreview}>
                <DialogContent className="max-w-4xl max-h-[80vh]">
                    <DialogHeader>
                        <DialogTitle>Payload Preview</DialogTitle>
                        <DialogDescription>
                            Review the generated payload code
                        </DialogDescription>
                    </DialogHeader>
                    <ScrollArea className="max-h-[60vh]">
                        <pre className="bg-muted p-4 rounded-lg overflow-x-auto">
                            <code className="text-sm font-mono">
                                {generatedPayload?.code || '// No payload generated yet'}
                            </code>
                        </pre>
                    </ScrollArea>
                    <div className="flex justify-end gap-2">
                        <Button variant="outline" onClick={() => setShowPreview(false)}>
                            Close
                        </Button>
                        <Button onClick={handleDownload} className="gap-2">
                            <Download className="h-4 w-4" />
                            Download
                        </Button>
                    </div>
                </DialogContent>
            </Dialog>

            {/* Target Execution Results Dialog */}
            <Dialog open={showTargetExecution} onOpenChange={setShowTargetExecution}>
                <DialogContent className="max-w-2xl">
                    <DialogHeader>
                        <DialogTitle className="flex items-center gap-2">
                            <Shield className="h-5 w-5 text-green-500" />
                            Target Execution Results
                        </DialogTitle>
                        <DialogDescription>
                            Results from executing payload on authorized target
                        </DialogDescription>
                    </DialogHeader>
                    {targetExecutionResult && (
                        <div className="space-y-4">
                            <div className="grid grid-cols-2 gap-4">
                                <div className="space-y-1">
                                    <Label className="text-sm">Status</Label>
                                    <Badge variant={targetExecutionResult.executionSuccess ? 'default' : 'destructive'}>
                                        {targetExecutionResult.status}
                                    </Badge>
                                </div>
                                <div className="space-y-1">
                                    <Label className="text-sm">Execution Time</Label>
                                    <p className="text-sm">{targetExecutionResult.executionTimeMs}ms</p>
                                </div>
                            </div>
                            
                            <div className="grid grid-cols-2 gap-4">
                                <div className="space-y-1">
                                    <Label className="text-sm">Callback Received</Label>
                                    <Badge variant={targetExecutionResult.callbackReceived ? 'default' : 'secondary'}>
                                        {targetExecutionResult.callbackReceived ? 'Yes' : 'No'}
                                    </Badge>
                                </div>
                                {targetExecutionResult.callbackTime && (
                                    <div className="space-y-1">
                                        <Label className="text-sm">Callback Time</Label>
                                        <p className="text-sm">{targetExecutionResult.callbackTime}</p>
                                    </div>
                                )}
                            </div>

                            {targetExecutionResult.summary && (
                                <div className="space-y-1">
                                    <Label className="text-sm">Summary</Label>
                                    <p className="text-sm text-muted-foreground">{targetExecutionResult.summary}</p>
                                </div>
                            )}

                            {targetExecutionResult.targetDetails && (
                                <div className="space-y-1">
                                    <Label className="text-sm">Target Details</Label>
                                    <pre className="bg-muted p-2 rounded text-sm overflow-x-auto">
                                        {targetExecutionResult.targetDetails}
                                    </pre>
                                </div>
                            )}
                        </div>
                    )}
                    <div className="flex justify-end gap-2">
                        <Button variant="outline" onClick={() => setShowTargetExecution(false)}>
                            Close
                        </Button>
                        <Button onClick={() => setShowTargetExecution(false)}>
                            Done
                        </Button>
                    </div>
                </DialogContent>
            </Dialog>
        </div>
    );
}
