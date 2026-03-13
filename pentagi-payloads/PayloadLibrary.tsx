import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { toast } from 'sonner';
import {
    Shield,
    Search,
    Filter,
    Download,
    Play,
    Code,
    Terminal,
    Bug,
    FileCode,
    ChevronRight,
    Star,
    Clock,
    AlertTriangle,
    CheckCircle,
    XCircle,
    Loader2,
    Plus,
    ExternalLink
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
import { Badge } from '@/components/ui/badge';
import {
    Select,
    SelectContent,
    SelectItem,
    SelectTrigger,
    SelectValue
} from '@/components/ui/select';
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogHeader,
    DialogTitle,
    DialogFooter
} from '@/components/ui/dialog';
import {
    Accordion,
    AccordionContent,
    AccordionItem,
    AccordionTrigger
} from '@/components/ui/accordion';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { cn } from '@/lib/utils';
import { graphqlClient } from '@/lib/graphql';

// GraphQL Queries
const GET_PAYLOADS = `
    query GetPayloads($filter: PayloadFilter, $limit: Int, $offset: Int) {
        payloads(filter: $filter, limit: $limit, offset: $offset) {
            id
            name
            description
            payloadType
            language
            riskLevel
            obfuscationLevel
            cveScore
            createdAt
            createdBy
        }
    }
`;

const GET_PAYLOAD_TEMPLATES = `
    query GetPayloadTemplates($type: String, $language: String) {
        payloadTemplates(type: $type, language: $language) {
            id
            name
            description
            payloadType
            language
            tags
            isActive
        }
    }
`;

const GET_PAYLOAD_DETAILS = `
    query GetPayload($id: ID!) {
        payload(id: $id) {
            id
            name
            description
            payloadType
            language
            targetOS
            targetArch
            code
            compiled
            riskLevel
            obfuscationLevel
            cveScore
            vulnerabilityID
            metadata
            createdAt
        }
    }
`;

// Types
interface Payload {
    id: string;
    name: string;
    description: string;
    payloadType: string;
    language: string;
    riskLevel: 'low' | 'medium' | 'high' | 'critical';
    obfuscationLevel: string;
    cveScore?: number;
    createdAt: string;
    createdBy?: string;
}

interface PayloadTemplate {
    id: string;
    name: string;
    description: string;
    payloadType: string;
    language: string;
    tags: string[];
    isActive: boolean;
}

const PAYLOAD_TYPE_ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
    reverse_shell: Terminal,
    bind_shell: Terminal,
    cmd_execution: Code,
    file_upload: FileCode,
    sql_injection: Bug,
    xss: Bug,
    rce: AlertTriangle,
    privilege_escalation: Shield,
    persistence: Shield,
    lateral_movement: Shield,
    data_exfiltration: FileCode,
    memory_injection: AlertTriangle,
    rootkit: Shield,
    worm: AlertTriangle
};

const PAYLOAD_TYPE_LABELS: Record<string, string> = {
    reverse_shell: 'Reverse Shell',
    bind_shell: 'Bind Shell',
    cmd_execution: 'Command Execution',
    file_upload: 'File Upload',
    sql_injection: 'SQL Injection',
    xss: 'Cross-Site Scripting',
    rce: 'Remote Code Execution',
    privilege_escalation: 'Privilege Escalation',
    persistence: 'Persistence',
    lateral_movement: 'Lateral Movement',
    data_exfiltration: 'Data Exfiltration',
    memory_injection: 'Memory Injection',
    rootkit: 'Rootkit',
    worm: 'Worm'
};

const LANGUAGE_COLORS: Record<string, string> = {
    python: 'bg-blue-500',
    bash: 'bg-green-500',
    powershell: 'bg-blue-700',
    javascript: 'bg-yellow-500',
    php: 'bg-purple-500',
    go: 'bg-cyan-500',
    c: 'bg-gray-500',
    csharp: 'bg-purple-700',
    java: 'bg-orange-500',
    ruby: 'bg-red-500',
    perl: 'bg-pink-500',
    rust: 'bg-orange-700',
    assembly: 'bg-gray-700'
};

export function PayloadLibrary() {
    const navigate = useNavigate();
    const [searchQuery, setSearchQuery] = useState('');
    const [selectedType, setSelectedType] = useState<string>('all');
    const [selectedLanguage, setSelectedLanguage] = useState<string>('all');
    const [selectedRisk, setSelectedRisk] = useState<string>('all');
    const [selectedPayload, setSelectedPayload] = useState<Payload | null>(null);
    const [showDetails, setShowDetails] = useState(false);
    const [activeTab, setActiveTab] = useState('my-payloads');

    // Fetch user's payloads
    const { data: payloadsData, isLoading: payloadsLoading } = useQuery({
        queryKey: ['payloads', searchQuery, selectedType, selectedLanguage, selectedRisk],
        queryFn: async () => {
            const filter: any = {};
            if (selectedType !== 'all') filter.payloadType = selectedType;
            if (selectedLanguage !== 'all') filter.language = selectedLanguage;
            if (selectedRisk !== 'all') filter.riskLevel = selectedRisk;
            if (searchQuery) filter.search = searchQuery;

            const result = await graphqlClient.request(GET_PAYLOADS, {
                filter: Object.keys(filter).length > 0 ? filter : undefined,
                limit: 50,
                offset: 0
            });
            return result.payloads || [];
        }
    });

    // Fetch payload templates
    const { data: templatesData, isLoading: templatesLoading } = useQuery({
        queryKey: ['payloadTemplates', selectedType, selectedLanguage],
        queryFn: async () => {
            const result = await graphqlClient.request(GET_PAYLOAD_TEMPLATES, {
                type: selectedType !== 'all' ? selectedType : undefined,
                language: selectedLanguage !== 'all' ? selectedLanguage : undefined
            });
            return result.payloadTemplates || [];
        }
    });

    // Fetch payload details when selected
    const { data: payloadDetails, isLoading: detailsLoading } = useQuery({
        queryKey: ['payload', selectedPayload?.id],
        queryFn: async () => {
            if (!selectedPayload?.id) return null;
            const result = await graphqlClient.request(GET_PAYLOAD_DETAILS, {
                id: selectedPayload.id
            });
            return result.payload;
        },
        enabled: !!selectedPayload?.id && showDetails
    });

    const payloads: Payload[] = payloadsData || [];
    const templates: PayloadTemplate[] = templatesData || [];

    const filteredPayloads = payloads.filter(p => {
        const matchesSearch = !searchQuery || 
            p.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
            p.description?.toLowerCase().includes(searchQuery.toLowerCase());
        const matchesType = selectedType === 'all' || p.payloadType === selectedType;
        const matchesLang = selectedLanguage === 'all' || p.language === selectedLanguage;
        const matchesRisk = selectedRisk === 'all' || p.riskLevel === selectedRisk;
        return matchesSearch && matchesType && matchesLang && matchesRisk;
    });

    const getRiskBadgeColor = (risk: string) => {
        switch (risk) {
            case 'critical': return 'bg-red-500 hover:bg-red-600';
            case 'high': return 'bg-orange-500 hover:bg-orange-600';
            case 'medium': return 'bg-yellow-500 hover:bg-yellow-600 text-black';
            case 'low': return 'bg-blue-500 hover:bg-blue-600';
            default: return 'bg-gray-500 hover:bg-gray-600';
        }
    };

    const getPayloadTypeIcon = (type: string) => {
        const Icon = PAYLOAD_TYPE_ICONS[type] || Shield;
        return <Icon className="h-4 w-4" />;
    };

    const handleDownload = (payload: Payload) => {
        if (!payloadDetails?.code) {
            toast.error('Payload code not available');
            return;
        }

        const blob = new Blob([payloadDetails.code], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${payload.name}.${getFileExtension(payload.language)}`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);

        toast.success('Payload downloaded!');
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

    const handleUseTemplate = (template: PayloadTemplate) => {
        navigate('/payloads/builder', {
            state: {
                templateId: template.id,
                payloadType: template.payloadType,
                language: template.language
            }
        });
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
                        <Shield className="h-8 w-8 text-primary" />
                        Payload Library
                    </h1>
                    <p className="text-muted-foreground mt-1">
                        Browse and manage your exploit payloads
                    </p>
                </div>
                <Button onClick={() => navigate('/payloads/builder')} className="gap-2">
                    <Plus className="h-4 w-4" />
                    Create New Payload
                </Button>
            </div>

            {/* Filters */}
            <Card>
                <CardContent className="pt-6">
                    <div className="flex flex-wrap gap-4">
                        <div className="flex-1 min-w-[200px]">
                            <div className="relative">
                                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                                <Input
                                    placeholder="Search payloads..."
                                    value={searchQuery}
                                    onChange={(e) => setSearchQuery(e.target.value)}
                                    className="pl-10"
                                />
                            </div>
                        </div>
                        <Select value={selectedType} onValueChange={setSelectedType}>
                            <SelectTrigger className="w-[180px]">
                                <SelectValue placeholder="Payload Type" />
                            </SelectTrigger>
                            <SelectContent>
                                <SelectItem value="all">All Types</SelectItem>
                                {Object.entries(PAYLOAD_TYPE_LABELS).map(([value, label]) => (
                                    <SelectItem key={value} value={value}>{label}</SelectItem>
                                ))}
                            </SelectContent>
                        </Select>
                        <Select value={selectedLanguage} onValueChange={setSelectedLanguage}>
                            <SelectTrigger className="w-[150px]">
                                <SelectValue placeholder="Language" />
                            </SelectTrigger>
                            <SelectContent>
                                <SelectItem value="all">All Languages</SelectItem>
                                <SelectItem value="python">Python</SelectItem>
                                <SelectItem value="bash">Bash</SelectItem>
                                <SelectItem value="powershell">PowerShell</SelectItem>
                                <SelectItem value="javascript">JavaScript</SelectItem>
                                <SelectItem value="php">PHP</SelectItem>
                                <SelectItem value="go">Go</SelectItem>
                                <SelectItem value="c">C</SelectItem>
                            </SelectContent>
                        </Select>
                        <Select value={selectedRisk} onValueChange={setSelectedRisk}>
                            <SelectTrigger className="w-[150px]">
                                <SelectValue placeholder="Risk Level" />
                            </SelectTrigger>
                            <SelectContent>
                                <SelectItem value="all">All Risks</SelectItem>
                                <SelectItem value="critical">Critical</SelectItem>
                                <SelectItem value="high">High</SelectItem>
                                <SelectItem value="medium">Medium</SelectItem>
                                <SelectItem value="low">Low</SelectItem>
                            </SelectContent>
                        </Select>
                    </div>
                </CardContent>
            </Card>

            {/* Tabs */}
            <Tabs value={activeTab} onValueChange={setActiveTab}>
                <TabsList>
                    <TabsTrigger value="my-payloads">My Payloads</TabsTrigger>
                    <TabsTrigger value="templates">Templates</TabsTrigger>
                    <TabsTrigger value="favorites">Favorites</TabsTrigger>
                </TabsList>

                <TabsContent value="my-payloads" className="mt-4">
                    {payloadsLoading ? (
                        <div className="flex items-center justify-center py-12">
                            <Loader2 className="h-8 w-8 animate-spin text-primary" />
                        </div>
                    ) : filteredPayloads.length === 0 ? (
                        <Card>
                            <CardContent className="flex flex-col items-center justify-center py-12">
                                <Shield className="h-12 w-12 text-muted-foreground mb-4" />
                                <p className="text-lg font-medium">No payloads found</p>
                                <p className="text-muted-foreground">
                                    Create your first payload using the builder
                                </p>
                                <Button
                                    onClick={() => navigate('/payloads/builder')}
                                    className="mt-4 gap-2"
                                >
                                    <Plus className="h-4 w-4" />
                                    Create Payload
                                </Button>
                            </CardContent>
                        </Card>
                    ) : (
                        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                            {filteredPayloads.map((payload) => (
                                <Card key={payload.id} className="hover:shadow-md transition-shadow">
                                    <CardHeader className="pb-3">
                                        <div className="flex items-start justify-between">
                                            <div className="flex items-center gap-2">
                                                <div className={cn(
                                                    "p-2 rounded-lg",
                                                    LANGUAGE_COLORS[payload.language] || 'bg-gray-500',
                                                    "text-white"
                                                )}>
                                                    {getPayloadTypeIcon(payload.payloadType)}
                                                </div>
                                                <div>
                                                    <CardTitle className="text-base">{payload.name}</CardTitle>
                                                    <CardDescription className="text-xs">
                                                        {PAYLOAD_TYPE_LABELS[payload.payloadType] || payload.payloadType}
                                                    </CardDescription>
                                                </div>
                                            </div>
                                            <Badge className={getRiskBadgeColor(payload.riskLevel)}>
                                                {payload.riskLevel}
                                            </Badge>
                                        </div>
                                    </CardHeader>
                                    <CardContent className="pb-3">
                                        <p className="text-sm text-muted-foreground line-clamp-2">
                                            {payload.description || 'No description'}
                                        </p>
                                        <div className="flex items-center gap-4 mt-3 text-xs text-muted-foreground">
                                            <span className="flex items-center gap-1">
                                                <Code className="h-3 w-3" />
                                                {payload.language}
                                            </span>
                                            {payload.cveScore && (
                                                <span className="flex items-center gap-1">
                                                    <AlertTriangle className="h-3 w-3" />
                                                    CVSS {payload.cveScore}
                                                </span>
                                            )}
                                            <span className="flex items-center gap-1">
                                                <Clock className="h-3 w-3" />
                                                {new Date(payload.createdAt).toLocaleDateString()}
                                            </span>
                                        </div>
                                    </CardContent>
                                    <CardFooter className="pt-0 flex gap-2">
                                        <Button
                                            variant="outline"
                                            size="sm"
                                            className="flex-1 gap-1"
                                            onClick={() => {
                                                setSelectedPayload(payload);
                                                setShowDetails(true);
                                            }}
                                        >
                                            <ExternalLink className="h-3 w-3" />
                                            Details
                                        </Button>
                                        <Button
                                            variant="outline"
                                            size="sm"
                                            className="flex-1 gap-1"
                                            onClick={() => handleDownload(payload)}
                                        >
                                            <Download className="h-3 w-3" />
                                            Download
                                        </Button>
                                    </CardFooter>
                                </Card>
                            ))}
                        </div>
                    )}
                </TabsContent>

                <TabsContent value="templates" className="mt-4">
                    {templatesLoading ? (
                        <div className="flex items-center justify-center py-12">
                            <Loader2 className="h-8 w-8 animate-spin text-primary" />
                        </div>
                    ) : (
                        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                            {templates.map((template) => (
                                <Card key={template.id}>
                                    <CardHeader className="pb-3">
                                        <div className="flex items-center gap-2">
                                            <div className={cn(
                                                "p-2 rounded-lg",
                                                LANGUAGE_COLORS[template.language] || 'bg-gray-500',
                                                "text-white"
                                            )}>
                                                {getPayloadTypeIcon(template.payloadType)}
                                            </div>
                                            <div>
                                                <CardTitle className="text-base">{template.name}</CardTitle>
                                                <CardDescription className="text-xs">
                                                    {PAYLOAD_TYPE_LABELS[template.payloadType] || template.payloadType}
                                                </CardDescription>
                                            </div>
                                        </div>
                                    </CardHeader>
                                    <CardContent className="pb-3">
                                        <p className="text-sm text-muted-foreground line-clamp-2">
                                            {template.description || 'No description'}
                                        </p>
                                        <div className="flex flex-wrap gap-1 mt-3">
                                            {template.tags?.map((tag) => (
                                                <Badge key={tag} variant="secondary" className="text-xs">
                                                    {tag}
                                                </Badge>
                                            ))}
                                        </div>
                                    </CardContent>
                                    <CardFooter className="pt-0">
                                        <Button
                                            size="sm"
                                            className="w-full gap-1"
                                            onClick={() => handleUseTemplate(template)}
                                        >
                                            <Plus className="h-3 w-3" />
                                            Use Template
                                        </Button>
                                    </CardFooter>
                                </Card>
                            ))}
                        </div>
                    )}
                </TabsContent>

                <TabsContent value="favorites" className="mt-4">
                    <Card>
                        <CardContent className="flex flex-col items-center justify-center py-12">
                            <Star className="h-12 w-12 text-muted-foreground mb-4" />
                            <p className="text-lg font-medium">No favorites yet</p>
                            <p className="text-muted-foreground">
                                Star payloads to add them to your favorites
                            </p>
                        </CardContent>
                    </Card>
                </TabsContent>
            </Tabs>

            {/* Payload Details Dialog */}
            <Dialog open={showDetails} onOpenChange={setShowDetails}>
                <DialogContent className="max-w-4xl max-h-[80vh]">
                    <DialogHeader>
                        <DialogTitle className="flex items-center gap-2">
                            {selectedPayload && getPayloadTypeIcon(selectedPayload.payloadType)}
                            {selectedPayload?.name}
                        </DialogTitle>
                        <DialogDescription>
                            {selectedPayload && PAYLOAD_TYPE_LABELS[selectedPayload.payloadType]}
                        </DialogDescription>
                    </DialogHeader>

                    {detailsLoading ? (
                        <div className="flex items-center justify-center py-12">
                            <Loader2 className="h-8 w-8 animate-spin text-primary" />
                        </div>
                    ) : payloadDetails ? (
                        <div className="space-y-4">
                            <div className="flex flex-wrap gap-2">
                                <Badge className={getRiskBadgeColor(payloadDetails.riskLevel)}>
                                    {payloadDetails.riskLevel} risk
                                </Badge>
                                <Badge variant="outline">{payloadDetails.language}</Badge>
                                <Badge variant="outline">{payloadDetails.targetOS}</Badge>
                                <Badge variant="outline">{payloadDetails.targetArch}</Badge>
                                {payloadDetails.cveScore && (
                                    <Badge variant="outline">CVSS {payloadDetails.cveScore}</Badge>
                                )}
                            </div>

                            <p className="text-sm text-muted-foreground">
                                {payloadDetails.description}
                            </p>

                            <Accordion type="single" collapsible>
                                <AccordionItem value="code">
                                    <AccordionTrigger>View Code</AccordionTrigger>
                                    <AccordionContent>
                                        <ScrollArea className="max-h-[400px]">
                                            <pre className="bg-muted p-4 rounded-lg overflow-x-auto">
                                                <code className="text-sm font-mono">
                                                    {payloadDetails.code}
                                                </code>
                                            </pre>
                                        </ScrollArea>
                                    </AccordionContent>
                                </AccordionItem>
                            </Accordion>

                            {payloadDetails.metadata && (
                                <div className="text-sm">
                                    <h4 className="font-medium mb-2">Metadata</h4>
                                    <pre className="bg-muted p-2 rounded text-xs">
                                        {JSON.stringify(payloadDetails.metadata, null, 2)}
                                    </pre>
                                </div>
                            )}
                        </div>
                    ) : null}

                    <DialogFooter className="flex gap-2">
                        <Button variant="outline" onClick={() => setShowDetails(false)}>
                            Close
                        </Button>
                        {selectedPayload && (
                            <Button onClick={() => handleDownload(selectedPayload)} className="gap-2">
                                <Download className="h-4 w-4" />
                                Download
                            </Button>
                        )}
                    </DialogFooter>
                </DialogContent>
            </Dialog>
        </div>
    );
}
