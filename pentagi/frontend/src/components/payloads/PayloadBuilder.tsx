import React, { useState } from 'react';
import { useMutation, gql } from '@apollo/client';
import {
  Box,
  Stepper,
  Step,
  StepLabel,
  Button,
  Typography,
  TextField,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  Slider,
  Chip,
  Paper,
  Grid,
  Alert,
  CircularProgress,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Checkbox,
  Tooltip,
  IconButton,
} from '@mui/material';
import {
  Code as CodeIcon,
  Security as SecurityIcon,
  Computer as ComputerIcon,
  Settings as SettingsIcon,
  CheckCircle as CheckCircleIcon,
  Info as InfoIcon,
} from '@mui/icons-material';

// GraphQL Mutation
const GENERATE_PAYLOAD = gql`
  mutation GeneratePayload($input: PayloadInput!) {
    generatePayload(input: $input) {
      id
      status
      payloadType
      language
      riskLevel
    }
  }
`;

// Steps
const steps = ['Select Vulnerability', 'Configure Target', 'Choose Payload', 'Review & Generate'];

// Payload types
const payloadTypes = [
  { value: 'REVERSE_SHELL', label: 'Reverse Shell', description: 'Connects back to attacker' },
  { value: 'BIND_SHELL', label: 'Bind Shell', description: 'Listens for connections' },
  { value: 'C2_IMPLANT', label: 'C2 Implant', description: 'Command & Control beacon' },
  { value: 'WEB_SHELL', label: 'Web Shell', description: 'Web-based command execution' },
  { value: 'CMD_EXECUTION', label: 'Command Execution', description: 'One-time command execution' },
];

// Languages by OS
const languagesByOS: Record<string, string[]> = {
  linux: ['bash', 'python', 'perl', 'ruby', 'go', 'c'],
  windows: ['powershell', 'csharp', 'python', 'go', 'c'],
  darwin: ['bash', 'python', 'ruby', 'go', 'c'],
};

// Evasion techniques
const evasionTechniques = [
  { value: 'AMSI_BYPASS', label: 'AMSI Bypass', os: ['windows'] },
  { value: 'ETW_BYPASS', label: 'ETW Bypass', os: ['windows'] },
  { value: 'SLEEP_OBFUSCATION', label: 'Sleep Obfuscation', os: ['windows', 'linux', 'darwin'] },
  { value: 'SANDBOX_EVASION', label: 'Sandbox Evasion', os: ['windows', 'linux', 'darwin'] },
  { value: 'UNHOOKING', label: 'EDR Unhooking', os: ['windows'] },
  { value: 'DIRECT_SYSCALLS', label: 'Direct Syscalls', os: ['windows'] },
];

interface Vulnerability {
  id: string;
  cve: string;
  title: string;
  cvss: number;
  description: string;
}

interface PayloadBuilderProps {
  vulnerabilities: Vulnerability[];
  flowId: string;
  onComplete?: () => void;
}

export const PayloadBuilder: React.FC<PayloadBuilderProps> = ({
  vulnerabilities,
  flowId,
  onComplete,
}) => {
  const [activeStep, setActiveStep] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [generatedPayload, setGeneratedPayload] = useState<any>(null);

  // Form state
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);
  const [targetOS, setTargetOS] = useState('linux');
  const [targetArch, setTargetArch] = useState('amd64');
  const [targetIP, setTargetIP] = useState('');
  const [payloadType, setPayloadType] = useState('REVERSE_SHELL');
  const [language, setLanguage] = useState('bash');
  const [listenerHost, setListenerHost] = useState('');
  const [listenerPort, setListenerPort] = useState(4444);
  const [obfuscationLevel, setObfuscationLevel] = useState(0);
  const [selectedEvasion, setSelectedEvasion] = useState<string[]>([]);
  const [needsBinary, setNeedsBinary] = useState(false);
  const [justification, setJustification] = useState('');
  const [c2Framework, setC2Framework] = useState('');

  const [generatePayload] = useMutation(GENERATE_PAYLOAD);

  const handleNext = () => {
    if (activeStep === steps.length - 1) {
      handleGenerate();
    } else {
      setActiveStep((prev) => prev + 1);
    }
  };

  const handleBack = () => {
    setActiveStep((prev) => prev - 1);
  };

  const handleGenerate = async () => {
    setLoading(true);
    setError(null);

    try {
      const obfuscationLevels = ['NONE', 'BASIC', 'MEDIUM', 'ADVANCED'];

      const { data } = await generatePayload({
        variables: {
          input: {
            vulnerabilityId: selectedVuln?.cve,
            targetId: flowId,
            payloadType,
            language,
            obfuscationLevel: obfuscationLevels[obfuscationLevel],
            listenerHost,
            listenerPort,
            protocol: 'TCP',
            c2Framework: c2Framework || undefined,
            evasionRequirements: selectedEvasion,
            needsBinary,
            justification,
          },
        },
      });

      setGeneratedPayload(data.generatePayload);
      setSuccess(true);
      onComplete?.();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const toggleEvasion = (technique: string) => {
    setSelectedEvasion((prev) =>
      prev.includes(technique)
        ? prev.filter((t) => t !== technique)
        : [...prev, technique]
    );
  };

  const getObfuscationLabel = (value: number) => {
    const labels = ['None', 'Basic', 'Medium', 'Advanced'];
    return labels[value] || 'None';
  };

  // Step 1: Select Vulnerability
  const renderVulnerabilityStep = () => (
    <Box>
      <Typography variant="h6" gutterBottom>
        Select a Vulnerability
      </Typography>
      <List>
        {vulnerabilities.map((vuln) => (
          <ListItem
            key={vuln.id}
            button
            selected={selectedVuln?.id === vuln.id}
            onClick={() => setSelectedVuln(vuln)}
            sx={{
              mb: 1,
              border: '1px solid',
              borderColor: 'divider',
              borderRadius: 1,
            }}
          >
            <ListItemIcon>
              <SecurityIcon color={vuln.cvss > 7 ? 'error' : 'warning'} />
            </ListItemIcon>
            <ListItemText
              primary={`${vuln.cve} - ${vuln.title}`}
              secondary={`CVSS: ${vuln.cvss} - ${vuln.description.substring(0, 100)}...`}
            />
          </ListItem>
        ))}
      </List>
    </Box>
  );

  // Step 2: Configure Target
  const renderTargetStep = () => (
    <Box>
      <Typography variant="h6" gutterBottom>
        Configure Target
      </Typography>
      <Grid container spacing={3}>
        <Grid item xs={12} md={6}>
          <FormControl fullWidth>
            <InputLabel>Target OS</InputLabel>
            <Select value={targetOS} onChange={(e) => setTargetOS(e.target.value)}>
              <MenuItem value="linux">Linux</MenuItem>
              <MenuItem value="windows">Windows</MenuItem>
              <MenuItem value="darwin">macOS</MenuItem>
            </Select>
          </FormControl>
        </Grid>
        <Grid item xs={12} md={6}>
          <FormControl fullWidth>
            <InputLabel>Architecture</InputLabel>
            <Select value={targetArch} onChange={(e) => setTargetArch(e.target.value)}>
              <MenuItem value="amd64">AMD64 (x86_64)</MenuItem>
              <MenuItem value="arm64">ARM64</MenuItem>
              <MenuItem value="386">x86 (32-bit)</MenuItem>
              <MenuItem value="arm">ARM</MenuItem>
            </Select>
          </FormControl>
        </Grid>
        <Grid item xs={12}>
          <TextField
            fullWidth
            label="Target IP Address"
            value={targetIP}
            onChange={(e) => setTargetIP(e.target.value)}
            placeholder="10.0.0.1"
          />
        </Grid>
      </Grid>
    </Box>
  );

  // Step 3: Choose Payload
  const renderPayloadStep = () => (
    <Box>
      <Typography variant="h6" gutterBottom>
        Choose Payload Type
      </Typography>
      <Grid container spacing={2}>
        {payloadTypes.map((type) => (
          <Grid item xs={12} md={6} key={type.value}>
            <Paper
              elevation={payloadType === type.value ? 4 : 1}
              sx={{
                p: 2,
                cursor: 'pointer',
                border: payloadType === type.value ? 2 : 0,
                borderColor: 'primary.main',
              }}
              onClick={() => setPayloadType(type.value)}
            >
              <Typography variant="subtitle1">{type.label}</Typography>
              <Typography variant="body2" color="text.secondary">
                {type.description}
              </Typography>
            </Paper>
          </Grid>
        ))}
      </Grid>

      <Box sx={{ mt: 3 }}>
        <Typography variant="subtitle1" gutterBottom>
          Language
        </Typography>
        <FormControl fullWidth>
          <Select value={language} onChange={(e) => setLanguage(e.target.value)}>
            {languagesByOS[targetOS]?.map((lang) => (
              <MenuItem key={lang} value={lang}>
                {lang}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
      </Box>

      <Box sx={{ mt: 3 }}>
        <Typography variant="subtitle1" gutterBottom>
          Listener Configuration
        </Typography>
        <Grid container spacing={2}>
          <Grid item xs={8}>
            <TextField
              fullWidth
              label="Listener Host"
              value={listenerHost}
              onChange={(e) => setListenerHost(e.target.value)}
              placeholder="your-ip-address"
            />
          </Grid>
          <Grid item xs={4}>
            <TextField
              fullWidth
              label="Port"
              type="number"
              value={listenerPort}
              onChange={(e) => setListenerPort(parseInt(e.target.value))}
              inputProps={{ min: 1, max: 65535 }}
            />
          </Grid>
        </Grid>
      </Box>

      <Box sx={{ mt: 3 }}>
        <Typography variant="subtitle1" gutterBottom>
          Obfuscation Level
        </Typography>
        <Slider
          value={obfuscationLevel}
          onChange={(_, value) => setObfuscationLevel(value as number)}
          step={1}
          marks
          min={0}
          max={3}
          valueLabelDisplay="auto"
          valueLabelFormat={getObfuscationLabel}
        />
        <Typography variant="body2" color="text.secondary">
          Current: {getObfuscationLabel(obfuscationLevel)}
        </Typography>
      </Box>

      <Box sx={{ mt: 3 }}>
        <Typography variant="subtitle1" gutterBottom>
          Evasion Techniques
        </Typography>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
          {evasionTechniques
            .filter((t) => t.os.includes(targetOS))
            .map((technique) => (
              <Chip
                key={technique.value}
                label={technique.label}
                onClick={() => toggleEvasion(technique.value)}
                color={selectedEvasion.includes(technique.value) ? 'primary' : 'default'}
                variant={selectedEvasion.includes(technique.value) ? 'filled' : 'outlined'}
              />
            ))}
        </Box>
      </Box>

      <Box sx={{ mt: 3 }}>
        <FormControl fullWidth>
          <InputLabel>C2 Framework (Optional)</InputLabel>
          <Select value={c2Framework} onChange={(e) => setC2Framework(e.target.value)}>
            <MenuItem value="">None</MenuItem>
            <MenuItem value="METASPLOIT">Metasploit</MenuItem>
            <MenuItem value="SLIVER">Sliver</MenuItem>
            <MenuItem value="COBALT_STRIKE">Cobalt Strike</MenuItem>
            <MenuItem value="CUSTOM">Custom HTTPS</MenuItem>
          </Select>
        </FormControl>
      </Box>

      <Box sx={{ mt: 3 }}>
        <Typography variant="subtitle1" gutterBottom>
          <Checkbox
            checked={needsBinary}
            onChange={(e) => setNeedsBinary(e.target.checked)}
          />
          Compile to Binary
        </Typography>
      </Box>
    </Box>
  );

  // Step 4: Review
  const renderReviewStep = () => (
    <Box>
      <Typography variant="h6" gutterBottom>
        Review Configuration
      </Typography>
      <Paper sx={{ p: 3 }}>
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Typography variant="subtitle2">Vulnerability</Typography>
            <Typography>{selectedVuln?.cve}</Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="subtitle2">Target</Typography>
            <Typography>
              {targetOS} / {targetArch}
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="subtitle2">Payload Type</Typography>
            <Typography>{payloadType}</Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="subtitle2">Language</Typography>
            <Typography>{language}</Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="subtitle2">Listener</Typography>
            <Typography>
              {listenerHost}:{listenerPort}
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="subtitle2">Obfuscation</Typography>
            <Typography>{getObfuscationLabel(obfuscationLevel)}</Typography>
          </Grid>
          <Grid item xs={12}>
            <Typography variant="subtitle2">Evasion Techniques</Typography>
            <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
              {selectedEvasion.length > 0 ? (
                selectedEvasion.map((e) => <Chip key={e} label={e} size="small" />)
              ) : (
                <Typography color="text.secondary">None selected</Typography>
              )}
            </Box>
          </Grid>
        </Grid>

        <Box sx={{ mt: 3 }}>
          <TextField
            fullWidth
            multiline
            rows={3}
            label="Business Justification (Required)"
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder="Explain why this payload is needed for authorized penetration testing..."
            required
          />
        </Box>
      </Paper>
    </Box>
  );

  const getStepContent = (step: number) => {
    switch (step) {
      case 0:
        return renderVulnerabilityStep();
      case 1:
        return renderTargetStep();
      case 2:
        return renderPayloadStep();
      case 3:
        return renderReviewStep();
      default:
        return null;
    }
  };

  const isStepValid = (step: number) => {
    switch (step) {
      case 0:
        return selectedVuln !== null;
      case 1:
        return targetOS && targetArch;
      case 2:
        return payloadType && language && listenerHost && listenerPort;
      case 3:
        return justification.length > 10;
      default:
        return true;
    }
  };

  return (
    <Box sx={{ width: '100%' }}>
      <Stepper activeStep={activeStep} sx={{ mb: 4 }}>
        {steps.map((label) => (
          <Step key={label}>
            <StepLabel>{label}</StepLabel>
          </Step>
        ))}
      </Stepper>

      {error && (
        <Alert severity="error" sx={{ mb: 3 }}>
          {error}
        </Alert>
      )}

      <Paper sx={{ p: 3, mb: 3 }}>
        {getStepContent(activeStep)}
      </Paper>

      <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
        <Button disabled={activeStep === 0} onClick={handleBack}>
          Back
        </Button>
        <Button
          variant="contained"
          onClick={handleNext}
          disabled={!isStepValid(activeStep) || loading}
        >
          {loading ? (
            <CircularProgress size={24} />
          ) : activeStep === steps.length - 1 ? (
            'Generate Payload'
          ) : (
            'Next'
          )}
        </Button>
      </Box>

      {/* Success Dialog */}
      <Dialog open={success} onClose={() => setSuccess(false)}>
        <DialogTitle>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <CheckCircleIcon color="success" />
            Payload Generated Successfully
          </Box>
        </DialogTitle>
        <DialogContent>
          <Typography>
            Your payload has been generated and is being processed.
          </Typography>
          <Box sx={{ mt: 2 }}>
            <Typography variant="subtitle2">Payload ID:</Typography>
            <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>
              {generatedPayload?.id}
            </Typography>
          </Box>
          <Box sx={{ mt: 1 }}>
            <Typography variant="subtitle2">Status:</Typography>
            <Chip
              label={generatedPayload?.status}
              color={statusColors[generatedPayload?.status] as any}
              size="small"
            />
          </Box>
          <Box sx={{ mt: 1 }}>
            <Typography variant="subtitle2">Risk Level:</Typography>
            <Chip
              label={generatedPayload?.riskLevel}
              color={riskColors[generatedPayload?.riskLevel] as any}
              size="small"
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setSuccess(false)}>Close</Button>
          <Button variant="contained" onClick={() => setSuccess(false)}>
            View in Library
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

// Status color mapping
const statusColors: Record<string, string> = {
  pending: 'default',
  generating: 'info',
  generated: 'primary',
  obfuscating: 'warning',
  compiling: 'warning',
  ready: 'success',
  testing: 'info',
  tested: 'success',
  failed: 'error',
  blocked: 'error',
};

// Risk level color mapping
const riskColors: Record<string, 'success' | 'warning' | 'error' | 'default'> = {
  low: 'success',
  medium: 'warning',
  high: 'error',
  critical: 'error',
};

export default PayloadBuilder;
