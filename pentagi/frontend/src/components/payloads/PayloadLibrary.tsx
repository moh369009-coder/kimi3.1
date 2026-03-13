import React, { useState, useEffect } from 'react';
import { useQuery, useMutation, gql } from '@apollo/client';
import {
  Box,
  Card,
  CardContent,
  CardActions,
  Typography,
  Button,
  Chip,
  Grid,
  IconButton,
  Menu,
  MenuItem,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  FormControl,
  InputLabel,
  Select,
  CircularProgress,
  Alert,
  Tooltip,
  Badge,
} from '@mui/material';
import {
  MoreVert as MoreVertIcon,
  Download as DownloadIcon,
  PlayArrow as PlayArrowIcon,
  Stop as StopIcon,
  Delete as DeleteIcon,
  ContentCopy as CopyIcon,
  Security as SecurityIcon,
  Computer as ComputerIcon,
  Code as CodeIcon,
} from '@mui/icons-material';

// GraphQL Queries
const GET_PAYLOADS = gql`
  query GetPayloads($flowId: ID, $vulnerabilityId: String, $payloadType: PayloadType) {
    payloads(flowId: $flowId, vulnerabilityId: $vulnerabilityId, payloadType: $payloadType) {
      id
      vulnerabilityId
      cveScore
      payloadType
      status
      riskLevel
      language
      targetOs
      targetArch
      obfuscationLevel
      tested
      successRate
      detectionRate
      createdAt
      listenerHost
      listenerPort
    }
  }
`;

const DELETE_PAYLOAD = gql`
  mutation DeletePayload($id: ID!) {
    deletePayload(id: $id)
  }
`;

const TEST_PAYLOAD = gql`
  mutation TestPayload($id: ID!, $profile: String!, $edrType: String) {
    testPayload(id: $id, profile: $profile, edrType: $edrType) {
      id
      status
      sandboxProfile
    }
  }
`;

// Types
interface Payload {
  id: string;
  vulnerabilityId: string;
  cveScore: number;
  payloadType: string;
  status: string;
  riskLevel: string;
  language: string;
  targetOs: string;
  targetArch: string;
  obfuscationLevel: string;
  tested: boolean;
  successRate: number;
  detectionRate: number;
  createdAt: string;
  listenerHost: string;
  listenerPort: number;
}

interface PayloadLibraryProps {
  flowId?: string;
  vulnerabilityId?: string;
}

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

export const PayloadLibrary: React.FC<PayloadLibraryProps> = ({ flowId, vulnerabilityId }) => {
  const [selectedPayload, setSelectedPayload] = useState<Payload | null>(null);
  const [menuAnchorEl, setMenuAnchorEl] = useState<null | HTMLElement>(null);
  const [testDialogOpen, setTestDialogOpen] = useState(false);
  const [testProfile, setTestProfile] = useState('ubuntu-20.04');
  const [filterType, setFilterType] = useState<string>('');

  const { data, loading, error, refetch } = useQuery(GET_PAYLOADS, {
    variables: { flowId, vulnerabilityId, payloadType: filterType || undefined },
    pollInterval: 5000, // Poll every 5 seconds
  });

  const [deletePayload] = useMutation(DELETE_PAYLOAD, {
    onCompleted: () => refetch(),
  });

  const [testPayload, { loading: testing }] = useMutation(TEST_PAYLOAD, {
    onCompleted: () => {
      setTestDialogOpen(false);
      refetch();
    },
  });

  const handleMenuOpen = (event: React.MouseEvent<HTMLElement>, payload: Payload) => {
    setSelectedPayload(payload);
    setMenuAnchorEl(event.currentTarget);
  };

  const handleMenuClose = () => {
    setMenuAnchorEl(null);
  };

  const handleDelete = async () => {
    if (selectedPayload) {
      await deletePayload({ variables: { id: selectedPayload.id } });
    }
    handleMenuClose();
  };

  const handleTest = () => {
    setTestDialogOpen(true);
    handleMenuClose();
  };

  const handleTestSubmit = async () => {
    if (selectedPayload) {
      await testPayload({
        variables: {
          id: selectedPayload.id,
          profile: testProfile,
        },
      });
    }
  };

  const handleDownload = (payload: Payload) => {
    // Trigger download
    window.open(`/api/payloads/${payload.id}/download`, '_blank');
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  if (loading) return <CircularProgress />;
  if (error) return <Alert severity="error">Error loading payloads: {error.message}</Alert>;

  const payloads: Payload[] = data?.payloads || [];

  return (
    <Box>
      {/* Filters */}
      <Box sx={{ mb: 3, display: 'flex', gap: 2 }}>
        <FormControl sx={{ minWidth: 200 }}>
          <InputLabel>Filter by Type</InputLabel>
          <Select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            label="Filter by Type"
          >
            <MenuItem value="">All Types</MenuItem>
            <MenuItem value="REVERSE_SHELL">Reverse Shell</MenuItem>
            <MenuItem value="BIND_SHELL">Bind Shell</MenuItem>
            <MenuItem value="C2_IMPLANT">C2 Implant</MenuItem>
            <MenuItem value="WEB_SHELL">Web Shell</MenuItem>
            <MenuItem value="CMD_EXECUTION">Command Execution</MenuItem>
          </Select>
        </FormControl>

        <Button variant="outlined" onClick={() => refetch()}>
          Refresh
        </Button>
      </Box>

      {/* Payload Grid */}
      <Grid container spacing={3}>
        {payloads.map((payload) => (
          <Grid item xs={12} md={6} lg={4} key={payload.id}>
            <Card variant="outlined">
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 2 }}>
                  <Typography variant="h6" noWrap sx={{ maxWidth: 200 }}>
                    {payload.vulnerabilityId}
                  </Typography>
                  <IconButton onClick={(e) => handleMenuOpen(e, payload)}>
                    <MoreVertIcon />
                  </IconButton>
                </Box>

                <Box sx={{ mb: 2 }}>
                  <Chip
                    size="small"
                    label={payload.payloadType}
                    color={statusColors[payload.status] as any}
                    sx={{ mr: 1 }}
                  />
                  <Chip
                    size="small"
                    label={payload.riskLevel}
                    color={riskColors[payload.riskLevel]}
                  />
                </Box>

                <Box sx={{ display: 'flex', gap: 1, mb: 2, flexWrap: 'wrap' }}>
                  <Tooltip title="Language">
                    <Chip icon={<CodeIcon />} label={payload.language} size="small" variant="outlined" />
                  </Tooltip>
                  <Tooltip title="Target OS">
                    <Chip icon={<ComputerIcon />} label={payload.targetOs} size="small" variant="outlined" />
                  </Tooltip>
                  <Tooltip title="Architecture">
                    <Chip label={payload.targetArch} size="small" variant="outlined" />
                  </Tooltip>
                </Box>

                <Box sx={{ mb: 2 }}>
                  <Typography variant="body2" color="text.secondary">
                    Obfuscation: {payload.obfuscationLevel}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    Listener: {payload.listenerHost}:{payload.listenerPort}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    CVSS: {payload.cveScore}
                  </Typography>
                </Box>

                <Box sx={{ display: 'flex', gap: 2 }}>
                  <Badge
                    badgeContent={payload.tested ? '✓' : '✗'}
                    color={payload.tested ? 'success' : 'error'}
                  >
                    <Typography variant="body2">Tested</Typography>
                  </Badge>
                  <Typography variant="body2">
                    Success: {(payload.successRate * 100).toFixed(0)}%
                  </Typography>
                  <Typography variant="body2">
                    Detection: {(payload.detectionRate * 100).toFixed(0)}%
                  </Typography>
                </Box>
              </CardContent>

              <CardActions>
                <Button
                  size="small"
                  startIcon={<DownloadIcon />}
                  onClick={() => handleDownload(payload)}
                  disabled={payload.status !== 'ready'}
                >
                  Download
                </Button>
                <Button
                  size="small"
                  startIcon={<PlayArrowIcon />}
                  onClick={handleTest}
                  disabled={payload.status !== 'ready' || testing}
                >
                  Test
                </Button>
                <IconButton
                  size="small"
                  onClick={() => copyToClipboard(payload.id)}
                >
                  <CopyIcon />
                </IconButton>
              </CardActions>
            </Card>
          </Grid>
        ))}
      </Grid>

      {/* Context Menu */}
      <Menu
        anchorEl={menuAnchorEl}
        open={Boolean(menuAnchorEl)}
        onClose={handleMenuClose}
      >
        <MenuItem onClick={handleTest}>
          <PlayArrowIcon sx={{ mr: 1 }} /> Test in Sandbox
        </MenuItem>
        <MenuItem onClick={handleDelete}>
          <DeleteIcon sx={{ mr: 1 }} /> Delete
        </MenuItem>
      </Menu>

      {/* Test Dialog */}
      <Dialog open={testDialogOpen} onClose={() => setTestDialogOpen(false)}>
        <DialogTitle>Test Payload in Sandbox</DialogTitle>
        <DialogContent>
          <FormControl fullWidth sx={{ mt: 2 }}>
            <InputLabel>Sandbox Profile</InputLabel>
            <Select
              value={testProfile}
              onChange={(e) => setTestProfile(e.target.value)}
              label="Sandbox Profile"
            >
              <MenuItem value="ubuntu-20.04">Ubuntu 20.04</MenuItem>
              <MenuItem value="ubuntu-22.04">Ubuntu 22.04</MenuItem>
              <MenuItem value="debian-11">Debian 11</MenuItem>
              <MenuItem value="centos-8">CentOS 8</MenuItem>
              <MenuItem value="windows-2019">Windows Server 2019</MenuItem>
              <MenuItem value="windows-10-defender">Windows 10 (Defender)</MenuItem>
            </Select>
          </FormControl>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setTestDialogOpen(false)}>Cancel</Button>
          <Button onClick={handleTestSubmit} variant="contained" disabled={testing}>
            {testing ? <CircularProgress size={24} /> : 'Start Test'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default PayloadLibrary;
