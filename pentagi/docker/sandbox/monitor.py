#!/usr/bin/env python3
"""
PentAGI Sandbox Monitor
Monitors payload execution and collects telemetry
"""

import json
import os
import sys
import time
import socket
import subprocess
import threading
import psutil
from datetime import datetime
from pathlib import Path

# Configuration
PAYLOAD_PATH = os.environ.get('PAYLOAD_PATH', '/app/payloads/payload')
RESULTS_DIR = os.environ.get('RESULTS_DIR', '/app/results')
LISTENER_HOST = os.environ.get('LISTENER_HOST', '')
LISTENER_PORT = int(os.environ.get('LISTENER_PORT', '4444'))
TEST_ID = os.environ.get('TEST_ID', 'unknown')
TIMEOUT = int(os.environ.get('TIMEOUT', '300'))

class SandboxMonitor:
    def __init__(self):
        self.results = {
            'test_id': TEST_ID,
            'started_at': datetime.utcnow().isoformat(),
            'status': 'starting',
            'processes': [],
            'network_connections': [],
            'dns_queries': [],
            'file_operations': [],
            'stdout': '',
            'stderr': '',
            'callback_received': False,
        }
        self.process = None
        self.callback_listener = None
        self.monitoring = False
        
    def start_callback_listener(self):
        """Start a listener to verify callback from payload"""
        def listen():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(('0.0.0.0', LISTENER_PORT))
                sock.listen(1)
                sock.settimeout(30)
                
                print(f"[+] Callback listener started on port {LISTENER_PORT}")
                
                try:
                    conn, addr = sock.accept()
                    self.results['callback_received'] = True
                    self.results['callback_from'] = addr[0]
                    print(f"[+] Callback received from {addr}")
                    conn.close()
                except socket.timeout:
                    print("[-] Callback timeout")
                    
                sock.close()
            except Exception as e:
                print(f"[-] Callback listener error: {e}")
                
        self.callback_listener = threading.Thread(target=listen)
        self.callback_listener.daemon = True
        self.callback_listener.start()
        
    def monitor_process(self, proc):
        """Monitor a running process"""
        try:
            psproc = psutil.Process(proc.pid)
            
            # Collect initial process info
            proc_info = {
                'pid': proc.pid,
                'name': psproc.name(),
                'cmdline': psproc.cmdline(),
                'start_time': datetime.utcnow().isoformat(),
                'connections': [],
                'files_opened': [],
            }
            
            # Monitor while process is running
            while proc.poll() is None and self.monitoring:
                try:
                    # Get network connections
                    connections = psproc.connections()
                    for conn in connections:
                        conn_info = {
                            'fd': conn.fd,
                            'family': str(conn.family),
                            'type': str(conn.type),
                            'local_addr': conn.laddr.ip if conn.laddr else None,
                            'local_port': conn.laddr.port if conn.laddr else None,
                            'remote_addr': conn.raddr.ip if conn.raddr else None,
                            'remote_port': conn.raddr.port if conn.raddr else None,
                            'status': conn.status,
                        }
                        if conn_info not in proc_info['connections']:
                            proc_info['connections'].append(conn_info)
                            
                    # Get open files
                    files = psproc.open_files()
                    for f in files:
                        if f.path not in proc_info['files_opened']:
                            proc_info['files_opened'].append(f.path)
                            
                    time.sleep(0.5)
                    
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    break
                    
            # Collect final info
            proc_info['end_time'] = datetime.utcnow().isoformat()
            proc_info['return_code'] = proc.poll()
            
            self.results['processes'].append(proc_info)
            
        except Exception as e:
            print(f"[-] Process monitoring error: {e}")
            
    def execute_payload(self):
        """Execute the payload and monitor it"""
        if not os.path.exists(PAYLOAD_PATH):
            self.results['status'] = 'failed'
            self.results['error'] = f'Payload not found: {PAYLOAD_PATH}'
            return
            
        try:
            print(f"[+] Executing payload: {PAYLOAD_PATH}")
            self.results['status'] = 'executing'
            
            # Determine how to execute based on file type
            if PAYLOAD_PATH.endswith('.py'):
                cmd = ['python3', PAYLOAD_PATH]
            elif PAYLOAD_PATH.endswith('.sh'):
                cmd = ['bash', PAYLOAD_PATH]
            elif PAYLOAD_PATH.endswith('.pl'):
                cmd = ['perl', PAYLOAD_PATH]
            elif PAYLOAD_PATH.endswith('.rb'):
                cmd = ['ruby', PAYLOAD_PATH]
            elif PAYLOAD_PATH.endswith('.php'):
                cmd = ['php', PAYLOAD_PATH]
            else:
                cmd = [PAYLOAD_PATH]
                
            # Set up environment
            env = os.environ.copy()
            env['PENTAGI_SANDBOX'] = '1'
            
            # Execute payload
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                cwd='/tmp'
            )
            
            # Start monitoring
            self.monitoring = True
            monitor_thread = threading.Thread(target=self.monitor_process, args=(self.process,))
            monitor_thread.start()
            
            # Wait for completion with timeout
            try:
                stdout, stderr = self.process.communicate(timeout=TIMEOUT)
                self.results['stdout'] = stdout.decode('utf-8', errors='ignore')
                self.results['stderr'] = stderr.decode('utf-8', errors='ignore')
                self.results['execution_success'] = self.process.returncode == 0
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.results['status'] = 'timeout'
                self.results['error'] = 'Execution timed out'
                
            self.monitoring = False
            monitor_thread.join(timeout=5)
            
            if self.results['status'] != 'timeout':
                self.results['status'] = 'completed'
                
        except Exception as e:
            self.results['status'] = 'failed'
            self.results['error'] = str(e)
            print(f"[-] Execution error: {e}")
            
    def save_results(self):
        """Save results to file"""
        self.results['ended_at'] = datetime.utcnow().isoformat()
        
        results_path = Path(RESULTS_DIR) / f'{TEST_ID}.json'
        results_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(results_path, 'w') as f:
            json.dump(self.results, f, indent=2)
            
        print(f"[+] Results saved to {results_path}")
        
    def run(self):
        """Main execution flow"""
        print("=" * 60)
        print("PentAGI Sandbox Monitor")
        print("=" * 60)
        print(f"Test ID: {TEST_ID}")
        print(f"Payload: {PAYLOAD_PATH}")
        print(f"Listener: {LISTENER_HOST}:{LISTENER_PORT}")
        print("=" * 60)
        
        # Start callback listener
        if LISTENER_PORT > 0:
            self.start_callback_listener()
            
        # Execute payload
        self.execute_payload()
        
        # Wait for callback listener to finish
        if self.callback_listener:
            self.callback_listener.join(timeout=35)
            
        # Save results
        self.save_results()
        
        # Print summary
        print("\n" + "=" * 60)
        print("SUMMARY")
        print("=" * 60)
        print(f"Status: {self.results['status']}")
        print(f"Callback Received: {self.results['callback_received']}")
        print(f"Processes Monitored: {len(self.results['processes'])}")
        print("=" * 60)
        
        return self.results['status'] == 'completed'

if __name__ == '__main__':
    monitor = SandboxMonitor()
    success = monitor.run()
    sys.exit(0 if success else 1)
