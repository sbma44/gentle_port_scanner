#!/usr/bin/env python3
"""
Gentle Port Scanner

A patient, stateful port scanner designed for fragile IoT devices that may
crash or become unresponsive when scanned too aggressively.

Features:
- Prioritizes common IoT/appliance ports
- Exponential backoff with configurable ceiling
- Persistent state to disk for resume capability
- Multiple probe techniques for stealthy ports
- Adaptive timing based on target responsiveness
"""

import argparse
import json
import socket
import time
import random
import signal
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional


class PortStatus(str, Enum):
    """Status of a scanned port."""
    PENDING = "pending"
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"  # No response, possibly firewalled
    DEFERRED = "deferred"  # Skipped due to target instability, will revisit
    ERROR = "error"  # Scan error occurred


@dataclass
class PortResult:
    """Result of scanning a single port."""
    port: int
    status: PortStatus
    response_time_ms: Optional[float] = None
    banner: Optional[str] = None
    scan_time: Optional[str] = None
    attempts: int = 0
    notes: Optional[str] = None


@dataclass
class ScanState:
    """Persistent state for the port scan."""
    target_ip: str
    start_time: str
    last_update: str
    
    # Timing configuration (in seconds)
    base_delay: float = 2.0
    current_delay: float = 2.0
    max_delay: float = 300.0  # 5 minute ceiling
    backoff_multiplier: float = 1.5
    
    # Connection settings
    connect_timeout: float = 5.0
    banner_timeout: float = 3.0
    
    # Health tracking
    consecutive_failures: int = 0
    failure_threshold: int = 3  # After this many failures, assume target is struggling
    recovery_pause: float = 60.0  # Pause when target seems overwhelmed
    
    # Port tracking
    priority_ports: list = field(default_factory=list)
    remaining_ports: list = field(default_factory=list)
    deferred_ports: list = field(default_factory=list)
    
    # Results
    results: dict = field(default_factory=dict)  # port -> PortResult as dict
    
    # Scan progress
    total_ports: int = 65535
    ports_scanned: int = 0
    phase: str = "priority"  # "priority", "sequential", "deferred", "complete"
    
    def to_dict(self) -> dict:
        """Convert state to dictionary for JSON serialization."""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict) -> "ScanState":
        """Create state from dictionary."""
        # Handle nested PortResult objects
        results = {}
        for port_str, result_data in data.get("results", {}).items():
            if isinstance(result_data, dict):
                result_data["status"] = PortStatus(result_data["status"])
                results[port_str] = result_data
            else:
                results[port_str] = result_data
        data["results"] = results
        
        # Remove any fields not in the dataclass
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered_data = {k: v for k, v in data.items() if k in valid_fields}
        
        return cls(**filtered_data)


# Common ports for IoT devices, smart appliances, and embedded systems
# Ordered by likelihood for a window AC unit
PRIORITY_PORTS = [
    # Web interfaces (most common for IoT)
    80, 443, 8080, 8443, 8000, 8888, 3000, 5000,
    
    # IoT protocols
    1883, 8883,  # MQTT
    5683, 5684,  # CoAP
    502, 503,    # Modbus
    47808,       # BACnet
    
    # Remote access
    22,    # SSH
    23,    # Telnet (common in cheap IoT)
    2222,  # Alt SSH
    
    # Discovery/management
    5353,   # mDNS
    1900,   # UPnP/SSDP
    49152,  # UPnP
    
    # Debug/development ports
    4443, 9000, 9090, 9443,
    
    # Common embedded web servers
    81, 82, 88, 8008, 8081, 8082, 8181,
    
    # Database (unlikely but possible)
    3306, 5432, 6379, 27017,
    
    # API ports
    3001, 3002, 5001, 8001,
    
    # Industrial/HVAC specific
    102,     # S7comm (Siemens)
    44818,   # EtherNet/IP
    2404,    # IEC 60870-5-104
    20000,   # DNP3
    
    # Miscellaneous IoT
    8123,  # Home Assistant
    1400,  # Sonos
    6668,  # Some IoT devices
    10001, # Some smart devices
    
    # FTP (firmware updates)
    21, 2121,
]


def get_sequential_ports(exclude: set) -> list:
    """Generate list of ports 1-65535, excluding already covered ports."""
    return [p for p in range(1, 65536) if p not in exclude]


class GentleScanner:
    """A gentle, patient port scanner for fragile IoT devices."""
    
    def __init__(self, state_file: Path, target_ip: Optional[str] = None, verbose: bool = True):
        self.state_file = state_file
        self.verbose = verbose
        self.running = True
        self.state: Optional[ScanState] = None
        
        # Set up signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        # Load or create state
        if state_file.exists():
            self._load_state()
            if target_ip and self.state.target_ip != target_ip:
                self.log(f"Warning: State file target {self.state.target_ip} differs from provided {target_ip}")
                self.log("Using target from state file. Delete state file to start fresh.")
        else:
            if not target_ip:
                raise ValueError("Target IP required for new scan")
            self._create_new_state(target_ip)
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully."""
        self.log("\nReceived shutdown signal, saving state...")
        self.running = False
    
    def _load_state(self):
        """Load state from disk."""
        try:
            with open(self.state_file, 'r') as f:
                data = json.load(f)
            self.state = ScanState.from_dict(data)
            self.log(f"Resumed scan of {self.state.target_ip}")
            self.log(f"Progress: {self.state.ports_scanned}/{self.state.total_ports} ports scanned")
            self.log(f"Phase: {self.state.phase}")
        except Exception as e:
            raise RuntimeError(f"Failed to load state: {e}")
    
    def _create_new_state(self, target_ip: str):
        """Create fresh scan state."""
        now = datetime.now().isoformat()
        
        priority_set = set(PRIORITY_PORTS)
        sequential = get_sequential_ports(priority_set)
        
        self.state = ScanState(
            target_ip=target_ip,
            start_time=now,
            last_update=now,
            priority_ports=list(PRIORITY_PORTS),
            remaining_ports=sequential,
            deferred_ports=[],
            results={},
        )
        self._save_state()
        self.log(f"Starting new scan of {target_ip}")
        self.log(f"Priority ports: {len(PRIORITY_PORTS)}, Sequential: {len(sequential)}")
    
    def _save_state(self):
        """Save current state to disk atomically."""
        self.state.last_update = datetime.now().isoformat()
        
        # Write to temp file first, then rename (atomic on POSIX)
        temp_file = self.state_file.with_suffix('.tmp')
        with open(temp_file, 'w') as f:
            json.dump(self.state.to_dict(), f, indent=2, default=str)
        temp_file.rename(self.state_file)
    
    def log(self, message: str):
        """Print a log message with timestamp."""
        if self.verbose:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{timestamp}] {message}")
    
    def _check_target_alive(self) -> bool:
        """Quick check if target is responding at all."""
        # Try to connect to a known-open port or do ICMP-like check
        # For simplicity, we'll try a quick TCP connect to a likely port
        test_ports = [80, 443, 8080, 22, 23]
        
        for port in test_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2.0)
                result = sock.connect_ex((self.state.target_ip, port))
                sock.close()
                if result == 0:
                    return True
            except:
                pass
        
        # If no ports respond, target might be down
        return False
    
    def _wait_for_recovery(self):
        """Wait for target to recover after apparent crash."""
        self.log(f"Target appears unresponsive. Waiting {self.state.recovery_pause}s for recovery...")
        
        # Gradual recovery check
        waited = 0
        check_interval = 15
        
        while waited < self.state.recovery_pause and self.running:
            time.sleep(min(check_interval, self.state.recovery_pause - waited))
            waited += check_interval
            
            if self._check_target_alive():
                self.log("Target appears to have recovered!")
                # Reset failure count but increase base delay as a precaution
                self.state.consecutive_failures = 0
                self.state.current_delay = min(
                    self.state.current_delay * self.state.backoff_multiplier,
                    self.state.max_delay
                )
                return
        
        if self.running:
            self.log("Target still unresponsive, continuing with increased delays...")
            self.state.current_delay = min(
                self.state.current_delay * 2,
                self.state.max_delay
            )
    
    def _probe_port(self, port: int) -> PortResult:
        """
        Probe a single port with multiple techniques.
        
        Techniques:
        1. Standard TCP connect with configurable timeout
        2. If connection succeeds, attempt banner grab
        3. Track timing for anomaly detection
        """
        result = PortResult(
            port=port,
            status=PortStatus.PENDING,
            scan_time=datetime.now().isoformat(),
            attempts=0,
        )
        
        start_time = time.time()
        
        # Technique 1: TCP Connect
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.state.connect_timeout)
            
            connect_result = sock.connect_ex((self.state.target_ip, port))
            elapsed_ms = (time.time() - start_time) * 1000
            result.response_time_ms = round(elapsed_ms, 2)
            result.attempts = 1
            
            if connect_result == 0:
                # Port is open!
                result.status = PortStatus.OPEN
                
                # Try to grab banner
                try:
                    sock.settimeout(self.state.banner_timeout)
                    # Send a generic probe
                    sock.send(b"\r\n")
                    banner = sock.recv(1024)
                    if banner:
                        # Clean up banner for storage
                        result.banner = banner[:256].decode('utf-8', errors='replace').strip()
                except socket.timeout:
                    result.notes = "No banner (timeout)"
                except Exception as e:
                    result.notes = f"Banner grab failed: {type(e).__name__}"
                
                sock.close()
                return result
            
            # Connection refused = definitely closed
            if connect_result == 111:  # ECONNREFUSED
                result.status = PortStatus.CLOSED
                sock.close()
                return result
            
            # Other errors might indicate filtering
            result.status = PortStatus.FILTERED
            result.notes = f"connect_ex returned {connect_result}"
            sock.close()
            return result
            
        except socket.timeout:
            result.status = PortStatus.FILTERED
            result.notes = "Connection timed out"
            result.response_time_ms = self.state.connect_timeout * 1000
            return result
            
        except socket.error as e:
            # Network unreachable, host down, etc.
            result.status = PortStatus.ERROR
            result.notes = f"Socket error: {e}"
            return result
            
        except Exception as e:
            result.status = PortStatus.ERROR
            result.notes = f"Unexpected error: {type(e).__name__}: {e}"
            return result
    
    def _should_defer_port(self, result: PortResult) -> bool:
        """Determine if we should defer this port for later due to instability."""
        # Defer if we got an error that suggests target issues
        if result.status == PortStatus.ERROR:
            return True
        # Defer if response time is abnormally long
        if result.response_time_ms and result.response_time_ms > (self.state.connect_timeout * 1000 * 0.9):
            return True
        return False
    
    def _adaptive_delay(self, result: PortResult):
        """Adjust delay based on target responsiveness."""
        if result.status in (PortStatus.OPEN, PortStatus.CLOSED):
            # Good response, can potentially speed up slightly
            self.state.consecutive_failures = 0
            # Gradually reduce delay (but not below base)
            if self.state.current_delay > self.state.base_delay:
                self.state.current_delay = max(
                    self.state.base_delay,
                    self.state.current_delay * 0.95
                )
        
        elif result.status in (PortStatus.ERROR, PortStatus.FILTERED):
            self.state.consecutive_failures += 1
            
            if self.state.consecutive_failures >= self.state.failure_threshold:
                # Target might be overwhelmed
                self._wait_for_recovery()
            else:
                # Increase delay
                self.state.current_delay = min(
                    self.state.current_delay * self.state.backoff_multiplier,
                    self.state.max_delay
                )
    
    def _scan_port(self, port: int) -> PortResult:
        """Scan a single port with all safety measures."""
        result = self._probe_port(port)
        
        # Record result
        self.state.results[str(port)] = asdict(result)
        self.state.results[str(port)]["status"] = result.status.value
        self.state.ports_scanned += 1
        
        # Log interesting findings
        if result.status == PortStatus.OPEN:
            banner_info = f" - Banner: {result.banner[:50]}..." if result.banner else ""
            self.log(f"✓ Port {port} OPEN ({result.response_time_ms}ms){banner_info}")
        elif self.verbose and result.status == PortStatus.FILTERED:
            # Only log filtered ports occasionally to reduce noise
            pass  # Quiet for filtered
        elif result.status == PortStatus.ERROR:
            self.log(f"! Port {port} ERROR: {result.notes}")
        
        # Determine if we should defer
        if self._should_defer_port(result):
            if port not in self.state.deferred_ports:
                self.state.deferred_ports.append(port)
        
        # Adapt timing
        self._adaptive_delay(result)
        
        return result
    
    def _get_next_port(self) -> Optional[int]:
        """Get the next port to scan based on current phase."""
        if self.state.phase == "priority":
            if self.state.priority_ports:
                return self.state.priority_ports.pop(0)
            else:
                self.state.phase = "sequential"
                self.log("Completed priority ports, starting sequential scan...")
        
        if self.state.phase == "sequential":
            if self.state.remaining_ports:
                return self.state.remaining_ports.pop(0)
            else:
                self.state.phase = "deferred"
                self.log("Completed sequential scan, revisiting deferred ports...")
        
        if self.state.phase == "deferred":
            if self.state.deferred_ports:
                return self.state.deferred_ports.pop(0)
            else:
                self.state.phase = "complete"
                self.log("Scan complete!")
        
        return None
    
    def _sleep_with_jitter(self):
        """Sleep with some randomization to avoid patterns."""
        jitter = random.uniform(0.8, 1.2)
        sleep_time = self.state.current_delay * jitter
        time.sleep(sleep_time)
    
    def run(self):
        """Run the port scan."""
        self.log(f"Starting gentle scan of {self.state.target_ip}")
        self.log(f"Current delay: {self.state.current_delay}s, Max delay: {self.state.max_delay}s")
        self.log(f"Press Ctrl+C to pause and save progress")
        print()
        
        last_save_time = time.time()
        save_interval = 60  # Save every minute
        
        while self.running:
            port = self._get_next_port()
            
            if port is None:
                break
            
            # Skip if already scanned
            if str(port) in self.state.results:
                continue
            
            self._scan_port(port)
            
            # Periodic save
            if time.time() - last_save_time > save_interval:
                self._save_state()
                last_save_time = time.time()
                
                # Progress update
                pct = (self.state.ports_scanned / self.state.total_ports) * 100
                open_count = sum(1 for r in self.state.results.values() 
                               if r.get("status") == "open")
                self.log(f"Progress: {self.state.ports_scanned}/{self.state.total_ports} ({pct:.1f}%) - {open_count} open ports found")
            
            # Wait before next probe
            self._sleep_with_jitter()
        
        # Final save
        self._save_state()
        self._print_summary()
    
    def _print_summary(self):
        """Print scan summary."""
        print("\n" + "="*60)
        print("SCAN SUMMARY")
        print("="*60)
        print(f"Target: {self.state.target_ip}")
        print(f"Started: {self.state.start_time}")
        print(f"Last update: {self.state.last_update}")
        print(f"Ports scanned: {self.state.ports_scanned}/{self.state.total_ports}")
        print(f"Phase: {self.state.phase}")
        print()
        
        open_ports = [(int(p), r) for p, r in self.state.results.items() 
                      if r.get("status") == "open"]
        open_ports.sort(key=lambda x: x[0])
        
        if open_ports:
            print("OPEN PORTS:")
            print("-"*40)
            for port, result in open_ports:
                banner = result.get("banner", "")
                banner_str = f" | {banner[:40]}..." if banner else ""
                print(f"  {port:5d}/tcp  ({result.get('response_time_ms', '?')}ms){banner_str}")
        else:
            print("No open ports found yet.")
        
        print()
        deferred_count = len(self.state.deferred_ports)
        if deferred_count > 0:
            print(f"Deferred ports (to revisit): {deferred_count}")
        
        filtered_count = sum(1 for r in self.state.results.values() 
                            if r.get("status") == "filtered")
        print(f"Filtered ports: {filtered_count}")
        print()
        print(f"State saved to: {self.state_file}")
        print("="*60)
    
    def print_results(self):
        """Print current results without running scan."""
        self._print_summary()


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Gentle Port Scanner - Patient scanning for fragile IoT devices",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Start a new scan:
    gentle-scan -t 192.168.1.100 -s scan_state.json

  Resume an existing scan:
    gentle-scan -s scan_state.json

  View results only:
    gentle-scan -s scan_state.json --results-only

  Adjust timing for very fragile targets:
    gentle-scan -t 192.168.1.100 -s scan.json --base-delay 5 --max-delay 600
        """
    )
    
    parser.add_argument(
        "-t", "--target",
        help="Target IP address (required for new scan)"
    )
    
    parser.add_argument(
        "-s", "--state-file",
        type=Path,
        default=Path("scan_state.json"),
        help="State file for persistence (default: scan_state.json)"
    )
    
    parser.add_argument(
        "--base-delay",
        type=float,
        default=2.0,
        help="Base delay between probes in seconds (default: 2.0)"
    )
    
    parser.add_argument(
        "--max-delay",
        type=float,
        default=300.0,
        help="Maximum delay ceiling in seconds (default: 300)"
    )
    
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0)"
    )
    
    parser.add_argument(
        "--recovery-pause",
        type=float,
        default=60.0,
        help="Pause duration when target seems overwhelmed (default: 60)"
    )
    
    parser.add_argument(
        "--results-only",
        action="store_true",
        help="Just print results from state file, don't scan"
    )
    
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Quiet mode - only show open ports and errors"
    )
    
    args = parser.parse_args()
    
    # Validation
    if not args.state_file.exists() and not args.target:
        parser.error("Target IP (-t) required for new scan")
    
    try:
        scanner = GentleScanner(
            state_file=args.state_file,
            target_ip=args.target,
            verbose=not args.quiet
        )
        
        # Apply any timing overrides
        if args.state_file.exists():
            # Only override if explicitly set (check against defaults)
            pass
        else:
            scanner.state.base_delay = args.base_delay
            scanner.state.current_delay = args.base_delay
            scanner.state.max_delay = args.max_delay
            scanner.state.connect_timeout = args.connect_timeout
            scanner.state.recovery_pause = args.recovery_pause
            scanner._save_state()
        
        if args.results_only:
            scanner.print_results()
        else:
            scanner.run()
            
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(0)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

