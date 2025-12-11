# Gentle Port Scanner

A patient, stateful port scanner designed for fragile IoT devices that crash or become unresponsive when scanned too aggressively (looking at you, cheap window AC units with overloaded microcontrollers).

## Features

- **Prioritized scanning**: Scans likely IoT/appliance ports first (web interfaces, MQTT, Modbus, telnet, etc.), then covers the full 1-65535 range
- **Adaptive timing**: Automatically slows down when the target seems overwhelmed
- **Exponential backoff**: Increases delay after failures, with a configurable ceiling (default 5 minutes)
- **State persistence**: Saves progress to disk continuously; resume anytime with `Ctrl+C`
- **Deferred ports**: Ports that cause issues are marked for later revisit
- **Banner grabbing**: Attempts to identify services on open ports
- **No external dependencies**: Uses only Python standard library (works on 32-bit Raspberry Pi)

## Installation

Using uv:

```bash
# Clone/download the project, then:
cd gentle_port_scanner
uv sync

# Or install directly:
uv pip install -e .
```

## Usage

### Start a New Scan

```bash
# Using uv run:
uv run python main.py -t 192.168.1.100 -s my_ac_unit.json

# Or after installing:
uv run gentle-scan -t 192.168.1.100 -s my_ac_unit.json
```

### Resume an Existing Scan

```bash
uv run python main.py -s my_ac_unit.json
```

The scanner will pick up exactly where it left off, using the saved state.

### View Results Without Scanning

```bash
uv run python main.py -s my_ac_unit.json --results-only
```

### Command Line Options

| Option | Default | Description |
|--------|---------|-------------|
| `-t, --target` | (required for new scan) | Target IP address |
| `-s, --state-file` | `scan_state.json` | State file for persistence |
| `--base-delay` | `2.0` | Base delay between probes (seconds) |
| `--max-delay` | `300.0` | Maximum delay ceiling (seconds) |
| `--connect-timeout` | `5.0` | Connection timeout (seconds) |
| `--recovery-pause` | `60.0` | Pause when target seems overwhelmed |
| `--results-only` | false | Just print results, don't scan |
| `-q, --quiet` | false | Only show open ports and errors |

### Tuning for Extra-Fragile Devices

If your device is particularly sensitive:

```bash
uv run python main.py -t 192.168.1.100 -s scan.json \
    --base-delay 10 \
    --max-delay 600 \
    --recovery-pause 120 \
    --connect-timeout 10
```

This configuration:
- Waits 10 seconds between each probe
- Backs off up to 10 minutes between probes if issues occur
- Waits 2 minutes before resuming after the device seems to have crashed
- Gives each connection 10 seconds to respond

## How It Works

### Scanning Phases

1. **Priority phase**: Scans ~70 ports commonly used by IoT devices first
2. **Sequential phase**: Scans remaining ports 1-65535
3. **Deferred phase**: Revisits any ports that were skipped due to target instability

### Backoff Behavior

- After each successful probe: delay may decrease slightly (but never below base)
- After failed probes: delay increases by 1.5x
- After 3 consecutive failures: enters recovery mode
  - Pauses for 60 seconds (configurable)
  - Periodically checks if target is responsive
  - Doubles current delay as a precaution

### State File

The JSON state file contains:
- Target IP address
- Timing configuration
- All scanned ports with results (open/closed/filtered/deferred)
- Remaining ports to scan
- Scan progress and phase

You can safely `Ctrl+C` at any time; state is saved every 60 seconds and on exit.

## Priority Ports

The scanner prioritizes these port categories for IoT/appliance devices:

- **Web interfaces**: 80, 443, 8080, 8443, 8000, 8888, etc.
- **IoT protocols**: MQTT (1883, 8883), CoAP (5683, 5684), Modbus (502, 503)
- **Remote access**: SSH (22), Telnet (23)
- **Discovery**: mDNS (5353), UPnP (1900)
- **Industrial/HVAC**: BACnet (47808), EtherNet/IP (44818), S7comm (102)

## Example Output

```
[2024-12-10 14:32:15] Starting gentle scan of 192.168.1.100
[2024-12-10 14:32:15] Current delay: 2.0s, Max delay: 300.0s
[2024-12-10 14:32:15] Press Ctrl+C to pause and save progress

[2024-12-10 14:32:18] ✓ Port 80 OPEN (45.2ms)
[2024-12-10 14:32:24] ✓ Port 8080 OPEN (52.1ms) - Banner: HTTP/1.1 200 OK...
[2024-12-10 14:33:15] Progress: 50/65535 (0.1%) - 2 open ports found
...
```

## Estimated Scan Time

With default settings (2 second base delay):
- **Best case** (all ports respond quickly): ~36 hours
- **With moderate backoff**: 48-72 hours
- **Heavy backoff** (very fragile target): may take longer

The scanner is designed to be patient. Let it run!

## Running on Raspberry Pi

This scanner uses only Python standard library modules, making it compatible with 32-bit Raspberry Pi systems:

```bash
# On your Pi:
sudo apt update
sudo apt install python3 python3-pip

# Install uv
curl -LsSf https://astral.sh/uv/install.sh | sh

# Clone the project and run
cd gentle_port_scanner
uv sync
uv run python main.py -t 192.168.1.100 -s scan.json
```

Consider running in a `screen` or `tmux` session for long scans:

```bash
screen -S portscan
uv run python main.py -t 192.168.1.100 -s scan.json
# Detach with Ctrl+A, D
# Reattach with: screen -r portscan
```

## License

MIT

