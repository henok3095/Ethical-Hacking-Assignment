# Advanced Vulnerability Scanner

A comprehensive penetration testing tool designed for the **Scanning** phase of penetration testing. This tool helps identify vulnerabilities, open ports, and security misconfigurations in target systems.

## Features

### 🔍 Port Scanning
- Multi-threaded port scanning for fast results
- Service identification for common ports
- Customizable port ranges
- Connection timeout configuration

### 🌐 HTTP Vulnerability Scanning
- Missing security headers detection
- Server information disclosure checks
- HTTP service enumeration
- Response analysis

### 🔒 SSL/TLS Security Assessment
- Certificate validity checks
- Weak cipher suite detection
- SSL configuration analysis
- Security protocol validation

### 📁 Directory Bruteforcing
- Common directory and file discovery
- Multi-threaded directory enumeration
- Status code analysis
- Customizable wordlists

### 📊 Comprehensive Reporting
- JSON report generation
- Detailed vulnerability descriptions
- Severity classification
- Timestamped results

## Installation

1. Clone or download the tool
2. Install required dependencies:
```bash
pip install -r requirements.txt
```

## GUI Version (Recommended)

The tool now includes a beautiful graphical user interface! 

### Quick Start with GUI
```bash
python launch_gui.py
```

### Features of the GUI Version
- 🎨 **Modern Dark Theme** - Easy on the eyes for long scanning sessions
- 🎯 **Easy Target Input** - Simple form to enter IP addresses or domain names
- ⚙️ **Configurable Options** - Customize port ranges, threads, and scan types
- 📊 **Real-time Results** - Live updates during scanning with progress indicators
- 📋 **Tabbed Results** - Organized display of ports, vulnerabilities, and directories
- 📁 **Export Functionality** - Save results to JSON files
- 📝 **Live Logging** - Real-time scan logs with color-coded messages
- ⏹️ **Scan Control** - Start/stop scanning as needed

### GUI Screenshots
The GUI includes:
- **Input Panel**: Target entry, port configuration, scan options
- **Results Tabs**: Summary, Open Ports, Vulnerabilities, Directories, Logs
- **Progress Indicators**: Real-time scan progress and status updates
- **Export Options**: Save detailed reports in JSON format

## Usage

### Basic Usage
```bash
python vulnerability_scanner.py <target_ip>
```

### Advanced Usage
```bash
# Scan specific port range
python vulnerability_scanner.py 192.168.1.1 -p 1-1000

# Use custom thread count
python vulnerability_scanner.py 192.168.1.1 -t 100

# Skip specific scan types
python vulnerability_scanner.py 192.168.1.1 --no-http --no-ssl

# Custom timeout
python vulnerability_scanner.py 192.168.1.1 --timeout 5
```

### Command Line Options

- `target`: Target IP address or hostname (required)
- `-p, --ports`: Port range to scan (default: 1-1000)
- `-t, --threads`: Number of threads for scanning (default: 50)
- `--timeout`: Connection timeout in seconds (default: 3)
- `--no-http`: Skip HTTP vulnerability scanning
- `--no-ssl`: Skip SSL/TLS scanning
- `--no-dirs`: Skip directory bruteforcing

## Example Output

```
╔══════════════════════════════════════════════════════════════╗
║                    VULNERABILITY SCANNER                     ║
║                   Penetration Testing Tool                   ║
║                        Version 1.0                          ║
╚══════════════════════════════════════════════════════════════╝

[14:30:15] [INFO] Starting vulnerability scan on target: 192.168.1.1
[14:30:15] [INFO] Starting port scan on 192.168.1.1...
[14:30:16] [SUCCESS] Port 22/tcp open - SSH
[14:30:16] [SUCCESS] Port 80/tcp open - HTTP
[14:30:16] [SUCCESS] Port 443/tcp open - HTTPS
[14:30:17] [INFO] Scanning HTTP service on port 80...
[14:30:17] [VULN] Missing security headers: X-Frame-Options, X-Content-Type-Options
[14:30:18] [INFO] Scanning SSL/TLS on port 443...
[14:30:19] [INFO] Starting directory bruteforce on port 80...
[14:30:20] [SUCCESS] Found directory: /admin (Status: 200)
[14:30:21] [SUCCESS] Found directory: /robots.txt (Status: 200)
```

## Report Format

The tool generates detailed JSON reports with the following structure:

```json
{
  "target": "192.168.1.1",
  "scan_time": "2024-01-15T14:30:21",
  "open_ports": [
    {
      "port": 80,
      "state": "open",
      "service": "HTTP"
    }
  ],
  "vulnerabilities": [
    {
      "type": "Missing Security Headers",
      "severity": "Medium",
      "description": "Missing security headers: X-Frame-Options, X-Content-Type-Options",
      "port": 80
    }
  ],
  "directories": [
    {
      "path": "/admin",
      "status_code": 200,
      "size": 1024
    }
  ],
  "summary": {
    "total_ports": 3,
    "total_vulns": 1,
    "total_dirs": 2
  }
}
```

## Vulnerability Types Detected

### High Severity
- Expired SSL certificates
- Critical security misconfigurations

### Medium Severity
- Missing security headers
- Weak SSL cipher suites
- Information disclosure

### Low Severity
- Server information disclosure
- Non-critical configuration issues

## Ethical Usage

⚠️ **IMPORTANT**: This tool is designed for authorized penetration testing and security assessment only. Always ensure you have proper authorization before scanning any target system.

### Legal Considerations
- Only use on systems you own or have explicit permission to test
- Respect rate limits and don't overload target systems
- Follow responsible disclosure practices
- Comply with local laws and regulations

## Contributing

This tool is part of an educational project for ethical hacking. Contributions and improvements are welcome:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## Disclaimer

This tool is for educational and authorized testing purposes only. The authors are not responsible for any misuse of this tool. Users must ensure they have proper authorization before using this tool on any system.

## License

This project is licensed under the MIT License - see the LICENSE file for details.
# Hacking-and-Pen-test-Tool
