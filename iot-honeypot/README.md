# 🛡️ IoT Honeypot

A comprehensive IoT honeypot system designed for cybersecurity research and education. This honeypot simulates multiple IoT device types and protocols to detect, log, and analyze attack patterns targeting IoT infrastructure.

## 📋 Features

### Protocol Support
- **HTTP/HTTPS** - Web interface simulation with login pages
- **Telnet** - Shell emulation with BusyBox-like responses
- **SSH** - Secure shell simulation with credential capture
- **MQTT** - IoT messaging protocol monitoring
- **CoAP** - Constrained Application Protocol for IoT devices

### Device Emulation
- **IP Cameras** - Simulates surveillance camera interfaces
- **Routers** - Network equipment web management panels
- **Smart Home Hubs** - Home automation device interfaces

### Analysis Capabilities
- Real-time attack logging
- Credential harvesting and analysis
- Command pattern detection
- Session replay capability
- IP geolocation tracking

### Dashboard
- Modern web-based monitoring interface
- Real-time attack visualization
- Geographic attack map
- Data export (JSON/CSV)
- Alert management

## 🚀 Quick Start

### Prerequisites
- Python 3.9 or higher
- pip (Python package manager)

### Installation

1. **Clone or download the project**
```bash
cd iot-honeypot
```

2. **Create a virtual environment (recommended)**
```bash
python -m venv venv

# On Windows:
venv\Scripts\activate

# On Linux/Mac:
source venv/bin/activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Run the honeypot**
```bash
python main.py
```

The honeypot will start with all configured services and the web dashboard will be available at `http://127.0.0.1:5000`.

## ⚙️ Configuration

Edit `config.yaml` to customize the honeypot behavior:

```yaml
# Protocol Configuration
protocols:
  http:
    enabled: true
    port: 8080
  telnet:
    enabled: true
    port: 2323
  ssh:
    enabled: true
    port: 2222

# Device Emulation
devices:
  ip_camera:
    enabled: true
    brand: "HiWatch"
    model: "DS-2CD2043G0-I"

# Dashboard Settings
dashboard:
  enabled: true
  host: "127.0.0.1"
  port: 5000
```

## 🖥️ Command Line Options

```bash
# Run with default configuration
python main.py

# Use custom config file
python main.py -c /path/to/config.yaml

# Run dashboard only (no honeypot services)
python main.py --dashboard-only

# Run honeypot without dashboard
python main.py --no-dashboard

# Specify dashboard host and port
python main.py --dashboard-host 0.0.0.0 --dashboard-port 8000

# Enable verbose logging
python main.py -v
```

## 📊 Dashboard

Access the web dashboard at `http://127.0.0.1:5000` (default) to:

- View real-time attack statistics
- Monitor attack timeline
- Analyze captured credentials
- Review session logs
- Export data for analysis
- View geographic distribution of attacks

## 📁 Project Structure

```
iot-honeypot/
├── src/
│   ├── core/              # Core honeypot engine
│   │   ├── config.py      # Configuration management
│   │   └── honeypot.py    # Main honeypot orchestrator
│   ├── protocols/         # Protocol handlers
│   │   ├── http_handler.py
│   │   ├── telnet_handler.py
│   │   ├── ssh_handler.py
│   │   ├── mqtt_handler.py
│   │   └── coap_handler.py
│   ├── devices/           # Device emulators
│   │   ├── ip_camera.py
│   │   ├── router.py
│   │   └── smart_home.py
│   ├── logging/           # Logging and database
│   │   ├── database.py
│   │   ├── logger.py
│   │   └── geolocation.py
│   ├── dashboard/         # Web dashboard
│   │   ├── app.py
│   │   ├── routes.py
│   │   └── templates/
│   └── alerts/            # Alert system
│       └── alert_manager.py
├── tests/                 # Test suite
├── config.yaml           # Configuration file
├── requirements.txt      # Dependencies
└── main.py              # Entry point
```

## 🔬 Testing

Run the test suite:

```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run specific test file
pytest tests/test_protocols.py

# Run with coverage
pytest --cov=src
```

## ⚠️ Security Considerations

1. **Isolation**: Run the honeypot in an isolated environment (VM or container recommended)
2. **Network**: Use a dedicated network segment
3. **Monitoring**: Monitor the honeypot host for any unusual activity
4. **Legal**: Ensure compliance with local laws regarding honeypot deployment
5. **Data**: Handle captured data (credentials, payloads) securely

## 📈 Data Export

Export collected data for analysis:

- **JSON Export**: `/api/export/json` - Complete data export
- **CSV Export**: `/api/export/csv/<table>` - Export specific tables
  - `attacks` - Attack records
  - `credentials` - Captured credentials
  - `sessions` - Session logs
  - `commands` - Executed commands

## 🛠️ Extending the Honeypot

### Adding a New Protocol Handler

1. Create a new handler in `src/protocols/`
2. Inherit from `BaseHandler`
3. Implement required methods: `start()`, `stop()`, `handle_connection()`
4. Register in `src/protocols/__init__.py`
5. Add configuration in `config.yaml`

### Adding a New Device Emulator

1. Create a new emulator in `src/devices/`
2. Inherit from `BaseDevice`
3. Implement required methods: `get_response()`, `get_http_response()`, `get_shell_response()`
4. Register in `src/devices/__init__.py`
5. Add configuration in `config.yaml`

## 📝 License

This project is for educational and research purposes only. Use responsibly and ethically.

## 🙏 Acknowledgments

- Inspired by Cowrie, HoneyPy, and other honeypot projects
- Built for cybersecurity education and research

## 📧 Support

For issues, questions, or contributions, please open an issue on the project repository.

---

**Disclaimer**: This tool is intended for authorized security research and educational purposes only. Unauthorized use may violate local laws. Always obtain proper authorization before deploying honeypots.

