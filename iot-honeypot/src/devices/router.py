"""
Router Device Emulator
Simulates various router models for the honeypot.
"""

import json
import random
from typing import Any, Dict, Optional

from .base_device import BaseDevice


class Router(BaseDevice):
    """
    Router emulator.
    
    Simulates common router interfaces including:
    - Web management interface
    - Telnet/SSH access
    - Common router API endpoints
    - Network configuration responses
    """
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        
        # Router-specific state
        self.state.update({
            'wan_connected': True,
            'wan_ip': f'{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}',
            'lan_ip': '192.168.1.1',
            'dhcp_enabled': True,
            'wifi_enabled': True,
            'wifi_ssid': f'{self.brand}_Network_{random.randint(1000, 9999)}',
            'wifi_channel': random.choice([1, 6, 11]),
            'connected_devices': random.randint(3, 15),
            'firewall_enabled': True,
            'upnp_enabled': True,
        })
        
        # Network stats
        self.network_stats = {
            'download_speed': f'{random.randint(50, 500)} Mbps',
            'upload_speed': f'{random.randint(10, 100)} Mbps',
            'total_download': f'{random.randint(100, 999)} GB',
            'total_upload': f'{random.randint(10, 99)} GB',
        }
    
    @property
    def device_type(self) -> str:
        return 'router'
    
    def get_response(self, request_type: str, **kwargs) -> Any:
        """Get router-specific response."""
        responses = {
            'login_page': self._get_login_page(),
            'dashboard': self._get_dashboard(),
            'status': self.get_status(),
            'config': self._get_config(),
            'network': self._get_network_info(),
            'wifi': self._get_wifi_info(),
            'devices': self._get_connected_devices(),
            'device_info': self.get_device_info(),
        }
        return responses.get(request_type, {})
    
    def get_http_response(self, path: str, method: str = 'GET',
                          body: str = None) -> Dict[str, Any]:
        """Get HTTP response for router endpoints."""
        path = path.lower().strip('/')
        
        # Login endpoints
        if path in ('', 'login', 'index.html', 'login.htm', 'main.html'):
            return {
                'status': 200,
                'headers': {'Content-Type': 'text/html'},
                'body': self._get_login_page()
            }
        
        # Dashboard
        elif path in ('dashboard', 'status.htm', 'index.htm', 'home.html'):
            return {
                'status': 200,
                'headers': {'Content-Type': 'text/html'},
                'body': self._get_dashboard()
            }
        
        # API/CGI endpoints
        elif 'cgi' in path or 'api' in path:
            return self._handle_api(path, method, body)
        
        # Network settings
        elif 'network' in path or 'wan' in path or 'lan' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self._get_network_info())
            }
        
        # WiFi settings
        elif 'wifi' in path or 'wireless' in path or 'wlan' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self._get_wifi_info())
            }
        
        # Connected devices
        elif 'device' in path or 'client' in path or 'dhcp' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self._get_connected_devices())
            }
        
        # Firmware update
        elif 'firmware' in path or 'upgrade' in path or 'update' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps({
                    'current_version': self.firmware,
                    'latest_version': self.firmware,
                    'update_available': False
                })
            }
        
        # HNAP (Home Network Administration Protocol) - common attack vector
        elif 'hnap' in path:
            return self._handle_hnap(path, method, body)
        
        # UPnP
        elif 'upnp' in path or 'rootdesc' in path:
            return self._handle_upnp(path)
        
        return {
            'status': 404,
            'headers': {'Content-Type': 'text/html'},
            'body': '<html><body><h1>404 Not Found</h1></body></html>'
        }
    
    def get_shell_response(self, command: str) -> str:
        """Get shell response for router."""
        cmd = command.strip().lower()
        
        if 'cat /etc/passwd' in cmd:
            return "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false"
        elif 'ps' in cmd:
            return (
                "  PID USER       VSZ STAT COMMAND\n"
                "    1 root      1204 S    init\n"
                "  123 root      3456 S    /usr/sbin/httpd\n"
                "  234 root      2340 S    /usr/sbin/dnsmasq\n"
                "  345 root      1892 S    /usr/sbin/dropbear\n"
                "  456 nobody    1024 S    /usr/bin/iptables"
            )
        elif 'ifconfig' in cmd or 'ip addr' in cmd:
            return (
                f"br-lan    Link encap:Ethernet  HWaddr {self.mac_address}\n"
                f"          inet addr:{self.state['lan_ip']}  Bcast:192.168.1.255  Mask:255.255.255.0\n\n"
                f"eth0.2    Link encap:Ethernet  HWaddr {self.mac_address}\n"
                f"          inet addr:{self.state['wan_ip']}  Mask:255.255.255.0"
            )
        elif 'iptables' in cmd:
            return "Chain INPUT (policy ACCEPT)\nChain FORWARD (policy ACCEPT)\nChain OUTPUT (policy ACCEPT)"
        elif 'nvram' in cmd:
            return f"wan_ipaddr={self.state['wan_ip']}\nlan_ipaddr={self.state['lan_ip']}\nwl0_ssid={self.state['wifi_ssid']}"
        elif 'uname' in cmd:
            return "Linux router 4.14.171 #0 SMP MIPS32 GNU/Linux"
        
        return f"-sh: {command.split()[0]}: not found"
    
    def _get_login_page(self) -> str:
        """Generate router login page HTML."""
        return f'''<!DOCTYPE html>
<html>
<head>
    <title>{self.brand} Router - Login</title>
    <meta charset="UTF-8">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            background: #f0f2f5;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .header {{
            background: linear-gradient(135deg, #2c3e50 0%, #3498db 100%);
            padding: 20px 40px;
            color: #fff;
        }}
        .header h1 {{
            font-size: 24px;
            font-weight: 300;
        }}
        .header .model {{
            font-size: 12px;
            opacity: 0.8;
            margin-top: 5px;
        }}
        .main {{
            flex: 1;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 40px;
        }}
        .login-box {{
            background: #fff;
            padding: 40px;
            border-radius: 8px;
            box-shadow: 0 4px 20px rgba(0,0,0,0.1);
            width: 400px;
        }}
        .login-box h2 {{
            color: #2c3e50;
            font-size: 20px;
            margin-bottom: 30px;
            text-align: center;
        }}
        .form-group {{
            margin-bottom: 20px;
        }}
        .form-group label {{
            display: block;
            color: #666;
            font-size: 14px;
            margin-bottom: 8px;
        }}
        .form-group input {{
            width: 100%;
            padding: 12px 15px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
        }}
        .form-group input:focus {{
            outline: none;
            border-color: #3498db;
        }}
        .btn {{
            width: 100%;
            padding: 14px;
            background: #3498db;
            border: none;
            border-radius: 5px;
            color: #fff;
            font-size: 16px;
            cursor: pointer;
        }}
        .btn:hover {{
            background: #2980b9;
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #999;
            font-size: 12px;
            background: #fff;
            border-top: 1px solid #eee;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>{self.brand}</h1>
        <div class="model">{self.model} | Firmware: {self.firmware}</div>
    </div>
    <div class="main">
        <div class="login-box">
            <h2>Router Login</h2>
            <form method="POST" action="/login">
                <div class="form-group">
                    <label>Username</label>
                    <input type="text" name="username" value="admin">
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" name="password" placeholder="Enter password">
                </div>
                <button type="submit" class="btn">Login</button>
            </form>
        </div>
    </div>
    <div class="footer">
        © {self.brand} | MAC: {self.mac_address}
    </div>
</body>
</html>'''
    
    def _get_dashboard(self) -> str:
        """Generate router dashboard HTML."""
        return f'''<!DOCTYPE html>
<html>
<head>
    <title>{self.brand} - Dashboard</title>
    <style>
        body {{ font-family: Arial; background: #f5f5f5; margin: 0; }}
        .sidebar {{ width: 200px; background: #2c3e50; min-height: 100vh; position: fixed; color: #fff; }}
        .sidebar h2 {{ padding: 20px; font-size: 18px; border-bottom: 1px solid #34495e; }}
        .sidebar a {{ display: block; padding: 15px 20px; color: #bdc3c7; text-decoration: none; }}
        .sidebar a:hover {{ background: #34495e; }}
        .content {{ margin-left: 200px; padding: 30px; }}
        .card {{ background: #fff; border-radius: 8px; padding: 25px; margin-bottom: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); }}
        .card h3 {{ color: #2c3e50; margin: 0 0 20px 0; font-size: 16px; }}
        .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; }}
        .stat {{ text-align: center; padding: 20px; background: #f8f9fa; border-radius: 8px; }}
        .stat .value {{ font-size: 28px; font-weight: bold; color: #2c3e50; }}
        .stat .label {{ font-size: 12px; color: #7f8c8d; margin-top: 5px; }}
        .online {{ color: #27ae60 !important; }}
        .table {{ width: 100%; border-collapse: collapse; }}
        .table th, .table td {{ padding: 12px; text-align: left; border-bottom: 1px solid #eee; }}
        .table th {{ background: #f8f9fa; color: #666; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="sidebar">
        <h2>{self.brand}</h2>
        <a href="/dashboard">Dashboard</a>
        <a href="/network">Network</a>
        <a href="/wireless">Wireless</a>
        <a href="/security">Security</a>
        <a href="/settings">Settings</a>
        <a href="/logout">Logout</a>
    </div>
    <div class="content">
        <div class="card">
            <h3>System Status</h3>
            <div class="grid">
                <div class="stat">
                    <div class="value online">●</div>
                    <div class="label">WAN Status</div>
                </div>
                <div class="stat">
                    <div class="value">{self.state['connected_devices']}</div>
                    <div class="label">Connected Devices</div>
                </div>
                <div class="stat">
                    <div class="value">{self.network_stats['download_speed']}</div>
                    <div class="label">Download Speed</div>
                </div>
                <div class="stat">
                    <div class="value">{self._format_uptime(self.state['uptime'])}</div>
                    <div class="label">Uptime</div>
                </div>
            </div>
        </div>
        <div class="card">
            <h3>Network Information</h3>
            <table class="table">
                <tr><th>WAN IP</th><td>{self.state['wan_ip']}</td></tr>
                <tr><th>LAN IP</th><td>{self.state['lan_ip']}</td></tr>
                <tr><th>WiFi SSID</th><td>{self.state['wifi_ssid']}</td></tr>
                <tr><th>WiFi Channel</th><td>{self.state['wifi_channel']}</td></tr>
                <tr><th>MAC Address</th><td>{self.mac_address}</td></tr>
                <tr><th>Firmware</th><td>{self.firmware}</td></tr>
            </table>
        </div>
    </div>
</body>
</html>'''
    
    def _get_config(self) -> Dict[str, Any]:
        """Get router configuration."""
        return {
            'device': self.get_device_info(),
            'network': self._get_network_info(),
            'wifi': self._get_wifi_info(),
            'security': {
                'firewall': self.state['firewall_enabled'],
                'upnp': self.state['upnp_enabled'],
                'dos_protection': True,
            }
        }
    
    def _get_network_info(self) -> Dict[str, Any]:
        """Get network information."""
        return {
            'wan': {
                'connected': self.state['wan_connected'],
                'ip': self.state['wan_ip'],
                'gateway': f'{self.state["wan_ip"].rsplit(".", 1)[0]}.1',
                'dns': ['8.8.8.8', '8.8.4.4'],
                'type': 'DHCP',
            },
            'lan': {
                'ip': self.state['lan_ip'],
                'netmask': '255.255.255.0',
                'dhcp_enabled': self.state['dhcp_enabled'],
                'dhcp_start': '192.168.1.100',
                'dhcp_end': '192.168.1.199',
            },
            'stats': self.network_stats,
        }
    
    def _get_wifi_info(self) -> Dict[str, Any]:
        """Get WiFi information."""
        return {
            'enabled': self.state['wifi_enabled'],
            'ssid': self.state['wifi_ssid'],
            'channel': self.state['wifi_channel'],
            'security': 'WPA2-PSK',
            'band': '2.4GHz',
            'mode': '802.11n',
            'hidden': False,
        }
    
    def _get_connected_devices(self) -> list:
        """Get list of connected devices."""
        devices = []
        for i in range(self.state['connected_devices']):
            devices.append({
                'name': f'Device-{i+1}',
                'ip': f'192.168.1.{100 + i}',
                'mac': self._generate_mac(),
                'type': random.choice(['phone', 'laptop', 'tablet', 'iot', 'unknown']),
                'connected_time': f'{random.randint(1, 24)}h {random.randint(0, 59)}m',
            })
        return devices
    
    def _handle_api(self, path: str, method: str, body: str) -> Dict[str, Any]:
        """Handle API endpoints."""
        return {
            'status': 200,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'status': 'ok', 'data': self._get_config()})
        }
    
    def _handle_hnap(self, path: str, method: str, body: str) -> Dict[str, Any]:
        """Handle HNAP requests."""
        soap_response = f'''<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
    <soap:Body>
        <GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/">
            <GetDeviceSettingsResult>OK</GetDeviceSettingsResult>
            <DeviceName>{self.model}</DeviceName>
            <ModelName>{self.model}</ModelName>
            <FirmwareVersion>{self.firmware}</FirmwareVersion>
            <VendorName>{self.brand}</VendorName>
        </GetDeviceSettingsResponse>
    </soap:Body>
</soap:Envelope>'''
        
        return {
            'status': 200,
            'headers': {'Content-Type': 'text/xml'},
            'body': soap_response
        }
    
    def _handle_upnp(self, path: str) -> Dict[str, Any]:
        """Handle UPnP requests."""
        upnp_xml = f'''<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
    <specVersion><major>1</major><minor>0</minor></specVersion>
    <device>
        <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
        <friendlyName>{self.brand} {self.model}</friendlyName>
        <manufacturer>{self.brand}</manufacturer>
        <modelName>{self.model}</modelName>
        <modelNumber>{self.firmware}</modelNumber>
        <serialNumber>{self.serial_number}</serialNumber>
    </device>
</root>'''
        
        return {
            'status': 200,
            'headers': {'Content-Type': 'text/xml'},
            'body': upnp_xml
        }

