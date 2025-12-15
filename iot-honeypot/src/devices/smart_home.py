"""
Smart Home Device Emulator
Simulates various smart home devices for the honeypot.
"""

import json
import random
from typing import Any, Dict, List, Optional

from .base_device import BaseDevice


class SmartHome(BaseDevice):
    """
    Smart Home device emulator.
    
    Simulates smart home hub and devices including:
    - Smart thermostat
    - Smart lights
    - Smart plugs
    - Sensors
    - Hub/gateway interface
    """
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        
        # Hub-specific state
        self.state.update({
            'hub_mode': 'home',
            'temperature_setting': 72,
            'temperature_current': 71,
            'humidity': 45,
            'lights_on': 3,
            'lights_total': 8,
            'automation_enabled': True,
            'voice_control': True,
        })
        
        # Connected smart devices
        self._init_devices()
    
    @property
    def device_type(self) -> str:
        return 'smart_home'
    
    def _init_devices(self) -> None:
        """Initialize fake smart devices."""
        self.smart_devices = [
            {
                'id': 'thermostat_1',
                'name': 'Living Room Thermostat',
                'type': 'thermostat',
                'status': 'online',
                'temperature': self.state['temperature_current'],
                'target': self.state['temperature_setting'],
                'mode': 'auto',
            },
            {
                'id': 'light_1',
                'name': 'Living Room Light',
                'type': 'light',
                'status': 'online',
                'on': True,
                'brightness': 80,
                'color': '#FFFFFF',
            },
            {
                'id': 'light_2',
                'name': 'Bedroom Light',
                'type': 'light',
                'status': 'online',
                'on': False,
                'brightness': 0,
                'color': '#FFE4B5',
            },
            {
                'id': 'plug_1',
                'name': 'Smart Plug 1',
                'type': 'plug',
                'status': 'online',
                'on': True,
                'power_usage': 45.2,
            },
            {
                'id': 'sensor_1',
                'name': 'Front Door Sensor',
                'type': 'contact_sensor',
                'status': 'online',
                'state': 'closed',
                'battery': 85,
            },
            {
                'id': 'sensor_2',
                'name': 'Motion Sensor',
                'type': 'motion_sensor',
                'status': 'online',
                'motion': False,
                'battery': 72,
            },
            {
                'id': 'camera_1',
                'name': 'Indoor Camera',
                'type': 'camera',
                'status': 'online',
                'recording': True,
                'motion_detection': True,
            },
            {
                'id': 'lock_1',
                'name': 'Front Door Lock',
                'type': 'smart_lock',
                'status': 'online',
                'locked': True,
                'battery': 90,
            },
        ]
    
    def get_response(self, request_type: str, **kwargs) -> Any:
        """Get smart home-specific response."""
        responses = {
            'login_page': self._get_login_page(),
            'dashboard': self._get_dashboard(),
            'status': self.get_status(),
            'devices': self.smart_devices,
            'device_info': self.get_device_info(),
            'automation': self._get_automation_rules(),
            'scenes': self._get_scenes(),
        }
        return responses.get(request_type, {})
    
    def get_http_response(self, path: str, method: str = 'GET',
                          body: str = None) -> Dict[str, Any]:
        """Get HTTP response for smart home endpoints."""
        path = path.lower().strip('/')
        
        # Login
        if path in ('', 'login', 'index.html'):
            return {
                'status': 200,
                'headers': {'Content-Type': 'text/html'},
                'body': self._get_login_page()
            }
        
        # Dashboard
        elif path in ('dashboard', 'home', 'main'):
            return {
                'status': 200,
                'headers': {'Content-Type': 'text/html'},
                'body': self._get_dashboard()
            }
        
        # API - Devices
        elif path.startswith('api/devices') or path.startswith('devices'):
            device_id = path.split('/')[-1] if '/' in path else None
            if device_id and device_id != 'devices':
                device = next((d for d in self.smart_devices if d['id'] == device_id), None)
                if device:
                    return {
                        'status': 200,
                        'headers': {'Content-Type': 'application/json'},
                        'body': json.dumps(device)
                    }
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps({'devices': self.smart_devices})
            }
        
        # API - Status
        elif 'status' in path or 'state' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self.get_status())
            }
        
        # API - Scenes
        elif 'scene' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self._get_scenes())
            }
        
        # API - Automation
        elif 'automation' in path or 'rule' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self._get_automation_rules())
            }
        
        # API - Control commands
        elif method == 'POST' and ('control' in path or 'command' in path):
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps({'status': 'ok', 'message': 'Command executed'})
            }
        
        # Discovery endpoints
        elif 'discover' in path or 'ssdp' in path:
            return self._handle_discovery()
        
        return {
            'status': 404,
            'headers': {'Content-Type': 'text/html'},
            'body': '<html><body><h1>404 Not Found</h1></body></html>'
        }
    
    def get_shell_response(self, command: str) -> str:
        """Get shell response (limited for smart home devices)."""
        cmd = command.strip().lower()
        
        if 'ps' in cmd:
            return (
                "  PID COMMAND\n"
                "    1 /sbin/init\n"
                "  100 /usr/bin/smarthub\n"
                "  200 /usr/bin/zigbeed\n"
                "  300 /usr/bin/httpd"
            )
        elif 'ifconfig' in cmd:
            return f"wlan0: {self.mac_address} inet 192.168.1.50"
        elif 'uname' in cmd:
            return "Linux smarthub 4.4.0 armv7l"
        
        return f"-sh: {command.split()[0]}: not found"
    
    def _get_login_page(self) -> str:
        """Generate smart home login page HTML."""
        return f'''<!DOCTYPE html>
<html>
<head>
    <title>{self.brand} Smart Home</title>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
        }}
        .login-container {{
            background: rgba(255,255,255,0.95);
            padding: 50px 40px;
            border-radius: 20px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            width: 380px;
        }}
        .logo {{
            text-align: center;
            margin-bottom: 35px;
        }}
        .home-icon {{
            width: 70px;
            height: 70px;
            background: linear-gradient(135deg, #667eea, #764ba2);
            border-radius: 50%;
            margin: 0 auto 15px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 32px;
        }}
        .logo h1 {{
            color: #333;
            font-size: 22px;
            font-weight: 600;
        }}
        .logo p {{
            color: #888;
            font-size: 13px;
            margin-top: 5px;
        }}
        .form-group {{
            margin-bottom: 20px;
        }}
        .form-group label {{
            display: block;
            color: #555;
            font-size: 13px;
            font-weight: 500;
            margin-bottom: 8px;
        }}
        .form-group input {{
            width: 100%;
            padding: 14px 16px;
            border: 2px solid #e0e0e0;
            border-radius: 10px;
            font-size: 15px;
            transition: border-color 0.3s;
        }}
        .form-group input:focus {{
            outline: none;
            border-color: #667eea;
        }}
        .btn {{
            width: 100%;
            padding: 15px;
            background: linear-gradient(135deg, #667eea, #764ba2);
            border: none;
            border-radius: 10px;
            color: #fff;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            margin-top: 10px;
        }}
        .btn:hover {{
            transform: translateY(-2px);
            box-shadow: 0 10px 30px rgba(102, 126, 234, 0.4);
        }}
        .footer {{
            text-align: center;
            margin-top: 25px;
            color: #999;
            font-size: 11px;
        }}
    </style>
</head>
<body>
    <div class="login-container">
        <div class="logo">
            <div class="home-icon">🏠</div>
            <h1>{self.brand}</h1>
            <p>Smart Home Hub</p>
        </div>
        <form method="POST" action="/login">
            <div class="form-group">
                <label>Email or Username</label>
                <input type="text" name="username" placeholder="admin" required>
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" placeholder="••••••••" required>
            </div>
            <button type="submit" class="btn">Sign In</button>
        </form>
        <div class="footer">
            {self.model} | v{self.firmware}
        </div>
    </div>
</body>
</html>'''
    
    def _get_dashboard(self) -> str:
        """Generate smart home dashboard HTML."""
        devices_html = ''
        for device in self.smart_devices[:6]:
            status_color = '#27ae60' if device['status'] == 'online' else '#e74c3c'
            icon = self._get_device_icon(device['type'])
            devices_html += f'''
            <div class="device-card">
                <div class="device-icon">{icon}</div>
                <div class="device-info">
                    <div class="device-name">{device['name']}</div>
                    <div class="device-status" style="color: {status_color}">{device['status']}</div>
                </div>
            </div>'''
        
        return f'''<!DOCTYPE html>
<html>
<head>
    <title>{self.brand} - Dashboard</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f5f6fa;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: #fff;
            padding: 25px 40px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .header h1 {{ font-size: 22px; font-weight: 500; }}
        .mode-badge {{
            background: rgba(255,255,255,0.2);
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 13px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 30px;
        }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 25px;
        }}
        .card {{
            background: #fff;
            border-radius: 15px;
            padding: 25px;
            box-shadow: 0 5px 20px rgba(0,0,0,0.05);
        }}
        .card h3 {{
            color: #333;
            font-size: 16px;
            margin-bottom: 20px;
            font-weight: 600;
        }}
        .stat-row {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 0;
            border-bottom: 1px solid #f0f0f0;
        }}
        .stat-row:last-child {{ border-bottom: none; }}
        .stat-label {{ color: #888; font-size: 14px; }}
        .stat-value {{ color: #333; font-weight: 600; font-size: 18px; }}
        .device-card {{
            display: flex;
            align-items: center;
            padding: 15px;
            background: #f8f9fa;
            border-radius: 10px;
            margin-bottom: 10px;
        }}
        .device-icon {{
            width: 45px;
            height: 45px;
            background: linear-gradient(135deg, #667eea, #764ba2);
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 22px;
            margin-right: 15px;
        }}
        .device-name {{ font-weight: 500; color: #333; }}
        .device-status {{ font-size: 12px; margin-top: 3px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🏠 {self.brand} Smart Home</h1>
        <span class="mode-badge">Mode: {self.state['hub_mode'].title()}</span>
    </div>
    <div class="container">
        <div class="grid">
            <div class="card">
                <h3>Climate</h3>
                <div class="stat-row">
                    <span class="stat-label">Current Temp</span>
                    <span class="stat-value">{self.state['temperature_current']}°F</span>
                </div>
                <div class="stat-row">
                    <span class="stat-label">Target Temp</span>
                    <span class="stat-value">{self.state['temperature_setting']}°F</span>
                </div>
                <div class="stat-row">
                    <span class="stat-label">Humidity</span>
                    <span class="stat-value">{self.state['humidity']}%</span>
                </div>
            </div>
            <div class="card">
                <h3>Quick Stats</h3>
                <div class="stat-row">
                    <span class="stat-label">Devices Online</span>
                    <span class="stat-value">{len([d for d in self.smart_devices if d['status'] == 'online'])}</span>
                </div>
                <div class="stat-row">
                    <span class="stat-label">Lights On</span>
                    <span class="stat-value">{self.state['lights_on']}/{self.state['lights_total']}</span>
                </div>
                <div class="stat-row">
                    <span class="stat-label">Uptime</span>
                    <span class="stat-value">{self._format_uptime(self.state['uptime'])}</span>
                </div>
            </div>
            <div class="card">
                <h3>Devices</h3>
                {devices_html}
            </div>
        </div>
    </div>
</body>
</html>'''
    
    def _get_device_icon(self, device_type: str) -> str:
        """Get emoji icon for device type."""
        icons = {
            'thermostat': '🌡️',
            'light': '💡',
            'plug': '🔌',
            'contact_sensor': '🚪',
            'motion_sensor': '👁️',
            'camera': '📷',
            'smart_lock': '🔒',
        }
        return icons.get(device_type, '📱')
    
    def _get_automation_rules(self) -> List[Dict]:
        """Get automation rules."""
        return [
            {
                'id': 'rule_1',
                'name': 'Night Mode',
                'trigger': 'time:22:00',
                'action': 'set_mode:night',
                'enabled': True,
            },
            {
                'id': 'rule_2',
                'name': 'Motion Lights',
                'trigger': 'motion:detected',
                'action': 'lights:on',
                'enabled': True,
            },
            {
                'id': 'rule_3',
                'name': 'Away Mode',
                'trigger': 'geofence:leave',
                'action': 'set_mode:away',
                'enabled': True,
            },
        ]
    
    def _get_scenes(self) -> List[Dict]:
        """Get scenes."""
        return [
            {'id': 'scene_1', 'name': 'Good Morning', 'icon': '☀️'},
            {'id': 'scene_2', 'name': 'Good Night', 'icon': '🌙'},
            {'id': 'scene_3', 'name': 'Movie Time', 'icon': '🎬'},
            {'id': 'scene_4', 'name': 'Away', 'icon': '🏃'},
        ]
    
    def _handle_discovery(self) -> Dict[str, Any]:
        """Handle device discovery."""
        discovery_response = f'''<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
    <device>
        <deviceType>urn:schemas-upnp-org:device:SmartHome:1</deviceType>
        <friendlyName>{self.brand} {self.model}</friendlyName>
        <manufacturer>{self.brand}</manufacturer>
        <modelName>{self.model}</modelName>
        <UDN>uuid:{self.serial_number}</UDN>
    </device>
</root>'''
        
        return {
            'status': 200,
            'headers': {'Content-Type': 'text/xml'},
            'body': discovery_response
        }

