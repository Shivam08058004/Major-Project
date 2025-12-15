"""
IP Camera Device Emulator
Simulates various IP camera models for the honeypot.
"""

import json
import random
from typing import Any, Dict, Optional

from .base_device import BaseDevice


class IPCamera(BaseDevice):
    """
    IP Camera emulator.
    
    Simulates common IP camera interfaces including:
    - Web management interface
    - RTSP-like responses
    - Common camera API endpoints
    - Known vulnerabilities
    """
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        
        # Camera-specific state
        self.state.update({
            'recording': True,
            'motion_detection': True,
            'night_vision': 'auto',
            'resolution': '1920x1080',
            'fps': 30,
            'ptz_enabled': True,
            'audio_enabled': True,
        })
        
        # Camera streams
        self.streams = {
            'main': '/live/0/main',
            'sub': '/live/0/sub',
            'mobile': '/live/0/mobile',
        }
    
    @property
    def device_type(self) -> str:
        return 'ip_camera'
    
    def get_response(self, request_type: str, **kwargs) -> Any:
        """Get camera-specific response."""
        responses = {
            'login_page': self._get_login_page(),
            'dashboard': self._get_dashboard(),
            'status': self.get_status(),
            'config': self._get_config(),
            'streams': self.streams,
            'device_info': self.get_device_info(),
            'ptz_status': self._get_ptz_status(),
            'snapshot': self._get_snapshot_response(),
        }
        return responses.get(request_type, {})
    
    def get_http_response(self, path: str, method: str = 'GET',
                          body: str = None) -> Dict[str, Any]:
        """Get HTTP response for camera endpoints."""
        path = path.lower().strip('/')
        
        # Login endpoints
        if path in ('', 'login', 'index.html', 'login.html'):
            return {
                'status': 200,
                'headers': {'Content-Type': 'text/html'},
                'body': self._get_login_page()
            }
        
        # Dashboard
        elif path in ('dashboard', 'main.html', 'view.html'):
            return {
                'status': 200,
                'headers': {'Content-Type': 'text/html'},
                'body': self._get_dashboard()
            }
        
        # API endpoints
        elif path.startswith('api/') or path.startswith('cgi-bin/'):
            return self._handle_api(path, method, body)
        
        # ONVIF endpoints
        elif 'onvif' in path:
            return self._handle_onvif(path, method, body)
        
        # Stream endpoints
        elif any(stream in path for stream in ['rtsp', 'live', 'stream', 'video']):
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/octet-stream'},
                'body': 'RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n'
            }
        
        # Snapshot
        elif 'snapshot' in path or 'capture' in path or 'image' in path:
            return self._get_snapshot_response()
        
        # Config endpoints
        elif 'config' in path or 'settings' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self._get_config())
            }
        
        # PTZ control
        elif 'ptz' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps({'status': 'ok', 'message': 'PTZ command received'})
            }
        
        # 404 for unknown paths
        return {
            'status': 404,
            'headers': {'Content-Type': 'text/html'},
            'body': '<html><body><h1>404 Not Found</h1></body></html>'
        }
    
    def get_shell_response(self, command: str) -> str:
        """Get shell response for camera."""
        cmd = command.strip().lower()
        
        if 'cat /etc/passwd' in cmd:
            return "root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home/admin:/bin/sh"
        elif 'ps' in cmd:
            return (
                "  PID USER       VSZ STAT COMMAND\n"
                "    1 root      1204 S    init\n"
                "  123 root      8456 S    /usr/bin/ipcam\n"
                "  456 root      2340 S    /usr/sbin/httpd\n"
                "  789 root      1892 S    /usr/bin/rtspd"
            )
        elif 'ifconfig' in cmd or 'ip addr' in cmd:
            return (
                f"eth0      Link encap:Ethernet  HWaddr {self.mac_address}\n"
                f"          inet addr:192.168.1.{random.randint(100, 200)}  "
                f"Bcast:192.168.1.255  Mask:255.255.255.0"
            )
        elif 'uname' in cmd:
            return "Linux ipcam 3.10.14 #1 armv7l GNU/Linux"
        
        return f"-sh: {command.split()[0]}: not found"
    
    def _get_login_page(self) -> str:
        """Generate camera login page HTML."""
        return f'''<!DOCTYPE html>
<html>
<head>
    <title>{self.brand} {self.model} - Login</title>
    <meta charset="UTF-8">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            background: linear-gradient(135deg, #0a0a0a 0%, #1a1a2e 50%, #0a0a0a 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
        }}
        .login-box {{
            background: rgba(255,255,255,0.05);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255,255,255,0.1);
            padding: 40px;
            border-radius: 15px;
            width: 380px;
            box-shadow: 0 25px 50px rgba(0,0,0,0.5);
        }}
        .logo {{
            text-align: center;
            margin-bottom: 30px;
        }}
        .logo h1 {{
            color: #fff;
            font-size: 22px;
            font-weight: 300;
        }}
        .logo .model {{
            color: #888;
            font-size: 12px;
            margin-top: 5px;
        }}
        .camera-icon {{
            width: 60px;
            height: 60px;
            background: linear-gradient(135deg, #e74c3c, #c0392b);
            border-radius: 50%;
            margin: 0 auto 15px;
            display: flex;
            align-items: center;
            justify-content: center;
        }}
        .camera-icon::before {{
            content: '📷';
            font-size: 28px;
        }}
        .form-group {{
            margin-bottom: 20px;
        }}
        .form-group label {{
            display: block;
            color: #aaa;
            font-size: 12px;
            margin-bottom: 8px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        .form-group input {{
            width: 100%;
            padding: 14px;
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 8px;
            background: rgba(0,0,0,0.3);
            color: #fff;
            font-size: 14px;
        }}
        .form-group input:focus {{
            outline: none;
            border-color: #e74c3c;
        }}
        .btn {{
            width: 100%;
            padding: 14px;
            background: linear-gradient(135deg, #e74c3c, #c0392b);
            border: none;
            border-radius: 8px;
            color: #fff;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        .btn:hover {{
            transform: translateY(-2px);
            box-shadow: 0 5px 20px rgba(231, 76, 60, 0.4);
        }}
        .footer {{
            text-align: center;
            margin-top: 25px;
            color: #555;
            font-size: 11px;
        }}
    </style>
</head>
<body>
    <div class="login-box">
        <div class="logo">
            <div class="camera-icon"></div>
            <h1>{self.brand}</h1>
            <div class="model">{self.model}</div>
        </div>
        <form method="POST" action="/login">
            <div class="form-group">
                <label>Username</label>
                <input type="text" name="username" placeholder="admin" required>
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" placeholder="••••••••" required>
            </div>
            <button type="submit" class="btn">Sign In</button>
        </form>
        <div class="footer">
            Firmware: {self.firmware} | MAC: {self.mac_address}
        </div>
    </div>
</body>
</html>'''
    
    def _get_dashboard(self) -> str:
        """Generate camera dashboard HTML."""
        return f'''<!DOCTYPE html>
<html>
<head>
    <title>{self.brand} - Live View</title>
    <style>
        body {{ font-family: Arial; background: #1a1a1a; color: #fff; margin: 0; }}
        .header {{ background: #2a2a2a; padding: 15px 20px; display: flex; justify-content: space-between; }}
        .header h1 {{ font-size: 18px; }}
        .container {{ display: grid; grid-template-columns: 2fr 1fr; gap: 20px; padding: 20px; }}
        .video-feed {{ background: #000; aspect-ratio: 16/9; display: flex; align-items: center; justify-content: center; border-radius: 10px; }}
        .video-feed::after {{ content: 'Live Feed - {self.state["resolution"]} @ {self.state["fps"]}fps'; color: #666; }}
        .controls {{ background: #2a2a2a; padding: 20px; border-radius: 10px; }}
        .controls h3 {{ margin: 0 0 15px 0; font-size: 14px; color: #888; }}
        .status-item {{ display: flex; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid #333; }}
        .status-item .label {{ color: #888; }}
        .status-item .value {{ color: #4CAF50; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>{self.brand} {self.model}</h1>
        <span>👤 admin | 🔴 Recording</span>
    </div>
    <div class="container">
        <div class="video-feed"></div>
        <div class="controls">
            <h3>CAMERA STATUS</h3>
            <div class="status-item"><span class="label">Status</span><span class="value">Online</span></div>
            <div class="status-item"><span class="label">Resolution</span><span class="value">{self.state["resolution"]}</span></div>
            <div class="status-item"><span class="label">Recording</span><span class="value">{"Active" if self.state["recording"] else "Stopped"}</span></div>
            <div class="status-item"><span class="label">Motion Detection</span><span class="value">{"On" if self.state["motion_detection"] else "Off"}</span></div>
            <div class="status-item"><span class="label">Night Vision</span><span class="value">{self.state["night_vision"].title()}</span></div>
            <div class="status-item"><span class="label">Uptime</span><span class="value">{self._format_uptime(self.state["uptime"])}</span></div>
        </div>
    </div>
</body>
</html>'''
    
    def _get_config(self) -> Dict[str, Any]:
        """Get camera configuration."""
        return {
            'device': {
                'brand': self.brand,
                'model': self.model,
                'firmware': self.firmware,
                'serial': self.serial_number,
                'mac': self.mac_address,
            },
            'video': {
                'resolution': self.state['resolution'],
                'fps': self.state['fps'],
                'encoding': 'H.264',
                'bitrate': '4096',
            },
            'network': {
                'ip': f'192.168.1.{random.randint(100, 200)}',
                'gateway': '192.168.1.1',
                'dns': '8.8.8.8',
                'dhcp': True,
            },
            'features': {
                'motion_detection': self.state['motion_detection'],
                'night_vision': self.state['night_vision'],
                'ptz': self.state['ptz_enabled'],
                'audio': self.state['audio_enabled'],
            }
        }
    
    def _get_ptz_status(self) -> Dict[str, Any]:
        """Get PTZ status."""
        return {
            'enabled': self.state['ptz_enabled'],
            'pan': random.randint(-180, 180),
            'tilt': random.randint(-90, 90),
            'zoom': random.randint(1, 10),
            'preset_count': 8,
        }
    
    def _get_snapshot_response(self) -> Dict[str, Any]:
        """Get snapshot response (placeholder)."""
        return {
            'status': 200,
            'headers': {
                'Content-Type': 'image/jpeg',
                'Content-Length': '0',
            },
            'body': ''  # Would be actual JPEG data in real implementation
        }
    
    def _handle_api(self, path: str, method: str, body: str) -> Dict[str, Any]:
        """Handle API endpoints."""
        # Common camera API patterns
        if 'deviceinfo' in path or 'system' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self.get_device_info())
            }
        elif 'status' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self.get_status())
            }
        elif 'stream' in path:
            return {
                'status': 200,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps(self.streams)
            }
        
        return {
            'status': 200,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'status': 'ok'})
        }
    
    def _handle_onvif(self, path: str, method: str, body: str) -> Dict[str, Any]:
        """Handle ONVIF SOAP requests."""
        # Basic ONVIF response
        soap_response = '''<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope">
    <SOAP-ENV:Body>
        <tds:GetDeviceInformationResponse xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
            <tds:Manufacturer>{}</tds:Manufacturer>
            <tds:Model>{}</tds:Model>
            <tds:FirmwareVersion>{}</tds:FirmwareVersion>
            <tds:SerialNumber>{}</tds:SerialNumber>
        </tds:GetDeviceInformationResponse>
    </SOAP-ENV:Body>
</SOAP-ENV:Envelope>'''.format(self.brand, self.model, self.firmware, self.serial_number)
        
        return {
            'status': 200,
            'headers': {'Content-Type': 'application/soap+xml'},
            'body': soap_response
        }

