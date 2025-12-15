"""
HTTP/HTTPS Protocol Handler
Simulates IoT device web interfaces for the honeypot.
"""

import asyncio
import re
import json
from datetime import datetime
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .base_handler import BaseHandler
from ..logging.logger import HoneypotLogger
from ..logging.database import Database


class HTTPHandler(BaseHandler):
    """
    HTTP protocol handler for simulating IoT web interfaces.
    
    Features:
    - Fake login pages for various IoT devices
    - Credential harvesting
    - Request logging
    - Simulated device responses
    """
    
    def __init__(self, config: Dict[str, Any], logger: HoneypotLogger, database: Database):
        super().__init__(config, logger, database)
        self.port = config.get('port', 8080)
        self.ssl_enabled = config.get('ssl_enabled', False)
        self.ssl_port = config.get('ssl_port', 8443)
        
        # Device templates
        self._init_templates()
    
    @property
    def protocol_name(self) -> str:
        return 'http'
    
    def _init_templates(self) -> None:
        """Initialize response templates for different device types."""
        self.login_page = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Device Login</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: Arial, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
        }
        .login-container {
            background: #fff;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 15px 35px rgba(0,0,0,0.5);
            width: 350px;
        }
        .logo {
            text-align: center;
            margin-bottom: 30px;
        }
        .logo h1 {
            color: #1a1a2e;
            font-size: 24px;
        }
        .logo p {
            color: #666;
            font-size: 12px;
        }
        .form-group {
            margin-bottom: 20px;
        }
        .form-group label {
            display: block;
            margin-bottom: 5px;
            color: #333;
            font-size: 14px;
        }
        .form-group input {
            width: 100%;
            padding: 12px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
        }
        .form-group input:focus {
            outline: none;
            border-color: #1a1a2e;
        }
        .btn {
            width: 100%;
            padding: 12px;
            background: #1a1a2e;
            color: #fff;
            border: none;
            border-radius: 5px;
            font-size: 16px;
            cursor: pointer;
            transition: background 0.3s;
        }
        .btn:hover {
            background: #16213e;
        }
        .error {
            color: #e74c3c;
            text-align: center;
            margin-bottom: 15px;
            font-size: 14px;
        }
        .footer {
            text-align: center;
            margin-top: 20px;
            color: #999;
            font-size: 11px;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="logo">
            <h1>{device_name}</h1>
            <p>{device_model}</p>
        </div>
        {error_message}
        <form method="POST" action="/login">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required>
            </div>
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required>
            </div>
            <button type="submit" class="btn">Login</button>
        </form>
        <div class="footer">
            Firmware: {firmware_version}
        </div>
    </div>
</body>
</html>'''

        self.dashboard_page = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Device Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: Arial, sans-serif;
            background: #f5f5f5;
        }
        .header {
            background: #1a1a2e;
            color: #fff;
            padding: 15px 30px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .nav {
            display: flex;
            gap: 20px;
        }
        .nav a {
            color: #fff;
            text-decoration: none;
            padding: 5px 10px;
        }
        .nav a:hover {
            background: rgba(255,255,255,0.1);
            border-radius: 5px;
        }
        .container {
            max-width: 1200px;
            margin: 30px auto;
            padding: 0 20px;
        }
        .card {
            background: #fff;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        .card h3 {
            margin-bottom: 15px;
            color: #1a1a2e;
        }
        .status-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
        }
        .status-item {
            text-align: center;
            padding: 20px;
            background: #f8f9fa;
            border-radius: 8px;
        }
        .status-item .value {
            font-size: 24px;
            font-weight: bold;
            color: #1a1a2e;
        }
        .status-item .label {
            color: #666;
            font-size: 14px;
        }
        .online { color: #27ae60; }
        .offline { color: #e74c3c; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{device_name}</h1>
        <div class="nav">
            <a href="/dashboard">Dashboard</a>
            <a href="/settings">Settings</a>
            <a href="/network">Network</a>
            <a href="/logout">Logout</a>
        </div>
    </div>
    <div class="container">
        <div class="card">
            <h3>System Status</h3>
            <div class="status-grid">
                <div class="status-item">
                    <div class="value online">Online</div>
                    <div class="label">Connection Status</div>
                </div>
                <div class="status-item">
                    <div class="value">{uptime}</div>
                    <div class="label">Uptime</div>
                </div>
                <div class="status-item">
                    <div class="value">{cpu_usage}%</div>
                    <div class="label">CPU Usage</div>
                </div>
                <div class="status-item">
                    <div class="value">{memory_usage}%</div>
                    <div class="label">Memory Usage</div>
                </div>
            </div>
        </div>
        <div class="card">
            <h3>Device Information</h3>
            <p><strong>Model:</strong> {device_model}</p>
            <p><strong>Firmware:</strong> {firmware_version}</p>
            <p><strong>MAC Address:</strong> {mac_address}</p>
            <p><strong>IP Address:</strong> {ip_address}</p>
        </div>
    </div>
</body>
</html>'''
    
    async def start(self) -> None:
        """Start the HTTP server."""
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        self.server = await asyncio.start_server(
            self.handle_connection,
            '0.0.0.0',
            self.port
        )
        
        self.logger.info(f"HTTP handler listening on port {self.port}")
        
        async with self.server:
            await self.server.serve_forever()
    
    async def stop(self) -> None:
        """Stop the HTTP server."""
        self.running = False
        if self.server:
            self.server.close()
            await self.server.wait_closed()
    
    async def handle_connection(self, reader: asyncio.StreamReader, 
                                writer: asyncio.StreamWriter) -> None:
        """Handle an incoming HTTP connection."""
        peer = writer.get_extra_info('peername')
        source_ip = peer[0] if peer else 'unknown'
        source_port = peer[1] if peer else 0
        
        session_id = self.generate_session_id()
        
        try:
            self.log_connection(source_ip, source_port)
        except:
            pass
        
        try:
            # Read HTTP request with longer timeout for browsers
            request_data = b""
            try:
                request_data = await asyncio.wait_for(
                    reader.read(8192),
                    timeout=30.0
                )
            except asyncio.TimeoutError:
                pass
            
            if not request_data:
                # Send a default response even if no data received
                response = self._send_login_page({
                    'device_name': 'IoT Device',
                    'device_model': 'Smart Camera Pro',
                    'firmware_version': 'v2.1.5',
                    'error_message': ''
                })
                writer.write(response.encode('utf-8'))
                await writer.drain()
                return
            
            request_text = request_data.decode('utf-8', errors='ignore')
            
            # Parse request
            method, path, headers, body = self._parse_request(request_text)
            
            # Log the request (don't fail if logging fails)
            try:
                self.log_attack(
                    source_ip=source_ip,
                    attack_type='http_request',
                    payload=f"{method} {path}",
                    source_port=source_port,
                    metadata={'headers': headers, 'body': body[:500] if body else None}
                )
            except:
                pass
            
            # Generate response
            response = await self._generate_response(method, path, headers, body, source_ip)
            
            # Send response
            writer.write(response.encode('utf-8'))
            await writer.drain()
            
        except Exception as e:
            # Send error response
            try:
                error_response = (
                    "HTTP/1.1 500 Internal Server Error\r\n"
                    "Content-Type: text/html\r\n"
                    "Content-Length: 21\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                    "Internal Server Error"
                )
                writer.write(error_response.encode('utf-8'))
                await writer.drain()
            except:
                pass
            self.logger.error(f"HTTP handler error: {e}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except:
                pass
    
    def _parse_request(self, request: str) -> Tuple[str, str, Dict, str]:
        """Parse HTTP request into components."""
        lines = request.split('\r\n')
        
        # Parse request line
        if not lines:
            return 'GET', '/', {}, ''
        
        request_line = lines[0].split(' ')
        method = request_line[0] if len(request_line) > 0 else 'GET'
        path = request_line[1] if len(request_line) > 1 else '/'
        
        # Parse headers
        headers = {}
        body_start = 0
        for i, line in enumerate(lines[1:], 1):
            if line == '':
                body_start = i + 1
                break
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        
        # Get body
        body = '\r\n'.join(lines[body_start:]) if body_start < len(lines) else ''
        
        return method, path, headers, body
    
    async def _generate_response(self, method: str, path: str, headers: Dict,
                                 body: str, source_ip: str) -> str:
        """Generate HTTP response based on request."""
        # Default device info
        device_info = {
            'device_name': 'IoT Device',
            'device_model': 'Smart Camera Pro',
            'firmware_version': 'v2.1.5',
            'mac_address': '00:1A:2B:3C:4D:5E',
            'ip_address': '192.168.1.100',
            'uptime': '5d 12h 34m',
            'cpu_usage': '23',
            'memory_usage': '45',
        }
        
        # Route handling
        if path == '/' or path == '/login' or path == '/index.html':
            if method == 'POST':
                return self._handle_login(body, source_ip, device_info)
            else:
                return self._send_login_page(device_info)
        
        elif path == '/dashboard':
            return self._send_dashboard(device_info)
        
        elif path == '/api/status':
            return self._send_json_response({
                'status': 'online',
                'uptime': device_info['uptime'],
                'cpu': device_info['cpu_usage'],
                'memory': device_info['memory_usage'],
            })
        
        elif path == '/api/config':
            return self._send_json_response({
                'device': device_info['device_model'],
                'firmware': device_info['firmware_version'],
                'network': {
                    'ip': device_info['ip_address'],
                    'mac': device_info['mac_address'],
                    'gateway': '192.168.1.1',
                    'dns': '8.8.8.8'
                }
            })
        
        elif path.startswith('/cgi-bin/') or path.startswith('/HNAP1/'):
            # Common IoT exploitation paths
            self.log_attack(
                source_ip=source_ip,
                attack_type='cgi_probe',
                payload=path,
                metadata={'method': method}
            )
            return self._send_404()
        
        elif '.php' in path or '.asp' in path or '.cgi' in path:
            # Script probing
            self.log_attack(
                source_ip=source_ip,
                attack_type='script_probe',
                payload=path
            )
            return self._send_404()
        
        else:
            return self._send_404()
    
    def _handle_login(self, body: str, source_ip: str, device_info: Dict) -> str:
        """Handle login POST request."""
        # Parse form data
        params = parse_qs(body)
        username = params.get('username', [''])[0]
        password = params.get('password', [''])[0]
        
        # Log credentials
        if username or password:
            self.log_credentials(source_ip, username, password, success=False)
        
        # Always fail login but show "invalid credentials" message
        device_info['error_message'] = '<p class="error">Invalid username or password</p>'
        
        return self._send_login_page(device_info)
    
    def _send_login_page(self, device_info: Dict, status: str = '200 OK') -> str:
        """Send the login page response."""
        device_info.setdefault('error_message', '')
        
        # Use string replacement instead of .format() to avoid CSS brace issues
        html = self.login_page
        for key, value in device_info.items():
            html = html.replace('{' + key + '}', str(value))
        
        return (
            f"HTTP/1.1 {status}\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(html)}\r\n"
            f"Server: lighttpd/1.4.35\r\n"
            f"Connection: close\r\n"
            f"\r\n"
            f"{html}"
        )
    
    def _send_dashboard(self, device_info: Dict) -> str:
        """Send the dashboard page response."""
        # Use string replacement instead of .format() to avoid CSS brace issues
        html = self.dashboard_page
        for key, value in device_info.items():
            html = html.replace('{' + key + '}', str(value))
        
        return (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(html)}\r\n"
            f"Server: lighttpd/1.4.35\r\n"
            f"Connection: close\r\n"
            f"\r\n"
            f"{html}"
        )
    
    def _send_json_response(self, data: Dict) -> str:
        """Send a JSON response."""
        body = json.dumps(data)
        
        return (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Server: lighttpd/1.4.35\r\n"
            f"Connection: close\r\n"
            f"\r\n"
            f"{body}"
        )
    
    def _send_404(self) -> str:
        """Send a 404 Not Found response."""
        body = "<html><body><h1>404 Not Found</h1></body></html>"
        
        return (
            f"HTTP/1.1 404 Not Found\r\n"
            f"Content-Type: text/html\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Server: lighttpd/1.4.35\r\n"
            f"Connection: close\r\n"
            f"\r\n"
            f"{body}"
        )

