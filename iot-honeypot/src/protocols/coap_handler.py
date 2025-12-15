"""
CoAP Protocol Handler
Simulates IoT CoAP server for the honeypot.
"""

import asyncio
import struct
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .base_handler import BaseHandler
from ..logging.logger import HoneypotLogger
from ..logging.database import Database


# CoAP Protocol Constants
COAP_VERSION = 1

# Message Types
CON = 0  # Confirmable
NON = 1  # Non-confirmable
ACK = 2  # Acknowledgement
RST = 3  # Reset

# Method Codes
GET = 1
POST = 2
PUT = 3
DELETE = 4

# Response Codes
CREATED = (2, 1)
DELETED = (2, 2)
VALID = (2, 3)
CHANGED = (2, 4)
CONTENT = (2, 5)
BAD_REQUEST = (4, 0)
UNAUTHORIZED = (4, 1)
NOT_FOUND = (4, 4)
METHOD_NOT_ALLOWED = (4, 5)
INTERNAL_ERROR = (5, 0)

# Option Numbers
URI_HOST = 3
URI_PORT = 7
URI_PATH = 11
URI_QUERY = 15
CONTENT_FORMAT = 12


class CoAPHandler(BaseHandler):
    """
    CoAP protocol handler for simulating IoT constrained devices.
    
    Features:
    - Basic CoAP protocol support (RFC 7252)
    - Resource endpoint emulation
    - Request logging
    - Discovery support (.well-known/core)
    """
    
    def __init__(self, config: Dict[str, Any], logger: HoneypotLogger, database: Database):
        super().__init__(config, logger, database)
        self.port = config.get('port', 5683)
        self.transport = None
        self.protocol = None
        
        # Fake resources
        self._init_resources()
    
    @property
    def protocol_name(self) -> str:
        return 'coap'
    
    def _init_resources(self) -> None:
        """Initialize fake CoAP resources."""
        self.resources = {
            '.well-known/core': {
                'content': '</sensor/temp>;rt="temperature";ct=0,'
                          '</sensor/humidity>;rt="humidity";ct=0,'
                          '</actuator/led>;rt="light";ct=0,'
                          '</config>;rt="config";ct=50',
                'type': 'application/link-format'
            },
            'sensor/temp': {
                'content': '{"temperature": 23.5, "unit": "celsius"}',
                'type': 'application/json'
            },
            'sensor/humidity': {
                'content': '{"humidity": 45.2, "unit": "percent"}',
                'type': 'application/json'
            },
            'actuator/led': {
                'content': '{"state": "on", "brightness": 75}',
                'type': 'application/json'
            },
            'config': {
                'content': '{"device": "IoT Sensor", "version": "1.2.3"}',
                'type': 'application/json'
            },
            'device/info': {
                'content': '{"name": "Smart Sensor", "mac": "00:11:22:33:44:55"}',
                'type': 'application/json'
            }
        }
    
    async def start(self) -> None:
        """Start the CoAP server."""
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        loop = asyncio.get_event_loop()
        
        # Create UDP endpoint
        self.transport, self.protocol = await loop.create_datagram_endpoint(
            lambda: CoAPProtocol(self),
            local_addr=('0.0.0.0', self.port)
        )
        
        self.logger.info(f"CoAP handler listening on port {self.port}")
        
        # Keep running
        while self.running:
            await asyncio.sleep(1)
    
    async def stop(self) -> None:
        """Stop the CoAP server."""
        self.running = False
        if self.transport:
            self.transport.close()
    
    async def handle_connection(self, reader, writer) -> None:
        """Not used for CoAP (UDP-based)."""
        pass
    
    def handle_request(self, data: bytes, addr: Tuple[str, int]) -> bytes:
        """Handle incoming CoAP request."""
        source_ip = addr[0]
        source_port = addr[1]
        
        self.log_connection(source_ip, source_port)
        
        try:
            # Parse CoAP message
            msg = self._parse_message(data)
            if msg is None:
                return self._build_response(RST, BAD_REQUEST, b'', msg_id=0, token=b'')
            
            version, msg_type, token_len, code, msg_id, token, options, payload = msg
            
            # Extract URI path
            uri_path = self._get_uri_path(options)
            method = self._code_to_method(code)
            
            # Log request
            self.log_attack(
                source_ip=source_ip,
                attack_type='coap_request',
                payload=f"{method} /{uri_path}",
                source_port=source_port,
                metadata={
                    'method': method,
                    'uri': uri_path,
                    'payload': payload.decode('utf-8', errors='ignore') if payload else None
                }
            )
            
            # Check for suspicious requests
            if self._is_suspicious_request(uri_path, payload):
                self.log_attack(
                    source_ip=source_ip,
                    attack_type='coap_probe',
                    payload=uri_path,
                    metadata={'payload': payload.decode('utf-8', errors='ignore') if payload else None}
                )
            
            # Generate response
            response = self._handle_method(method, uri_path, payload, msg_type, msg_id, token)
            return response
        
        except Exception as e:
            self.logger.debug(f"CoAP error: {e}")
            return self._build_response(RST, INTERNAL_ERROR, b'', msg_id=0, token=b'')
    
    def _parse_message(self, data: bytes) -> Optional[tuple]:
        """Parse CoAP message."""
        if len(data) < 4:
            return None
        
        # Fixed header
        first_byte = data[0]
        version = (first_byte >> 6) & 0x03
        msg_type = (first_byte >> 4) & 0x03
        token_len = first_byte & 0x0F
        
        if version != COAP_VERSION:
            return None
        
        code = data[1]
        msg_id = struct.unpack('!H', data[2:4])[0]
        
        # Token
        idx = 4
        token = data[idx:idx + token_len]
        idx += token_len
        
        # Options
        options = []
        option_number = 0
        
        while idx < len(data) and data[idx] != 0xFF:
            delta = (data[idx] >> 4) & 0x0F
            length = data[idx] & 0x0F
            idx += 1
            
            # Extended delta
            if delta == 13:
                delta = data[idx] + 13
                idx += 1
            elif delta == 14:
                delta = struct.unpack('!H', data[idx:idx+2])[0] + 269
                idx += 2
            
            # Extended length
            if length == 13:
                length = data[idx] + 13
                idx += 1
            elif length == 14:
                length = struct.unpack('!H', data[idx:idx+2])[0] + 269
                idx += 2
            
            option_number += delta
            option_value = data[idx:idx + length]
            idx += length
            
            options.append((option_number, option_value))
        
        # Payload
        payload = b''
        if idx < len(data) and data[idx] == 0xFF:
            payload = data[idx + 1:]
        
        return version, msg_type, token_len, code, msg_id, token, options, payload
    
    def _get_uri_path(self, options: List[tuple]) -> str:
        """Extract URI path from options."""
        path_parts = []
        for opt_num, opt_val in options:
            if opt_num == URI_PATH:
                path_parts.append(opt_val.decode('utf-8', errors='ignore'))
        return '/'.join(path_parts)
    
    def _code_to_method(self, code: int) -> str:
        """Convert code byte to method name."""
        methods = {GET: 'GET', POST: 'POST', PUT: 'PUT', DELETE: 'DELETE'}
        return methods.get(code, f'UNKNOWN({code})')
    
    def _handle_method(self, method: str, uri_path: str, payload: bytes,
                       msg_type: int, msg_id: int, token: bytes) -> bytes:
        """Handle CoAP method and generate response."""
        resp_type = ACK if msg_type == CON else NON
        
        if method == 'GET':
            if uri_path in self.resources:
                content = self.resources[uri_path]['content'].encode('utf-8')
                return self._build_response(resp_type, CONTENT, content, msg_id, token)
            else:
                return self._build_response(resp_type, NOT_FOUND, b'Not Found', msg_id, token)
        
        elif method == 'POST':
            return self._build_response(resp_type, CREATED, b'Created', msg_id, token)
        
        elif method == 'PUT':
            return self._build_response(resp_type, CHANGED, b'Changed', msg_id, token)
        
        elif method == 'DELETE':
            return self._build_response(resp_type, DELETED, b'Deleted', msg_id, token)
        
        else:
            return self._build_response(resp_type, METHOD_NOT_ALLOWED, b'', msg_id, token)
    
    def _build_response(self, msg_type: int, code: tuple, payload: bytes,
                        msg_id: int, token: bytes) -> bytes:
        """Build CoAP response message."""
        # Header
        first_byte = (COAP_VERSION << 6) | (msg_type << 4) | len(token)
        code_byte = (code[0] << 5) | code[1]
        
        header = bytes([first_byte, code_byte]) + struct.pack('!H', msg_id)
        
        # Token
        response = header + token
        
        # Payload
        if payload:
            response += bytes([0xFF]) + payload
        
        return response
    
    def _is_suspicious_request(self, uri_path: str, payload: bytes) -> bool:
        """Check if request is suspicious."""
        suspicious_paths = [
            'admin', 'root', 'debug', 'shell', 'cmd', 'exec',
            '../', '..\\', '/etc/', '/bin/', 'passwd'
        ]
        
        path_lower = uri_path.lower()
        if any(p in path_lower for p in suspicious_paths):
            return True
        
        if payload:
            payload_str = payload.decode('utf-8', errors='ignore').lower()
            if any(p in payload_str for p in ['wget', 'curl', 'bash', ';', '|']):
                return True
        
        return False


class CoAPProtocol(asyncio.DatagramProtocol):
    """Asyncio UDP protocol for CoAP."""
    
    def __init__(self, handler: CoAPHandler):
        self.handler = handler
    
    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        """Handle received datagram."""
        response = self.handler.handle_request(data, addr)
        if response and self.handler.transport:
            self.handler.transport.sendto(response, addr)
    
    def error_received(self, exc: Exception) -> None:
        """Handle error."""
        pass
    
    def connection_lost(self, exc: Optional[Exception]) -> None:
        """Handle connection lost."""
        pass

