"""
Base Protocol Handler
Abstract base class for all protocol handlers.
"""

import asyncio
import uuid
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, Optional

from ..logging.logger import HoneypotLogger
from ..logging.database import Database
from ..logging.geolocation import GeoLocationService


class BaseHandler(ABC):
    """
    Abstract base class for protocol handlers.
    
    All protocol handlers should inherit from this class and implement
    the required methods.
    """
    
    def __init__(self, config: Dict[str, Any], logger: HoneypotLogger, database: Database):
        """
        Initialize the protocol handler.
        
        Args:
            config: Protocol-specific configuration
            logger: Logger instance
            database: Database instance
        """
        self.config = config
        self.logger = logger
        self.database = database
        self.geo_service = GeoLocationService()
        
        self.port = config.get('port', 0)
        self.enabled = config.get('enabled', True)
        self.running = False
        self.server = None
        
        # Statistics
        self.stats = {
            'connections': 0,
            'attacks': 0,
            'start_time': None,
        }
    
    @property
    @abstractmethod
    def protocol_name(self) -> str:
        """Return the protocol name."""
        pass
    
    @abstractmethod
    async def start(self) -> None:
        """Start the protocol handler."""
        pass
    
    @abstractmethod
    async def stop(self) -> None:
        """Stop the protocol handler."""
        pass
    
    @abstractmethod
    async def handle_connection(self, reader: asyncio.StreamReader, 
                                writer: asyncio.StreamWriter) -> None:
        """Handle an incoming connection."""
        pass
    
    def generate_session_id(self) -> str:
        """Generate a unique session ID."""
        return str(uuid.uuid4())
    
    def log_connection(self, source_ip: str, source_port: int) -> None:
        """Log a new connection."""
        self.stats['connections'] += 1
        self.logger.connection(self.protocol_name, source_ip, source_port)
    
    def log_attack(self, source_ip: str, attack_type: str, payload: str = None,
                   source_port: int = None, device_type: str = None,
                   metadata: Dict = None) -> None:
        """Log an attack event."""
        self.stats['attacks'] += 1
        
        # Get geolocation
        geo_data = self.geo_service.lookup(source_ip)
        
        attack_data = {
            'source_ip': source_ip,
            'source_port': source_port,
            'protocol': self.protocol_name,
            'device_type': device_type,
            'attack_type': attack_type,
            'payload': payload,
            'country': geo_data.get('country'),
            'city': geo_data.get('city'),
            'latitude': geo_data.get('latitude'),
            'longitude': geo_data.get('longitude'),
            'metadata': metadata or {},
        }
        
        self.database.log_attack(attack_data)
        self.logger.attack(self.protocol_name, source_ip, attack_type, payload[:100] if payload else "")
    
    def log_credentials(self, source_ip: str, username: str, password: str,
                        success: bool = False, device_type: str = None) -> None:
        """Log captured credentials."""
        geo_data = self.geo_service.lookup(source_ip)
        
        self.database.log_credentials(
            username=username,
            password=password,
            source_ip=source_ip,
            protocol=self.protocol_name,
            success=success,
            device_type=device_type,
            geo_data=geo_data
        )
        self.logger.credential(self.protocol_name, source_ip, username, password)
    
    def log_command(self, source_ip: str, command: str, session_id: str = None,
                    output: str = None, is_suspicious: bool = False) -> None:
        """Log an executed command."""
        self.database.log_command(
            source_ip=source_ip,
            protocol=self.protocol_name,
            command=command,
            session_id=session_id,
            output=output,
            is_suspicious=is_suspicious
        )
        self.logger.command(self.protocol_name, source_ip, command)
    
    def create_session(self, session_id: str, source_ip: str, source_port: int,
                       device_type: str = None) -> None:
        """Create a new session record."""
        geo_data = self.geo_service.lookup(source_ip)
        
        self.database.create_session(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            protocol=self.protocol_name,
            device_type=device_type,
            geo_data=geo_data
        )
    
    def end_session(self, session_id: str, commands_count: int = 0,
                    is_authenticated: bool = False) -> None:
        """End a session."""
        self.database.end_session(
            session_id=session_id,
            commands_count=commands_count,
            is_authenticated=is_authenticated
        )
    
    def is_suspicious_command(self, command: str) -> bool:
        """Check if a command is suspicious."""
        suspicious_patterns = [
            'wget', 'curl', 'tftp', 'chmod', 'rm -rf', '/bin/busybox',
            'nc ', 'netcat', '/dev/tcp', '/dev/udp', 'base64',
            'python', 'perl', 'ruby', 'php', 'bash -i',
            'cat /etc/passwd', 'cat /etc/shadow', '/proc/',
            'iptables', 'ufw', 'nmap', 'masscan',
        ]
        command_lower = command.lower()
        return any(pattern in command_lower for pattern in suspicious_patterns)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get handler statistics."""
        stats = self.stats.copy()
        if stats['start_time']:
            stats['uptime_seconds'] = (datetime.now() - stats['start_time']).total_seconds()
        return stats

