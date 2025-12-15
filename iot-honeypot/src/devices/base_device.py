"""
Base Device Emulator
Abstract base class for all device emulators.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, Optional
import random
import string


class BaseDevice(ABC):
    """
    Abstract base class for IoT device emulators.
    
    All device emulators should inherit from this class and implement
    the required methods to provide device-specific responses.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize the device emulator.
        
        Args:
            config: Device-specific configuration
        """
        self.config = config
        self.brand = config.get('brand', 'Generic')
        self.model = config.get('model', 'IoT Device')
        self.firmware = config.get('firmware', '1.0.0')
        self.enabled = config.get('enabled', True)
        
        # Device credentials
        self.default_credentials = config.get('default_credentials', [])
        
        # Generate device identifiers
        self.mac_address = self._generate_mac()
        self.serial_number = self._generate_serial()
        
        # Device state
        self.state = {
            'online': True,
            'uptime': random.randint(3600, 864000),  # 1 hour to 10 days
            'cpu_usage': random.randint(5, 45),
            'memory_usage': random.randint(20, 60),
        }
    
    @property
    @abstractmethod
    def device_type(self) -> str:
        """Return the device type identifier."""
        pass
    
    @abstractmethod
    def get_response(self, request_type: str, **kwargs) -> Any:
        """
        Get a response for a specific request type.
        
        Args:
            request_type: Type of request (e.g., 'login_page', 'status', 'config')
            **kwargs: Additional request parameters
            
        Returns:
            Device-specific response
        """
        pass
    
    @abstractmethod
    def get_http_response(self, path: str, method: str = 'GET', 
                          body: str = None) -> Dict[str, Any]:
        """
        Get HTTP response for a specific path.
        
        Args:
            path: Request path
            method: HTTP method
            body: Request body (for POST/PUT)
            
        Returns:
            Dictionary with 'status', 'headers', and 'body'
        """
        pass
    
    @abstractmethod
    def get_shell_response(self, command: str) -> str:
        """
        Get shell response for a command.
        
        Args:
            command: Shell command
            
        Returns:
            Command output
        """
        pass
    
    def _generate_mac(self) -> str:
        """Generate a realistic MAC address."""
        # Common IoT vendor prefixes
        prefixes = [
            '00:1A:2B',  # Generic
            '28:6C:07',  # Xiaomi
            'AC:CF:85',  # ESP8266/ESP32
            '44:67:55',  # TP-Link
            '00:17:88',  # Philips
            'B4:75:0E',  # Belkin
        ]
        prefix = random.choice(prefixes)
        suffix = ':'.join([f'{random.randint(0, 255):02X}' for _ in range(3)])
        return f"{prefix}:{suffix}"
    
    def _generate_serial(self) -> str:
        """Generate a serial number."""
        chars = string.ascii_uppercase + string.digits
        return ''.join(random.choices(chars, k=12))
    
    def get_device_info(self) -> Dict[str, Any]:
        """Get device information."""
        return {
            'brand': self.brand,
            'model': self.model,
            'firmware': self.firmware,
            'mac_address': self.mac_address,
            'serial_number': self.serial_number,
            'device_type': self.device_type,
        }
    
    def get_status(self) -> Dict[str, Any]:
        """Get device status."""
        return {
            **self.state,
            'uptime_formatted': self._format_uptime(self.state['uptime']),
        }
    
    def _format_uptime(self, seconds: int) -> str:
        """Format uptime in human-readable format."""
        days = seconds // 86400
        hours = (seconds % 86400) // 3600
        minutes = (seconds % 3600) // 60
        
        parts = []
        if days > 0:
            parts.append(f"{days}d")
        if hours > 0:
            parts.append(f"{hours}h")
        if minutes > 0:
            parts.append(f"{minutes}m")
        
        return ' '.join(parts) or '0m'
    
    def check_credentials(self, username: str, password: str) -> bool:
        """Check if credentials are valid (for honeypot purposes)."""
        for cred in self.default_credentials:
            if cred.get('username') == username and cred.get('password') == password:
                return True
        return False
    
    def update_state(self, key: str, value: Any) -> None:
        """Update device state."""
        self.state[key] = value

