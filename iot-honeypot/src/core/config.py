"""
Configuration Management for IoT Honeypot
Handles loading and accessing configuration from YAML files.
"""

import os
import yaml
from pathlib import Path
from typing import Any, Dict, Optional


class Config:
    """Configuration manager for the IoT Honeypot system."""
    
    _instance: Optional['Config'] = None
    _config: Dict[str, Any] = {}
    
    def __new__(cls, config_path: Optional[str] = None):
        """Singleton pattern to ensure only one config instance exists."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize configuration from YAML file."""
        if self._initialized and config_path is None:
            return
            
        if config_path is None:
            config_path = self._find_config_file()
        
        self._config_path = config_path
        self._load_config()
        self._initialized = True
    
    def _find_config_file(self) -> str:
        """Find the configuration file in common locations."""
        possible_paths = [
            'config.yaml',
            'config.yml',
            '../config.yaml',
            os.path.join(os.path.dirname(__file__), '..', '..', 'config.yaml'),
        ]
        
        for path in possible_paths:
            if os.path.exists(path):
                return path
        
        raise FileNotFoundError("Configuration file not found. Please create config.yaml")
    
    def _load_config(self) -> None:
        """Load configuration from YAML file."""
        try:
            with open(self._config_path, 'r', encoding='utf-8') as f:
                self._config = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise ValueError(f"Error parsing configuration file: {e}")
        except IOError as e:
            raise IOError(f"Error reading configuration file: {e}")
        
        # Ensure required directories exist
        self._ensure_directories()
    
    def _ensure_directories(self) -> None:
        """Create required directories if they don't exist."""
        directories = [
            self.get('general.data_dir', './data'),
            os.path.dirname(self.get('logging.file', './logs/honeypot.log')),
            os.path.dirname(self.get('protocols.ssh.host_key', './keys/ssh_host_key')),
        ]
        
        for directory in directories:
            Path(directory).mkdir(parents=True, exist_ok=True)
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get a configuration value using dot notation.
        
        Args:
            key: Configuration key in dot notation (e.g., 'protocols.http.port')
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        value = self._config
        
        try:
            for k in keys:
                value = value[k]
            return value
        except (KeyError, TypeError):
            return default
    
    def get_protocol_config(self, protocol: str) -> Dict[str, Any]:
        """Get configuration for a specific protocol."""
        return self.get(f'protocols.{protocol}', {})
    
    def get_device_config(self, device: str) -> Dict[str, Any]:
        """Get configuration for a specific device type."""
        return self.get(f'devices.{device}', {})
    
    def is_protocol_enabled(self, protocol: str) -> bool:
        """Check if a protocol is enabled."""
        return self.get(f'protocols.{protocol}.enabled', False)
    
    def is_device_enabled(self, device: str) -> bool:
        """Check if a device emulator is enabled."""
        return self.get(f'devices.{device}.enabled', False)
    
    def get_all_enabled_protocols(self) -> list:
        """Get list of all enabled protocols."""
        protocols = self.get('protocols', {})
        return [p for p in protocols if protocols[p].get('enabled', False)]
    
    def get_all_enabled_devices(self) -> list:
        """Get list of all enabled device emulators."""
        devices = self.get('devices', {})
        return [d for d in devices if devices[d].get('enabled', False)]
    
    @property
    def database_path(self) -> str:
        """Get database path."""
        return self.get('database.path', './data/honeypot.db')
    
    @property
    def log_level(self) -> str:
        """Get logging level."""
        return self.get('general.log_level', 'INFO')
    
    @property
    def dashboard_config(self) -> Dict[str, Any]:
        """Get dashboard configuration."""
        return self.get('dashboard', {})
    
    @property
    def alert_config(self) -> Dict[str, Any]:
        """Get alert configuration."""
        return self.get('alerts', {})
    
    def reload(self) -> None:
        """Reload configuration from file."""
        self._load_config()
    
    def to_dict(self) -> Dict[str, Any]:
        """Return the entire configuration as a dictionary."""
        return self._config.copy()
    
    def __repr__(self) -> str:
        return f"Config(path='{self._config_path}')"

