"""
Honeypot Logger
Custom logging system for the IoT Honeypot with colored output and file logging.
"""

import logging
import os
import sys
from datetime import datetime
from logging.handlers import RotatingFileHandler
from typing import Optional

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False


class ColoredFormatter(logging.Formatter):
    """Custom formatter with colored output for console."""
    
    COLORS = {
        'DEBUG': 'CYAN',
        'INFO': 'GREEN',
        'WARNING': 'YELLOW',
        'ERROR': 'RED',
        'CRITICAL': 'RED',
        'CONNECTION': 'BLUE',
        'ATTACK': 'MAGENTA',
        'CREDENTIAL': 'YELLOW',
    }
    
    def format(self, record):
        if COLORAMA_AVAILABLE:
            color = getattr(Fore, self.COLORS.get(record.levelname, 'WHITE'), Fore.WHITE)
            reset = Style.RESET_ALL
            
            # Format timestamp
            timestamp = datetime.fromtimestamp(record.created).strftime('%Y-%m-%d %H:%M:%S')
            
            # Format message with color
            formatted = f"{Fore.CYAN}{timestamp}{reset} | {color}{record.levelname:10}{reset} | {record.getMessage()}"
            return formatted
        else:
            return super().format(record)


class HoneypotLogger:
    """
    Custom logger for the IoT Honeypot system.
    
    Provides:
    - Colored console output
    - Rotating file logs
    - Special logging methods for attacks and credentials
    """
    
    # Custom log levels
    CONNECTION = 25
    ATTACK = 35
    CREDENTIAL = 36
    
    _instance: Optional['HoneypotLogger'] = None
    
    def __new__(cls, *args, **kwargs):
        """Singleton pattern."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self, log_file: Optional[str] = None, level: str = 'INFO'):
        """
        Initialize the logger.
        
        Args:
            log_file: Path to log file (optional)
            level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        """
        if self._initialized:
            return
        
        self._initialized = True
        
        # Register custom levels
        logging.addLevelName(self.CONNECTION, 'CONNECTION')
        logging.addLevelName(self.ATTACK, 'ATTACK')
        logging.addLevelName(self.CREDENTIAL, 'CREDENTIAL')
        
        # Create logger
        self._logger = logging.getLogger('honeypot')
        self._logger.setLevel(getattr(logging, level.upper(), logging.INFO))
        
        # Clear any existing handlers
        self._logger.handlers.clear()
        
        # Console handler with colors
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(ColoredFormatter())
        self._logger.addHandler(console_handler)
        
        # File handler (if path provided)
        if log_file:
            self._setup_file_handler(log_file)
    
    def _setup_file_handler(self, log_file: str, max_bytes: int = 100*1024*1024, backup_count: int = 5):
        """Setup rotating file handler."""
        # Ensure directory exists
        log_dir = os.path.dirname(log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=max_bytes,
            backupCount=backup_count
        )
        file_formatter = logging.Formatter(
            '%(asctime)s | %(levelname)-10s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        file_handler.setFormatter(file_formatter)
        self._logger.addHandler(file_handler)
    
    def debug(self, message: str) -> None:
        """Log debug message."""
        self._logger.debug(message)
    
    def info(self, message: str) -> None:
        """Log info message."""
        self._logger.info(message)
    
    def warning(self, message: str) -> None:
        """Log warning message."""
        self._logger.warning(message)
    
    def error(self, message: str) -> None:
        """Log error message."""
        self._logger.error(message)
    
    def critical(self, message: str) -> None:
        """Log critical message."""
        self._logger.critical(message)
    
    def connection(self, protocol: str, source_ip: str, source_port: int) -> None:
        """Log a new connection."""
        message = f"[{protocol.upper()}] New connection from {source_ip}:{source_port}"
        self._logger.log(self.CONNECTION, message)
    
    def attack(self, protocol: str, source_ip: str, attack_type: str, details: str = "") -> None:
        """Log an attack event."""
        message = f"[{protocol.upper()}] Attack detected from {source_ip} - Type: {attack_type}"
        if details:
            message += f" - {details}"
        self._logger.log(self.ATTACK, message)
    
    def credential(self, protocol: str, source_ip: str, username: str, password: str) -> None:
        """Log captured credentials."""
        message = f"[{protocol.upper()}] Credentials from {source_ip} - User: {username} | Pass: {password}"
        self._logger.log(self.CREDENTIAL, message)
    
    def command(self, protocol: str, source_ip: str, command: str) -> None:
        """Log an executed command."""
        message = f"[{protocol.upper()}] Command from {source_ip}: {command}"
        self._logger.log(self.ATTACK, message)
    
    def payload(self, protocol: str, source_ip: str, payload: str) -> None:
        """Log a captured payload."""
        # Truncate long payloads for display
        display_payload = payload[:200] + "..." if len(payload) > 200 else payload
        message = f"[{protocol.upper()}] Payload from {source_ip}: {display_payload}"
        self._logger.log(self.ATTACK, message)


# Global logger instance
_logger: Optional[HoneypotLogger] = None


def get_logger() -> HoneypotLogger:
    """Get the global logger instance."""
    global _logger
    if _logger is None:
        _logger = HoneypotLogger()
    return _logger

