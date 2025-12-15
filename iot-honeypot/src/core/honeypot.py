"""
Main Honeypot Engine
Orchestrates all protocol handlers, device emulators, and logging.
"""

import asyncio
import signal
import sys
from datetime import datetime
from typing import Dict, List, Optional, Any
from concurrent.futures import ThreadPoolExecutor

from .config import Config
from ..logging.logger import HoneypotLogger
from ..logging.database import Database


class HoneypotEngine:
    """
    Main honeypot engine that orchestrates all components.
    
    Responsibilities:
    - Initialize and manage protocol handlers
    - Coordinate device emulators
    - Route connections to appropriate handlers
    - Manage logging and data collection
    """
    
    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize the honeypot engine.
        
        Args:
            config_path: Path to configuration file (optional)
        """
        self.config = Config(config_path)
        self.logger = HoneypotLogger()
        self.database = Database()
        
        self.protocol_handlers: Dict[str, Any] = {}
        self.device_emulators: Dict[str, Any] = {}
        self.running = False
        self._tasks: List[asyncio.Task] = []
        self._executor = ThreadPoolExecutor(max_workers=10)
        
        # Statistics
        self.stats = {
            'start_time': None,
            'total_connections': 0,
            'attacks_logged': 0,
            'credentials_captured': 0,
        }
        
        self.logger.info("Honeypot Engine initialized")
    
    def _setup_signal_handlers(self) -> None:
        """Setup signal handlers for graceful shutdown."""
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, self._signal_handler)
            except (ValueError, OSError):
                # Signal handling might not work on all platforms
                pass
    
    def _signal_handler(self, signum, frame) -> None:
        """Handle shutdown signals."""
        self.logger.info(f"Received signal {signum}, initiating shutdown...")
        self.running = False
    
    async def _initialize_protocols(self) -> None:
        """Initialize all enabled protocol handlers."""
        from ..protocols import (
            HTTPHandler, 
            TelnetHandler, 
            SSHHandler,
            MQTTHandler,
            CoAPHandler
        )
        
        protocol_classes = {
            'http': HTTPHandler,
            'telnet': TelnetHandler,
            'ssh': SSHHandler,
            'mqtt': MQTTHandler,
            'coap': CoAPHandler,
        }
        
        for protocol, handler_class in protocol_classes.items():
            if self.config.is_protocol_enabled(protocol):
                try:
                    handler = handler_class(
                        config=self.config.get_protocol_config(protocol),
                        logger=self.logger,
                        database=self.database
                    )
                    self.protocol_handlers[protocol] = handler
                    self.logger.info(f"Initialized {protocol.upper()} handler")
                except Exception as e:
                    self.logger.error(f"Failed to initialize {protocol} handler: {e}")
    
    async def _initialize_devices(self) -> None:
        """Initialize all enabled device emulators."""
        from ..devices import IPCamera, Router, SmartHome
        
        device_classes = {
            'ip_camera': IPCamera,
            'router': Router,
            'smart_home': SmartHome,
        }
        
        for device, emulator_class in device_classes.items():
            if self.config.is_device_enabled(device):
                try:
                    emulator = emulator_class(
                        config=self.config.get_device_config(device)
                    )
                    self.device_emulators[device] = emulator
                    self.logger.info(f"Initialized {device} emulator")
                except Exception as e:
                    self.logger.error(f"Failed to initialize {device} emulator: {e}")
    
    async def _start_protocol_handlers(self) -> None:
        """Start all protocol handlers."""
        for protocol, handler in self.protocol_handlers.items():
            try:
                task = asyncio.create_task(handler.start())
                self._tasks.append(task)
                self.logger.info(f"Started {protocol.upper()} handler")
            except Exception as e:
                self.logger.error(f"Failed to start {protocol} handler: {e}")
    
    async def start(self) -> None:
        """Start the honeypot engine."""
        self.logger.info("=" * 60)
        self.logger.info("Starting IoT Honeypot Engine")
        self.logger.info("=" * 60)
        
        self._setup_signal_handlers()
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        # Initialize database
        await self.database.initialize()
        
        # Initialize components
        await self._initialize_protocols()
        await self._initialize_devices()
        
        # Start protocol handlers
        await self._start_protocol_handlers()
        
        # Print status
        self._print_status()
        
        # Keep running until stopped
        try:
            while self.running:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            await self.stop()
    
    async def stop(self) -> None:
        """Stop the honeypot engine gracefully."""
        self.logger.info("Stopping Honeypot Engine...")
        self.running = False
        
        # Stop all protocol handlers
        for protocol, handler in self.protocol_handlers.items():
            try:
                await handler.stop()
                self.logger.info(f"Stopped {protocol.upper()} handler")
            except Exception as e:
                self.logger.error(f"Error stopping {protocol} handler: {e}")
        
        # Cancel all tasks
        for task in self._tasks:
            if not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        
        # Close database connection
        await self.database.close()
        
        # Shutdown executor
        self._executor.shutdown(wait=False)
        
        self.logger.info("Honeypot Engine stopped")
        self._print_statistics()
    
    def _print_status(self) -> None:
        """Print current honeypot status."""
        self.logger.info("-" * 60)
        self.logger.info("Honeypot Status:")
        self.logger.info(f"  Active Protocols: {', '.join(self.protocol_handlers.keys())}")
        self.logger.info(f"  Active Emulators: {', '.join(self.device_emulators.keys())}")
        self.logger.info("-" * 60)
        
        for protocol, handler in self.protocol_handlers.items():
            port = handler.port if hasattr(handler, 'port') else 'N/A'
            self.logger.info(f"  {protocol.upper():10} listening on port {port}")
        
        self.logger.info("-" * 60)
        self.logger.info("Honeypot is now active and monitoring for attacks...")
        self.logger.info("-" * 60)
    
    def _print_statistics(self) -> None:
        """Print session statistics."""
        if self.stats['start_time']:
            runtime = datetime.now() - self.stats['start_time']
            self.logger.info("-" * 60)
            self.logger.info("Session Statistics:")
            self.logger.info(f"  Runtime: {runtime}")
            self.logger.info(f"  Total Connections: {self.stats['total_connections']}")
            self.logger.info(f"  Attacks Logged: {self.stats['attacks_logged']}")
            self.logger.info(f"  Credentials Captured: {self.stats['credentials_captured']}")
            self.logger.info("-" * 60)
    
    def log_connection(self, protocol: str, source_ip: str, source_port: int) -> None:
        """Log a new connection."""
        self.stats['total_connections'] += 1
        self.logger.connection(protocol, source_ip, source_port)
    
    def log_attack(self, attack_data: Dict[str, Any]) -> None:
        """Log an attack event."""
        self.stats['attacks_logged'] += 1
        self.database.log_attack(attack_data)
    
    def log_credentials(self, username: str, password: str, source_ip: str, protocol: str) -> None:
        """Log captured credentials."""
        self.stats['credentials_captured'] += 1
        self.database.log_credentials(username, password, source_ip, protocol)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get current statistics."""
        stats = self.stats.copy()
        if stats['start_time']:
            stats['runtime_seconds'] = (datetime.now() - stats['start_time']).total_seconds()
        return stats
    
    def get_device_response(self, device_type: str, request_type: str, **kwargs) -> Any:
        """Get a response from a device emulator."""
        if device_type in self.device_emulators:
            return self.device_emulators[device_type].get_response(request_type, **kwargs)
        return None


def run_honeypot(config_path: Optional[str] = None) -> None:
    """Run the honeypot engine (convenience function)."""
    engine = HoneypotEngine(config_path)
    
    try:
        asyncio.run(engine.start())
    except KeyboardInterrupt:
        print("\nShutdown requested...")
    except Exception as e:
        print(f"Fatal error: {e}")
        sys.exit(1)

