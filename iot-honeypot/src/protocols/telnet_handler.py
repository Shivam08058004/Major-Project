"""
Telnet Protocol Handler
Simulates IoT device Telnet services for the honeypot.
"""

import asyncio
import random
from datetime import datetime
from typing import Any, Dict, List, Optional

from .base_handler import BaseHandler
from ..logging.logger import HoneypotLogger
from ..logging.database import Database


class TelnetHandler(BaseHandler):
    """
    Telnet protocol handler for simulating IoT shell access.
    
    Features:
    - Fake login prompts
    - BusyBox-like shell emulation
    - Credential harvesting
    - Command logging
    """
    
    # Common IoT Mirai-like commands
    MIRAI_COMMANDS = [
        '/bin/busybox', 'wget', 'tftp', 'curl', 'chmod',
        'cat /proc/mounts', 'cat /proc/cpuinfo', 'ps', 'ls'
    ]
    
    def __init__(self, config: Dict[str, Any], logger: HoneypotLogger, database: Database):
        super().__init__(config, logger, database)
        self.port = config.get('port', 2323)
        self.banner = config.get('banner', 'BusyBox v1.29.3 built-in shell (ash)')
        
        # Fake filesystem structure
        self._init_filesystem()
        
        # Default credentials that will "succeed"
        self.valid_credentials = [
            ('admin', 'admin'),
            ('root', 'root'),
            ('user', 'user'),
            ('admin', '12345'),
            ('root', ''),
        ]
    
    @property
    def protocol_name(self) -> str:
        return 'telnet'
    
    def _init_filesystem(self) -> None:
        """Initialize fake filesystem."""
        self.filesystem = {
            '/': ['bin', 'etc', 'home', 'proc', 'root', 'tmp', 'var'],
            '/bin': ['busybox', 'sh', 'ash', 'ls', 'cat', 'ps', 'wget'],
            '/etc': ['passwd', 'shadow', 'hosts', 'resolv.conf', 'init.d'],
            '/etc/init.d': ['rcS', 'network', 'telnetd'],
            '/home': [],
            '/proc': ['cpuinfo', 'meminfo', 'mounts', 'version'],
            '/root': ['.ash_history'],
            '/tmp': [],
            '/var': ['log', 'run'],
        }
        
        self.file_contents = {
            '/etc/passwd': 'root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000:admin:/home/admin:/bin/sh\n',
            '/etc/hosts': '127.0.0.1 localhost\n',
            '/etc/resolv.conf': 'nameserver 8.8.8.8\n',
            '/proc/cpuinfo': 'processor       : 0\nmodel name      : ARMv7 Processor rev 5 (v7l)\nBogoMIPS        : 38.40\n',
            '/proc/meminfo': 'MemTotal:       32768 kB\nMemFree:        16384 kB\n',
            '/proc/mounts': '/dev/root / squashfs ro,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n',
            '/proc/version': 'Linux version 3.10.14 (gcc version 4.8.3)\n',
        }
    
    async def start(self) -> None:
        """Start the Telnet server."""
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        self.server = await asyncio.start_server(
            self.handle_connection,
            '0.0.0.0',
            self.port
        )
        
        self.logger.info(f"Telnet handler listening on port {self.port}")
        
        async with self.server:
            await self.server.serve_forever()
    
    async def stop(self) -> None:
        """Stop the Telnet server."""
        self.running = False
        if self.server:
            self.server.close()
            await self.server.wait_closed()
    
    async def handle_connection(self, reader: asyncio.StreamReader, 
                                writer: asyncio.StreamWriter) -> None:
        """Handle an incoming Telnet connection."""
        peer = writer.get_extra_info('peername')
        source_ip = peer[0] if peer else 'unknown'
        source_port = peer[1] if peer else 0
        
        session_id = self.generate_session_id()
        self.log_connection(source_ip, source_port)
        self.create_session(session_id, source_ip, source_port, 'telnet_shell')
        
        commands_executed = 0
        authenticated = False
        
        try:
            # Send banner
            writer.write(b"\r\n" + self.banner.encode() + b"\r\n\r\n")
            await writer.drain()
            
            # Login loop
            for attempt in range(3):
                # Username prompt
                writer.write(b"login: ")
                await writer.drain()
                
                username = await self._read_line(reader)
                if not username:
                    break
                
                # Password prompt
                writer.write(b"Password: ")
                await writer.drain()
                
                password = await self._read_line(reader)
                if password is None:
                    break
                
                # Log credentials
                self.log_credentials(source_ip, username, password, success=False)
                
                # Check if credentials should "succeed"
                if (username, password) in self.valid_credentials:
                    authenticated = True
                    writer.write(b"\r\nLogin successful.\r\n\r\n")
                    await writer.drain()
                    break
                else:
                    writer.write(b"\r\nLogin incorrect\r\n\r\n")
                    await writer.drain()
            
            if authenticated:
                # Enter shell emulation
                commands_executed = await self._shell_loop(
                    reader, writer, source_ip, session_id
                )
            
        except asyncio.TimeoutError:
            pass
        except Exception as e:
            self.logger.error(f"Telnet handler error: {e}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except:
                pass
            self.end_session(session_id, commands_executed, authenticated)
    
    async def _read_line(self, reader: asyncio.StreamReader, timeout: float = 30.0) -> Optional[str]:
        """Read a line from the client."""
        try:
            data = await asyncio.wait_for(
                reader.readline(),
                timeout=timeout
            )
            if not data:
                return None
            
            # Clean up telnet control characters and decode
            text = data.decode('utf-8', errors='ignore')
            text = text.strip('\r\n\x00')
            
            # Remove common telnet negotiation bytes
            text = ''.join(c for c in text if ord(c) >= 32 or c in '\t')
            
            return text
        except asyncio.TimeoutError:
            return None
        except Exception:
            return None
    
    async def _shell_loop(self, reader: asyncio.StreamReader, 
                         writer: asyncio.StreamWriter,
                         source_ip: str, session_id: str) -> int:
        """Emulate a BusyBox shell."""
        commands_executed = 0
        current_dir = '/root'
        hostname = 'iot-device'
        
        while self.running:
            # Send prompt
            prompt = f"[{hostname}]# "
            writer.write(prompt.encode())
            await writer.drain()
            
            # Read command
            command = await self._read_line(reader, timeout=300.0)
            if command is None:
                break
            
            if not command.strip():
                continue
            
            commands_executed += 1
            
            # Check if suspicious
            is_suspicious = self.is_suspicious_command(command)
            
            # Log command
            self.log_command(
                source_ip=source_ip,
                command=command,
                session_id=session_id,
                is_suspicious=is_suspicious
            )
            
            # Log as attack if suspicious
            if is_suspicious:
                self.log_attack(
                    source_ip=source_ip,
                    attack_type='suspicious_command',
                    payload=command,
                    metadata={'session_id': session_id}
                )
            
            # Process command
            output, should_exit = self._process_command(command, current_dir)
            
            if should_exit:
                writer.write(b"logout\r\n")
                await writer.drain()
                break
            
            if output:
                writer.write((output + "\r\n").encode())
                await writer.drain()
        
        return commands_executed
    
    def _process_command(self, command: str, current_dir: str) -> tuple:
        """Process a shell command and return fake output."""
        parts = command.strip().split()
        if not parts:
            return ("", False)
        
        cmd = parts[0]
        args = parts[1:] if len(parts) > 1 else []
        
        # Handle common commands
        if cmd == 'exit' or cmd == 'logout' or cmd == 'quit':
            return ("", True)
        
        elif cmd == 'ls':
            path = args[0] if args else current_dir
            if path in self.filesystem:
                return ('  '.join(self.filesystem[path]), False)
            return (f"ls: {path}: No such file or directory", False)
        
        elif cmd == 'cat':
            if args:
                filepath = args[0]
                if filepath in self.file_contents:
                    return (self.file_contents[filepath], False)
                return (f"cat: {filepath}: No such file or directory", False)
            return ("", False)
        
        elif cmd == 'pwd':
            return (current_dir, False)
        
        elif cmd == 'whoami':
            return ("root", False)
        
        elif cmd == 'id':
            return ("uid=0(root) gid=0(root)", False)
        
        elif cmd == 'uname':
            if '-a' in args:
                return ("Linux iot-device 3.10.14 #1 SMP armv7l GNU/Linux", False)
            return ("Linux", False)
        
        elif cmd == 'ps':
            return (
                "  PID USER       VSZ STAT COMMAND\r\n"
                "    1 root      1204 S    init\r\n"
                "  123 root       892 S    /usr/sbin/telnetd\r\n"
                "  456 root       756 S    /bin/sh",
                False
            )
        
        elif cmd == 'echo':
            return (' '.join(args), False)
        
        elif cmd == 'cd':
            return ("", False)
        
        elif cmd == 'wget' or cmd == 'curl' or cmd == 'tftp':
            # Simulate network command starting but hanging
            return (f"{cmd}: Connecting...", False)
        
        elif cmd == 'chmod':
            return ("", False)
        
        elif cmd == '/bin/busybox':
            return (
                "BusyBox v1.29.3 multi-call binary.\r\n"
                "Usage: busybox [function] [arguments]...\r\n"
                "Currently defined functions:\r\n"
                "ash, cat, chmod, cp, echo, grep, kill, ls, mkdir, mount,\r\n"
                "mv, ps, pwd, rm, sh, sleep, tar, telnetd, wget",
                False
            )
        
        elif cmd == 'help':
            return ("Type 'exit' to logout. Commands: ls, cat, pwd, id, ps, echo", False)
        
        else:
            return (f"{cmd}: not found", False)

