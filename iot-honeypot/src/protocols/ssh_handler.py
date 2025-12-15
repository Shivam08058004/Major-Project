"""
SSH Protocol Handler
Simulates IoT device SSH services for the honeypot.
"""

import asyncio
import os
import socket
import threading
from datetime import datetime
from typing import Any, Dict, Optional

try:
    import paramiko
    from paramiko import RSAKey, Transport, ServerInterface
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

from .base_handler import BaseHandler
from ..logging.logger import HoneypotLogger
from ..logging.database import Database


class SSHServerInterface(ServerInterface if PARAMIKO_AVAILABLE else object):
    """SSH Server interface for handling authentication."""
    
    def __init__(self, handler: 'SSHHandler', source_ip: str):
        self.handler = handler
        self.source_ip = source_ip
        self.username = None
        self.authenticated = False
    
    def check_auth_password(self, username: str, password: str) -> int:
        """Handle password authentication."""
        self.username = username
        
        # Log credentials
        self.handler.log_credentials(
            source_ip=self.source_ip,
            username=username,
            password=password,
            success=False
        )
        
        # Check if credentials should "succeed"
        valid_creds = [
            ('root', 'root'),
            ('admin', 'admin'),
            ('root', ''),
            ('admin', '12345'),
        ]
        
        if (username, password) in valid_creds:
            self.authenticated = True
            return paramiko.AUTH_SUCCESSFUL if PARAMIKO_AVAILABLE else 0
        
        return paramiko.AUTH_FAILED if PARAMIKO_AVAILABLE else -1
    
    def check_channel_request(self, kind: str, chanid: int) -> int:
        """Handle channel requests."""
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED if PARAMIKO_AVAILABLE else 0
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED if PARAMIKO_AVAILABLE else -1
    
    def check_channel_shell_request(self, channel) -> bool:
        """Handle shell requests."""
        return True
    
    def check_channel_pty_request(self, channel, term, width, height, 
                                  pixelwidth, pixelheight, modes) -> bool:
        """Handle PTY requests."""
        return True
    
    def get_allowed_auths(self, username: str) -> str:
        """Return allowed authentication methods."""
        return 'password'


class SSHHandler(BaseHandler):
    """
    SSH protocol handler for simulating IoT SSH access.
    
    Features:
    - SSH protocol emulation using Paramiko
    - Credential harvesting
    - Shell emulation after successful auth
    - Command logging
    """
    
    def __init__(self, config: Dict[str, Any], logger: HoneypotLogger, database: Database):
        super().__init__(config, logger, database)
        self.port = config.get('port', 2222)
        self.banner = config.get('banner', 'SSH-2.0-OpenSSH_7.4')
        self.host_key_path = config.get('host_key', './keys/ssh_host_key')
        self.host_key = None
        
        self._init_host_key()
    
    @property
    def protocol_name(self) -> str:
        return 'ssh'
    
    def _init_host_key(self) -> None:
        """Initialize or generate SSH host key."""
        if not PARAMIKO_AVAILABLE:
            self.logger.warning("Paramiko not available, SSH handler will be limited")
            return
        
        key_dir = os.path.dirname(self.host_key_path)
        if key_dir:
            os.makedirs(key_dir, exist_ok=True)
        
        if os.path.exists(self.host_key_path):
            try:
                self.host_key = RSAKey(filename=self.host_key_path)
                return
            except Exception:
                pass
        
        # Generate new key
        try:
            self.host_key = RSAKey.generate(2048)
            self.host_key.write_private_key_file(self.host_key_path)
            self.logger.info(f"Generated new SSH host key: {self.host_key_path}")
        except Exception as e:
            self.logger.error(f"Failed to generate SSH host key: {e}")
    
    async def start(self) -> None:
        """Start the SSH server."""
        if not PARAMIKO_AVAILABLE:
            self.logger.error("SSH handler cannot start: Paramiko not installed")
            return
        
        if not self.host_key:
            self.logger.error("SSH handler cannot start: No host key available")
            return
        
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        # Run SSH server in a thread pool
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._run_server)
    
    def _run_server(self) -> None:
        """Run the SSH server (blocking)."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('0.0.0.0', self.port))
            sock.listen(100)
            sock.settimeout(1.0)
            
            self.logger.info(f"SSH handler listening on port {self.port}")
            
            while self.running:
                try:
                    client, addr = sock.accept()
                    # Handle each connection in a new thread
                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(client, addr)
                    )
                    thread.daemon = True
                    thread.start()
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        self.logger.error(f"SSH accept error: {e}")
        except Exception as e:
            self.logger.error(f"SSH server error: {e}")
        finally:
            try:
                sock.close()
            except:
                pass
    
    def _handle_client(self, client: socket.socket, addr: tuple) -> None:
        """Handle an SSH client connection."""
        source_ip = addr[0]
        source_port = addr[1]
        
        session_id = self.generate_session_id()
        self.log_connection(source_ip, source_port)
        self.create_session(session_id, source_ip, source_port, 'ssh_shell')
        
        commands_executed = 0
        authenticated = False
        
        try:
            transport = Transport(client)
            transport.local_version = self.banner
            transport.add_server_key(self.host_key)
            
            server = SSHServerInterface(self, source_ip)
            transport.start_server(server=server)
            
            # Wait for authentication (with timeout)
            channel = transport.accept(timeout=30)
            
            if channel is None:
                return
            
            authenticated = server.authenticated
            
            if authenticated:
                # Shell emulation
                commands_executed = self._shell_loop(channel, source_ip, session_id)
            
        except Exception as e:
            self.logger.debug(f"SSH handler error: {e}")
        finally:
            try:
                transport.close()
            except:
                pass
            self.end_session(session_id, commands_executed, authenticated)
    
    def _shell_loop(self, channel, source_ip: str, session_id: str) -> int:
        """Emulate an SSH shell."""
        commands_executed = 0
        
        try:
            channel.send(b"\r\nWelcome to Ubuntu 18.04.5 LTS\r\n\r\n")
            
            while self.running:
                channel.send(b"root@iot-device:~# ")
                
                # Read command
                command = self._read_command(channel)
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
                output, should_exit = self._process_command(command)
                
                if should_exit:
                    channel.send(b"logout\r\n")
                    break
                
                if output:
                    channel.send((output + "\r\n").encode())
        
        except Exception as e:
            self.logger.debug(f"SSH shell error: {e}")
        
        return commands_executed
    
    def _read_command(self, channel, timeout: float = 300.0) -> Optional[str]:
        """Read a command from the SSH channel."""
        try:
            channel.settimeout(timeout)
            data = b""
            
            while True:
                byte = channel.recv(1)
                if not byte:
                    return None
                
                if byte == b'\r' or byte == b'\n':
                    channel.send(b"\r\n")
                    break
                
                # Handle backspace
                if byte == b'\x7f' or byte == b'\x08':
                    if data:
                        data = data[:-1]
                        channel.send(b'\x08 \x08')
                    continue
                
                # Echo character
                channel.send(byte)
                data += byte
            
            return data.decode('utf-8', errors='ignore')
        
        except Exception:
            return None
    
    def _process_command(self, command: str) -> tuple:
        """Process a shell command."""
        parts = command.strip().split()
        if not parts:
            return ("", False)
        
        cmd = parts[0]
        args = parts[1:] if len(parts) > 1 else []
        
        if cmd in ('exit', 'logout', 'quit'):
            return ("", True)
        
        elif cmd == 'ls':
            return ("bin  etc  home  proc  root  tmp  var", False)
        
        elif cmd == 'pwd':
            return ("/root", False)
        
        elif cmd == 'whoami':
            return ("root", False)
        
        elif cmd == 'id':
            return ("uid=0(root) gid=0(root) groups=0(root)", False)
        
        elif cmd == 'uname':
            if '-a' in args:
                return ("Linux iot-device 4.15.0-112-generic #113-Ubuntu SMP x86_64 GNU/Linux", False)
            return ("Linux", False)
        
        elif cmd == 'cat':
            if args and '/etc/passwd' in args[0]:
                return ("root:x:0:0:root:/root:/bin/bash", False)
            return ("", False)
        
        elif cmd == 'ps':
            return ("  PID TTY          TIME CMD\r\n    1 ?        00:00:02 init", False)
        
        elif cmd == 'echo':
            return (' '.join(args), False)
        
        elif cmd in ('wget', 'curl', 'tftp'):
            return (f"{cmd}: Connecting to server...", False)
        
        elif cmd == 'help':
            return ("Type 'exit' to logout.", False)
        
        else:
            return (f"-bash: {cmd}: command not found", False)
    
    async def stop(self) -> None:
        """Stop the SSH server."""
        self.running = False
    
    async def handle_connection(self, reader, writer) -> None:
        """Not used for SSH (uses socket directly)."""
        pass

