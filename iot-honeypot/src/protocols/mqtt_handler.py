"""
MQTT Protocol Handler
Simulates IoT MQTT broker for the honeypot.
"""

import asyncio
import struct
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .base_handler import BaseHandler
from ..logging.logger import HoneypotLogger
from ..logging.database import Database


# MQTT Protocol Constants
MQTT_CONNECT = 0x10
MQTT_CONNACK = 0x20
MQTT_PUBLISH = 0x30
MQTT_PUBACK = 0x40
MQTT_SUBSCRIBE = 0x80
MQTT_SUBACK = 0x90
MQTT_UNSUBSCRIBE = 0xA0
MQTT_UNSUBACK = 0xB0
MQTT_PINGREQ = 0xC0
MQTT_PINGRESP = 0xD0
MQTT_DISCONNECT = 0xE0


class MQTTHandler(BaseHandler):
    """
    MQTT protocol handler for simulating IoT message broker.
    
    Features:
    - Basic MQTT 3.1.1 protocol support
    - Topic subscription logging
    - Message payload capture
    - Credential harvesting
    """
    
    def __init__(self, config: Dict[str, Any], logger: HoneypotLogger, database: Database):
        super().__init__(config, logger, database)
        self.port = config.get('port', 1883)
        self.ssl_port = config.get('ssl_port', 8883)
        
        # Track subscriptions
        self.subscriptions: Dict[str, List[str]] = {}
        
        # Common IoT topics
        self.known_topics = [
            'home/+/status',
            'device/+/telemetry',
            'sensor/+/data',
            '$SYS/#',
            'cmd/+/exec',
        ]
    
    @property
    def protocol_name(self) -> str:
        return 'mqtt'
    
    async def start(self) -> None:
        """Start the MQTT broker."""
        self.running = True
        self.stats['start_time'] = datetime.now()
        
        self.server = await asyncio.start_server(
            self.handle_connection,
            '0.0.0.0',
            self.port
        )
        
        self.logger.info(f"MQTT handler listening on port {self.port}")
        
        async with self.server:
            await self.server.serve_forever()
    
    async def stop(self) -> None:
        """Stop the MQTT broker."""
        self.running = False
        if self.server:
            self.server.close()
            await self.server.wait_closed()
    
    async def handle_connection(self, reader: asyncio.StreamReader, 
                                writer: asyncio.StreamWriter) -> None:
        """Handle an incoming MQTT connection."""
        peer = writer.get_extra_info('peername')
        source_ip = peer[0] if peer else 'unknown'
        source_port = peer[1] if peer else 0
        
        session_id = self.generate_session_id()
        self.log_connection(source_ip, source_port)
        self.create_session(session_id, source_ip, source_port, 'mqtt_broker')
        
        client_id = None
        authenticated = False
        message_count = 0
        
        try:
            while self.running:
                # Read MQTT packet
                packet = await self._read_packet(reader)
                if packet is None:
                    break
                
                packet_type = packet[0] & 0xF0
                
                if packet_type == MQTT_CONNECT:
                    client_id, username, password = self._parse_connect(packet)
                    
                    # Log credentials if provided
                    if username:
                        self.log_credentials(
                            source_ip=source_ip,
                            username=username,
                            password=password or '',
                            success=True,
                            device_type='mqtt_client'
                        )
                        authenticated = True
                    
                    # Log connection
                    self.log_attack(
                        source_ip=source_ip,
                        attack_type='mqtt_connect',
                        payload=f"client_id={client_id}",
                        metadata={
                            'client_id': client_id,
                            'username': username,
                            'has_password': bool(password)
                        }
                    )
                    
                    # Send CONNACK
                    connack = bytes([MQTT_CONNACK, 2, 0, 0])
                    writer.write(connack)
                    await writer.drain()
                
                elif packet_type == MQTT_PUBLISH:
                    topic, payload = self._parse_publish(packet)
                    message_count += 1
                    
                    # Log as command for session tracking
                    self.log_command(
                        source_ip=source_ip,
                        command=f"PUBLISH {topic}: {payload[:100]}",
                        session_id=session_id,
                        is_suspicious=self._is_suspicious_payload(payload)
                    )
                    
                    # Log published message
                    self.log_attack(
                        source_ip=source_ip,
                        attack_type='mqtt_publish',
                        payload=f"topic={topic}, data={payload[:100]}",
                        metadata={
                            'topic': topic,
                            'payload': payload,
                            'client_id': client_id
                        }
                    )
                    
                    # Check for command injection attempts
                    if self._is_suspicious_payload(payload):
                        self.log_attack(
                            source_ip=source_ip,
                            attack_type='mqtt_injection',
                            payload=payload[:200],
                            metadata={'topic': topic}
                        )
                    
                    # Send PUBACK if QoS > 0
                    qos = (packet[0] >> 1) & 0x03
                    if qos > 0 and len(packet) > 2:
                        packet_id = struct.unpack('!H', packet[2:4])[0]
                        puback = bytes([MQTT_PUBACK, 2]) + struct.pack('!H', packet_id)
                        writer.write(puback)
                        await writer.drain()
                
                elif packet_type == MQTT_SUBSCRIBE:
                    topics = self._parse_subscribe(packet)
                    
                    for topic, qos in topics:
                        message_count += 1
                        
                        # Log as command for session tracking
                        self.log_command(
                            source_ip=source_ip,
                            command=f"SUBSCRIBE {topic} (QoS {qos})",
                            session_id=session_id,
                            is_suspicious=False
                        )
                        
                        self.log_attack(
                            source_ip=source_ip,
                            attack_type='mqtt_subscribe',
                            payload=f"topic={topic}",
                            metadata={'topic': topic, 'qos': qos}
                        )
                    
                    # Send SUBACK
                    if len(packet) > 2:
                        packet_id = struct.unpack('!H', packet[2:4])[0]
                        suback = bytes([MQTT_SUBACK, 2 + len(topics)]) + struct.pack('!H', packet_id)
                        suback += bytes([0] * len(topics))  # QoS 0 for all
                        writer.write(suback)
                        await writer.drain()
                
                elif packet_type == MQTT_PINGREQ:
                    # Send PINGRESP
                    writer.write(bytes([MQTT_PINGRESP, 0]))
                    await writer.drain()
                
                elif packet_type == MQTT_DISCONNECT:
                    break
        
        except asyncio.TimeoutError:
            pass
        except Exception as e:
            self.logger.debug(f"MQTT handler error: {e}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except:
                pass
            self.end_session(session_id, message_count, authenticated)
    
    async def _read_packet(self, reader: asyncio.StreamReader) -> Optional[bytes]:
        """Read a complete MQTT packet."""
        try:
            # Read fixed header
            header = await asyncio.wait_for(reader.read(1), timeout=300.0)
            if not header:
                return None
            
            # Read remaining length (variable length encoding)
            remaining_length = 0
            multiplier = 1
            
            for _ in range(4):
                byte = await reader.read(1)
                if not byte:
                    return None
                
                remaining_length += (byte[0] & 0x7F) * multiplier
                multiplier *= 128
                
                if (byte[0] & 0x80) == 0:
                    break
            
            # Read payload
            payload = b''
            if remaining_length > 0:
                payload = await reader.read(remaining_length)
            
            return header + payload
        
        except asyncio.TimeoutError:
            return None
        except Exception:
            return None
    
    def _parse_connect(self, packet: bytes) -> Tuple[str, Optional[str], Optional[str]]:
        """Parse MQTT CONNECT packet."""
        try:
            # Skip fixed header
            idx = 2
            while packet[idx - 1] & 0x80:
                idx += 1
            
            # Protocol name length
            proto_len = struct.unpack('!H', packet[idx:idx+2])[0]
            idx += 2 + proto_len
            
            # Protocol level
            idx += 1
            
            # Connect flags
            flags = packet[idx]
            has_username = bool(flags & 0x80)
            has_password = bool(flags & 0x40)
            idx += 1
            
            # Keep alive
            idx += 2
            
            # Client ID
            client_id_len = struct.unpack('!H', packet[idx:idx+2])[0]
            idx += 2
            client_id = packet[idx:idx+client_id_len].decode('utf-8', errors='ignore')
            idx += client_id_len
            
            username = None
            password = None
            
            # Username
            if has_username and idx < len(packet):
                user_len = struct.unpack('!H', packet[idx:idx+2])[0]
                idx += 2
                username = packet[idx:idx+user_len].decode('utf-8', errors='ignore')
                idx += user_len
            
            # Password
            if has_password and idx < len(packet):
                pass_len = struct.unpack('!H', packet[idx:idx+2])[0]
                idx += 2
                password = packet[idx:idx+pass_len].decode('utf-8', errors='ignore')
            
            return client_id, username, password
        
        except Exception:
            return 'unknown', None, None
    
    def _parse_publish(self, packet: bytes) -> Tuple[str, str]:
        """Parse MQTT PUBLISH packet."""
        try:
            # Skip fixed header
            idx = 2
            while packet[idx - 1] & 0x80:
                idx += 1
            
            # Topic length
            topic_len = struct.unpack('!H', packet[idx:idx+2])[0]
            idx += 2
            
            # Topic
            topic = packet[idx:idx+topic_len].decode('utf-8', errors='ignore')
            idx += topic_len
            
            # QoS
            qos = (packet[0] >> 1) & 0x03
            if qos > 0:
                idx += 2  # Skip packet ID
            
            # Payload
            payload = packet[idx:].decode('utf-8', errors='ignore')
            
            return topic, payload
        
        except Exception:
            return 'unknown', ''
    
    def _parse_subscribe(self, packet: bytes) -> List[Tuple[str, int]]:
        """Parse MQTT SUBSCRIBE packet."""
        topics = []
        
        try:
            # Skip fixed header and packet ID
            idx = 4
            while packet[idx - 2] & 0x80:
                idx += 1
            
            while idx < len(packet):
                # Topic length
                topic_len = struct.unpack('!H', packet[idx:idx+2])[0]
                idx += 2
                
                # Topic
                topic = packet[idx:idx+topic_len].decode('utf-8', errors='ignore')
                idx += topic_len
                
                # QoS
                qos = packet[idx] if idx < len(packet) else 0
                idx += 1
                
                topics.append((topic, qos))
        
        except Exception:
            pass
        
        return topics
    
    def _is_suspicious_payload(self, payload: str) -> bool:
        """Check if payload contains suspicious content."""
        suspicious_patterns = [
            'wget', 'curl', 'bash', 'sh -c', 'chmod', '/bin/',
            'rm -rf', 'nc ', ';', '|', '`', '$(', '${',
        ]
        payload_lower = payload.lower()
        return any(pattern in payload_lower for pattern in suspicious_patterns)

