"""
Alert Manager for IoT Honeypot
Handles alert generation and notifications.
"""

import asyncio
import json
import smtplib
import ssl
from collections import defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Any, Callable, Dict, List, Optional

import requests

from ..logging.database import Database


@dataclass
class Alert:
    """Alert data structure."""
    id: str
    timestamp: datetime
    alert_type: str
    severity: str  # 'low', 'medium', 'high', 'critical'
    source_ip: str
    protocol: str
    message: str
    details: Dict[str, Any]
    acknowledged: bool = False
    
    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data['timestamp'] = self.timestamp.isoformat()
        return data


class AlertManager:
    """
    Manages alert generation and notification delivery.
    
    Features:
    - Multiple alert types (login attempts, suspicious commands, etc.)
    - Rate limiting to prevent alert flooding
    - Email and webhook notifications
    - In-memory alert storage for dashboard
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialize alert manager.
        
        Args:
            config: Alert configuration dictionary
        """
        self.config = config or {}
        self.enabled = self.config.get('enabled', True)
        
        # Database for persistent storage
        self.db = Database()
        
        # In-memory cache for rate limiting only
        self.alerts: List[Alert] = []
        self.max_alerts = 10000
        
        # Rate limiting
        self.rate_limits: Dict[str, datetime] = {}
        self.rate_limit_window = timedelta(minutes=5)
        
        # Counters for threshold-based alerts
        self.counters: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.counter_window_start: Dict[str, datetime] = {}
        
        # Thresholds
        self.thresholds = self.config.get('thresholds', {
            'login_attempts': 5,
            'attack_frequency': 10,
            'suspicious_commands': ['wget', 'curl', 'tftp', 'chmod', 'rm -rf', '/bin/busybox']
        })
        
        # Email config
        self.email_config = self.config.get('email', {})
        
        # Webhook config
        self.webhook_config = self.config.get('webhook', {})
        
        # Callbacks for real-time notifications
        self.callbacks: List[Callable[[Alert], None]] = []
        
        self._alert_counter = 0
    
    def register_callback(self, callback: Callable[[Alert], None]) -> None:
        """Register a callback for real-time alert notifications."""
        self.callbacks.append(callback)
    
    def _generate_alert_id(self) -> str:
        """Generate unique alert ID."""
        self._alert_counter += 1
        return f"ALT-{datetime.now().strftime('%Y%m%d%H%M%S')}-{self._alert_counter:05d}"
    
    def _is_rate_limited(self, alert_key: str) -> bool:
        """Check if alert type is rate limited."""
        if alert_key in self.rate_limits:
            if datetime.now() - self.rate_limits[alert_key] < self.rate_limit_window:
                return True
        return False
    
    def _update_rate_limit(self, alert_key: str) -> None:
        """Update rate limit for alert type."""
        self.rate_limits[alert_key] = datetime.now()
    
    def create_alert(self, alert_type: str, severity: str, source_ip: str,
                     protocol: str, message: str, details: Dict = None) -> Optional[Alert]:
        """
        Create a new alert.
        
        Args:
            alert_type: Type of alert
            severity: Alert severity (low, medium, high, critical)
            source_ip: Source IP address
            protocol: Protocol involved
            message: Alert message
            details: Additional details
            
        Returns:
            Created Alert object or None if rate limited
        """
        if not self.enabled:
            return None
        
        # Check rate limit
        alert_key = f"{alert_type}:{source_ip}"
        if self._is_rate_limited(alert_key):
            return None
        
        # Create alert
        alert = Alert(
            id=self._generate_alert_id(),
            timestamp=datetime.now(),
            alert_type=alert_type,
            severity=severity,
            source_ip=source_ip,
            protocol=protocol,
            message=message,
            details=details or {}
        )
        
        # Store alert in database
        try:
            self.db.log_alert(
                alert_id=alert.id,
                alert_type=alert.alert_type,
                severity=alert.severity,
                source_ip=alert.source_ip,
                protocol=alert.protocol,
                message=alert.message,
                details=alert.details
            )
        except Exception:
            pass  # Continue even if DB fails
        
        # Also store in memory for fast access
        self.alerts.append(alert)
        
        # Trim old alerts if needed
        if len(self.alerts) > self.max_alerts:
            self.alerts = self.alerts[-self.max_alerts:]
        
        # Update rate limit
        self._update_rate_limit(alert_key)
        
        # Notify callbacks
        for callback in self.callbacks:
            try:
                callback(alert)
            except Exception:
                pass
        
        # Send notifications
        self._send_notifications(alert)
        
        return alert
    
    def check_login_threshold(self, source_ip: str, protocol: str) -> Optional[Alert]:
        """Check if login attempts exceed threshold."""
        window_key = f"login:{source_ip}"
        
        # Reset counter if window expired
        if window_key in self.counter_window_start:
            if datetime.now() - self.counter_window_start[window_key] > timedelta(minutes=5):
                self.counters['login'][source_ip] = 0
                self.counter_window_start[window_key] = datetime.now()
        else:
            self.counter_window_start[window_key] = datetime.now()
        
        # Increment counter
        self.counters['login'][source_ip] += 1
        count = self.counters['login'][source_ip]
        
        # Check threshold
        threshold = self.thresholds.get('login_attempts', 5)
        if count == threshold:
            return self.create_alert(
                alert_type='brute_force',
                severity='high',
                source_ip=source_ip,
                protocol=protocol,
                message=f'Multiple failed login attempts detected from {source_ip}',
                details={'attempts': count, 'window': '5 minutes'}
            )
        
        return None
    
    def check_attack_frequency(self, source_ip: str, protocol: str) -> Optional[Alert]:
        """Check if attack frequency exceeds threshold."""
        window_key = f"attack:{source_ip}"
        
        # Reset counter if window expired
        if window_key in self.counter_window_start:
            if datetime.now() - self.counter_window_start[window_key] > timedelta(minutes=1):
                self.counters['attack'][source_ip] = 0
                self.counter_window_start[window_key] = datetime.now()
        else:
            self.counter_window_start[window_key] = datetime.now()
        
        # Increment counter
        self.counters['attack'][source_ip] += 1
        count = self.counters['attack'][source_ip]
        
        # Check threshold
        threshold = self.thresholds.get('attack_frequency', 10)
        if count == threshold:
            return self.create_alert(
                alert_type='high_frequency',
                severity='medium',
                source_ip=source_ip,
                protocol=protocol,
                message=f'High attack frequency detected from {source_ip}',
                details={'attacks_per_minute': count}
            )
        
        return None
    
    def check_suspicious_command(self, source_ip: str, protocol: str, 
                                 command: str) -> Optional[Alert]:
        """Check if command is suspicious."""
        suspicious_commands = self.thresholds.get('suspicious_commands', [])
        
        command_lower = command.lower()
        for pattern in suspicious_commands:
            if pattern.lower() in command_lower:
                return self.create_alert(
                    alert_type='suspicious_command',
                    severity='high',
                    source_ip=source_ip,
                    protocol=protocol,
                    message=f'Suspicious command detected from {source_ip}',
                    details={'command': command, 'matched_pattern': pattern}
                )
        
        return None
    
    def alert_new_attack(self, source_ip: str, protocol: str, 
                         attack_type: str, payload: str = None) -> Alert:
        """Create alert for new attack."""
        return self.create_alert(
            alert_type='new_attack',
            severity='low',
            source_ip=source_ip,
            protocol=protocol,
            message=f'New {attack_type} attack from {source_ip}',
            details={'attack_type': attack_type, 'payload': payload[:500] if payload else None}
        )
    
    def _send_notifications(self, alert: Alert) -> None:
        """Send notifications for alert."""
        # Only send for high/critical severity
        if alert.severity not in ('high', 'critical'):
            return
        
        # Send email
        if self.email_config.get('enabled', False):
            self._send_email(alert)
        
        # Send webhook
        if self.webhook_config.get('enabled', False):
            self._send_webhook(alert)
    
    def _send_email(self, alert: Alert) -> None:
        """Send email notification."""
        try:
            smtp_server = self.email_config.get('smtp_server')
            smtp_port = self.email_config.get('smtp_port', 587)
            username = self.email_config.get('username')
            password = self.email_config.get('password')
            recipient = self.email_config.get('recipient')
            
            if not all([smtp_server, username, password, recipient]):
                return
            
            # Create message
            msg = MIMEMultipart()
            msg['From'] = username
            msg['To'] = recipient
            msg['Subject'] = f'[IoT Honeypot Alert] {alert.alert_type.upper()} - {alert.severity.upper()}'
            
            body = f"""
IoT Honeypot Alert

Alert ID: {alert.id}
Time: {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}
Type: {alert.alert_type}
Severity: {alert.severity.upper()}
Source IP: {alert.source_ip}
Protocol: {alert.protocol}

Message: {alert.message}

Details:
{json.dumps(alert.details, indent=2)}
"""
            msg.attach(MIMEText(body, 'plain'))
            
            # Send
            context = ssl.create_default_context()
            with smtplib.SMTP(smtp_server, smtp_port) as server:
                server.starttls(context=context)
                server.login(username, password)
                server.sendmail(username, recipient, msg.as_string())
        
        except Exception:
            pass  # Silently fail to avoid disrupting honeypot operation
    
    def _send_webhook(self, alert: Alert) -> None:
        """Send webhook notification."""
        try:
            url = self.webhook_config.get('url')
            if not url:
                return
            
            payload = {
                'alert': alert.to_dict(),
                'honeypot': 'iot-honeypot',
                'timestamp': datetime.now().isoformat()
            }
            
            requests.post(url, json=payload, timeout=5)
        
        except Exception:
            pass  # Silently fail
    
    def get_alerts(self, limit: int = 100, severity: str = None,
                   alert_type: str = None, since: datetime = None) -> List[Dict]:
        """Get alerts with optional filtering from database."""
        try:
            # Get from database for persistence
            alerts = self.db.get_alerts(limit=limit, severity=severity, alert_type=alert_type)
            return alerts
        except Exception:
            # Fallback to memory if DB fails
            filtered = self.alerts
            
            if severity:
                filtered = [a for a in filtered if a.severity == severity]
            
            if alert_type:
                filtered = [a for a in filtered if a.alert_type == alert_type]
            
            if since:
                filtered = [a for a in filtered if a.timestamp >= since]
            
            # Sort by timestamp descending
            filtered = sorted(filtered, key=lambda a: a.timestamp, reverse=True)
            
            return [a.to_dict() for a in filtered[:limit]]
    
    def acknowledge_alert(self, alert_id: str) -> bool:
        """Acknowledge an alert in database."""
        try:
            return self.db.acknowledge_alert(alert_id)
        except Exception:
            # Fallback to memory
            for alert in self.alerts:
                if alert.id == alert_id:
                    alert.acknowledged = True
                    return True
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get alert statistics."""
        now = datetime.now()
        last_hour = now - timedelta(hours=1)
        last_24h = now - timedelta(hours=24)
        
        alerts_last_hour = [a for a in self.alerts if a.timestamp >= last_hour]
        alerts_last_24h = [a for a in self.alerts if a.timestamp >= last_24h]
        
        # Count by severity
        by_severity = defaultdict(int)
        for alert in self.alerts:
            by_severity[alert.severity] += 1
        
        # Count by type
        by_type = defaultdict(int)
        for alert in self.alerts:
            by_type[alert.alert_type] += 1
        
        return {
            'total_alerts': len(self.alerts),
            'unacknowledged': len([a for a in self.alerts if not a.acknowledged]),
            'last_hour': len(alerts_last_hour),
            'last_24h': len(alerts_last_24h),
            'by_severity': dict(by_severity),
            'by_type': dict(by_type),
        }
    
    def clear_old_alerts(self, days: int = 7) -> int:
        """Clear alerts older than specified days."""
        cutoff = datetime.now() - timedelta(days=days)
        original_count = len(self.alerts)
        self.alerts = [a for a in self.alerts if a.timestamp >= cutoff]
        return original_count - len(self.alerts)

