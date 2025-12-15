"""
Database Operations for IoT Honeypot
Handles all database operations for logging attacks, credentials, and sessions.
"""

import asyncio
import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional
from contextlib import contextmanager


class Database:
    """
    Database manager for the IoT Honeypot system.
    
    Uses SQLite for simplicity and portability.
    Can be extended to support PostgreSQL for production deployments.
    """
    
    _instance: Optional['Database'] = None
    
    def __new__(cls, *args, **kwargs):
        """Singleton pattern."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self, db_path: Optional[str] = None):
        """
        Initialize database connection.
        
        Args:
            db_path: Path to SQLite database file
        """
        if self._initialized:
            return
        
        self._db_path = db_path or './data/honeypot.db'
        self._connection: Optional[sqlite3.Connection] = None
        self._lock = asyncio.Lock()
        self._initialized = True
        
        # Auto-initialize synchronously
        self._sync_initialize()
    
    def _sync_initialize(self) -> None:
        """Initialize database synchronously."""
        # Ensure directory exists
        db_dir = os.path.dirname(self._db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        
        self._connection = sqlite3.connect(self._db_path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._create_tables()
    
    async def initialize(self) -> None:
        """Initialize database and create tables (async version)."""
        if self._connection is not None:
            return
        
        # Ensure directory exists
        db_dir = os.path.dirname(self._db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        
        async with self._lock:
            self._connection = sqlite3.connect(self._db_path, check_same_thread=False)
            self._connection.row_factory = sqlite3.Row
            self._create_tables()
    
    def _create_tables(self) -> None:
        """Create database tables if they don't exist."""
        cursor = self._connection.cursor()
        
        # Attacks table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT NOT NULL,
                source_port INTEGER,
                protocol TEXT NOT NULL,
                device_type TEXT,
                attack_type TEXT,
                payload TEXT,
                raw_data TEXT,
                country TEXT,
                city TEXT,
                latitude REAL,
                longitude REAL,
                metadata TEXT
            )
        ''')
        
        # Credentials table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                success INTEGER DEFAULT 0,
                device_type TEXT,
                country TEXT,
                city TEXT
            )
        ''')
        
        # Commands table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                session_id TEXT,
                command TEXT NOT NULL,
                output TEXT,
                is_suspicious INTEGER DEFAULT 0
            )
        ''')
        
        # Sessions table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT UNIQUE NOT NULL,
                source_ip TEXT NOT NULL,
                source_port INTEGER,
                protocol TEXT NOT NULL,
                device_type TEXT,
                start_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                end_time DATETIME,
                duration_seconds REAL,
                country TEXT,
                city TEXT,
                commands_count INTEGER DEFAULT 0,
                is_authenticated INTEGER DEFAULT 0
            )
        ''')
        
        # Alerts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT UNIQUE NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT,
                acknowledged INTEGER DEFAULT 0
            )
        ''')
        
        # Create indexes for better query performance
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks(timestamp)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_attacks_source_ip ON attacks(source_ip)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_attacks_protocol ON attacks(protocol)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_credentials_source_ip ON credentials(source_ip)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_commands_session_id ON commands(session_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_sessions_session_id ON sessions(session_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)')
        
        self._connection.commit()
    
    @contextmanager
    def _get_cursor(self):
        """Get a database cursor with proper error handling."""
        if self._connection is None:
            self._sync_initialize()
        
        cursor = self._connection.cursor()
        try:
            yield cursor
            self._connection.commit()
        except Exception as e:
            self._connection.rollback()
            raise e
    
    def log_attack(self, attack_data: Dict[str, Any]) -> int:
        """
        Log an attack event.
        
        Args:
            attack_data: Dictionary containing attack information
            
        Returns:
            ID of the inserted record
        """
        with self._get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO attacks (
                    source_ip, source_port, protocol, device_type, attack_type,
                    payload, raw_data, country, city, latitude, longitude, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                attack_data.get('source_ip'),
                attack_data.get('source_port'),
                attack_data.get('protocol'),
                attack_data.get('device_type'),
                attack_data.get('attack_type'),
                attack_data.get('payload'),
                attack_data.get('raw_data'),
                attack_data.get('country'),
                attack_data.get('city'),
                attack_data.get('latitude'),
                attack_data.get('longitude'),
                json.dumps(attack_data.get('metadata', {}))
            ))
            return cursor.lastrowid
    
    def log_credentials(self, username: str, password: str, source_ip: str, 
                        protocol: str, success: bool = False, 
                        device_type: str = None, geo_data: Dict = None) -> int:
        """
        Log captured credentials.
        
        Args:
            username: Attempted username
            password: Attempted password
            source_ip: Source IP address
            protocol: Protocol used
            success: Whether login was "successful"
            device_type: Type of device targeted
            geo_data: Geolocation data
            
        Returns:
            ID of the inserted record
        """
        geo_data = geo_data or {}
        with self._get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO credentials (
                    source_ip, protocol, username, password, success, 
                    device_type, country, city
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                source_ip, protocol, username, password, int(success),
                device_type, geo_data.get('country'), geo_data.get('city')
            ))
            return cursor.lastrowid
    
    def log_command(self, source_ip: str, protocol: str, command: str,
                    session_id: str = None, output: str = None,
                    is_suspicious: bool = False) -> int:
        """
        Log an executed command.
        
        Args:
            source_ip: Source IP address
            protocol: Protocol used
            command: Command executed
            session_id: Session identifier
            output: Command output (fake)
            is_suspicious: Whether command is suspicious
            
        Returns:
            ID of the inserted record
        """
        with self._get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO commands (
                    source_ip, protocol, session_id, command, output, is_suspicious
                ) VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                source_ip, protocol, session_id, command, output, int(is_suspicious)
            ))
            return cursor.lastrowid
    
    def create_session(self, session_id: str, source_ip: str, source_port: int,
                       protocol: str, device_type: str = None, geo_data: Dict = None) -> None:
        """Create a new session record."""
        geo_data = geo_data or {}
        with self._get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO sessions (
                    session_id, source_ip, source_port, protocol, device_type,
                    country, city
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                session_id, source_ip, source_port, protocol, device_type,
                geo_data.get('country'), geo_data.get('city')
            ))
    
    def end_session(self, session_id: str, commands_count: int = 0,
                    is_authenticated: bool = False) -> None:
        """End a session and update statistics."""
        with self._get_cursor() as cursor:
            cursor.execute('''
                UPDATE sessions SET
                    end_time = CURRENT_TIMESTAMP,
                    duration_seconds = (julianday(CURRENT_TIMESTAMP) - julianday(start_time)) * 86400,
                    commands_count = ?,
                    is_authenticated = ?
                WHERE session_id = ?
            ''', (commands_count, int(is_authenticated), session_id))
    
    def get_attacks(self, limit: int = 100, offset: int = 0,
                    protocol: str = None, since: datetime = None) -> List[Dict]:
        """Get attack records with optional filtering."""
        query = 'SELECT * FROM attacks WHERE 1=1'
        params = []
        
        if protocol:
            query += ' AND protocol = ?'
            params.append(protocol)
        
        if since:
            query += ' AND timestamp >= ?'
            params.append(since.isoformat())
        
        query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        with self._get_cursor() as cursor:
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def get_credentials(self, limit: int = 100, offset: int = 0) -> List[Dict]:
        """Get credential records."""
        with self._get_cursor() as cursor:
            cursor.execute('''
                SELECT * FROM credentials 
                ORDER BY timestamp DESC 
                LIMIT ? OFFSET ?
            ''', (limit, offset))
            return [dict(row) for row in cursor.fetchall()]
    
    def get_commands(self, session_id: str = None, limit: int = 100) -> List[Dict]:
        """Get command records."""
        with self._get_cursor() as cursor:
            if session_id:
                cursor.execute('''
                    SELECT * FROM commands 
                    WHERE session_id = ? 
                    ORDER BY timestamp DESC 
                    LIMIT ?
                ''', (session_id, limit))
            else:
                cursor.execute('''
                    SELECT * FROM commands 
                    ORDER BY timestamp DESC 
                    LIMIT ?
                ''', (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    def get_sessions(self, limit: int = 100, offset: int = 0) -> List[Dict]:
        """Get session records with actual command counts."""
        with self._get_cursor() as cursor:
            # Get sessions with actual command count from commands table
            cursor.execute('''
                SELECT s.*, 
                       COALESCE((SELECT COUNT(*) FROM commands c WHERE c.session_id = s.session_id), 0) as actual_commands_count
                FROM sessions s
                ORDER BY s.start_time DESC 
                LIMIT ? OFFSET ?
            ''', (limit, offset))
            sessions = [dict(row) for row in cursor.fetchall()]
            
            # Update commands_count with actual count from commands table
            for session in sessions:
                session['commands_count'] = session.pop('actual_commands_count', session.get('commands_count', 0))
            
            return sessions
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get overall statistics."""
        with self._get_cursor() as cursor:
            stats = {}
            
            # Total attacks
            cursor.execute('SELECT COUNT(*) FROM attacks')
            stats['total_attacks'] = cursor.fetchone()[0]
            
            # Total credentials
            cursor.execute('SELECT COUNT(*) FROM credentials')
            stats['total_credentials'] = cursor.fetchone()[0]
            
            # Total sessions
            cursor.execute('SELECT COUNT(*) FROM sessions')
            stats['total_sessions'] = cursor.fetchone()[0]
            
            # Attacks by protocol
            cursor.execute('''
                SELECT protocol, COUNT(*) as count 
                FROM attacks 
                GROUP BY protocol
            ''')
            stats['attacks_by_protocol'] = dict(cursor.fetchall())
            
            # Top 10 source IPs
            cursor.execute('''
                SELECT source_ip, COUNT(*) as count 
                FROM attacks 
                GROUP BY source_ip 
                ORDER BY count DESC 
                LIMIT 10
            ''')
            stats['top_source_ips'] = dict(cursor.fetchall())
            
            # Top 10 usernames
            cursor.execute('''
                SELECT username, COUNT(*) as count 
                FROM credentials 
                GROUP BY username 
                ORDER BY count DESC 
                LIMIT 10
            ''')
            stats['top_usernames'] = dict(cursor.fetchall())
            
            # Top 10 passwords
            cursor.execute('''
                SELECT password, COUNT(*) as count 
                FROM credentials 
                GROUP BY password 
                ORDER BY count DESC 
                LIMIT 10
            ''')
            stats['top_passwords'] = dict(cursor.fetchall())
            
            # Attacks by country
            cursor.execute('''
                SELECT country, COUNT(*) as count 
                FROM attacks 
                WHERE country IS NOT NULL 
                GROUP BY country 
                ORDER BY count DESC 
                LIMIT 10
            ''')
            stats['attacks_by_country'] = dict(cursor.fetchall())
            
            return stats
    
    def get_attack_timeline(self, hours: int = 24) -> List[Dict]:
        """Get attack timeline for the last N hours."""
        with self._get_cursor() as cursor:
            cursor.execute('''
                SELECT 
                    strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                    COUNT(*) as count
                FROM attacks
                WHERE timestamp >= datetime('now', ?)
                GROUP BY hour
                ORDER BY hour
            ''', (f'-{hours} hours',))
            return [dict(row) for row in cursor.fetchall()]
    
    def log_alert(self, alert_id: str, alert_type: str, severity: str,
                  source_ip: str, protocol: str, message: str,
                  details: Dict = None) -> int:
        """
        Log an alert to the database.
        
        Args:
            alert_id: Unique alert identifier
            alert_type: Type of alert
            severity: Alert severity (low, medium, high, critical)
            source_ip: Source IP address
            protocol: Protocol involved
            message: Alert message
            details: Additional details
            
        Returns:
            ID of the inserted record
        """
        with self._get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO alerts (
                    alert_id, alert_type, severity, source_ip, protocol, message, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert_id, alert_type, severity, source_ip, protocol, message,
                json.dumps(details or {})
            ))
            return cursor.lastrowid
    
    def get_alerts(self, limit: int = 100, severity: str = None,
                   alert_type: str = None) -> List[Dict]:
        """Get alerts with optional filtering."""
        query = 'SELECT * FROM alerts WHERE 1=1'
        params = []
        
        if severity:
            query += ' AND severity = ?'
            params.append(severity)
        
        if alert_type:
            query += ' AND alert_type = ?'
            params.append(alert_type)
        
        query += ' ORDER BY timestamp DESC LIMIT ?'
        params.append(limit)
        
        with self._get_cursor() as cursor:
            cursor.execute(query, params)
            rows = cursor.fetchall()
            result = []
            for row in rows:
                d = dict(row)
                # Parse details JSON
                if d.get('details'):
                    try:
                        d['details'] = json.loads(d['details'])
                    except:
                        d['details'] = {}
                # Use alert_id as 'id' for frontend compatibility
                d['id'] = d.get('alert_id', d.get('id'))
                result.append(d)
            return result
    
    def acknowledge_alert(self, alert_id: str) -> bool:
        """Acknowledge an alert by its ID."""
        with self._get_cursor() as cursor:
            cursor.execute('''
                UPDATE alerts SET acknowledged = 1 WHERE alert_id = ?
            ''', (alert_id,))
            return cursor.rowcount > 0
    
    def export_to_json(self, filepath: str) -> None:
        """Export all data to JSON file."""
        data = {
            'attacks': self.get_attacks(limit=10000),
            'credentials': self.get_credentials(limit=10000),
            'sessions': self.get_sessions(limit=10000),
            'statistics': self.get_statistics()
        }
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, default=str)
    
    def export_to_csv(self, table: str, filepath: str) -> None:
        """Export a table to CSV file."""
        import csv
        
        with self._get_cursor() as cursor:
            cursor.execute(f'SELECT * FROM {table}')
            rows = cursor.fetchall()
            
            if rows:
                with open(filepath, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow([description[0] for description in cursor.description])
                    writer.writerows(rows)
    
    async def close(self) -> None:
        """Close database connection."""
        if self._connection:
            self._connection.close()
            self._connection = None

