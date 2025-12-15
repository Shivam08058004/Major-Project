"""
Geolocation Service for IoT Honeypot
Provides IP-to-location mapping using GeoIP2 or fallback API.
"""

import os
import json
import requests
from typing import Dict, Optional
from functools import lru_cache

try:
    import geoip2.database
    import geoip2.errors
    GEOIP2_AVAILABLE = True
except ImportError:
    GEOIP2_AVAILABLE = False


class GeoLocationService:
    """
    Service for geolocating IP addresses.
    
    Uses MaxMind GeoIP2 database if available, falls back to free API.
    """
    
    _instance: Optional['GeoLocationService'] = None
    
    def __new__(cls, *args, **kwargs):
        """Singleton pattern."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self, database_path: Optional[str] = None, fallback_api: Optional[str] = None):
        """
        Initialize geolocation service.
        
        Args:
            database_path: Path to MaxMind GeoLite2-City.mmdb database
            fallback_api: Fallback API URL template (use {ip} placeholder)
        """
        if self._initialized:
            return
        
        self._database_path = database_path or './data/GeoLite2-City.mmdb'
        self._fallback_api = fallback_api or 'http://ip-api.com/json/{ip}'
        self._reader = None
        self._initialized = True
        
        self._init_geoip()
    
    def _init_geoip(self) -> None:
        """Initialize GeoIP2 reader if database exists."""
        if GEOIP2_AVAILABLE and os.path.exists(self._database_path):
            try:
                self._reader = geoip2.database.Reader(self._database_path)
            except Exception:
                self._reader = None
    
    @lru_cache(maxsize=10000)
    def lookup(self, ip_address: str) -> Dict[str, Optional[str]]:
        """
        Look up geolocation for an IP address.
        
        Args:
            ip_address: IP address to look up
            
        Returns:
            Dictionary with geolocation data
        """
        # Skip private/local IPs
        if self._is_private_ip(ip_address):
            return self._empty_result()
        
        # Try GeoIP2 database first
        if self._reader:
            result = self._lookup_geoip2(ip_address)
            if result['country']:
                return result
        
        # Fall back to API
        return self._lookup_api(ip_address)
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private/local."""
        private_prefixes = [
            '10.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
            '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
            '172.30.', '172.31.', '192.168.', '127.', '0.', '169.254.'
        ]
        return any(ip.startswith(prefix) for prefix in private_prefixes)
    
    def _empty_result(self) -> Dict[str, Optional[str]]:
        """Return empty result structure."""
        return {
            'country': None,
            'country_code': None,
            'city': None,
            'region': None,
            'latitude': None,
            'longitude': None,
            'timezone': None,
            'isp': None,
            'org': None,
        }
    
    def _lookup_geoip2(self, ip_address: str) -> Dict[str, Optional[str]]:
        """Look up using GeoIP2 database."""
        try:
            response = self._reader.city(ip_address)
            return {
                'country': response.country.name,
                'country_code': response.country.iso_code,
                'city': response.city.name,
                'region': response.subdivisions.most_specific.name if response.subdivisions else None,
                'latitude': response.location.latitude,
                'longitude': response.location.longitude,
                'timezone': response.location.time_zone,
                'isp': None,
                'org': None,
            }
        except (geoip2.errors.AddressNotFoundError, Exception):
            return self._empty_result()
    
    def _lookup_api(self, ip_address: str) -> Dict[str, Optional[str]]:
        """Look up using fallback API."""
        try:
            url = self._fallback_api.format(ip=ip_address)
            response = requests.get(url, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                
                # Handle ip-api.com format
                if 'status' in data:
                    if data.get('status') == 'success':
                        return {
                            'country': data.get('country'),
                            'country_code': data.get('countryCode'),
                            'city': data.get('city'),
                            'region': data.get('regionName'),
                            'latitude': data.get('lat'),
                            'longitude': data.get('lon'),
                            'timezone': data.get('timezone'),
                            'isp': data.get('isp'),
                            'org': data.get('org'),
                        }
                
                # Generic API response
                return {
                    'country': data.get('country') or data.get('country_name'),
                    'country_code': data.get('country_code') or data.get('countryCode'),
                    'city': data.get('city'),
                    'region': data.get('region') or data.get('regionName'),
                    'latitude': data.get('latitude') or data.get('lat'),
                    'longitude': data.get('longitude') or data.get('lon'),
                    'timezone': data.get('timezone'),
                    'isp': data.get('isp'),
                    'org': data.get('org'),
                }
        except Exception:
            pass
        
        return self._empty_result()
    
    def batch_lookup(self, ip_addresses: list) -> Dict[str, Dict]:
        """
        Look up multiple IP addresses.
        
        Args:
            ip_addresses: List of IP addresses
            
        Returns:
            Dictionary mapping IP to geolocation data
        """
        return {ip: self.lookup(ip) for ip in ip_addresses}
    
    def get_country_code(self, ip_address: str) -> Optional[str]:
        """Get just the country code for an IP."""
        return self.lookup(ip_address).get('country_code')
    
    def get_coordinates(self, ip_address: str) -> tuple:
        """Get latitude and longitude for an IP."""
        data = self.lookup(ip_address)
        return (data.get('latitude'), data.get('longitude'))
    
    def clear_cache(self) -> None:
        """Clear the lookup cache."""
        self.lookup.cache_clear()
    
    def close(self) -> None:
        """Close the GeoIP2 reader."""
        if self._reader:
            self._reader.close()
            self._reader = None


# Global service instance
_geo_service: Optional[GeoLocationService] = None


def get_geo_service() -> GeoLocationService:
    """Get the global geolocation service instance."""
    global _geo_service
    if _geo_service is None:
        _geo_service = GeoLocationService()
    return _geo_service

