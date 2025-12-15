"""
Tests for Device Emulators
"""

import pytest
import json

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))


class TestIPCamera:
    """Tests for IP Camera emulator."""
    
    @pytest.fixture
    def camera(self):
        """Create IP Camera instance for testing."""
        from src.devices.ip_camera import IPCamera
        
        config = {
            'enabled': True,
            'brand': 'TestCam',
            'model': 'TC-1000',
            'firmware': 'v1.0.0',
            'default_credentials': [
                {'username': 'admin', 'password': 'admin'}
            ]
        }
        
        return IPCamera(config)
    
    def test_device_type(self, camera):
        """Test device type is correct."""
        assert camera.device_type == 'ip_camera'
    
    def test_device_info(self, camera):
        """Test device info contains expected fields."""
        info = camera.get_device_info()
        
        assert info['brand'] == 'TestCam'
        assert info['model'] == 'TC-1000'
        assert info['firmware'] == 'v1.0.0'
        assert 'mac_address' in info
        assert 'serial_number' in info
    
    def test_login_page_response(self, camera):
        """Test login page HTTP response."""
        response = camera.get_http_response('/login')
        
        assert response['status'] == 200
        assert 'text/html' in response['headers']['Content-Type']
        assert 'TestCam' in response['body']
    
    def test_api_status_response(self, camera):
        """Test API status endpoint."""
        response = camera.get_http_response('/api/status')
        
        assert response['status'] == 200
        assert 'application/json' in response['headers']['Content-Type']
    
    def test_shell_response(self, camera):
        """Test shell command response."""
        response = camera.get_shell_response('ps')
        
        assert 'ipcam' in response.lower() or 'pid' in response.lower()
    
    def test_check_credentials_valid(self, camera):
        """Test valid credential check."""
        assert camera.check_credentials('admin', 'admin') == True
    
    def test_check_credentials_invalid(self, camera):
        """Test invalid credential check."""
        assert camera.check_credentials('admin', 'wrong') == False


class TestRouter:
    """Tests for Router emulator."""
    
    @pytest.fixture
    def router(self):
        """Create Router instance for testing."""
        from src.devices.router import Router
        
        config = {
            'enabled': True,
            'brand': 'TestRouter',
            'model': 'TR-5000',
            'firmware': 'v2.0.0',
            'default_credentials': [
                {'username': 'admin', 'password': 'admin'}
            ]
        }
        
        return Router(config)
    
    def test_device_type(self, router):
        """Test device type is correct."""
        assert router.device_type == 'router'
    
    def test_device_info(self, router):
        """Test device info contains expected fields."""
        info = router.get_device_info()
        
        assert info['brand'] == 'TestRouter'
        assert info['model'] == 'TR-5000'
    
    def test_network_info(self, router):
        """Test network information response."""
        response = router.get_response('network')
        
        assert 'wan' in response
        assert 'lan' in response
        assert 'ip' in response['wan']
    
    def test_wifi_info(self, router):
        """Test WiFi information response."""
        response = router.get_response('wifi')
        
        assert 'ssid' in response
        assert 'channel' in response
        assert 'security' in response
    
    def test_connected_devices(self, router):
        """Test connected devices list."""
        devices = router._get_connected_devices()
        
        assert isinstance(devices, list)
        if devices:
            assert 'ip' in devices[0]
            assert 'mac' in devices[0]
    
    def test_hnap_response(self, router):
        """Test HNAP endpoint response."""
        response = router.get_http_response('/HNAP1/')
        
        assert response['status'] == 200
        assert 'xml' in response['headers']['Content-Type']
    
    def test_shell_response(self, router):
        """Test shell command response."""
        response = router.get_shell_response('nvram')
        
        assert 'wan_ipaddr' in response or 'lan_ipaddr' in response


class TestSmartHome:
    """Tests for Smart Home emulator."""
    
    @pytest.fixture
    def smart_home(self):
        """Create Smart Home instance for testing."""
        from src.devices.smart_home import SmartHome
        
        config = {
            'enabled': True,
            'brand': 'TestHome',
            'model': 'TH-Hub',
            'firmware': 'v3.0.0',
            'default_credentials': [
                {'username': 'admin', 'password': 'smarthome'}
            ]
        }
        
        return SmartHome(config)
    
    def test_device_type(self, smart_home):
        """Test device type is correct."""
        assert smart_home.device_type == 'smart_home'
    
    def test_device_info(self, smart_home):
        """Test device info contains expected fields."""
        info = smart_home.get_device_info()
        
        assert info['brand'] == 'TestHome'
        assert info['model'] == 'TH-Hub'
    
    def test_smart_devices_list(self, smart_home):
        """Test smart devices list."""
        devices = smart_home.smart_devices
        
        assert isinstance(devices, list)
        assert len(devices) > 0
        
        # Check device structure
        device = devices[0]
        assert 'id' in device
        assert 'name' in device
        assert 'type' in device
        assert 'status' in device
    
    def test_automation_rules(self, smart_home):
        """Test automation rules response."""
        rules = smart_home._get_automation_rules()
        
        assert isinstance(rules, list)
        if rules:
            assert 'name' in rules[0]
            assert 'trigger' in rules[0]
            assert 'action' in rules[0]
    
    def test_scenes(self, smart_home):
        """Test scenes response."""
        scenes = smart_home._get_scenes()
        
        assert isinstance(scenes, list)
        if scenes:
            assert 'id' in scenes[0]
            assert 'name' in scenes[0]
    
    def test_api_devices_response(self, smart_home):
        """Test API devices endpoint."""
        response = smart_home.get_http_response('/api/devices')
        
        assert response['status'] == 200
        data = json.loads(response['body'])
        assert 'devices' in data


class TestBaseDevice:
    """Tests for base device functionality."""
    
    @pytest.fixture
    def device(self):
        """Create a device instance for testing."""
        from src.devices.ip_camera import IPCamera
        
        config = {
            'enabled': True,
            'brand': 'TestBrand',
            'model': 'TestModel',
            'firmware': 'v1.0.0',
            'default_credentials': []
        }
        
        return IPCamera(config)
    
    def test_mac_address_format(self, device):
        """Test MAC address is in correct format."""
        mac = device.mac_address
        
        # Check format XX:XX:XX:XX:XX:XX
        parts = mac.split(':')
        assert len(parts) == 6
        for part in parts:
            assert len(part) == 2
            int(part, 16)  # Should not raise
    
    def test_serial_number_format(self, device):
        """Test serial number format."""
        serial = device.serial_number
        
        assert len(serial) == 12
        assert serial.isalnum()
    
    def test_status(self, device):
        """Test device status."""
        status = device.get_status()
        
        assert 'online' in status
        assert 'uptime' in status
        assert 'cpu_usage' in status
        assert 'memory_usage' in status
    
    def test_uptime_format(self, device):
        """Test uptime formatting."""
        formatted = device._format_uptime(90061)  # 1d 1h 1m 1s
        
        assert 'd' in formatted or 'h' in formatted or 'm' in formatted


if __name__ == '__main__':
    pytest.main([__file__, '-v'])

