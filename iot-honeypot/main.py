#!/usr/bin/env python3
"""
IoT Honeypot - Main Entry Point
A comprehensive IoT honeypot system for cybersecurity research.
"""

import argparse
import asyncio
import os
import sys
import threading
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.core.config import Config
from src.core.honeypot import HoneypotEngine, run_honeypot
from src.dashboard.app import run_dashboard


def print_banner():
    """Print startup banner."""
    banner = """
    ================================================================
                                                                   
         IoT HONEYPOT - Cybersecurity Research Tool                
                       Version 1.0.0                               
                                                                   
    ================================================================
    """
    print(banner)


def run_dashboard_thread(config: dict):
    """Run dashboard in a separate thread."""
    try:
        run_dashboard(config)
    except Exception as e:
        print(f"Dashboard error: {e}")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='IoT Honeypot - A comprehensive honeypot for IoT security research',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                    # Run honeypot with default config
  python main.py -c custom.yaml     # Use custom config file
  python main.py --dashboard-only   # Run only the web dashboard
  python main.py --no-dashboard     # Run honeypot without dashboard
        """
    )
    
    parser.add_argument(
        '-c', '--config',
        type=str,
        default='config.yaml',
        help='Path to configuration file (default: config.yaml)'
    )
    
    parser.add_argument(
        '--dashboard-only',
        action='store_true',
        help='Run only the web dashboard (no honeypot services)'
    )
    
    parser.add_argument(
        '--no-dashboard',
        action='store_true',
        help='Run honeypot without the web dashboard'
    )
    
    parser.add_argument(
        '--dashboard-host',
        type=str,
        default='127.0.0.1',
        help='Dashboard host address (default: 127.0.0.1)'
    )
    
    parser.add_argument(
        '--dashboard-port',
        type=int,
        default=5000,
        help='Dashboard port (default: 5000)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version='IoT Honeypot v1.0.0'
    )
    
    args = parser.parse_args()
    
    # Print banner
    print_banner()
    
    # Load configuration
    try:
        config = Config(args.config)
        print(f"[+] Configuration loaded from: {args.config}")
    except FileNotFoundError:
        print(f"[!] Configuration file not found: {args.config}")
        print("[!] Using default configuration...")
        config = Config.__new__(Config)
        config._config = {}
        config._initialized = True
    except Exception as e:
        print(f"[!] Error loading configuration: {e}")
        sys.exit(1)
    
    # Dashboard configuration
    dashboard_config = {
        'host': args.dashboard_host,
        'port': args.dashboard_port,
        'secret_key': config.get('dashboard.secret_key', 'change-this-secret'),
        'debug': args.verbose
    }
    
    # Dashboard only mode
    if args.dashboard_only:
        print(f"[+] Starting dashboard only mode...")
        print(f"[+] Dashboard: http://{dashboard_config['host']}:{dashboard_config['port']}")
        run_dashboard(dashboard_config)
        return
    
    # Start dashboard in background thread if enabled
    dashboard_thread = None
    if not args.no_dashboard:
        print(f"[+] Starting web dashboard...")
        print(f"[+] Dashboard: http://{dashboard_config['host']}:{dashboard_config['port']}")
        dashboard_thread = threading.Thread(
            target=run_dashboard_thread,
            args=(dashboard_config,),
            daemon=True
        )
        dashboard_thread.start()
    
    # Display enabled services
    print("\n[+] Enabled Protocol Handlers:")
    for protocol in config.get_all_enabled_protocols():
        port = config.get(f'protocols.{protocol}.port', 'N/A')
        print(f"    - {protocol.upper():10} on port {port}")
    
    print("\n[+] Enabled Device Emulators:")
    for device in config.get_all_enabled_devices():
        brand = config.get(f'devices.{device}.brand', 'Generic')
        print(f"    - {device.replace('_', ' ').title():20} ({brand})")
    
    print("\n" + "=" * 60)
    print("  HONEYPOT ACTIVE - Monitoring for attacks...")
    print("  Press Ctrl+C to stop")
    print("=" * 60 + "\n")
    
    # Run honeypot
    try:
        run_honeypot(args.config)
    except KeyboardInterrupt:
        print("\n[!] Shutdown requested...")
    except Exception as e:
        print(f"\n[!] Fatal error: {e}")
        sys.exit(1)
    
    print("\n[+] IoT Honeypot shutdown complete.")


if __name__ == '__main__':
    main()

