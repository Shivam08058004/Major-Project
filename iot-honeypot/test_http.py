#!/usr/bin/env python3
"""Quick test for HTTP handler"""

import asyncio

async def test_http():
    """Test the HTTP handler directly."""
    print("[*] Testing HTTP Handler...")
    
    # Import after setting up path
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    
    from src.protocols.http_handler import HTTPHandler
    from src.logging.logger import HoneypotLogger
    from src.logging.database import Database
    
    # Initialize components
    print("[*] Initializing components...")
    logger = HoneypotLogger()
    database = Database()
    
    config = {
        'enabled': True,
        'port': 8080,
    }
    
    handler = HTTPHandler(config, logger, database)
    
    # Test response generation
    print("[*] Testing response generation...")
    response = await handler._generate_response('GET', '/', {}, '', '127.0.0.1')
    
    if response and 'HTTP/1.1' in response:
        print(f"[+] SUCCESS! Response length: {len(response)} bytes")
        print(f"[+] First 200 chars:\n{response[:200]}")
    else:
        print(f"[-] FAILED! Response: {response[:100] if response else 'None'}")
    
    # Start server briefly
    print("\n[*] Starting HTTP server on port 8080...")
    print("[*] Open http://localhost:8080 in your browser")
    print("[*] Press Ctrl+C to stop\n")
    
    await handler.start()

if __name__ == "__main__":
    try:
        asyncio.run(test_http())
    except KeyboardInterrupt:
        print("\n[*] Stopped")

