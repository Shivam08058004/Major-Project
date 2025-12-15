"""
Dashboard Application
Flask-based web dashboard for the IoT Honeypot.
"""

import os
from flask import Flask
from flask_socketio import SocketIO
from flask_cors import CORS

# Global SocketIO instance
socketio = SocketIO()


def create_app(config: dict = None) -> Flask:
    """
    Create and configure the Flask application.
    
    Args:
        config: Configuration dictionary
        
    Returns:
        Configured Flask application
    """
    app = Flask(__name__, 
                template_folder='templates',
                static_folder='static')
    
    # Default configuration
    app.config['SECRET_KEY'] = config.get('secret_key', 'honeypot-secret-key-change-in-prod')
    app.config['DEBUG'] = config.get('debug', False)
    
    # Enable CORS for all routes
    CORS(app, resources={r"/api/*": {"origins": "*"}})
    
    # Initialize SocketIO
    socketio.init_app(app, cors_allowed_origins="*")
    
    # Register routes
    from .routes import register_routes
    register_routes(app)
    
    return app


def run_dashboard(config: dict = None):
    """Run the dashboard server."""
    config = config or {}
    app = create_app(config)
    
    host = config.get('host', '127.0.0.1')
    port = config.get('port', 5000)
    
    print(f"Starting dashboard on http://{host}:{port}")
    socketio.run(app, host=host, port=port, debug=config.get('debug', False))

