"""Flask web application for network scanner."""
import os
from threading import Thread
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

from flask import Flask, render_template, jsonify, request, redirect, url_for, flash, session
from flask_socketio import SocketIO, emit
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from authlib.integrations.flask_client import OAuth
from scanner import scan_network_progressive, get_local_network, scan_port_range
from database import (save_scan, get_scan_history, get_scan_devices, get_all_known_devices,
                      verify_user, get_user_by_id, create_user, user_exists,
                      get_device_by_mac, get_device_scan_history,
                      update_device_name, update_device_description, update_device_ports,
                      update_device_tags, get_device_tags,
                      get_available_tags, update_available_tags,
                      get_or_create_oidc_user,
                      get_all_tailscale_devices, get_tailscale_device_by_id,
                      link_devices, unlink_devices, get_linked_local_device,
                      get_linked_tailscale_device,
                      get_setting, set_setting, get_all_settings)
from tailscale_api import sync_devices_from_api

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'scanner-secret-key-change-in-production')

# Support for running behind a reverse proxy (like Caddy)
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Helper function to get config value from env or database
def get_config_value(key: str, default: str = '') -> str:
    """Get configuration value from environment variable or database, with env taking precedence."""
    env_value = os.environ.get(key)
    if env_value:
        return env_value
    return get_setting(key, default)

# Set preferred URL scheme for HTTPS behind reverse proxy
app.config['PREFERRED_URL_SCHEME'] = get_config_value('PREFERRED_URL_SCHEME', 'http')

# Optional: Set server name for proper URL generation
server_name = get_config_value('SERVER_NAME')
if server_name:
    app.config['SERVER_NAME'] = server_name

socketio = SocketIO(app, cors_allowed_origins="*")

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# OIDC Configuration
oauth = OAuth(app)
oidc_enabled = get_config_value('OIDC_ENABLED', 'false').lower() == 'true'

if oidc_enabled:
    oidc = oauth.register(
        name='oidc',
        client_id=get_config_value('OIDC_CLIENT_ID'),
        client_secret=get_config_value('OIDC_CLIENT_SECRET'),
        server_metadata_url=get_config_value('OIDC_DISCOVERY_URL'),
        client_kwargs={
            'scope': 'openid email profile'
        }
    )


class User(UserMixin):
    """User class for Flask-Login."""
    def __init__(self, user_id, username, is_admin, auth_provider):
        self.id = user_id
        self.username = username
        self.is_admin = is_admin
        self.auth_provider = auth_provider


@login_manager.user_loader
def load_user(user_id):
    """Load user from database."""
    user_data = get_user_by_id(int(user_id))
    if user_data:
        return User(
            user_data['id'],
            user_data['username'],
            user_data['is_admin'],
            user_data['auth_provider']
        )
    return None


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page."""
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        user_data = verify_user(username, password)
        if user_data:
            user = User(
                user_data['id'],
                user_data['username'],
                user_data['is_admin'],
                user_data['auth_provider']
            )
            login_user(user, remember=True)
            next_page = request.args.get('next')
            return redirect(next_page if next_page else url_for('index'))
        else:
            flash('Invalid username or password', 'error')

    return render_template('login.html', oidc_enabled=oidc_enabled)


@app.route('/login/oidc')
def login_oidc():
    """Initiate OIDC login."""
    if not oidc_enabled:
        flash('OIDC authentication is not enabled', 'error')
        return redirect(url_for('login'))

    redirect_uri = url_for('oidc_callback', _external=True)
    return oidc.authorize_redirect(redirect_uri)


@app.route('/callback')
def oidc_callback():
    """OIDC callback handler."""
    if not oidc_enabled:
        flash('OIDC authentication is not enabled', 'error')
        return redirect(url_for('login'))

    try:
        token = oidc.authorize_access_token()
        user_info = token.get('userinfo')

        if not user_info:
            # Try to fetch userinfo separately
            user_info = oidc.userinfo(token=token)

        # Extract user details
        oidc_sub = user_info.get('sub')
        username = user_info.get('preferred_username') or user_info.get('name') or user_info.get('email')
        email = user_info.get('email')

        if not oidc_sub:
            flash('Invalid OIDC response: missing subject', 'error')
            return redirect(url_for('login'))

        # Get or create user
        user_data = get_or_create_oidc_user(oidc_sub, username, email)

        if user_data:
            user = User(
                user_data['id'],
                user_data['username'],
                user_data['is_admin'],
                user_data['auth_provider']
            )
            login_user(user, remember=True)
            return redirect(url_for('index'))
        else:
            flash('Failed to create user account', 'error')
            return redirect(url_for('login'))

    except Exception as e:
        flash(f'OIDC authentication failed: {str(e)}', 'error')
        return redirect(url_for('login'))


@app.route('/logout')
@login_required
def logout():
    """Logout user."""
    logout_user()
    return redirect(url_for('login'))


@app.route('/')
@login_required
def index():
    """Render the main page."""
    return render_template('index.html', username=current_user.username)


def background_scan(network):
    """Background task to scan network and emit results progressively."""
    try:
        actual_network = network or get_local_network()
        socketio.emit('scan_start', {'network': actual_network})

        # Collect devices as we scan
        devices = []

        # Scan network and emit each device as it's discovered
        for device in scan_network_progressive(network):
            devices.append(device)
            socketio.emit('device_found', device)

        # Save scan to database
        scan_id = save_scan(actual_network, devices)
        print(f"Scan saved to database with ID: {scan_id}")

        socketio.emit('scan_complete', {
            'success': True,
            'scan_id': scan_id,
            'device_count': len(devices)
        })
    except Exception as e:
        socketio.emit('scan_error', {'error': str(e)})


@socketio.on('start_scan')
def handle_scan(data):
    """Handle scan request via WebSocket."""
    network = data.get('network', None) if data else None
    # Start scan in background thread
    thread = Thread(target=background_scan, args=(network,))
    thread.daemon = True
    thread.start()


@app.route('/api/network')
@login_required
def get_network():
    """Get the local network address."""
    try:
        network = get_local_network()
        return jsonify({
            'success': True,
            'network': network
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/history')
@login_required
def api_scan_history():
    """Get scan history."""
    try:
        limit = request.args.get('limit', 10, type=int)
        scans = get_scan_history(limit)
        return jsonify({
            'success': True,
            'scans': scans
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/scan/<int:scan_id>')
@login_required
def api_get_scan(scan_id):
    """Get devices from a specific scan."""
    try:
        devices = get_scan_devices(scan_id)
        return jsonify({
            'success': True,
            'devices': devices
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/devices')
@login_required
def api_all_devices():
    """Get all known devices."""
    try:
        devices = get_all_known_devices()
        return jsonify({
            'success': True,
            'devices': devices
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/device/<mac>')
@login_required
def device_detail(mac):
    """Device detail page."""
    device = get_device_by_mac(mac)
    if not device:
        flash('Device not found', 'error')
        return redirect(url_for('index'))

    history = get_device_scan_history(mac)

    # Get latest ports from most recent scan
    latest_ports = []
    if history and len(history) > 0:
        latest_ports = history[0].get('open_ports', [])

    # Get linked Tailscale device if any
    linked_tailscale = get_linked_tailscale_device(mac)

    # Get available tags
    available_tags = get_available_tags()

    return render_template('device_detail.html',
                         device=device,
                         history=history,
                         latest_ports=latest_ports,
                         linked_tailscale=linked_tailscale,
                         available_tags=available_tags,
                         username=current_user.username)


@app.route('/api/device/<mac>/name', methods=['POST'])
@login_required
def api_update_device_name(mac):
    """Update device name."""
    try:
        data = request.get_json()
        name = data.get('name', '').strip()

        if not name:
            return jsonify({
                'success': False,
                'error': 'Name cannot be empty'
            }), 400

        success = update_device_name(mac, name)
        return jsonify({
            'success': success
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/device/<mac>/description', methods=['POST'])
@login_required
def api_update_device_description(mac):
    """Update device description."""
    try:
        data = request.get_json()
        description = data.get('description', '').strip()

        success = update_device_description(mac, description)
        return jsonify({
            'success': success
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/device/<mac>/scan-ports', methods=['POST'])
@login_required
def api_scan_device_ports(mac):
    """Scan custom port range for a device."""
    try:
        # Get device to find IP
        device = get_device_by_mac(mac)
        if not device:
            return jsonify({
                'success': False,
                'error': 'Device not found'
            }), 404

        data = request.get_json()
        port_range = data.get('port_range', '').strip()

        if not port_range:
            return jsonify({
                'success': False,
                'error': 'Port range is required'
            }), 400

        # Scan the ports
        ip = device['ip']
        open_ports = scan_port_range(ip, port_range)

        # Save the port information to the database
        update_device_ports(mac, open_ports)

        return jsonify({
            'success': True,
            'open_ports': open_ports,
            'scanned_range': port_range
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/device/<mac>/tags', methods=['POST'])
@login_required
def api_update_device_tags(mac):
    """Update device tags."""
    try:
        data = request.get_json()
        tags = data.get('tags', [])

        if not isinstance(tags, list):
            return jsonify({
                'success': False,
                'error': 'Tags must be a list'
            }), 400

        success = update_device_tags(mac, tags)
        return jsonify({
            'success': success,
            'tags': tags
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


## Settings Routes ##

@app.route('/settings')
@login_required
def settings():
    """Settings page."""
    available_tags = get_available_tags()

    # Get all database settings
    db_settings = get_all_settings()

    # Define all configuration options with their current values and sources
    config_options = {
        'tailscale': {
            'TAILSCALE_API_KEY': {
                'value': os.environ.get('TAILSCALE_API_KEY') or db_settings.get('TAILSCALE_API_KEY', ''),
                'from_env': bool(os.environ.get('TAILSCALE_API_KEY')),
                'label': 'Tailscale API Key',
                'description': 'API key for accessing Tailscale devices',
                'type': 'password'
            },
            'TAILSCALE_TAILNET': {
                'value': os.environ.get('TAILSCALE_TAILNET') or db_settings.get('TAILSCALE_TAILNET', '-'),
                'from_env': bool(os.environ.get('TAILSCALE_TAILNET')),
                'label': 'Tailscale Tailnet',
                'description': 'Your Tailscale tailnet (usually "-" for default)',
                'type': 'text'
            }
        },
        'oidc': {
            'OIDC_ENABLED': {
                'value': os.environ.get('OIDC_ENABLED') or db_settings.get('OIDC_ENABLED', 'false'),
                'from_env': bool(os.environ.get('OIDC_ENABLED')),
                'label': 'OIDC Enabled',
                'description': 'Enable OpenID Connect authentication',
                'type': 'select',
                'options': ['true', 'false']
            },
            'OIDC_CLIENT_ID': {
                'value': os.environ.get('OIDC_CLIENT_ID') or db_settings.get('OIDC_CLIENT_ID', ''),
                'from_env': bool(os.environ.get('OIDC_CLIENT_ID')),
                'label': 'OIDC Client ID',
                'description': 'OpenID Connect client identifier',
                'type': 'text'
            },
            'OIDC_CLIENT_SECRET': {
                'value': os.environ.get('OIDC_CLIENT_SECRET') or db_settings.get('OIDC_CLIENT_SECRET', ''),
                'from_env': bool(os.environ.get('OIDC_CLIENT_SECRET')),
                'label': 'OIDC Client Secret',
                'description': 'OpenID Connect client secret',
                'type': 'password'
            },
            'OIDC_DISCOVERY_URL': {
                'value': os.environ.get('OIDC_DISCOVERY_URL') or db_settings.get('OIDC_DISCOVERY_URL', ''),
                'from_env': bool(os.environ.get('OIDC_DISCOVERY_URL')),
                'label': 'OIDC Discovery URL',
                'description': 'OpenID Connect discovery endpoint URL',
                'type': 'text'
            }
        },
        'server': {
            'PREFERRED_URL_SCHEME': {
                'value': os.environ.get('PREFERRED_URL_SCHEME') or db_settings.get('PREFERRED_URL_SCHEME', 'http'),
                'from_env': bool(os.environ.get('PREFERRED_URL_SCHEME')),
                'label': 'Preferred URL Scheme',
                'description': 'URL scheme for reverse proxy (http or https)',
                'type': 'select',
                'options': ['http', 'https']
            },
            'SERVER_NAME': {
                'value': os.environ.get('SERVER_NAME') or db_settings.get('SERVER_NAME', ''),
                'from_env': bool(os.environ.get('SERVER_NAME')),
                'label': 'Server Name',
                'description': 'Public server hostname (e.g., arphaus.example.com)',
                'type': 'text'
            }
        }
    }

    return render_template('settings.html',
                         available_tags=available_tags,
                         config_options=config_options,
                         username=current_user.username)


@app.route('/api/settings/tags', methods=['GET'])
@login_required
def api_get_available_tags():
    """Get available tags."""
    try:
        tags = get_available_tags()
        return jsonify({
            'success': True,
            'tags': tags
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/settings/tags', methods=['POST'])
@login_required
def api_update_available_tags():
    """Update available tags."""
    try:
        data = request.get_json()
        tags = data.get('tags', [])

        if not isinstance(tags, list):
            return jsonify({
                'success': False,
                'error': 'Tags must be a list'
            }), 400

        # Remove empty tags and convert to lowercase
        tags = [tag.strip().lower() for tag in tags if tag.strip()]

        success = update_available_tags(tags)
        return jsonify({
            'success': success,
            'tags': tags
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/settings/config', methods=['POST'])
@login_required
def api_update_config():
    """Update general configuration settings."""
    try:
        data = request.get_json()
        key = data.get('key', '').strip()
        value = data.get('value', '').strip()

        if not key:
            return jsonify({
                'success': False,
                'error': 'Configuration key is required'
            }), 400

        # Check if this setting is overridden by environment variable
        if os.environ.get(key):
            return jsonify({
                'success': False,
                'error': f'{key} is set via environment variable and cannot be changed here'
            }), 400

        # Save to database
        success = set_setting(key, value)
        return jsonify({
            'success': success,
            'key': key,
            'value': value
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


## Tailscale Routes ##

@app.route('/tailscale')
@login_required
def tailscale_devices():
    """Tailscale devices page."""
    devices = get_all_tailscale_devices()
    return render_template('tailscale.html',
                         devices=devices,
                         username=current_user.username)


@app.route('/tailscale/<device_id>')
@login_required
def tailscale_device_detail(device_id):
    """Tailscale device detail page."""
    device = get_tailscale_device_by_id(device_id)
    if not device:
        flash('Tailscale device not found', 'error')
        return redirect(url_for('tailscale_devices'))

    # Get linked local device if any
    linked_device = get_linked_local_device(device_id)

    # Get all local devices for the linking dropdown
    all_local_devices = get_all_known_devices()

    return render_template('tailscale_detail.html',
                         device=device,
                         linked_device=linked_device,
                         all_local_devices=all_local_devices,
                         username=current_user.username)


@app.route('/api/tailscale/sync', methods=['POST'])
@login_required
def api_sync_tailscale():
    """Sync Tailscale devices from API."""
    try:
        success, count = sync_devices_from_api()
        if success:
            return jsonify({
                'success': True,
                'count': count,
                'message': f'Synced {count} devices from Tailscale'
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Failed to sync devices. Check API key configuration.'
            }), 500
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/tailscale/link', methods=['POST'])
@login_required
def api_link_devices():
    """Link a Tailscale device to a local device."""
    try:
        data = request.get_json()
        tailscale_device_id = data.get('tailscale_device_id')
        local_device_mac = data.get('local_device_mac')
        notes = data.get('notes', '')

        if not tailscale_device_id or not local_device_mac:
            return jsonify({
                'success': False,
                'error': 'Missing required fields'
            }), 400

        success = link_devices(tailscale_device_id, local_device_mac, notes)
        return jsonify({
            'success': success
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/tailscale/unlink', methods=['POST'])
@login_required
def api_unlink_devices():
    """Unlink a Tailscale device from a local device."""
    try:
        data = request.get_json()
        tailscale_device_id = data.get('tailscale_device_id')
        local_device_mac = data.get('local_device_mac')

        if not tailscale_device_id or not local_device_mac:
            return jsonify({
                'success': False,
                'error': 'Missing required fields'
            }), 400

        success = unlink_devices(tailscale_device_id, local_device_mac)
        return jsonify({
            'success': success
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


if __name__ == '__main__':
    # Check if running as root (required for ARP scanning)
    if os.geteuid() != 0:
        print("\n" + "=" * 60)
        print("WARNING: This application requires root privileges!")
        print("Please run with: sudo uv run app.py")
        print("=" * 60 + "\n")
        exit(1)

    print("\n" + "=" * 60)
    print("Network Scanner Web Interface")
    print("=" * 60)
    print(f"Local Network: {get_local_network()}")
    print("Open your browser to: http://localhost:5001")
    print("=" * 60 + "\n")

    socketio.run(app, debug=True, host='0.0.0.0', port=5001, allow_unsafe_werkzeug=True)
