"""Flask web application for network scanner."""
from flask import Flask, render_template, jsonify, request, redirect, url_for, flash, session
from flask_socketio import SocketIO, emit
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from authlib.integrations.flask_client import OAuth
from scanner import scan_network_progressive, get_local_network, scan_port_range
from database import (save_scan, get_scan_history, get_scan_devices, get_all_known_devices,
                      verify_user, get_user_by_id, create_user, user_exists,
                      get_device_by_mac, get_device_scan_history,
                      update_device_name, update_device_description,
                      get_or_create_oidc_user)
import os
from threading import Thread

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'scanner-secret-key-change-in-production')

# Support for running behind a reverse proxy (like Caddy)
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Set preferred URL scheme for HTTPS behind reverse proxy
app.config['PREFERRED_URL_SCHEME'] = os.environ.get('PREFERRED_URL_SCHEME', 'http')

# Optional: Set server name for proper URL generation
if os.environ.get('SERVER_NAME'):
    app.config['SERVER_NAME'] = os.environ.get('SERVER_NAME')

socketio = SocketIO(app, cors_allowed_origins="*")

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# OIDC Configuration
oauth = OAuth(app)
oidc_enabled = os.environ.get('OIDC_ENABLED', 'false').lower() == 'true'

if oidc_enabled:
    oidc = oauth.register(
        name='oidc',
        client_id=os.environ.get('OIDC_CLIENT_ID'),
        client_secret=os.environ.get('OIDC_CLIENT_SECRET'),
        server_metadata_url=os.environ.get('OIDC_DISCOVERY_URL'),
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

    return render_template('device_detail.html',
                         device=device,
                         history=history,
                         latest_ports=latest_ports,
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
