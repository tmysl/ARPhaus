"""Flask web application for network scanner."""
from flask import Flask, render_template, jsonify, request, redirect, url_for, flash
from flask_socketio import SocketIO, emit
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from scanner import scan_network_progressive, get_local_network
from database import (save_scan, get_scan_history, get_scan_devices, get_all_known_devices,
                      verify_user, get_user_by_id, create_user, user_exists)
import os
from threading import Thread

app = Flask(__name__)
app.config['SECRET_KEY'] = 'scanner-secret-key-change-in-production'
socketio = SocketIO(app, cors_allowed_origins="*")

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'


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

    return render_template('login.html')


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
