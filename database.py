"""Database module for persisting scan results."""
import sqlite3
import json
import bcrypt
import os
import re
from datetime import datetime
from typing import List, Dict, Optional
from contextlib import contextmanager


DB_PATH = os.environ.get("DB_PATH", "scans.db")


@contextmanager
def get_db():
    """Context manager for database connections."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_database():
    """Initialize the database schema."""
    with get_db() as conn:
        # Users table for authentication
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_admin BOOLEAN DEFAULT 1,
                auth_provider TEXT DEFAULT 'local',
                oidc_sub TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                device_count INTEGER,
                user_id INTEGER,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Devices table - MAC is the primary key/unique identifier
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                mac TEXT PRIMARY KEY,
                name TEXT,
                description TEXT,
                vendor TEXT,
                tags TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_ip TEXT,
                last_hostname TEXT
            )
        """)

        # Add tags column if it doesn't exist (migration)
        try:
            conn.execute("ALTER TABLE devices ADD COLUMN tags TEXT")
        except:
            pass  # Column already exists

        # Settings table - stores application settings like available tags
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Initialize default available tags if not exists
        cursor = conn.execute("SELECT value FROM settings WHERE key = 'available_tags'")
        if not cursor.fetchone():
            default_tags = json.dumps([
                "server", "laptop", "desktop", "iot", "network",
                "mobile", "printer", "nas", "security", "development"
            ])
            conn.execute("""
                INSERT INTO settings (key, value) VALUES ('available_tags', ?)
            """, (default_tags,))

        # Device scan history - tracks each time a device is seen in a scan
        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL,
                scan_id INTEGER NOT NULL,
                ip TEXT NOT NULL,
                hostname TEXT,
                ports TEXT,
                scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (mac) REFERENCES devices(mac) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            )
        """)

        # Tailscale devices table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tailscale_devices (
                id TEXT PRIMARY KEY,
                name TEXT,
                hostname TEXT,
                addresses TEXT,
                os TEXT,
                tags TEXT,
                created TIMESTAMP,
                last_seen TIMESTAMP,
                authorized BOOLEAN,
                user TEXT,
                machine_key TEXT,
                node_key TEXT,
                raw_data TEXT,
                open_ports TEXT,
                last_synced TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Add open_ports column if it doesn't exist (migration)
        try:
            conn.execute("ALTER TABLE tailscale_devices ADD COLUMN open_ports TEXT")
        except:
            pass  # Column already exists

        # Device links table - links Tailscale devices to local network devices
        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tailscale_device_id TEXT NOT NULL,
                local_device_mac TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                notes TEXT,
                FOREIGN KEY (tailscale_device_id) REFERENCES tailscale_devices(id) ON DELETE CASCADE,
                FOREIGN KEY (local_device_mac) REFERENCES devices(mac) ON DELETE CASCADE,
                UNIQUE(tailscale_device_id, local_device_mac)
            )
        """)

        # Indexes for faster lookups
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_device_scan_history_mac ON device_scan_history(mac)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_device_scan_history_scan_id ON device_scan_history(scan_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_device_links_tailscale ON device_links(tailscale_device_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_device_links_local ON device_links(local_device_mac)
        """)

        conn.commit()


def save_scan(network: str, devices: List[Dict]) -> int:
    """
    Save a scan and its devices to the database.

    Args:
        network: Network that was scanned
        devices: List of device dictionaries

    Returns:
        Scan ID
    """
    with get_db() as conn:
        # Create scan record
        cursor = conn.execute(
            "INSERT INTO scans (network, device_count) VALUES (?, ?)",
            (network, len(devices))
        )
        scan_id = cursor.lastrowid

        # Save devices
        for device in devices:
            ports_json = json.dumps(device.get('open_ports', []))
            mac = device['mac']
            ip = device['ip']
            hostname = device.get('hostname') or ''
            vendor = device.get('vendor') or ''

            # Check if device exists (by MAC)
            existing = conn.execute(
                "SELECT mac, name FROM devices WHERE mac = ?",
                (mac,)
            ).fetchone()

            if existing:
                # Update existing device - preserve custom name unless it's generic and we found a better one
                existing_name = existing['name']

                # Determine if we should update the name:
                # 1. Current name is "Unknown" and we found a hostname
                # 2. Current name looks like an IP address and we found a hostname
                is_ip_pattern = re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', existing_name or '')

                should_update_name = (
                    hostname and
                    hostname != "Unknown" and
                    hostname.strip() != "" and
                    (existing_name == "Unknown" or is_ip_pattern)
                )

                if should_update_name:
                    conn.execute("""
                        UPDATE devices
                        SET name = ?,
                            last_ip = ?,
                            last_hostname = ?,
                            vendor = ?,
                            last_seen = CURRENT_TIMESTAMP
                        WHERE mac = ?
                    """, (hostname, ip, hostname, vendor, mac))
                else:
                    conn.execute("""
                        UPDATE devices
                        SET last_ip = ?,
                            last_hostname = ?,
                            vendor = ?,
                            last_seen = CURRENT_TIMESTAMP
                        WHERE mac = ?
                    """, (ip, hostname, vendor, mac))
            else:
                # Insert new device - name defaults to hostname or IP
                default_name = hostname if hostname else ip
                conn.execute("""
                    INSERT INTO devices (mac, name, vendor, last_ip, last_hostname)
                    VALUES (?, ?, ?, ?, ?)
                """, (mac, default_name, vendor, ip, hostname))

            # Add to scan history
            conn.execute("""
                INSERT INTO device_scan_history (mac, scan_id, ip, hostname, ports)
                VALUES (?, ?, ?, ?, ?)
            """, (mac, scan_id, ip, hostname, ports_json))

        conn.commit()
        return scan_id


def get_scan_history(limit: int = 10) -> List[Dict]:
    """
    Get recent scan history.

    Args:
        limit: Maximum number of scans to retrieve

    Returns:
        List of scan dictionaries
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT id, network, scan_date, device_count
            FROM scans
            ORDER BY scan_date DESC
            LIMIT ?
        """, (limit,))

        return [dict(row) for row in cursor.fetchall()]


def get_scan_devices(scan_id: int) -> List[Dict]:
    """
    Get devices from a specific scan.

    Args:
        scan_id: Scan ID

    Returns:
        List of device dictionaries
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT
                d.mac,
                d.name,
                d.vendor,
                dsh.ip,
                dsh.hostname,
                dsh.ports
            FROM device_scan_history dsh
            JOIN devices d ON dsh.mac = d.mac
            WHERE dsh.scan_id = ?
            ORDER BY dsh.ip
        """, (scan_id,))

        devices = []
        for row in cursor.fetchall():
            device = dict(row)
            # Parse ports JSON
            device['open_ports'] = json.loads(device['ports']) if device['ports'] else []
            # Format ports for display
            if device['open_ports']:
                ports_list = [f"{p['port']}/{p['service']}" for p in device['open_ports']]
                device['ports'] = ", ".join(ports_list)
            else:
                device['ports'] = ""
            devices.append(device)

        return devices


def get_all_known_devices() -> List[Dict]:
    """
    Get all known devices across all scans.

    Returns:
        List of device dictionaries with most recent scan data
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT
                d.mac,
                d.name,
                d.vendor,
                d.tags,
                d.last_ip as ip,
                d.last_hostname as hostname,
                d.first_seen,
                d.last_seen,
                dsh.ports
            FROM devices d
            LEFT JOIN device_scan_history dsh ON d.mac = dsh.mac
            WHERE dsh.id = (
                SELECT id FROM device_scan_history
                WHERE mac = d.mac
                ORDER BY scan_date DESC
                LIMIT 1
            ) OR dsh.id IS NULL
            ORDER BY d.last_seen DESC
        """)

        devices = []
        for row in cursor.fetchall():
            device = dict(row)
            # Parse ports JSON
            device['open_ports'] = json.loads(device['ports']) if device['ports'] else []
            # Format ports for display
            if device['open_ports']:
                ports_list = [f"{p['port']}/{p['service']}" for p in device['open_ports']]
                device['ports'] = ", ".join(ports_list)
            else:
                device['ports'] = ""
            # Parse tags JSON
            device['tags'] = json.loads(device['tags']) if device.get('tags') else []
            devices.append(device)

        return devices


def get_device_by_mac(mac: str) -> Optional[Dict]:
    """
    Get a device by MAC address with full details.

    Args:
        mac: MAC address

    Returns:
        Device dictionary or None
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT
                d.mac,
                d.name,
                d.description,
                d.vendor,
                d.tags,
                d.last_ip as ip,
                d.last_hostname as hostname,
                d.first_seen,
                d.last_seen
            FROM devices d
            WHERE d.mac = ?
        """, (mac,))

        row = cursor.fetchone()
        if row:
            device = dict(row)
            # Parse tags JSON
            device['tags'] = json.loads(device['tags']) if device.get('tags') else []
            return device
        return None


def get_device_scan_history(mac: str) -> List[Dict]:
    """
    Get scan history for a specific device.

    Args:
        mac: MAC address

    Returns:
        List of scan history entries
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT
                dsh.scan_date,
                dsh.ip,
                dsh.hostname,
                dsh.ports,
                s.network
            FROM device_scan_history dsh
            JOIN scans s ON dsh.scan_id = s.id
            WHERE dsh.mac = ?
            ORDER BY dsh.scan_date DESC
        """, (mac,))

        history = []
        for row in cursor.fetchall():
            entry = dict(row)
            # Parse ports JSON
            entry['open_ports'] = json.loads(entry['ports']) if entry['ports'] else []
            # Format ports for display
            if entry['open_ports']:
                ports_list = [f"{p['port']}/{p['service']}" for p in entry['open_ports']]
                entry['ports'] = ", ".join(ports_list)
            else:
                entry['ports'] = ""
            history.append(entry)

        return history


def update_device_name(mac: str, name: str) -> bool:
    """
    Update device name.

    Args:
        mac: MAC address
        name: New name

    Returns:
        True if successful
    """
    with get_db() as conn:
        cursor = conn.execute(
            "UPDATE devices SET name = ? WHERE mac = ?",
            (name, mac)
        )
        conn.commit()
        return cursor.rowcount > 0


def update_device_description(mac: str, description: str) -> bool:
    """
    Update device description.

    Args:
        mac: MAC address
        description: New description

    Returns:
        True if successful
    """
    with get_db() as conn:
        cursor = conn.execute(
            "UPDATE devices SET description = ? WHERE mac = ?",
            (description, mac)
        )
        conn.commit()
        return cursor.rowcount > 0


def update_device_ports(mac: str, open_ports: List[Dict]) -> bool:
    """
    Update the latest scan history entry with new port information.

    Args:
        mac: MAC address
        open_ports: List of open port dictionaries

    Returns:
        True if successful
    """
    with get_db() as conn:
        # Get the latest scan history entry for this device
        cursor = conn.execute("""
            SELECT id FROM device_scan_history
            WHERE mac = ?
            ORDER BY scan_date DESC
            LIMIT 1
        """, (mac,))

        row = cursor.fetchone()
        if row:
            # Update the existing entry
            ports_json = json.dumps(open_ports)
            conn.execute("""
                UPDATE device_scan_history
                SET ports = ?, scan_date = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (ports_json, row['id']))
            conn.commit()
            return True
        return False


def update_device_tags(mac: str, tags: List[str]) -> bool:
    """
    Update device tags.

    Args:
        mac: MAC address
        tags: List of tag strings

    Returns:
        True if successful
    """
    with get_db() as conn:
        tags_json = json.dumps(tags)
        cursor = conn.execute(
            "UPDATE devices SET tags = ? WHERE mac = ?",
            (tags_json, mac)
        )
        conn.commit()
        return cursor.rowcount > 0


def get_device_tags(mac: str) -> List[str]:
    """
    Get tags for a device.

    Args:
        mac: MAC address

    Returns:
        List of tag strings
    """
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT tags FROM devices WHERE mac = ?",
            (mac,)
        )
        row = cursor.fetchone()
        if row and row['tags']:
            return json.loads(row['tags'])
        return []


def get_available_tags() -> List[str]:
    """
    Get list of available tags from settings.

    Returns:
        List of available tag strings
    """
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT value FROM settings WHERE key = 'available_tags'"
        )
        row = cursor.fetchone()
        if row:
            return json.loads(row['value'])
        return []


def update_available_tags(tags: List[str]) -> bool:
    """
    Update the list of available tags.

    Args:
        tags: List of tag strings

    Returns:
        True if successful
    """
    with get_db() as conn:
        tags_json = json.dumps(tags)
        cursor = conn.execute("""
            UPDATE settings
            SET value = ?, updated_at = CURRENT_TIMESTAMP
            WHERE key = 'available_tags'
        """, (tags_json,))

        if cursor.rowcount == 0:
            # Insert if doesn't exist
            conn.execute("""
                INSERT INTO settings (key, value) VALUES ('available_tags', ?)
            """, (tags_json,))

        conn.commit()
        return True


def get_setting(key: str, default: str = None) -> Optional[str]:
    """
    Get a setting value by key.

    Args:
        key: Setting key
        default: Default value if not found

    Returns:
        Setting value or default
    """
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT value FROM settings WHERE key = ?",
            (key,)
        )
        row = cursor.fetchone()
        if row:
            return row['value']
        return default


def set_setting(key: str, value: str) -> bool:
    """
    Set a setting value.

    Args:
        key: Setting key
        value: Setting value

    Returns:
        True if successful
    """
    with get_db() as conn:
        cursor = conn.execute("""
            UPDATE settings
            SET value = ?, updated_at = CURRENT_TIMESTAMP
            WHERE key = ?
        """, (value, key))

        if cursor.rowcount == 0:
            # Insert if doesn't exist
            conn.execute("""
                INSERT INTO settings (key, value) VALUES (?, ?)
            """, (key, value))

        conn.commit()
        return True


def get_all_settings() -> Dict[str, str]:
    """
    Get all settings as a dictionary.

    Returns:
        Dictionary of setting key-value pairs
    """
    with get_db() as conn:
        cursor = conn.execute("SELECT key, value FROM settings")
        return {row['key']: row['value'] for row in cursor.fetchall()}


## Authentication Functions ##

def create_user(username: str, password: str, is_admin: bool = True, auth_provider: str = 'local') -> Optional[int]:
    """
    Create a new user with hashed password.

    Args:
        username: Username
        password: Plain text password
        is_admin: Whether user has admin privileges
        auth_provider: 'local' or 'oidc'

    Returns:
        User ID or None if username exists
    """
    password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    with get_db() as conn:
        try:
            cursor = conn.execute(
                "INSERT INTO users (username, password_hash, is_admin, auth_provider) VALUES (?, ?, ?, ?)",
                (username, password_hash, is_admin, auth_provider)
            )
            conn.commit()
            return cursor.lastrowid
        except sqlite3.IntegrityError:
            # Username already exists
            return None


def verify_user(username: str, password: str) -> Optional[Dict]:
    """
    Verify user credentials.

    Args:
        username: Username
        password: Plain text password

    Returns:
        User dictionary or None if invalid
    """
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, username, password_hash, is_admin, auth_provider FROM users WHERE username = ?",
            (username,)
        )
        row = cursor.fetchone()

        if row:
            user = dict(row)
            # Check password
            if bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
                # Update last login
                conn.execute(
                    "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
                    (user['id'],)
                )
                conn.commit()

                # Remove password hash from return value
                del user['password_hash']
                return user

        return None


def get_user_by_id(user_id: int) -> Optional[Dict]:
    """
    Get user by ID.

    Args:
        user_id: User ID

    Returns:
        User dictionary or None
    """
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, username, is_admin, auth_provider FROM users WHERE id = ?",
            (user_id,)
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def get_user_by_username(username: str) -> Optional[Dict]:
    """
    Get user by username.

    Args:
        username: Username

    Returns:
        User dictionary or None
    """
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, username, is_admin, auth_provider FROM users WHERE username = ?",
            (username,)
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def user_exists(username: str) -> bool:
    """
    Check if a user exists.

    Args:
        username: Username

    Returns:
        True if user exists
    """
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT COUNT(*) as count FROM users WHERE username = ?",
            (username,)
        )
        row = cursor.fetchone()
        return row['count'] > 0


def get_or_create_oidc_user(oidc_sub: str, username: str, email: str = None) -> Optional[Dict]:
    """
    Get or create a user from OIDC authentication.

    Args:
        oidc_sub: OIDC subject identifier (unique)
        username: Username from OIDC provider
        email: Email from OIDC provider

    Returns:
        User dictionary
    """
    with get_db() as conn:
        # First try to find by OIDC sub
        cursor = conn.execute(
            "SELECT id, username, is_admin, auth_provider FROM users WHERE oidc_sub = ?",
            (oidc_sub,)
        )
        row = cursor.fetchone()

        if row:
            # Update last login
            conn.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
                (row['id'],)
            )
            conn.commit()
            return dict(row)

        # User doesn't exist, create new OIDC user
        # Use email as username if provided, otherwise use username from OIDC
        display_name = email if email else username

        # Generate a dummy password hash (won't be used for OIDC users)
        dummy_hash = bcrypt.hashpw(b'oidc_user_no_password', bcrypt.gensalt()).decode('utf-8')

        try:
            cursor = conn.execute(
                """INSERT INTO users (username, password_hash, is_admin, auth_provider, oidc_sub)
                   VALUES (?, ?, ?, ?, ?)""",
                (display_name, dummy_hash, True, 'oidc', oidc_sub)
            )
            conn.commit()
            user_id = cursor.lastrowid

            return {
                'id': user_id,
                'username': display_name,
                'is_admin': True,
                'auth_provider': 'oidc'
            }
        except sqlite3.IntegrityError:
            # Username collision, try with sub appended
            display_name = f"{display_name}-{oidc_sub[:8]}"
            cursor = conn.execute(
                """INSERT INTO users (username, password_hash, is_admin, auth_provider, oidc_sub)
                   VALUES (?, ?, ?, ?, ?)""",
                (display_name, dummy_hash, True, 'oidc', oidc_sub)
            )
            conn.commit()
            user_id = cursor.lastrowid

            return {
                'id': user_id,
                'username': display_name,
                'is_admin': True,
                'auth_provider': 'oidc'
            }


## Tailscale Functions ##

def save_tailscale_devices(devices_data: List[Dict]) -> int:
    """
    Save Tailscale devices to the database.

    Args:
        devices_data: List of device dictionaries from Tailscale API

    Returns:
        Number of devices saved
    """
    with get_db() as conn:
        count = 0
        for device in devices_data:
            # Extract device information
            device_id = device.get('id', '')
            name = device.get('name', '')
            hostname = device.get('hostname', '')
            addresses = json.dumps(device.get('addresses', []))
            os = device.get('os', '')
            tags = json.dumps(device.get('tags', []))
            created = device.get('created', '')
            last_seen = device.get('lastSeen', '')
            authorized = device.get('authorized', False)
            user = device.get('user', '')
            machine_key = device.get('machineKey', '')
            node_key = device.get('nodeKey', '')
            open_ports = json.dumps(device.get('open_ports', []))
            raw_data = json.dumps(device)

            # Insert or update device
            conn.execute("""
                INSERT OR REPLACE INTO tailscale_devices
                (id, name, hostname, addresses, os, tags, created, last_seen,
                 authorized, user, machine_key, node_key, raw_data, open_ports, last_synced)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """, (device_id, name, hostname, addresses, os, tags, created, last_seen,
                  authorized, user, machine_key, node_key, raw_data, open_ports))
            count += 1

        conn.commit()
        return count


def get_all_tailscale_devices() -> List[Dict]:
    """
    Get all Tailscale devices from the database.

    Returns:
        List of device dictionaries
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT
                id, name, hostname, addresses, os, tags, created, last_seen,
                authorized, user, open_ports, last_synced
            FROM tailscale_devices
            ORDER BY last_seen DESC
        """)

        devices = []
        for row in cursor.fetchall():
            device = dict(row)
            # Parse JSON fields
            device['addresses'] = json.loads(device['addresses']) if device['addresses'] else []
            device['tags'] = json.loads(device['tags']) if device['tags'] else []
            device['open_ports'] = json.loads(device['open_ports']) if device['open_ports'] else []
            devices.append(device)

        return devices


def get_tailscale_device_by_id(device_id: str) -> Optional[Dict]:
    """
    Get a Tailscale device by ID.

    Args:
        device_id: Tailscale device ID

    Returns:
        Device dictionary or None
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT
                id, name, hostname, addresses, os, tags, created, last_seen,
                authorized, user, machine_key, node_key, raw_data, open_ports, last_synced
            FROM tailscale_devices
            WHERE id = ?
        """, (device_id,))

        row = cursor.fetchone()
        if row:
            device = dict(row)
            # Parse JSON fields
            device['addresses'] = json.loads(device['addresses']) if device['addresses'] else []
            device['tags'] = json.loads(device['tags']) if device['tags'] else []
            device['raw_data'] = json.loads(device['raw_data']) if device['raw_data'] else {}
            device['open_ports'] = json.loads(device['open_ports']) if device['open_ports'] else []
            return device
        return None


def link_devices(tailscale_device_id: str, local_device_mac: str, notes: str = '') -> bool:
    """
    Link a Tailscale device to a local network device.

    Args:
        tailscale_device_id: Tailscale device ID
        local_device_mac: Local device MAC address
        notes: Optional notes about the link

    Returns:
        True if successful
    """
    with get_db() as conn:
        try:
            conn.execute("""
                INSERT OR REPLACE INTO device_links
                (tailscale_device_id, local_device_mac, notes, created_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
            """, (tailscale_device_id, local_device_mac, notes))
            conn.commit()
            return True
        except Exception as e:
            print(f"Error linking devices: {e}")
            return False


def unlink_devices(tailscale_device_id: str, local_device_mac: str) -> bool:
    """
    Unlink a Tailscale device from a local network device.

    Args:
        tailscale_device_id: Tailscale device ID
        local_device_mac: Local device MAC address

    Returns:
        True if successful
    """
    with get_db() as conn:
        cursor = conn.execute("""
            DELETE FROM device_links
            WHERE tailscale_device_id = ? AND local_device_mac = ?
        """, (tailscale_device_id, local_device_mac))
        conn.commit()
        return cursor.rowcount > 0


def get_linked_local_device(tailscale_device_id: str) -> Optional[Dict]:
    """
    Get the local device linked to a Tailscale device.

    Args:
        tailscale_device_id: Tailscale device ID

    Returns:
        Local device dictionary or None
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT d.*, dl.notes, dl.created_at as link_created
            FROM device_links dl
            JOIN devices d ON dl.local_device_mac = d.mac
            WHERE dl.tailscale_device_id = ?
        """, (tailscale_device_id,))

        row = cursor.fetchone()
        return dict(row) if row else None


def get_linked_tailscale_device(local_device_mac: str) -> Optional[Dict]:
    """
    Get the Tailscale device linked to a local device.

    Args:
        local_device_mac: Local device MAC address

    Returns:
        Tailscale device dictionary or None
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT td.*, dl.notes, dl.created_at as link_created
            FROM device_links dl
            JOIN tailscale_devices td ON dl.tailscale_device_id = td.id
            WHERE dl.local_device_mac = ?
        """, (local_device_mac,))

        row = cursor.fetchone()
        if row:
            device = dict(row)
            device['addresses'] = json.loads(device['addresses']) if device['addresses'] else []
            device['tags'] = json.loads(device['tags']) if device['tags'] else []
            device['open_ports'] = json.loads(device['open_ports']) if device['open_ports'] else []
            return device
        return None


# Initialize database on module import
init_database()
