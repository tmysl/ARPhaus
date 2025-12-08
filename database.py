"""Database module for persisting scan results."""
import sqlite3
import json
import bcrypt
import os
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

        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                ip TEXT NOT NULL,
                mac TEXT NOT NULL,
                hostname TEXT,
                vendor TEXT,
                ports TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scans(id),
                UNIQUE(mac)
            )
        """)

        # Index for faster lookups
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)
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

            # Check if device exists (by MAC)
            existing = conn.execute(
                "SELECT id FROM devices WHERE mac = ?",
                (device['mac'],)
            ).fetchone()

            if existing:
                # Update existing device
                conn.execute("""
                    UPDATE devices
                    SET ip = ?, hostname = ?, vendor = ?, ports = ?,
                        last_seen = CURRENT_TIMESTAMP, scan_id = ?
                    WHERE mac = ?
                """, (
                    device['ip'],
                    device['hostname'],
                    device['vendor'],
                    ports_json,
                    scan_id,
                    device['mac']
                ))
            else:
                # Insert new device
                conn.execute("""
                    INSERT INTO devices (scan_id, ip, mac, hostname, vendor, ports)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    scan_id,
                    device['ip'],
                    device['mac'],
                    device['hostname'],
                    device['vendor'],
                    ports_json
                ))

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
            SELECT ip, mac, hostname, vendor, ports, first_seen, last_seen
            FROM devices
            WHERE scan_id = ?
            ORDER BY ip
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
        List of device dictionaries
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT ip, mac, hostname, vendor, ports, first_seen, last_seen
            FROM devices
            ORDER BY last_seen DESC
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
            devices.append(device)

        return devices


def get_device_by_mac(mac: str) -> Optional[Dict]:
    """
    Get a device by MAC address.

    Args:
        mac: MAC address

    Returns:
        Device dictionary or None
    """
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT ip, mac, hostname, vendor, ports, first_seen, last_seen
            FROM devices
            WHERE mac = ?
        """, (mac,))

        row = cursor.fetchone()
        if row:
            device = dict(row)
            device['open_ports'] = json.loads(device['ports']) if device['ports'] else []
            return device
        return None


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


# Initialize database on module import
init_database()
