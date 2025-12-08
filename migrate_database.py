#!/usr/bin/env python3
"""Database migration script to update schema for new data model."""
import sqlite3
import os
import json
from datetime import datetime

DB_PATH = os.environ.get("DB_PATH", "scans.db")
BACKUP_PATH = DB_PATH + ".backup"


def migrate_database():
    """Migrate database to new schema."""

    # Check if database exists
    if not os.path.exists(DB_PATH):
        print("No existing database found. Nothing to migrate.")
        return

    # Backup existing database
    print(f"Creating backup: {BACKUP_PATH}")
    import shutil
    shutil.copy2(DB_PATH, BACKUP_PATH)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    # Check if migration is needed by examining devices table schema
    cursor.execute("PRAGMA table_info(devices)")
    columns = [row[1] for row in cursor.fetchall()]

    if 'name' in columns:
        print("Database already migrated. Nothing to do.")
        conn.close()
        return

    print("Old schema detected. Migration needed.")

    print("Starting database migration...")

    # Get existing data
    print("Reading existing devices...")
    cursor.execute("SELECT * FROM devices")
    old_devices = [dict(row) for row in cursor.fetchall()]

    print(f"Found {len(old_devices)} devices to migrate")

    # Create new tables
    print("Creating new schema...")

    # Rename old devices table
    cursor.execute("ALTER TABLE devices RENAME TO devices_old")

    # Drop device_scan_history if it exists (may have been created by init_database)
    cursor.execute("DROP TABLE IF EXISTS device_scan_history")
    cursor.execute("DROP INDEX IF EXISTS idx_device_scan_history_mac")
    cursor.execute("DROP INDEX IF EXISTS idx_device_scan_history_scan_id")

    # Create new devices table
    cursor.execute("""
        CREATE TABLE devices (
            mac TEXT PRIMARY KEY,
            name TEXT,
            description TEXT,
            vendor TEXT,
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_ip TEXT,
            last_hostname TEXT
        )
    """)

    # Create device scan history table
    cursor.execute("""
        CREATE TABLE device_scan_history (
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

    # Create indexes
    cursor.execute("CREATE INDEX idx_device_scan_history_mac ON device_scan_history(mac)")
    cursor.execute("CREATE INDEX idx_device_scan_history_scan_id ON device_scan_history(scan_id)")

    # Migrate data
    print("Migrating device data...")
    for old_device in old_devices:
        mac = old_device['mac']
        ip = old_device['ip']
        hostname = old_device.get('hostname') or ''
        vendor = old_device.get('vendor') or ''
        scan_id = old_device['scan_id']
        ports = old_device.get('ports', '[]')

        # Determine default name
        default_name = hostname if hostname else ip

        # Insert into new devices table
        cursor.execute("""
            INSERT OR REPLACE INTO devices (mac, name, vendor, last_ip, last_hostname, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            mac,
            default_name,
            vendor,
            ip,
            hostname,
            old_device['first_seen'],
            old_device['last_seen']
        ))

        # Insert into device scan history
        cursor.execute("""
            INSERT INTO device_scan_history (mac, scan_id, ip, hostname, ports, scan_date)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            mac,
            scan_id,
            ip,
            hostname,
            ports,
            old_device['last_seen']
        ))

    # Drop old table
    cursor.execute("DROP TABLE devices_old")

    conn.commit()
    print("Migration completed successfully!")
    print(f"Backup saved to: {BACKUP_PATH}")
    print("You can delete the backup file once you've verified everything works.")

    conn.close()


if __name__ == '__main__':
    try:
        migrate_database()
    except Exception as e:
        print(f"Migration failed: {e}")
        print(f"Your original database is backed up at: {BACKUP_PATH}")
        raise
