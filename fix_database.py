#!/usr/bin/env python3
"""Simple script to recreate the database with correct schema."""
import os
import shutil

DB_PATH = os.environ.get("DB_PATH", "scans.db")

# Backup old database
if os.path.exists(DB_PATH):
    backup_path = DB_PATH + ".old"
    print(f"Backing up old database to {backup_path}")
    shutil.copy2(DB_PATH, backup_path)

    # Remove old database
    print(f"Removing old database...")
    os.remove(DB_PATH)

print(f"Database removed. The new schema will be created automatically when you run the app.")
print(f"Your old database is backed up at {backup_path}")
print("")
print("IMPORTANT: You will need to:")
print("1. Create a new admin user: sudo uv run create_admin.py")
print("2. Run a new scan to populate the database")
