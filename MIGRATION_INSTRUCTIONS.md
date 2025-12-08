# Database Migration Instructions

The database schema has been updated to support the new data model with device details, editable names/descriptions, and scan history.

## Option 1: Migrate Existing Data (Recommended)

Run the migration script with sudo (required because the database was created by root):

```bash
sudo uv run migrate_database.py
```

This will:
- Create a backup of your existing database
- Migrate all device data to the new schema
- Preserve all scan history
- Keep your existing users

## Option 2: Start Fresh

If you don't need to preserve existing scan data:

```bash
# Backup the old database
sudo mv scans.db scans.db.old

# The new schema will be created automatically when you restart the app
# You'll need to create a new admin user:
sudo uv run create_admin.py
```

## Verification

After migration, verify the schema:

```bash
sqlite3 scans.db ".schema devices"
```

You should see columns including: `mac`, `name`, `description`, `vendor`, `last_ip`, `last_hostname`

## Troubleshooting

If you get permission errors:
- Make sure to run the migration with `sudo`
- The database file is owned by root because the app runs as root for ARP scanning

If migration fails:
- Your original database is backed up as `scans.db.backup`
- You can restore it with: `sudo mv scans.db.backup scans.db`
