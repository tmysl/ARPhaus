#!/bin/bash
# Simple script to reset the database with new schema

echo "This will delete your existing database and create a fresh one."
echo "Your old database will be backed up."
read -p "Continue? (y/n) " -n 1 -r
echo

if [[ $REPLY =~ ^[Yy]$ ]]
then
    # Backup old database
    if [ -f "scans.db" ]; then
        echo "Backing up scans.db to scans.db.old..."
        sudo mv scans.db scans.db.old
        echo "✓ Backup created"
    fi

    echo ""
    echo "Database removed. New schema will be created automatically."
    echo ""
    echo "Next steps:"
    echo "1. Start the app: sudo uv run app.py"
    echo "   (It will create the new database automatically)"
    echo "2. In a new terminal, create admin user: sudo uv run create_admin.py"
    echo ""
fi
