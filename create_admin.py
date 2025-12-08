#!/usr/bin/env python3
"""Utility to create an admin user for Arphaus Scanner."""
import sys
import getpass
from database import create_user, user_exists


def main():
    print("=" * 60)
    print("Arphaus Scanner - Create Admin User")
    print("=" * 60)
    print()

    username = input("Enter admin username: ").strip()

    if not username:
        print("Error: Username cannot be empty")
        sys.exit(1)

    if user_exists(username):
        print(f"Error: User '{username}' already exists")
        sys.exit(1)

    password = getpass.getpass("Enter password: ")
    password_confirm = getpass.getpass("Confirm password: ")

    if password != password_confirm:
        print("Error: Passwords do not match")
        sys.exit(1)

    if len(password) < 8:
        print("Error: Password must be at least 8 characters")
        sys.exit(1)

    user_id = create_user(username, password, is_admin=True, auth_provider='local')

    if user_id:
        print()
        print("=" * 60)
        print(f"✓ Admin user '{username}' created successfully!")
        print("=" * 60)
        print()
        print("You can now login with these credentials.")
    else:
        print("Error: Failed to create user")
        sys.exit(1)


if __name__ == '__main__':
    main()
