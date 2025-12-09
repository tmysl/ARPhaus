"""Tailscale API integration module."""
import requests
import os
from typing import List, Dict, Optional


TAILSCALE_API_BASE = "https://api.tailscale.com/api/v2"


def get_api_key() -> Optional[str]:
    """
    Get Tailscale API key from environment variables or database settings.

    Returns:
        API key or None
    """
    # First check environment variable (takes precedence)
    api_key = os.environ.get('TAILSCALE_API_KEY')
    if api_key:
        return api_key

    # Fallback to database settings
    from database import get_setting
    return get_setting('TAILSCALE_API_KEY')


def get_tailnet() -> str:
    """
    Get Tailscale tailnet from environment variables, database settings, or use default.

    Returns:
        Tailnet identifier (defaults to '-' for the default tailnet)
    """
    # First check environment variable (takes precedence)
    tailnet = os.environ.get('TAILSCALE_TAILNET')
    if tailnet:
        return tailnet

    # Fallback to database settings
    from database import get_setting
    return get_setting('TAILSCALE_TAILNET', '-')


def fetch_devices() -> Optional[List[Dict]]:
    """
    Fetch all devices from Tailscale API.

    Returns:
        List of device dictionaries or None on error
    """
    api_key = get_api_key()
    if not api_key:
        print("Warning: TAILSCALE_API_KEY not set in environment variables")
        return None

    tailnet = get_tailnet()
    url = f"{TAILSCALE_API_BASE}/tailnet/{tailnet}/devices"

    try:
        # Use API key with basic auth (API key as username, empty password)
        response = requests.get(url, auth=(api_key, ''), timeout=10)
        response.raise_for_status()

        data = response.json()
        devices = data.get('devices', [])

        print(f"Successfully fetched {len(devices)} devices from Tailscale")
        return devices

    except requests.exceptions.RequestException as e:
        print(f"Error fetching Tailscale devices: {e}")
        return None
    except Exception as e:
        print(f"Unexpected error: {e}")
        return None


def fetch_device(device_id: str) -> Optional[Dict]:
    """
    Fetch a specific device from Tailscale API.

    Args:
        device_id: Device ID

    Returns:
        Device dictionary or None on error
    """
    api_key = get_api_key()
    if not api_key:
        print("Warning: TAILSCALE_API_KEY not set in environment variables")
        return None

    tailnet = get_tailnet()
    url = f"{TAILSCALE_API_BASE}/device/{device_id}"

    try:
        response = requests.get(url, auth=(api_key, ''), timeout=10)
        response.raise_for_status()

        device = response.json()
        return device

    except requests.exceptions.RequestException as e:
        print(f"Error fetching Tailscale device {device_id}: {e}")
        return None
    except Exception as e:
        print(f"Unexpected error: {e}")
        return None


def scan_tailscale_device_ports(ip: str) -> List[Dict]:
    """
    Scan common ports on a Tailscale device.

    Args:
        ip: IP address to scan

    Returns:
        List of open port dictionaries
    """
    from scanner import scan_port_range

    # Scan common ports: 22, 80, 443, 3389, 5000, 8080, 8443
    common_ports = "22,80,443,3389,5000,8080,8443"

    try:
        open_ports = scan_port_range(ip, common_ports)
        return open_ports
    except Exception as e:
        print(f"Error scanning ports on {ip}: {e}")
        return []


def sync_devices_from_api(scan_ports: bool = True) -> tuple[bool, int]:
    """
    Sync devices from Tailscale API to local database.

    Args:
        scan_ports: Whether to scan ports on each device (default: True)

    Returns:
        Tuple of (success, count)
    """
    from database import save_tailscale_devices
    import json

    devices = fetch_devices()
    if devices is None:
        return False, 0

    # Scan ports for each device if enabled
    if scan_ports:
        print("Scanning ports on Tailscale devices...")
        for device in devices:
            addresses = device.get('addresses', [])
            if addresses:
                # Use the first IPv4 address
                ipv4_addresses = [addr for addr in addresses if ':' not in addr]
                if ipv4_addresses:
                    ip = ipv4_addresses[0]
                    print(f"Scanning ports on {device.get('name', 'unknown')} ({ip})...")
                    open_ports = scan_tailscale_device_ports(ip)
                    device['open_ports'] = open_ports
                    print(f"  Found {len(open_ports)} open ports")
                else:
                    device['open_ports'] = []
            else:
                device['open_ports'] = []

    try:
        count = save_tailscale_devices(devices)
        return True, count
    except Exception as e:
        print(f"Error saving devices to database: {e}")
        return False, 0
