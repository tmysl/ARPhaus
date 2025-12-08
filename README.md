# Arphaus Scanner

A modern network scanner with real-time device discovery, port scanning, and a sleek dark-themed web interface.

## Features

- **ARP Network Scanning**: Discover all devices on your local network
- **Real-time Updates**: See devices as they're discovered via WebSocket
- **Port Scanning**: Automatically scan common ports (SSH, HTTP, HTTPS, SMB, RDP, etc.)
- **MAC Vendor Lookup**: Identify device manufacturers
- **Hostname Resolution**: Multiple methods for device name discovery
- **Persistent Storage**: SQLite database tracks device history
- **Authentication**: Secure login with username/password
- **Modern UI**: Dark theme with IBM Plex Mono font

## Quick Start with Docker (Recommended)

### Prerequisites

- Docker and Docker Compose installed
- Host system with network access

### Running with Docker Compose

1. Clone or download this repository

2. Create the data directory:
```bash
mkdir -p data
```

3. Start the container:
```bash
docker-compose up -d
```

4. Create an admin user (first time only):
```bash
docker-compose exec arphaus-scanner uv run create_admin.py
```

5. Access the web interface at http://localhost:5001

### Docker Environment Variables

You can customize the deployment by creating a `.env` file:

```env
SECRET_KEY=your-secret-key-here
```

### Stopping the Service

```bash
docker-compose down
```

To remove all data:
```bash
docker-compose down -v
rm -rf data/
```

## Manual Installation (Development)

### Prerequisites

- Python 3.10+
- `uv` package manager
- Root/sudo privileges (required for ARP scanning)

### Installation

1. Install dependencies:
```bash
uv sync
```

2. Initialize the database and create an admin user:
```bash
sudo uv run create_admin.py
```

3. Run the application:
```bash
sudo uv run app.py
```

4. Open your browser to http://localhost:5001

## Usage

1. **Login**: Use the admin credentials you created
2. **Start Scan**: Click "Start Scan" to discover devices on your network
3. **View Results**: Devices appear in real-time with IP, MAC, hostname, vendor, and open ports
4. **History**: Switch to the "Scan History" tab to view previous scans
5. **Port Links**: Click on port numbers to connect directly to services

## Network Requirements

- The scanner needs to run on the same network as the devices you want to discover
- ARP scanning requires elevated privileges (root/NET_ADMIN capability)
- Works best on local networks (192.168.x.x, 10.x.x.x, 172.16.x.x)

## Docker Network Mode

The container uses `host` network mode to access your local network. This means:
- It can discover all devices on your network
- Port 5001 must be available on the host
- The container shares the host's network stack

## Security Considerations

1. **Change the default SECRET_KEY** in production deployments
2. **Use strong passwords** for admin accounts (minimum 8 characters)
3. **Run on a trusted network** - this tool has network scanning capabilities
4. **Enable HTTPS** for production use (configure reverse proxy)

## Database Location

- Docker: `/data/scans.db` (mounted to `./data/` on host)
- Manual: `./scans.db` in the application directory

## Troubleshooting

### Permission Denied Errors

The application requires root privileges for ARP scanning. With Docker, this is handled via `NET_ADMIN` capability.

### No Devices Found

- Verify you're on the correct network
- Check firewall settings
- Ensure the container has `host` network mode

### Hostname Shows "Unknown"

This is normal for devices that don't advertise their hostname via DNS, mDNS, or NetBIOS. Many routers, IoT devices, and network equipment behave this way.

## Technology Stack

- **Backend**: Python, Flask, Flask-SocketIO
- **Scanning**: Scapy (ARP and port scanning)
- **Database**: SQLite
- **Authentication**: Flask-Login with bcrypt
- **Frontend**: Vanilla JavaScript, Socket.IO
- **Design**: Dark theme with IBM Plex Mono font

## Upcoming Features

- OIDC authentication (PocketID, Authentik)
- Device grouping and tagging
- Alert notifications for new devices
- Export scan results

## License

MIT License - See LICENSE file for details
