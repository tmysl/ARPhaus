"""Network scanner module using ARP scanning."""
import socket
from typing import List, Dict, Optional
from scapy.all import ARP, Ether, srp, sr1, IP, TCP, ICMP
from scapy.layers.l2 import getmacbyip
import ipaddress
import subprocess
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from zeroconf import Zeroconf, ServiceBrowser, ServiceListener
import time


def get_local_network() -> str:
    """Get the local network CIDR notation."""
    try:
        # Get local IP address
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()

        # Convert to network address with /24 subnet
        network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
        return str(network)
    except Exception as e:
        print(f"Error getting local network: {e}")
        return "192.168.1.0/24"  # Default fallback


# Common ports to scan with their typical services
COMMON_PORTS = {
    22: 'SSH',
    23: 'Telnet',
    80: 'HTTP',
    443: 'HTTPS',
    445: 'SMB',
    3389: 'RDP',
    8080: 'HTTP-Alt',
    5000: 'UPnP',
    5001: 'UPnP',
    8443: 'HTTPS-Alt',
    9000: 'Various',
}


def scan_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    """
    Scan a single port on an IP address.

    Args:
        ip: IP address to scan
        port: Port number to scan
        timeout: Timeout in seconds

    Returns:
        True if port is open, False otherwise
    """
    try:
        # Try TCP connect
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def scan_port_range(ip: str, port_range: str) -> List[Dict[str, any]]:
    """
    Scan a custom port range on an IP address.

    Args:
        ip: IP address to scan
        port_range: Port range as string (e.g., "1-1024", "80,443,8080", "20-25,80,443")

    Returns:
        List of open ports with service names
    """
    open_ports = []
    ports_to_scan = set()

    # Parse port range string
    for part in port_range.split(','):
        part = part.strip()
        if '-' in part:
            # Range like "1-1024"
            try:
                start, end = part.split('-')
                start, end = int(start.strip()), int(end.strip())
                if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                    ports_to_scan.update(range(start, end + 1))
            except ValueError:
                continue
        else:
            # Single port like "80"
            try:
                port = int(part)
                if 1 <= port <= 65535:
                    ports_to_scan.add(port)
            except ValueError:
                continue

    # Scan all ports
    with ThreadPoolExecutor(max_workers=50) as executor:
        future_to_port = {executor.submit(scan_port, ip, port): port for port in ports_to_scan}

        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                if future.result():
                    service = COMMON_PORTS.get(port, f'Port {port}')
                    open_ports.append({'port': port, 'service': service})
            except Exception:
                pass

    return sorted(open_ports, key=lambda x: x['port'])


def scan_ports(ip: str) -> List[Dict[str, any]]:
    """
    Scan common ports on an IP address.

    Args:
        ip: IP address to scan

    Returns:
        List of open ports with service names
    """
    open_ports = []

    # Use ThreadPoolExecutor for faster scanning
    with ThreadPoolExecutor(max_workers=10) as executor:
        future_to_port = {executor.submit(scan_port, ip, port): port for port in COMMON_PORTS.keys()}

        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                if future.result():
                    open_ports.append({
                        'port': port,
                        'service': COMMON_PORTS[port]
                    })
            except Exception:
                pass

    # Sort by port number
    open_ports.sort(key=lambda x: x['port'])
    return open_ports


def get_hostname_from_ports(ip: str, open_ports: List[Dict]) -> str:
    """
    Try to get hostname from HTTP headers or other services.

    Args:
        ip: IP address
        open_ports: List of open ports

    Returns:
        Hostname or empty string
    """
    # Try HTTP/HTTPS for hostname
    for port_info in open_ports:
        port = port_info['port']
        if port in [80, 8080]:
            try:
                # Try HTTP request
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                sock.connect((ip, port))
                sock.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
                response = sock.recv(4096).decode('utf-8', errors='ignore')
                sock.close()

                # Look for Server header or hostname hints
                for line in response.split('\n'):
                    if 'Server:' in line:
                        server = line.split(':', 1)[1].strip()
                        if server and '/' in server:
                            return server.split('/')[0]
            except Exception:
                pass

    return ""


def get_mdns_hostname(ip: str, timeout: float = 2.0) -> Optional[str]:
    """
    Try to resolve hostname using mDNS/Bonjour.

    Args:
        ip: IP address to resolve
        timeout: Timeout in seconds

    Returns:
        Hostname or None
    """
    # Method 1: Try using avahi-browse (Linux)
    try:
        result = subprocess.run(
            ['avahi-browse', '-a', '-t', '-r', '-p'],
            capture_output=True,
            text=True,
            timeout=timeout
        )
        if result.returncode == 0:
            # Parse avahi output looking for matching IP
            for line in result.stdout.split('\n'):
                if ip in line and '.local' in line:
                    # Extract hostname from line
                    parts = line.split(';')
                    if len(parts) > 3:
                        hostname = parts[3]
                        if hostname and hostname != ip:
                            # Remove .local suffix
                            if hostname.endswith('.local'):
                                hostname = hostname[:-6]
                            return hostname
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # Method 2: Try using dns-sd with timeout (macOS)
    try:
        # Query PTR record for the IP
        result = subprocess.run(
            ['dns-sd', '-Q', f"{ip}.in-addr.arpa", 'PTR'],
            capture_output=True,
            text=True,
            timeout=timeout
        )
        if result.returncode == 0 and result.stdout:
            for line in result.stdout.split('\n'):
                if '.local' in line.lower():
                    # Extract hostname
                    match = re.search(r'(\S+\.local)', line, re.IGNORECASE)
                    if match:
                        hostname = match.group(1)
                        # Remove .local suffix
                        if hostname.endswith('.local'):
                            hostname = hostname[:-6]
                        return hostname
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # Method 3: Use zeroconf library for direct mDNS query
    try:
        from zeroconf import Zeroconf
        zc = Zeroconf()

        # Construct the reverse lookup name
        ip_parts = ip.split('.')
        reverse_name = f"{ip_parts[3]}.{ip_parts[2]}.{ip_parts[1]}.{ip_parts[0]}.in-addr.arpa."

        # Try to query for PTR record
        from zeroconf import DNSQuestion, DNSIncoming, DNSOutgoing
        from zeroconf._dns import DNSPointer
        import socket as sock

        # Query for all services and match by IP
        info_dict = {}
        service_types = [
            "_workstation._tcp.local.",
            "_http._tcp.local.",
            "_ssh._tcp.local.",
            "_smb._tcp.local.",
            "_afpovertcp._tcp.local.",
            "_device-info._tcp.local."
        ]

        for service_type in service_types:
            try:
                services = zc.get_service_info(service_type, service_type, timeout=int(timeout * 500))
                # This is a simplified approach - in reality we'd need to browse all instances
            except:
                pass

        zc.close()
    except Exception:
        pass

    return None


def get_hostname(ip: str, open_ports: List[Dict] = None) -> str:
    """
    Try multiple methods to resolve hostname.

    Args:
        ip: IP address to resolve
        open_ports: Optional list of open ports to use for detection

    Returns:
        Hostname or "Unknown"
    """
    # Method 1: Try mDNS/Bonjour lookup first (works great for Apple devices, printers, IoT)
    mdns_hostname = get_mdns_hostname(ip, timeout=1.5)
    if mdns_hostname:
        return mdns_hostname

    # Method 2: Try reverse DNS lookup with shorter timeout
    try:
        socket.setdefaulttimeout(1)
        hostname = socket.gethostbyaddr(ip)[0]
        if hostname and hostname != ip and not hostname.endswith('.in-addr.arpa'):
            return hostname
    except (socket.herror, socket.gaierror, socket.timeout):
        pass
    finally:
        socket.setdefaulttimeout(None)

    # Method 2: Try getting hostname from HTTP headers if web server detected
    if open_ports:
        http_hostname = get_hostname_from_ports(ip, open_ports)
        if http_hostname:
            return http_hostname

    # Method 3: Try using nmblookup (NetBIOS name) for Windows/Samba devices
    try:
        result = subprocess.run(
            ['nmblookup', '-A', ip],
            capture_output=True,
            text=True,
            timeout=1
        )
        if result.returncode == 0:
            # Parse nmblookup output for device name
            for line in result.stdout.split('\n'):
                if '<00>' in line and 'GROUP' not in line and '<ACTIVE>' not in line:
                    # Extract the NetBIOS name
                    match = re.match(r'\s*(\S+)\s+<00>', line)
                    if match:
                        name = match.group(1)
                        if name and name != '__MSBROWSE__':
                            return name
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # Method 4: Try using dns-sd for mDNS (macOS)
    try:
        result = subprocess.run(
            ['dns-sd', '-G', 'v4', ip],
            capture_output=True,
            text=True,
            timeout=1
        )
        if result.returncode == 0 and result.stdout:
            # Look for hostname in output
            for line in result.stdout.split('\n'):
                if '.local' in line:
                    match = re.search(r'(\S+\.local)', line)
                    if match:
                        return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return "Unknown"


def scan_device(ip: str, mac: str) -> Dict:
    """
    Scan a single device for ports and hostname.

    Args:
        ip: IP address
        mac: MAC address

    Returns:
        Dictionary with device information
    """
    # Scan ports first
    print(f"  Scanning {ip}...")
    open_ports = scan_ports(ip)

    # Get hostname using multiple methods, including port info
    hostname = get_hostname(ip, open_ports)

    # Get MAC vendor
    vendor = get_mac_vendor(mac)

    # Format ports for display
    ports_str = ""
    if open_ports:
        ports_list = [f"{p['port']}/{p['service']}" for p in open_ports]
        ports_str = ", ".join(ports_list)

    return {
        'ip': ip,
        'mac': mac,
        'hostname': hostname,
        'vendor': vendor,
        'ports': ports_str,
        'open_ports': open_ports
    }


def scan_network_progressive(network: str = None):
    """
    Scan the network using ARP requests and port scanning.
    Yields each device as it's discovered.

    Args:
        network: Network to scan in CIDR notation (e.g., "192.168.1.0/24")
                If None, will auto-detect local network.

    Yields:
        Dictionary containing IP, MAC, hostname, and port information for each device.
    """
    if network is None:
        network = get_local_network()

    print(f"Scanning network: {network}")

    # Create ARP request packet
    arp = ARP(pdst=network)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    # Send packet and receive response
    result = srp(packet, timeout=3, verbose=0)[0]

    print(f"Found {len(result)} devices, scanning ports...")

    # Scan each device and yield results as they complete
    with ThreadPoolExecutor(max_workers=5) as executor:
        future_to_device = {
            executor.submit(scan_device, received.psrc, received.hwsrc): (received.psrc, received.hwsrc)
            for sent, received in result
        }

        for future in as_completed(future_to_device):
            try:
                device_info = future.result()
                yield device_info
            except Exception as e:
                print(f"Error scanning device: {e}")

    print(f"Scan complete!")


def scan_network(network: str = None) -> List[Dict[str, str]]:
    """
    Scan the network using ARP requests and port scanning.
    Returns all devices at once (for backward compatibility).

    Args:
        network: Network to scan in CIDR notation (e.g., "192.168.1.0/24")
                If None, will auto-detect local network.

    Returns:
        List of dictionaries containing IP, MAC, hostname, and port information.
    """
    devices = list(scan_network_progressive(network))
    # Sort by IP address
    devices.sort(key=lambda x: ipaddress.IPv4Address(x['ip']))
    return devices


def get_mac_vendor(mac: str) -> str:
    """
    Get the vendor name from MAC address using Scapy's manufacturer database.

    Args:
        mac: MAC address string

    Returns:
        Vendor name or "Unknown"
    """
    try:
        # Try using Scapy's built-in manufacturer resolution
        from scapy.data import ETHER_TYPES
        from scapy.libs.manuf import manuf

        # Get the manufacturer database
        ma = manuf()
        vendor = ma.get_manuf(mac)

        if vendor:
            return vendor
    except Exception:
        pass

    # Fallback: try alternative method using conf.manufdb
    try:
        from scapy.config import conf
        if hasattr(conf, 'manufdb') and conf.manufdb:
            vendor = conf.manufdb._get_manuf(mac)
            if vendor:
                return vendor
    except Exception:
        pass

    return "Unknown"


if __name__ == "__main__":
    # Test the scanner
    devices = scan_network()
    print(f"\n{'='*80}")
    print(f"Found {len(devices)} devices on the network:")
    print(f"{'='*80}\n")
    for device in devices:
        print(f"IP: {device['ip']:15} MAC: {device['mac']:17}")
        print(f"  Vendor:   {device['vendor']}")
        print(f"  Hostname: {device['hostname']}")
        if device['ports']:
            print(f"  Ports:    {device['ports']}")
        print()
