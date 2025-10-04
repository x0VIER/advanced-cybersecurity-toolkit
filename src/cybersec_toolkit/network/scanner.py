"""
Network Security Scanner Module

Advanced network scanning capabilities including port scanning, service detection,
OS fingerprinting, and vulnerability correlation.

Author: Cybersecurity Community
License: MIT
"""

import socket
import threading
import ipaddress
import subprocess
import json
import time
from typing import List, Dict, Optional, Tuple, Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from enum import Enum

import nmap
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP

from ..utils import Logger, ConfigManager
from ..core import VulnerabilityDatabase


class ScanType(Enum):
    """Enumeration of available scan types."""
    TCP_CONNECT = "tcp_connect"
    TCP_SYN = "tcp_syn"
    UDP = "udp"
    COMPREHENSIVE = "comprehensive"
    STEALTH = "stealth"
    AGGRESSIVE = "aggressive"


@dataclass
class PortInfo:
    """Information about a discovered port."""
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    vulnerabilities: List[str] = None

    def __post_init__(self):
        if self.vulnerabilities is None:
            self.vulnerabilities = []


@dataclass
class HostInfo:
    """Information about a discovered host."""
    ip_address: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    os_info: Optional[str] = None
    open_ports: List[PortInfo] = None
    services: Dict[str, Any] = None
    vulnerabilities: List[str] = None
    last_seen: Optional[str] = None

    def __post_init__(self):
        if self.open_ports is None:
            self.open_ports = []
        if self.services is None:
            self.services = {}
        if self.vulnerabilities is None:
            self.vulnerabilities = []


class NetworkScanner:
    """
    Advanced network scanner with comprehensive discovery and assessment capabilities.
    """

    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the network scanner.

        Args:
            config: Optional configuration dictionary
        """
        self.config = ConfigManager(config or {})
        self.logger = Logger(__name__)
        self.vuln_db = VulnerabilityDatabase()
        
        # Default configuration
        self.default_config = {
            "timeout": 5,
            "max_threads": 100,
            "scan_delay": 0.1,
            "retries": 2,
            "stealth_mode": False,
            "aggressive_timing": False
        }
        
        # Merge with user config
        for key, value in self.default_config.items():
            if key not in self.config:
                self.config[key] = value

    def discover_hosts(self, network: str, method: str = "ping") -> List[str]:
        """
        Discover live hosts on a network.

        Args:
            network: Network range in CIDR notation (e.g., "192.168.1.0/24")
            method: Discovery method ("ping", "arp", "tcp", "comprehensive")

        Returns:
            List of live host IP addresses
        """
        self.logger.info(f"Starting host discovery on network: {network}")
        
        try:
            network_obj = ipaddress.ip_network(network, strict=False)
        except ValueError as e:
            self.logger.error(f"Invalid network format: {e}")
            return []

        live_hosts = []
        
        if method == "ping":
            live_hosts = self._ping_discovery(network_obj)
        elif method == "arp":
            live_hosts = self._arp_discovery(network_obj)
        elif method == "tcp":
            live_hosts = self._tcp_discovery(network_obj)
        elif method == "comprehensive":
            # Combine multiple methods
            ping_hosts = self._ping_discovery(network_obj)
            arp_hosts = self._arp_discovery(network_obj)
            tcp_hosts = self._tcp_discovery(network_obj)
            
            # Merge and deduplicate
            all_hosts = set(ping_hosts + arp_hosts + tcp_hosts)
            live_hosts = list(all_hosts)

        self.logger.info(f"Discovered {len(live_hosts)} live hosts")
        return live_hosts

    def _ping_discovery(self, network: ipaddress.IPv4Network) -> List[str]:
        """Discover hosts using ICMP ping."""
        live_hosts = []
        
        def ping_host(ip_str: str) -> Optional[str]:
            try:
                # Use system ping command for better compatibility
                result = subprocess.run(
                    ["ping", "-c", "1", "-W", "2", ip_str],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if result.returncode == 0:
                    return ip_str
            except (subprocess.TimeoutExpired, subprocess.SubprocessError):
                pass
            return None

        # Use threading for faster scanning
        with ThreadPoolExecutor(max_workers=self.config["max_threads"]) as executor:
            futures = {
                executor.submit(ping_host, str(ip)): str(ip) 
                for ip in network.hosts()
            }
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    live_hosts.append(result)

        return live_hosts

    def _arp_discovery(self, network: ipaddress.IPv4Network) -> List[str]:
        """Discover hosts using ARP requests."""
        live_hosts = []
        
        try:
            # Create ARP request packet
            arp_request = scapy.ARP(pdst=str(network))
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            
            # Send packet and receive response
            answered_list = scapy.srp(
                arp_request_broadcast,
                timeout=2,
                verbose=False
            )[0]
            
            for element in answered_list:
                live_hosts.append(element[1].psrc)
                
        except Exception as e:
            self.logger.warning(f"ARP discovery failed: {e}")

        return live_hosts

    def _tcp_discovery(self, network: ipaddress.IPv4Network) -> List[str]:
        """Discover hosts using TCP connect to common ports."""
        common_ports = [22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 993, 995]
        live_hosts = []

        def check_tcp_port(ip_str: str, port: int) -> bool:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((ip_str, port))
                sock.close()
                return result == 0
            except:
                return False

        def check_host(ip_str: str) -> Optional[str]:
            for port in common_ports:
                if check_tcp_port(ip_str, port):
                    return ip_str
            return None

        with ThreadPoolExecutor(max_workers=self.config["max_threads"]) as executor:
            futures = {
                executor.submit(check_host, str(ip)): str(ip) 
                for ip in network.hosts()
            }
            
            for future in as_completed(futures):
                result = future.result()
                if result and result not in live_hosts:
                    live_hosts.append(result)

        return live_hosts

    def scan_ports(
        self,
        target: str,
        port_range: str = "1-1000",
        scan_type: ScanType = ScanType.TCP_SYN,
        service_detection: bool = True
    ) -> List[PortInfo]:
        """
        Scan ports on a target host.

        Args:
            target: Target IP address or hostname
            port_range: Port range to scan (e.g., "1-1000", "80,443,8080")
            scan_type: Type of scan to perform
            service_detection: Whether to perform service detection

        Returns:
            List of PortInfo objects for discovered ports
        """
        self.logger.info(f"Starting port scan on {target} - Range: {port_range}")
        
        open_ports = []
        
        try:
            # Use nmap for advanced scanning capabilities
            nm = nmap.PortScanner()
            
            # Configure scan arguments based on scan type
            scan_args = self._get_nmap_args(scan_type, service_detection)
            
            # Perform the scan
            nm.scan(target, port_range, arguments=scan_args)
            
            if target in nm.all_hosts():
                host = nm[target]
                
                for protocol in host.all_protocols():
                    ports = host[protocol].keys()
                    
                    for port in ports:
                        port_state = host[protocol][port]['state']
                        
                        if port_state == 'open':
                            port_info = PortInfo(
                                port=port,
                                protocol=protocol,
                                state=port_state,
                                service=host[protocol][port].get('name', ''),
                                version=host[protocol][port].get('version', ''),
                                banner=host[protocol][port].get('extrainfo', '')
                            )
                            
                            # Correlate with vulnerability database
                            if service_detection and port_info.service:
                                vulns = self.vuln_db.get_service_vulnerabilities(
                                    port_info.service,
                                    port_info.version
                                )
                                port_info.vulnerabilities = vulns
                            
                            open_ports.append(port_info)

        except Exception as e:
            self.logger.error(f"Port scan failed: {e}")
            # Fallback to basic TCP connect scan
            open_ports = self._basic_port_scan(target, port_range)

        self.logger.info(f"Found {len(open_ports)} open ports on {target}")
        return open_ports

    def _get_nmap_args(self, scan_type: ScanType, service_detection: bool) -> str:
        """Get nmap arguments based on scan type."""
        args = []
        
        if scan_type == ScanType.TCP_SYN:
            args.append("-sS")
        elif scan_type == ScanType.TCP_CONNECT:
            args.append("-sT")
        elif scan_type == ScanType.UDP:
            args.append("-sU")
        elif scan_type == ScanType.STEALTH:
            args.extend(["-sS", "-T2", "-f"])
        elif scan_type == ScanType.AGGRESSIVE:
            args.extend(["-sS", "-T4", "-A"])
        elif scan_type == ScanType.COMPREHENSIVE:
            args.extend(["-sS", "-sU", "-T3", "-A"])

        if service_detection:
            args.extend(["-sV", "-sC"])

        # Add timing and performance options
        if self.config.get("aggressive_timing"):
            args.append("-T4")
        elif self.config.get("stealth_mode"):
            args.append("-T1")
        else:
            args.append("-T3")

        return " ".join(args)

    def _basic_port_scan(self, target: str, port_range: str) -> List[PortInfo]:
        """Basic TCP connect port scan as fallback."""
        open_ports = []
        
        # Parse port range
        ports = self._parse_port_range(port_range)
        
        def scan_port(port: int) -> Optional[PortInfo]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.config["timeout"])
                result = sock.connect_ex((target, port))
                
                if result == 0:
                    # Try to grab banner
                    banner = ""
                    try:
                        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                        banner = sock.recv(1024).decode('utf-8', errors='ignore')
                    except:
                        pass
                    
                    sock.close()
                    
                    return PortInfo(
                        port=port,
                        protocol="tcp",
                        state="open",
                        banner=banner[:100] if banner else None
                    )
                
                sock.close()
            except:
                pass
            
            return None

        # Use threading for faster scanning
        with ThreadPoolExecutor(max_workers=self.config["max_threads"]) as executor:
            futures = {executor.submit(scan_port, port): port for port in ports}
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)
                
                # Add delay if configured
                if self.config["scan_delay"] > 0:
                    time.sleep(self.config["scan_delay"])

        return open_ports

    def _parse_port_range(self, port_range: str) -> List[int]:
        """Parse port range string into list of port numbers."""
        ports = []
        
        for part in port_range.split(','):
            part = part.strip()
            
            if '-' in part:
                start, end = map(int, part.split('-'))
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        
        return sorted(set(ports))

    def enumerate_services(self, target: str, ports: List[PortInfo]) -> Dict[str, Any]:
        """
        Enumerate services running on discovered ports.

        Args:
            target: Target IP address
            ports: List of open ports

        Returns:
            Dictionary of service information
        """
        services = {}
        
        for port_info in ports:
            service_key = f"{port_info.protocol}_{port_info.port}"
            
            # Basic service enumeration
            service_data = {
                "port": port_info.port,
                "protocol": port_info.protocol,
                "service": port_info.service,
                "version": port_info.version,
                "banner": port_info.banner
            }
            
            # Add specific enumeration based on service
            if port_info.service:
                if "http" in port_info.service.lower():
                    service_data.update(self._enumerate_http(target, port_info.port))
                elif "ssh" in port_info.service.lower():
                    service_data.update(self._enumerate_ssh(target, port_info.port))
                elif "ftp" in port_info.service.lower():
                    service_data.update(self._enumerate_ftp(target, port_info.port))
                elif "smtp" in port_info.service.lower():
                    service_data.update(self._enumerate_smtp(target, port_info.port))
            
            services[service_key] = service_data

        return services

    def _enumerate_http(self, target: str, port: int) -> Dict[str, Any]:
        """Enumerate HTTP service."""
        import requests
        
        http_info = {}
        
        try:
            # Determine protocol
            protocol = "https" if port == 443 else "http"
            url = f"{protocol}://{target}:{port}"
            
            # Make request with timeout
            response = requests.get(
                url,
                timeout=self.config["timeout"],
                verify=False,
                allow_redirects=False
            )
            
            http_info.update({
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "server": response.headers.get("Server", ""),
                "title": self._extract_title(response.text),
                "technologies": self._detect_technologies(response)
            })
            
        except Exception as e:
            http_info["error"] = str(e)

        return http_info

    def _enumerate_ssh(self, target: str, port: int) -> Dict[str, Any]:
        """Enumerate SSH service."""
        ssh_info = {}
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.config["timeout"])
            sock.connect((target, port))
            
            # Get SSH banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            ssh_info["banner"] = banner
            
            # Extract version information
            if "SSH-" in banner:
                parts = banner.split()
                if len(parts) > 0:
                    ssh_info["version"] = parts[0]
            
            sock.close()
            
        except Exception as e:
            ssh_info["error"] = str(e)

        return ssh_info

    def _enumerate_ftp(self, target: str, port: int) -> Dict[str, Any]:
        """Enumerate FTP service."""
        ftp_info = {}
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.config["timeout"])
            sock.connect((target, port))
            
            # Get FTP banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            ftp_info["banner"] = banner
            
            # Check for anonymous login
            sock.send(b"USER anonymous\r\n")
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            
            if "230" in response:
                ftp_info["anonymous_login"] = True
            elif "331" in response:
                sock.send(b"PASS anonymous@example.com\r\n")
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                ftp_info["anonymous_login"] = "230" in response
            
            sock.close()
            
        except Exception as e:
            ftp_info["error"] = str(e)

        return ftp_info

    def _enumerate_smtp(self, target: str, port: int) -> Dict[str, Any]:
        """Enumerate SMTP service."""
        smtp_info = {}
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.config["timeout"])
            sock.connect((target, port))
            
            # Get SMTP banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            smtp_info["banner"] = banner
            
            # Send EHLO command
            sock.send(b"EHLO test.com\r\n")
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            smtp_info["ehlo_response"] = response
            
            # Check for common vulnerabilities
            if "VRFY" in response:
                smtp_info["vrfy_enabled"] = True
            if "EXPN" in response:
                smtp_info["expn_enabled"] = True
            
            sock.close()
            
        except Exception as e:
            smtp_info["error"] = str(e)

        return smtp_info

    def _extract_title(self, html: str) -> str:
        """Extract title from HTML content."""
        import re
        
        title_match = re.search(r'<title[^>]*>([^<]+)</title>', html, re.IGNORECASE)
        return title_match.group(1).strip() if title_match else ""

    def _detect_technologies(self, response) -> List[str]:
        """Detect web technologies from HTTP response."""
        technologies = []
        
        # Check headers for technology indicators
        headers = response.headers
        
        if "X-Powered-By" in headers:
            technologies.append(headers["X-Powered-By"])
        
        if "Server" in headers:
            server = headers["Server"]
            if "Apache" in server:
                technologies.append("Apache")
            elif "nginx" in server:
                technologies.append("nginx")
            elif "IIS" in server:
                technologies.append("IIS")
        
        # Check content for framework indicators
        content = response.text.lower()
        
        if "wordpress" in content:
            technologies.append("WordPress")
        elif "drupal" in content:
            technologies.append("Drupal")
        elif "joomla" in content:
            technologies.append("Joomla")
        
        return technologies

    def correlate_vulnerabilities(self, services: Dict[str, Any]) -> List[str]:
        """
        Correlate discovered services with known vulnerabilities.

        Args:
            services: Dictionary of service information

        Returns:
            List of potential vulnerabilities
        """
        vulnerabilities = []
        
        for service_key, service_data in services.items():
            service_name = service_data.get("service", "")
            version = service_data.get("version", "")
            
            if service_name:
                # Query vulnerability database
                vulns = self.vuln_db.get_service_vulnerabilities(service_name, version)
                vulnerabilities.extend(vulns)
        
        return list(set(vulnerabilities))  # Remove duplicates

    def comprehensive_scan(self, target: str) -> HostInfo:
        """
        Perform a comprehensive security scan of a target host.

        Args:
            target: Target IP address or hostname

        Returns:
            HostInfo object with complete scan results
        """
        self.logger.info(f"Starting comprehensive scan of {target}")
        
        # Initialize host info
        host_info = HostInfo(ip_address=target)
        
        try:
            # Resolve hostname
            try:
                host_info.hostname = socket.gethostbyaddr(target)[0]
            except:
                pass
            
            # Port scanning
            host_info.open_ports = self.scan_ports(
                target,
                port_range="1-65535",
                scan_type=ScanType.COMPREHENSIVE,
                service_detection=True
            )
            
            # Service enumeration
            host_info.services = self.enumerate_services(target, host_info.open_ports)
            
            # Vulnerability correlation
            host_info.vulnerabilities = self.correlate_vulnerabilities(host_info.services)
            
            # OS detection (if available)
            host_info.os_info = self._detect_os(target)
            
            # Update last seen
            host_info.last_seen = time.strftime("%Y-%m-%d %H:%M:%S")
            
        except Exception as e:
            self.logger.error(f"Comprehensive scan failed: {e}")
        
        self.logger.info(f"Comprehensive scan completed for {target}")
        return host_info

    def _detect_os(self, target: str) -> Optional[str]:
        """Attempt OS detection using various techniques."""
        try:
            # Use nmap for OS detection
            nm = nmap.PortScanner()
            nm.scan(target, arguments="-O")
            
            if target in nm.all_hosts():
                host = nm[target]
                if 'osmatch' in host:
                    matches = host['osmatch']
                    if matches:
                        return matches[0]['name']
        except:
            pass
        
        return None

    def export_results(self, results: List[HostInfo], format: str = "json") -> str:
        """
        Export scan results to various formats.

        Args:
            results: List of HostInfo objects
            format: Export format ("json", "xml", "csv")

        Returns:
            Exported data as string
        """
        if format == "json":
            return self._export_json(results)
        elif format == "xml":
            return self._export_xml(results)
        elif format == "csv":
            return self._export_csv(results)
        else:
            raise ValueError(f"Unsupported export format: {format}")

    def _export_json(self, results: List[HostInfo]) -> str:
        """Export results to JSON format."""
        import json
        from dataclasses import asdict
        
        data = {
            "scan_timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_hosts": len(results),
            "hosts": [asdict(host) for host in results]
        }
        
        return json.dumps(data, indent=2, default=str)

    def _export_xml(self, results: List[HostInfo]) -> str:
        """Export results to XML format."""
        import xml.etree.ElementTree as ET
        
        root = ET.Element("scan_results")
        root.set("timestamp", time.strftime("%Y-%m-%d %H:%M:%S"))
        root.set("total_hosts", str(len(results)))
        
        for host in results:
            host_elem = ET.SubElement(root, "host")
            host_elem.set("ip", host.ip_address)
            
            if host.hostname:
                hostname_elem = ET.SubElement(host_elem, "hostname")
                hostname_elem.text = host.hostname
            
            if host.open_ports:
                ports_elem = ET.SubElement(host_elem, "open_ports")
                for port in host.open_ports:
                    port_elem = ET.SubElement(ports_elem, "port")
                    port_elem.set("number", str(port.port))
                    port_elem.set("protocol", port.protocol)
                    port_elem.set("state", port.state)
                    if port.service:
                        port_elem.set("service", port.service)
        
        return ET.tostring(root, encoding='unicode')

    def _export_csv(self, results: List[HostInfo]) -> str:
        """Export results to CSV format."""
        import csv
        import io
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write header
        writer.writerow([
            "IP Address", "Hostname", "Port", "Protocol", 
            "Service", "Version", "State"
        ])
        
        # Write data
        for host in results:
            if host.open_ports:
                for port in host.open_ports:
                    writer.writerow([
                        host.ip_address,
                        host.hostname or "",
                        port.port,
                        port.protocol,
                        port.service or "",
                        port.version or "",
                        port.state
                    ])
            else:
                writer.writerow([
                    host.ip_address,
                    host.hostname or "",
                    "", "", "", "", ""
                ])
        
        return output.getvalue()


class PortScanner(NetworkScanner):
    """Specialized port scanner with advanced capabilities."""
    
    def __init__(self, config: Optional[Dict] = None):
        super().__init__(config)
        self.logger = Logger(f"{__name__}.PortScanner")

    def fast_scan(self, targets: List[str], top_ports: int = 1000) -> Dict[str, List[PortInfo]]:
        """
        Perform fast scan of top ports on multiple targets.

        Args:
            targets: List of target IP addresses
            top_ports: Number of top ports to scan

        Returns:
            Dictionary mapping targets to their open ports
        """
        results = {}
        
        # Get top ports list
        common_ports = self._get_top_ports(top_ports)
        port_range = ",".join(map(str, common_ports))
        
        for target in targets:
            self.logger.info(f"Fast scanning {target}")
            results[target] = self.scan_ports(
                target,
                port_range=port_range,
                scan_type=ScanType.TCP_SYN,
                service_detection=False
            )
        
        return results

    def _get_top_ports(self, count: int) -> List[int]:
        """Get list of most common ports."""
        # Top 1000 most common ports (abbreviated for example)
        top_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995,
            1723, 3306, 3389, 5432, 5900, 8080, 8443, 8888, 9090, 9999
        ]
        
        # Extend with sequential ports if needed
        while len(top_ports) < count:
            next_port = max(top_ports) + 1
            if next_port <= 65535:
                top_ports.append(next_port)
            else:
                break
        
        return top_ports[:count]


class TopologyMapper:
    """Network topology mapping and visualization."""
    
    def __init__(self):
        self.logger = Logger(f"{__name__}.TopologyMapper")
        self.hosts = {}
        self.connections = []

    def map_network(self, hosts: List[HostInfo]) -> Dict[str, Any]:
        """
        Create network topology map from host information.

        Args:
            hosts: List of discovered hosts

        Returns:
            Network topology data structure
        """
        topology = {
            "nodes": [],
            "edges": [],
            "subnets": [],
            "metadata": {
                "total_hosts": len(hosts),
                "scan_timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
            }
        }
        
        # Process hosts into nodes
        for host in hosts:
            node = {
                "id": host.ip_address,
                "label": host.hostname or host.ip_address,
                "ip": host.ip_address,
                "os": host.os_info,
                "ports": len(host.open_ports),
                "services": list(host.services.keys()) if host.services else [],
                "risk_level": self._calculate_risk_level(host)
            }
            topology["nodes"].append(node)
        
        # Detect subnets
        topology["subnets"] = self._detect_subnets([host.ip_address for host in hosts])
        
        # Infer connections (simplified)
        topology["edges"] = self._infer_connections(hosts)
        
        return topology

    def _calculate_risk_level(self, host: HostInfo) -> str:
        """Calculate risk level based on host information."""
        risk_score = 0
        
        # Points for open ports
        risk_score += len(host.open_ports) * 2
        
        # Points for vulnerabilities
        risk_score += len(host.vulnerabilities) * 10
        
        # Points for risky services
        risky_services = ["ftp", "telnet", "rlogin", "ssh", "vnc"]
        for port in host.open_ports:
            if port.service and any(service in port.service.lower() for service in risky_services):
                risk_score += 5
        
        # Categorize risk
        if risk_score >= 50:
            return "high"
        elif risk_score >= 20:
            return "medium"
        else:
            return "low"

    def _detect_subnets(self, ip_addresses: List[str]) -> List[Dict[str, Any]]:
        """Detect network subnets from IP addresses."""
        subnets = {}
        
        for ip in ip_addresses:
            try:
                ip_obj = ipaddress.ip_address(ip)
                # Assume /24 subnet for simplicity
                network = ipaddress.ip_network(f"{ip}/24", strict=False)
                subnet_key = str(network.network_address)
                
                if subnet_key not in subnets:
                    subnets[subnet_key] = {
                        "network": str(network),
                        "hosts": [],
                        "host_count": 0
                    }
                
                subnets[subnet_key]["hosts"].append(ip)
                subnets[subnet_key]["host_count"] += 1
                
            except ValueError:
                continue
        
        return list(subnets.values())

    def _infer_connections(self, hosts: List[HostInfo]) -> List[Dict[str, Any]]:
        """Infer network connections between hosts."""
        connections = []
        
        # Simple connection inference based on common services
        for i, host1 in enumerate(hosts):
            for j, host2 in enumerate(hosts[i+1:], i+1):
                connection_strength = self._calculate_connection_strength(host1, host2)
                
                if connection_strength > 0:
                    connections.append({
                        "source": host1.ip_address,
                        "target": host2.ip_address,
                        "strength": connection_strength,
                        "type": "inferred"
                    })
        
        return connections

    def _calculate_connection_strength(self, host1: HostInfo, host2: HostInfo) -> int:
        """Calculate connection strength between two hosts."""
        strength = 0
        
        # Same subnet increases connection likelihood
        try:
            ip1 = ipaddress.ip_address(host1.ip_address)
            ip2 = ipaddress.ip_address(host2.ip_address)
            
            # Check if in same /24 subnet
            if ip1.packed[:3] == ip2.packed[:3]:
                strength += 3
        except:
            pass
        
        # Common services suggest potential connections
        if host1.services and host2.services:
            common_services = set(host1.services.keys()) & set(host2.services.keys())
            strength += len(common_services)
        
        return strength

    def export_graph(self, topology: Dict[str, Any], filename: str, format: str = "png"):
        """
        Export network topology as a graph visualization.

        Args:
            topology: Network topology data
            filename: Output filename
            format: Output format ("png", "svg", "pdf")
        """
        try:
            import networkx as nx
            import matplotlib.pyplot as plt
            
            # Create graph
            G = nx.Graph()
            
            # Add nodes
            for node in topology["nodes"]:
                G.add_node(
                    node["id"],
                    label=node["label"],
                    risk=node["risk_level"]
                )
            
            # Add edges
            for edge in topology["edges"]:
                G.add_edge(
                    edge["source"],
                    edge["target"],
                    weight=edge["strength"]
                )
            
            # Create visualization
            plt.figure(figsize=(12, 8))
            pos = nx.spring_layout(G, k=1, iterations=50)
            
            # Color nodes by risk level
            node_colors = []
            for node in G.nodes():
                risk = G.nodes[node].get("risk", "low")
                if risk == "high":
                    node_colors.append("red")
                elif risk == "medium":
                    node_colors.append("orange")
                else:
                    node_colors.append("green")
            
            # Draw graph
            nx.draw(
                G, pos,
                node_color=node_colors,
                node_size=500,
                with_labels=True,
                font_size=8,
                font_weight="bold",
                edge_color="gray",
                alpha=0.7
            )
            
            plt.title("Network Topology Map")
            plt.axis("off")
            plt.tight_layout()
            
            # Save graph
            plt.savefig(filename, format=format, dpi=300, bbox_inches="tight")
            plt.close()
            
            self.logger.info(f"Network topology exported to {filename}")
            
        except ImportError:
            self.logger.warning("NetworkX and matplotlib required for graph export")
        except Exception as e:
            self.logger.error(f"Failed to export graph: {e}")
