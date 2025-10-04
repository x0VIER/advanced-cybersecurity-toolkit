"""
Advanced Cybersecurity Toolkit

A comprehensive, professional-grade cybersecurity assessment and penetration testing framework
designed for security professionals, researchers, and educational purposes.

Author: Cybersecurity Community
License: MIT
Version: 2.0.0
"""

__version__ = "2.0.0"
__author__ = "Cybersecurity Community"
__license__ = "MIT"
__email__ = "security@cybersec-toolkit.com"

# Core modules
from .network import NetworkScanner, PortScanner, TopologyMapper
from .web import WebScanner, VulnerabilityAnalyzer, SQLInjectionTester
from .system import SystemAuditor, PrivilegeEscalationChecker, MalwareDetector
from .wireless import WiFiScanner, BluetoothScanner, RFAnalyzer
from .cloud import AWSScanner, AzureScanner, ContainerScanner
from .compliance import ComplianceChecker, FrameworkManager
from .reporting import ReportGenerator, ExecutiveDashboard

# Security assessment framework
from .core import SecurityAssessment, VulnerabilityDatabase, ThreatIntelligence

# Utilities
from .utils import Logger, ConfigManager, CryptoUtils

__all__ = [
    # Core framework
    "SecurityAssessment",
    "VulnerabilityDatabase", 
    "ThreatIntelligence",
    
    # Network security
    "NetworkScanner",
    "PortScanner",
    "TopologyMapper",
    
    # Web application security
    "WebScanner",
    "VulnerabilityAnalyzer",
    "SQLInjectionTester",
    
    # System security
    "SystemAuditor",
    "PrivilegeEscalationChecker",
    "MalwareDetector",
    
    # Wireless security
    "WiFiScanner",
    "BluetoothScanner",
    "RFAnalyzer",
    
    # Cloud security
    "AWSScanner",
    "AzureScanner",
    "ContainerScanner",
    
    # Compliance
    "ComplianceChecker",
    "FrameworkManager",
    
    # Reporting
    "ReportGenerator",
    "ExecutiveDashboard",
    
    # Utilities
    "Logger",
    "ConfigManager",
    "CryptoUtils"
]

# Legal and ethical use disclaimer
LEGAL_DISCLAIMER = """
LEGAL DISCLAIMER AND TERMS OF USE

This Advanced Cybersecurity Toolkit is designed exclusively for:
- Authorized security testing and assessment
- Educational and research purposes
- Professional cybersecurity activities

IMPORTANT: Users must obtain explicit written permission before testing any systems
they do not own. Unauthorized access to computer systems is illegal and may result
in criminal prosecution.

By using this toolkit, you agree to:
- Only test systems you own or have explicit authorization to test
- Comply with all applicable laws and regulations
- Use the tools responsibly and ethically
- Report discovered vulnerabilities through proper channels

The authors and contributors are not liable for any misuse or illegal activities
conducted with this software.

USE AT YOUR OWN RISK AND RESPONSIBILITY.
"""

def print_disclaimer():
    """Print the legal disclaimer and terms of use."""
    print("=" * 80)
    print("ADVANCED CYBERSECURITY TOOLKIT")
    print("=" * 80)
    print(LEGAL_DISCLAIMER)
    print("=" * 80)

def get_version_info():
    """Get detailed version information."""
    return {
        "version": __version__,
        "author": __author__,
        "license": __license__,
        "email": __email__,
        "python_version": "3.11+",
        "platform": "Cross-platform"
    }

# Initialize logging
import logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)
logger.info(f"Advanced Cybersecurity Toolkit v{__version__} initialized")
