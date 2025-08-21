# Defense Detection System

A sophisticated wireless security tool for managing monitor mode interfaces and implementing defensive measures against network attacks.

## ⚠️ **IMPORTANT DISCLAIMER**

**This tool is for educational and authorized security testing purposes ONLY.** 

- Only use on networks you own or have explicit permission to test
- Unauthorized use may violate local, state, and federal laws
- Users are responsible for complying with all applicable laws and regulations
- This software is provided "as-is" without any warranties

## Features

### Core Functionality
- **Monitor Mode Management**: Automated setup and teardown of wireless monitor interfaces
- **MAC Address Randomization**: Change MAC addresses with configurable cooldowns
- **ARP Cache Flushing**: Clear network neighbor tables for enhanced privacy
- **Channel Management**: Restore wireless channels to original settings
- **Interactive Dashboard**: Real-time curses-based interface for system control

### Enhanced Features (Enhanced Version)
- **Configuration File Support**: JSON-based configuration management
- **Enhanced Error Handling**: Comprehensive error checking and recovery
- **Privilege Checking**: Automatic validation of root privileges
- **Interface Validation**: Verify network interfaces exist before operation
- **Signal Handling**: Graceful shutdown on SIGINT/SIGTERM
- **Backup & Restore**: Automatic backup and restoration of original settings
- **Improved Logging**: Configurable log levels and enhanced output
- **Command Line Interface**: Full argument parsing with help system

## Requirements

### System Requirements
- Linux operating system (tested on Ubuntu/Debian/Kali)
- Python 3.6 or higher
- Root/sudo privileges
- Wireless network interface

### Dependencies
```bash
# System packages (Ubuntu/Debian)
sudo apt update
sudo apt install -y aircrack-ng macchanger rfkill iw wireless-tools

# Python packages (included in standard library)
# - subprocess, time, datetime, logging, curses, sys, os, json, argparse, signal
# - collections, pathlib, typing
```

## Installation

1. **Clone or download the scripts:**
```bash
# Download the files to your preferred directory
wget https://example.com/defense_detector.py
wget https://example.com/defense_detector_enhanced.py
wget https://example.com/config.json
```

2. **Make scripts executable:**
```bash
chmod +x defense_detector.py
chmod +x defense_detector_enhanced.py
```

3. **Verify dependencies:**
```bash
# Check if required tools are installed
which airmon-ng macchanger rfkill iwconfig
```

## Usage

### Basic Version
```bash
# Use default interface (wlan0)
sudo python3 defense_detector.py

# Specify custom interface
sudo python3 defense_detector.py wlan1
```

### Enhanced Version
```bash
# Basic usage with default settings
sudo python3 defense_detector_enhanced.py

# Specify interface
sudo python3 defense_detector_enhanced.py wlan1

# Use custom configuration file
sudo python3 defense_detector_enhanced.py --config custom_config.json

# Combine interface and config
sudo python3 defense_detector_enhanced.py wlan0 --config config.json

# Show help
python3 defense_detector_enhanced.py --help

# Show version
python3 defense_detector_enhanced.py --version
```

## Configuration

### Configuration File Format (JSON)
```json
{
    "cooldown": 180,
    "log_level": "INFO",
    "log_file": "defense_detection.log",
    "default_channel": 6,
    "max_retries": 3,
    "check_privileges": true,
    "backup_original_settings": true
}
```

### Configuration Options
| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `cooldown` | int | 180 | Cooldown period in seconds between defense actions |
| `log_level` | string | "INFO" | Logging level (DEBUG, INFO, WARNING, ERROR) |
| `log_file` | string | "defense_detection.log" | Path to log file |
| `default_channel` | int | 6 | Default wireless channel |
| `max_retries` | int | 3 | Maximum retry attempts for failed operations |
| `check_privileges` | bool | true | Check for root privileges on startup |
| `backup_original_settings` | bool | true | Backup original interface settings |

## Dashboard Controls

### Interactive Commands
| Key | Action | Description |
|-----|--------|-------------|
| `m` | MAC Change | Change MAC address of monitor interface |
| `a` | ARP Flush | Flush system ARP cache |
| `c` | Channel Restore | Restore original wireless channel |
| `s` | System Info | Display detailed system information (Enhanced only) |
| `q` | Quit | Exit the application gracefully |

### Status Indicators
- **Green**: Defense ready to use
- **Yellow**: Defense on cooldown
- **Red**: Error state (Enhanced version)

## How It Works

### 1. Interface Setup
```
Base Interface (e.g., wlan0) → Monitor Interface (e.g., wlan0mon)
```
- Checks for rfkill blocks and removes them
- Kills interfering processes (NetworkManager, wpa_supplicant, etc.)
- Creates monitor mode interface using airmon-ng
- Backs up original MAC address and channel

### 2. Defense Mechanisms

#### MAC Address Randomization
- Changes hardware address to random value
- Prevents device tracking and fingerprinting
- Cooldown prevents rapid changes that might be suspicious

#### ARP Cache Flushing
- Clears neighbor discovery cache
- Removes cached MAC-to-IP mappings
- Helps maintain anonymity on network

#### Channel Restoration
- Restores wireless channel to original setting
- Useful after channel hopping or scanning operations
- Maintains consistent network connectivity

### 3. Cleanup Process
- Stops monitor mode interface
- Restores original MAC address
- Restarts NetworkManager
- Logs all operations for audit trail

## Troubleshooting

### Common Issues

#### 1. Permission Denied
```
Error: This script requires root privileges. Please run with sudo.
```
**Solution:** Run with sudo or as root user

#### 2. Interface Not Found
```
Error: Interface wlan0 does not exist.
```
**Solution:** Check available interfaces with `ip link show` or `iwconfig`

#### 3. Monitor Mode Setup Failed
```
Error: Monitor interface wlan0mon was not created
```
**Solutions:**
- Check if interface supports monitor mode
- Ensure no other processes are using the interface
- Try different wireless interface
- Update wireless drivers

#### 4. Command Not Found
```
Error: Command not found: airmon-ng
```
**Solution:** Install aircrack-ng suite:
```bash
sudo apt install aircrack-ng
```

#### 5. RFKill Blocking
```
Warning: wlan0 is soft-blocked
```
**Solution:** The script automatically handles this, but you can manually unblock:
```bash
sudo rfkill unblock wifi
```

### Debug Mode
Enable debug logging for detailed troubleshooting:
```json
{
    "log_level": "DEBUG"
}
```

## Security Considerations

### Operational Security
1. **Use on Authorized Networks Only**
2. **Monitor Log Files** - Contains sensitive information
3. **Clean Up After Use** - Ensure interfaces are restored
4. **Network Isolation** - Use on isolated test networks when possible

### Detection Avoidance
- Cooldown periods prevent rapid-fire changes
- Logs are written to local files (not network)
- Original settings are restored on exit
- Graceful shutdown on interruption

## Advanced Usage

### Custom Cooldown Periods
```json
{
    "cooldown": 300
}
```

### Logging to Custom Location
```json
{
    "log_file": "/var/log/defense_detection.log"
}
```

### Disable Privilege Checking (Not Recommended)
```json
{
    "check_privileges": false
}
```

## File Structure
```
defense-detection-system/
├── defense_detector.py          # Original version
├── defense_detector_enhanced.py # Enhanced version with improvements
├── config.json                  # Sample configuration
├── README.md                    # This documentation
└── defense_detection.log        # Generated log file
```

## Contributing

This is an educational tool. If you find bugs or have improvements:

1. Test thoroughly in isolated environments
2. Document any changes clearly
3. Follow responsible disclosure practices
4. Ensure compliance with applicable laws

## License

Educational/Research Use Only

This software is provided for educational and authorized security research purposes. Users must comply with all applicable laws and regulations. The authors are not responsible for misuse of this software.

## Version History

### v1.0 (Original)
- Basic monitor mode management
- MAC address randomization
- ARP cache flushing
- Simple curses dashboard

### v2.0 (Enhanced)
- Configuration file support
- Enhanced error handling
- Privilege and interface validation
- Signal handling for graceful shutdown
- Backup and restore functionality
- Improved logging system
- Command-line argument parsing
- Better documentation

## Support

This tool is provided as-is for educational purposes. For issues:

1. Check the troubleshooting section
2. Review log files for error details
3. Ensure all dependencies are installed
4. Verify you have appropriate permissions

Remember: Only use this tool on networks you own or have explicit permission to test.
