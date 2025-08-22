#!/usr/bin/env python3
"""
Enhanced Defense Detection System
A wireless security tool for managing monitor mode interfaces and defensive measures.

Features:
- Monitor mode interface management
- MAC address randomization with cooldowns
- ARP cache flushing
- Channel restoration
- Interactive curses dashboard
- Configuration file support
- Enhanced error handling
- Privilege checking
- Interface validation

Author: Enhanced Version
License: Educational/Research Use Only
"""

import subprocess
import time
import datetime
import logging
import curses
import sys
import os
import json
import argparse
import signal
from collections import defaultdict
from pathlib import Path
from typing import Dict, Optional, List

# Default configuration
DEFAULT_CONFIG = {
    "cooldown": 180,  # 3 minutes
    "log_level": "INFO",
    "log_file": "defense_detection.log",
    "default_channel": 6,
    "max_retries": 3,
    "check_privileges": True,
    "backup_original_settings": True
}

class DefenseDetectorError(Exception):
    """Custom exception for DefenseDetector errors."""
    pass

class DefenseDetector:
    def __init__(self, interface: str = "wlan0", config_file: Optional[str] = None):
        """Initialize the Defense Detection System."""
        # Load configuration
        self.config = self._load_config(config_file)
        
        # Interface names
        self.base_interface = interface
        self.interface = interface + "mon"
        self.running = True
        
        # Validate interface exists
        self._validate_interface()
        
        # Check privileges
        if self.config["check_privileges"]:
            self._check_privileges()
        
        # Cooldown management
        self.last_triggered = defaultdict(lambda: None)
        self.cooldowns = {
            "MAC Change": self.config["cooldown"],
            "ARP Flush": self.config["cooldown"],
            "Channel Restore": self.config["cooldown"],
        }
        
        # State management
        self.channel = self.config["default_channel"]
        self.original_channel = self.channel
        self.original_mac = None
        self.my_mac = "Unknown"
        self.backup_settings = {}
        
        # Dashboard message system
        self.status_message = ""
        self.status_timestamp = None
        
        # Setup logging
        self._setup_logging()
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        self.logger.info(f"DefenseDetector initialized for interface: {self.base_interface}")

    def _load_config(self, config_file: Optional[str]) -> Dict:
        """Load configuration from file or use defaults."""
        config = DEFAULT_CONFIG.copy()
        
        if config_file and Path(config_file).exists():
            try:
                with open(config_file, 'r') as f:
                    user_config = json.load(f)
                config.update(user_config)
                print(f"Loaded configuration from: {config_file}")
            except (json.JSONDecodeError, IOError) as e:
                print(f"Warning: Could not load config file {config_file}: {e}")
                print("Using default configuration.")
        
        return config

    def _setup_logging(self):
        """Setup logging with configured level and handlers."""
        log_level = getattr(logging, self.config["log_level"].upper(), logging.INFO)
        
        # Clear any existing handlers
        logging.getLogger().handlers = []
        
        # Only log to file to avoid interference with curses display
        logging.basicConfig(
            level=log_level,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            handlers=[
                logging.FileHandler(self.config["log_file"]),
            ],
        )
        self.logger = logging.getLogger("DefenseDetector")

    def _check_privileges(self):
        """Check if running with sufficient privileges."""
        if os.geteuid() != 0:
            raise DefenseDetectorError(
                "This script requires root privileges. Please run with sudo."
            )

    def _validate_interface(self):
        """Validate that the specified interface exists."""
        interface_path = Path(f"/sys/class/net/{self.base_interface}")
        if not interface_path.exists():
            raise DefenseDetectorError(
                f"Interface {self.base_interface} does not exist. "
                f"Available interfaces: {self._get_available_interfaces()}"
            )

    def _get_available_interfaces(self) -> List[str]:
        """Get list of available network interfaces."""
        try:
            interfaces = []
            for iface in Path("/sys/class/net").iterdir():
                if iface.is_dir():
                    interfaces.append(iface.name)
            return interfaces
        except Exception:
            return ["Unable to enumerate interfaces"]

    def _signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully."""
        self.logger.info(f"Received signal {signum}. Shutting down gracefully...")
        self.running = False

    def _execute_command(self, cmd: List[str], check: bool = True, 
                        capture_output: bool = False, timeout: int = 30) -> subprocess.CompletedProcess:
        """Execute system command with enhanced error handling."""
        try:
            self.logger.debug(f"Executing command: {' '.join(cmd)}")
            result = subprocess.run(
                cmd,
                capture_output=capture_output,
                text=True,
                check=check,
                timeout=timeout,
                stdout=subprocess.DEVNULL if not capture_output else subprocess.PIPE,
                stderr=subprocess.DEVNULL if not capture_output else subprocess.PIPE
            )
            return result
        except subprocess.TimeoutExpired:
            raise DefenseDetectorError(f"Command timed out: {' '.join(cmd)}")
        except subprocess.CalledProcessError as e:
            raise DefenseDetectorError(f"Command failed: {' '.join(cmd)} - {e}")
        except FileNotFoundError:
            raise DefenseDetectorError(f"Command not found: {cmd[0]}")

    def _set_status_message(self, message: str):
        """Set a status message to display in the dashboard."""
        self.status_message = message
        self.status_timestamp = datetime.datetime.now()

    def get_current_mac(self, iface: Optional[str] = None) -> str:
        """Get current MAC address of interface."""
        iface = iface or self.interface
        try:
            result = self._execute_command(
                ["cat", f"/sys/class/net/{iface}/address"],
                capture_output=True
            )
            return result.stdout.strip()
        except DefenseDetectorError:
            return "Unknown"

    def _backup_current_settings(self):
        """Backup current network settings."""
        if not self.config["backup_original_settings"]:
            return
            
        try:
            # Backup MAC addresses
            self.backup_settings["original_mac"] = self.get_current_mac(self.base_interface)
            
            # Backup current channel (if possible)
            try:
                result = self._execute_command(
                    ["iwconfig", self.base_interface],
                    capture_output=True,
                    check=False
                )
                # Parse channel from iwconfig output
                for line in result.stdout.split('\n'):
                    if 'Channel' in line:
                        # Extract channel number
                        import re
                        match = re.search(r'Channel[:\s]+(\d+)', line)
                        if match:
                            self.backup_settings["original_channel"] = int(match.group(1))
                            break
            except Exception as e:
                self.logger.debug(f"Could not backup channel: {e}")
                
            self.logger.info("Current settings backed up successfully")
            
        except Exception as e:
            self.logger.warning(f"Could not backup all settings: {e}")

    def unblock_interface(self):
        """Check if interface is soft-blocked and unblock it."""
        try:
            result = self._execute_command(["rfkill", "list"], capture_output=True, check=False)
            if result.returncode != 0:
                self.logger.warning("rfkill command failed or not available")
                return
                
            lines = result.stdout.splitlines()
            block_id = None
            blocked = False
            
            for i, line in enumerate(lines):
                if self.base_interface in line:
                    # Get the block ID from previous line
                    if i > 0:
                        header = lines[i-1]
                        if ":" in header:
                            block_id = header.split(":", 1)[0].strip()
                    
                    # Check if this device is blocked
                    if i + 1 < len(lines) and "Soft blocked: yes" in lines[i + 1]:
                        blocked = True
                        break
                        
            if blocked and block_id:
                self.logger.info(f"Unblocking {self.base_interface} (rfkill id: {block_id})")
                self._execute_command(["rfkill", "unblock", block_id], check=False)
                time.sleep(1)  # Allow time for unblock to take effect
            else:
                self.logger.debug(f"{self.base_interface} is not rfkill-blocked")
                
        except DefenseDetectorError as e:
            self.logger.error(f"RFKill operation failed: {e}")

    def setup_interface(self):
        """Setup interface for monitor mode with enhanced error handling."""
        try:
            self.logger.info("Starting interface setup...")
            
            # Backup current settings
            self._backup_current_settings()
            
            # Unblock interface if needed
            self.unblock_interface()
            
            # Kill interfering processes
            self.logger.info("Stopping interfering processes...")
            self._execute_command(["airmon-ng", "check", "kill"], check=False)
            time.sleep(2)
            
            # Enable monitor mode
            self.logger.info(f"Enabling monitor mode on {self.base_interface}...")
            
            # Try direct approach first
            try:
                self._execute_command(["airmon-ng", "start", self.base_interface])
            except DefenseDetectorError:
                # Fallback: use yes pipe for interactive prompts
                self.logger.info("Retrying with automated responses...")
                result = subprocess.run(
                    f"yes | airmon-ng start {self.base_interface}",
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                if result.returncode != 0:
                    raise DefenseDetectorError(f"Monitor mode setup failed: {result.stderr}")
            
            # Verify monitor interface exists
            time.sleep(2)
            if not Path(f"/sys/class/net/{self.interface}").exists():
                raise DefenseDetectorError(f"Monitor interface {self.interface} was not created")
            
            # Update MAC state
            self.my_mac = self.get_current_mac(self.interface)
            if self.original_mac is None:
                self.original_mac = self.backup_settings.get("original_mac", "Unknown")
            
            self.logger.info(
                f"Interface setup complete. Monitor: {self.interface} (MAC: {self.my_mac}), "
                f"Base: {self.base_interface} (Original MAC: {self.original_mac})"
            )
            
        except Exception as e:
            self.logger.error(f"Interface setup failed: {e}")
            raise DefenseDetectorError(f"Failed to setup interface: {e}")

    def restore_interface(self):
        """Restore interface to managed mode and original settings."""
        self.logger.info("Starting interface restoration...")
        
        try:
            # Stop monitor mode
            if Path(f"/sys/class/net/{self.interface}").exists():
                self.logger.info(f"Stopping monitor mode on {self.interface}...")
                self._execute_command(["airmon-ng", "stop", self.interface], check=False)
                time.sleep(2)
            
            # Restore original MAC if available
            original_mac = self.backup_settings.get("original_mac") or self.original_mac
            if original_mac and original_mac != "Unknown":
                self.logger.info(f"Restoring original MAC on {self.base_interface}...")
                try:
                    # Bring interface down
                    self._execute_command(["ip", "link", "set", self.base_interface, "down"], check=False)
                    time.sleep(1)
                    
                    # Restore MAC
                    result = self._execute_command(
                        ["macchanger", "-m", original_mac, self.base_interface],
                        capture_output=True,
                        check=False
                    )
                    
                    # Bring interface back up
                    self._execute_command(["ip", "link", "set", self.base_interface, "up"], check=False)
                    time.sleep(1)
                    
                    # Verify restoration
                    current_mac = self.get_current_mac(self.base_interface)
                    if current_mac.lower() == original_mac.lower():
                        self.logger.info(f"MAC successfully restored to: {current_mac}")
                    else:
                        self.logger.warning(f"MAC restoration may have failed. Current: {current_mac}, Expected: {original_mac}")
                        
                except DefenseDetectorError as e:
                    self.logger.error(f"MAC restoration failed: {e}")
            
            # Restart NetworkManager
            self.logger.info("Restarting NetworkManager...")
            self._execute_command(["systemctl", "restart", "NetworkManager"], check=False)
            time.sleep(3)
            
            self.logger.info("Interface restoration completed")
            
        except Exception as e:
            self.logger.error(f"Interface restoration encountered errors: {e}")

    def change_mac(self):
        """Change MAC address with enhanced error handling and clean display."""
        now = datetime.datetime.now()
        if self._on_cooldown("MAC Change", now):
            self._set_status_message("MAC change is on cooldown")
            return
            
        self._set_status_message("Changing MAC address...")
        
        try:
            # Bring interface down
            self._execute_command(["ip", "link", "set", self.interface, "down"])
            time.sleep(1)
            
            # Change MAC to random - capture all output to prevent display interference
            result = self._execute_command(["macchanger", "-r", self.interface], capture_output=True)
            time.sleep(1)
            
            # Bring interface back up
            self._execute_command(["ip", "link", "set", self.interface, "up"])
            time.sleep(1)
            
            # Update state
            old_mac = self.my_mac
            self.my_mac = self.get_current_mac(self.interface)
            self.last_triggered["MAC Change"] = now
            
            self._set_status_message(f"MAC changed: {old_mac} → {self.my_mac}")
            self.logger.info(f"MAC successfully changed from {old_mac} to: {self.my_mac}")
            
        except DefenseDetectorError as e:
            self._set_status_message(f"MAC change failed: {str(e)}")
            self.logger.error(f"MAC change failed: {e}")

    def flush_arp_cache(self):
        """Flush ARP cache with enhanced logging and clean display."""
        now = datetime.datetime.now()
        if self._on_cooldown("ARP Flush", now):
            self._set_status_message("ARP flush is on cooldown")
            return
            
        self._set_status_message("Flushing ARP cache...")
        
        try:
            # Flush neighbor cache
            self._execute_command(["ip", "neigh", "flush", "all"], check=False)
            self.last_triggered["ARP Flush"] = now
            self._set_status_message("ARP cache flushed successfully")
            self.logger.info("ARP cache flushed successfully")
            
        except DefenseDetectorError as e:
            self._set_status_message(f"ARP flush failed: {str(e)}")
            self.logger.error(f"ARP flush failed: {e}")

    def restore_channel(self):
        """Restore wireless channel with clean display."""
        now = datetime.datetime.now()
        if self._on_cooldown("Channel Restore", now):
            self._set_status_message("Channel restore is on cooldown")
            return
            
        target_channel = self.backup_settings.get("original_channel", self.original_channel)
        self._set_status_message(f"Restoring channel to {target_channel}...")
        
        try:
            self._execute_command(
                ["iwconfig", self.base_interface, "channel", str(target_channel)],
                check=False
            )
            self.channel = target_channel
            self.last_triggered["Channel Restore"] = now
            self._set_status_message(f"Channel restored to {target_channel}")
            self.logger.info(f"Channel restored to {target_channel}")
            
        except DefenseDetectorError as e:
            self._set_status_message(f"Channel restore failed: {str(e)}")
            self.logger.error(f"Channel restore failed: {e}")

    def _on_cooldown(self, defense: str, now: datetime.datetime) -> bool:
        """Check if defense is on cooldown."""
        last = self.last_triggered[defense]
        return last is not None and (now - last).total_seconds() < self.cooldowns[defense]

    def get_cooldown_status(self, defense: str) -> str:
        """Get human-readable cooldown status."""
        last = self.last_triggered[defense]
        if last is None:
            return "ready (never used)"
            
        elapsed = (datetime.datetime.now() - last).total_seconds()
        if elapsed >= self.cooldowns[defense]:
            return f"ready (last: {last.strftime('%H:%M:%S')})"
            
        remaining = int(self.cooldowns[defense] - elapsed)
        mins, secs = divmod(remaining, 60)
        return f"{mins}m{secs:02d}s remaining (last: {last.strftime('%H:%M:%S')})"

    def dashboard(self, stdscr):
        """Interactive curses dashboard with enhanced display and status messages."""
        curses.curs_set(0)
        stdscr.nodelay(True)
        stdscr.timeout(1000)  # Refresh every second
        
        # Color setup if available
        if curses.has_colors():
            curses.start_color()
            curses.init_pair(1, curses.COLOR_GREEN, curses.COLOR_BLACK)
            curses.init_pair(2, curses.COLOR_RED, curses.COLOR_BLACK)
            curses.init_pair(3, curses.COLOR_YELLOW, curses.COLOR_BLACK)
            curses.init_pair(4, curses.COLOR_CYAN, curses.COLOR_BLACK)
        
        while self.running:
            try:
                stdscr.erase()
                
                # Header
                stdscr.addstr(0, 0, "=" * 60)
                stdscr.addstr(1, 0, "        ENHANCED DEFENSE DETECTION SYSTEM")
                stdscr.addstr(2, 0, "=" * 60)
                
                # System info
                row = 3
                stdscr.addstr(row, 0, f"Base Interface: {self.base_interface}")
                stdscr.addstr(row + 1, 0, f"Monitor Interface: {self.interface}")
                stdscr.addstr(row + 2, 0, f"Current MAC: {self.get_current_mac(self.interface)}")
                stdscr.addstr(row + 3, 0, f"Original MAC: {self.original_mac}")
                stdscr.addstr(row + 4, 0, f"Log File: {self.config['log_file']}")
                
                # Status message display
                row += 6
                if self.status_message and self.status_timestamp:
                    # Show status message for 5 seconds
                    elapsed = (datetime.datetime.now() - self.status_timestamp).total_seconds()
                    if elapsed < 5:
                        if curses.has_colors():
                            stdscr.addstr(row, 0, "Status: ", curses.color_pair(4))
                            stdscr.addstr(self.status_message)
                        else:
                            stdscr.addstr(row, 0, f"Status: {self.status_message}")
                        row += 1
                    else:
                        self.status_message = ""
                        self.status_timestamp = None
                
                # Separator
                stdscr.addstr(row, 0, "-" * 60)
                
                # Defense status
                row += 1
                stdscr.addstr(row, 0, "Defense Status (Cooldown: {}s):".format(self.config["cooldown"]))
                row += 1
                
                for defense in self.cooldowns:
                    status = self.get_cooldown_status(defense)
                    color = 1 if "ready" in status else 3  # Green if ready, yellow if cooling down
                    if curses.has_colors():
                        stdscr.addstr(row, 0, f"  {defense}: ", curses.color_pair(color))
                        stdscr.addstr(status)
                    else:
                        stdscr.addstr(row, 0, f"  {defense}: {status}")
                    row += 1
                
                # Separator
                row += 1
                stdscr.addstr(row, 0, "-" * 60)
                
                # Commands
                row += 1
                stdscr.addstr(row, 0, "Commands:")
                commands = [
                    ("m", "Change MAC address"),
                    ("a", "Flush ARP cache"),
                    ("c", "Restore channel"),
                    ("s", "Show system info"),
                    ("q", "Quit")
                ]
                
                for key, desc in commands:
                    row += 1
                    stdscr.addstr(row, 0, f"  {key} - {desc}")
                
                # Footer
                row += 2
                stdscr.addstr(row, 0, "=" * 60)
                stdscr.addstr(row + 1, 0, f"Status: {'Running' if self.running else 'Shutting down'} | "
                                         f"Time: {datetime.datetime.now().strftime('%H:%M:%S')}")
                
                stdscr.refresh()
                
                # Handle input
                try:
                    key = stdscr.getkey()
                    if key == "m":
                        self.change_mac()
                    elif key == "a":
                        self.flush_arp_cache()
                    elif key == "c":
                        self.restore_channel()
                    elif key == "s":
                        self._show_system_info()
                        self._set_status_message("System info logged to file")
                    elif key == "q":
                        self.logger.info("User requested shutdown")
                        self.running = False
                        break
                except curses.error:
                    pass
                
            except Exception as e:
                self.logger.error(f"Dashboard error: {e}")
                break

    def _show_system_info(self):
        """Log detailed system information."""
        self.logger.info("=== SYSTEM INFORMATION ===")
        self.logger.info(f"Base Interface: {self.base_interface}")
        self.logger.info(f"Monitor Interface: {self.interface}")
        self.logger.info(f"Current MAC (Monitor): {self.get_current_mac(self.interface)}")
        self.logger.info(f"Current MAC (Base): {self.get_current_mac(self.base_interface)}")
        self.logger.info(f"Original MAC: {self.original_mac}")
        self.logger.info(f"Current Channel: {self.channel}")
        self.logger.info(f"Original Channel: {self.original_channel}")
        self.logger.info("=== END SYSTEM INFO ===")

    def run(self):
        """Main execution loop with enhanced error handling."""
        try:
            self.logger.info("Starting Defense Detection System...")
            curses.wrapper(self.dashboard)
        except KeyboardInterrupt:
            self.logger.info("Received keyboard interrupt")
        except Exception as e:
            self.logger.error(f"Unexpected error in main loop: {e}")
        finally:
            self.running = False
            try:
                self.restore_interface()
            except Exception as e:
                self.logger.error(f"Error during cleanup: {e}")
            self.logger.info("Defense Detection System stopped")

def main():
    """Main entry point with argument parsing."""
    parser = argparse.ArgumentParser(
        description="Enhanced Defense Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 defense_detector_enhanced.py
  sudo python3 defense_detector_enhanced.py wlan1
  sudo python3 defense_detector_enhanced.py --config config.json
  sudo python3 defense_detector_enhanced.py wlan0 --config custom.json

Note: This tool requires root privileges to manage network interfaces.
        """
    )
    
    parser.add_argument(
        "interface",
        nargs="?",
        default="wlan0",
        help="Base wireless interface name (default: wlan0)"
    )
    
    parser.add_argument(
        "--config",
        help="Path to configuration file (JSON format)"
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version="Enhanced Defense Detection System v2.0"
    )
    
    args = parser.parse_args()
    
    try:
        detector = DefenseDetector(args.interface, args.config)
        detector.setup_interface()
        detector.run()
    except DefenseDetectorError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()