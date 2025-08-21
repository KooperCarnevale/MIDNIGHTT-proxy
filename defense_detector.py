#!/usr/bin/env python3
import subprocess
import time
import datetime
import logging
import curses
import sys
from collections import defaultdict

COOLDOWN = 180  # 3 minutes

class DefenseDetector:
    def __init__(self, interface="wlan0"):
        # Base (managed) + monitor interface names
        self.base_interface = interface          # e.g. wlan0
        self.interface = interface + "mon"       # e.g. wlan0mon (monitor mode)
        self.running = True

        # Cooldown bookkeeping
        self.last_triggered = defaultdict(lambda: None)
        self.cooldowns = {
            "MAC Change": COOLDOWN,
            "ARP Flush": COOLDOWN,
            "Channel Restore": COOLDOWN,
        }

        # Channel state (best-effort; only used for manual restore hotkey)
        self.channel = 6
        self.original_channel = self.channel

        # MAC state
        self.original_mac = None   # permanent/original of base interface
        self.my_mac = "Unknown"    # current MAC of active interface

        # Logging
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s - %(levelname)s - %(message)s",
            handlers=[
                logging.FileHandler("defense_detection.log"),
                logging.StreamHandler(sys.stdout),
            ],
        )
        self.logger = logging.getLogger("DefenseDetector")

    # ---------------- Helpers ----------------
    def get_current_mac(self, iface=None):
        """Get current MAC address of iface (default: active monitor iface)."""
        iface = iface or self.interface
        try:
            result = subprocess.run(
                ["cat", f"/sys/class/net/{iface}/address"],
                capture_output=True, text=True, check=True
            )
            return result.stdout.strip()
        except Exception:
            return "Unknown"

    def unblock_interface(self):
        """Check if base interface is soft-blocked and unblock *only* that device."""
        try:
            result = subprocess.run(["rfkill", "list"], capture_output=True, text=True)
            if result.returncode != 0:
                return
            lines = result.stdout.splitlines()
            block_id = None
            blocked = False
            for i, line in enumerate(lines):
                if self.base_interface in line:
                    header = lines[i-1] if i > 0 else ""
                    if ":" in header:
                        block_id = header.split(":", 1)[0].strip()
                if "Soft blocked: yes" in line:
                    blocked = True
            if blocked and block_id:
                self.logger.info(f"Unblocking {self.base_interface} with rfkill id {block_id}...")
                subprocess.run(["rfkill", "unblock", block_id], check=False)
            else:
                self.logger.info(f"{self.base_interface} is not rfkill-blocked.")
        except Exception as e:
            self.logger.error(f"RFKill check failed: {e}")

    # ---------------- Interface lifecycle ----------------
    def setup_interface(self):
        """Prepare interface: targeted rfkill unblock, kill conflicting procs, enable monitor mode non-interactively."""
        try:
            self.unblock_interface()

            self.logger.info("Killing interfering processes (airmon-ng check kill)...")
            subprocess.run(["airmon-ng", "check", "kill"], check=False)

            self.logger.info(f"Enabling monitor mode on {self.base_interface} (auto-yes to prompts)...")
            subprocess.run(
                f"yes | airmon-ng start {self.base_interface}",
                shell=True, check=False,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )

            # Set MAC state (monitor iface current, base iface original/permanent)
            self.my_mac = self.get_current_mac(self.interface)
            if self.original_mac is None:
                self.original_mac = self.get_current_mac(self.base_interface)

            self.logger.info(
                f"Interface set up. Active: {self.interface}, "
                f"Current MAC: {self.my_mac} | Base: {self.base_interface}, Permanent MAC: {self.original_mac}"
            )

        except Exception as e:
            self.logger.error(f"Interface setup failed: {e}")
            sys.exit(1)

    def restore_interface(self):
        """Disable monitor mode, restore base MAC, and restart NetworkManager (with confirmation)."""
        self.logger.info(f"Stopping monitor mode on {self.interface}...")
        subprocess.run(["airmon-ng", "stop", self.interface], stdout=subprocess.DEVNULL)

        if self.original_mac and self.original_mac != "Unknown":
            self.logger.info(f"Restoring original MAC on {self.base_interface} (target: {self.original_mac})...")
            try:
                result = subprocess.run(
                    ["macchanger", "-p", self.base_interface],
                    capture_output=True, text=True
                )
                if result.returncode not in (0, 1):
                    self.logger.error(f"macchanger -p failed: {result.stderr.strip()}")
                else:
                    confirmed = self.get_current_mac(self.base_interface)
                    self.logger.info(f"Restored MAC now: {confirmed}")
            except Exception as e:
                self.logger.error(f"Error restoring MAC: {e}")
        else:
            self.logger.info("Original MAC unknown; skipping MAC restore.")

        self.logger.info("Restarting NetworkManager...")
        subprocess.run(["systemctl", "restart", "NetworkManager"], stdout=subprocess.DEVNULL)

    # ---------------- Defenses ----------------
    def change_mac(self):
        now = datetime.datetime.now()
        if self._on_cooldown("MAC Change", now):
            return
        self.logger.info(f"Changing MAC address on {self.interface}...")
        try:
            subprocess.run(["ifconfig", self.interface, "down"], check=True)
            subprocess.run(["macchanger", "-r", self.interface], check=True)
            subprocess.run(["ifconfig", self.interface, "up"], check=True)
            self.my_mac = self.get_current_mac(self.interface)
            self.last_triggered["MAC Change"] = now
            self.logger.info(f"New MAC on {self.interface}: {self.my_mac}")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error changing MAC: {e}")

    def flush_arp_cache(self):
        now = datetime.datetime.now()
        if self._on_cooldown("ARP Flush", now):
            return
        self.logger.info("Flushing ARP cache...")
        subprocess.run(["ip", "-s", "-s", "neigh", "flush", "all"], check=False)
        self.last_triggered["ARP Flush"] = now

    def restore_channel(self):
        now = datetime.datetime.now()
        if self._on_cooldown("Channel Restore", now):
            return
        self.logger.info(f"Restoring channel {self.original_channel}...")
        subprocess.run(
            ["iwconfig", self.base_interface, "channel", str(self.original_channel)],
            check=False
        )
        self.channel = self.original_channel
        self.last_triggered["Channel Restore"] = now

    def _on_cooldown(self, defense, now):
        last = self.last_triggered[defense]
        return last is not None and (now - last).total_seconds() < self.cooldowns[defense]

    def get_cooldown_status(self, defense):
        last = self.last_triggered[defense]
        if last is None:
            return "ready (never used)"
        elapsed = (datetime.datetime.now() - last).total_seconds()
        if elapsed >= self.cooldowns[defense]:
            return f"ready (last at {last.strftime('%H:%M:%S')})"
        remaining = int(self.cooldowns[defense] - elapsed)
        return f"{remaining//60}m{remaining%60:02d}s remaining (last at {last.strftime('%H:%M:%S')})"

    # ---------------- Dashboard (curses) ----------------
    def dashboard(self, stdscr):
        curses.curs_set(0)
        stdscr.nodelay(True)
        while self.running:
            stdscr.erase()
            stdscr.addstr("========================================\n")
            stdscr.addstr("      DEFENSE DETECTION SYSTEM\n")
            stdscr.addstr("========================================\n")
            stdscr.addstr(f"Interface: {self.interface}\n")
            stdscr.addstr(f"Current MAC: {self.get_current_mac(self.interface)}\n")
            stdscr.addstr(f"Permanent MAC: {self.original_mac}\n")
            stdscr.addstr("Log file: defense_detection.log\n")
            stdscr.addstr("----------------------------------------\n")
            stdscr.addstr("Defense Cooldowns (3 min each):\n")
            for defense in self.cooldowns:
                stdscr.addstr(f"  {defense}: {self.get_cooldown_status(defense)}\n")
            stdscr.addstr("----------------------------------------\n")
            stdscr.addstr("Commands:\n")
            stdscr.addstr("  m - Change MAC address\n")
            stdscr.addstr("  a - Flush ARP cache\n")
            stdscr.addstr("  c - Restore channel\n")
            stdscr.addstr("  q - Quit\n")
            stdscr.addstr("========================================\n")
            stdscr.refresh()

            try:
                key = stdscr.getkey()
                if key == "m":
                    self.change_mac()
                elif key == "a":
                    self.flush_arp_cache()
                elif key == "c":
                    self.restore_channel()
                elif key == "q":
                    self.logger.info("Quitting dashboard...")
                    self.running = False
                    break
            except curses.error:
                pass

            time.sleep(5)

    # ---------------- Main loop ----------------
    def run(self):
        try:
            curses.wrapper(self.dashboard)
        except KeyboardInterrupt:
            self.logger.info("Interrupted. Shutting down...")
        finally:
            self.running = False
            self.restore_interface()
            self.logger.info("Defense Detection System Stopped")

# ---------------- Entrypoint ----------------
if __name__ == "__main__":
    if len(sys.argv) > 1:
        base_iface = sys.argv[1]
    else:
        base_iface = "wlan0"

    detector = DefenseDetector(base_iface)
    detector.setup_interface()
    detector.run()