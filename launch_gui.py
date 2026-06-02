#!/usr/bin/env python3
"""
GUI Launcher for Vulnerability Scanner
Simple launcher script with error handling
"""

import os
import subprocess
import sys


def check_dependencies():
    """Check if required dependencies are installed"""
    required_packages = ['customtkinter', 'requests', 'Pillow']
    missing_packages = []
    
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing_packages.append(package)
    
    if missing_packages:
        print("❌ Missing required packages:")
        for package in missing_packages:
            print(f"   - {package}")
        print("\n📦 Installing missing packages...")
        
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install"] + missing_packages)
            print("✅ All packages installed successfully!")
        except subprocess.CalledProcessError:
            print("❌ Failed to install packages. Please run:")
            print(f"   pip install {' '.join(missing_packages)}")
            return False
    
    return True

def main():
    """Main launcher function"""
    print("🚀 Starting Vulnerability Scanner GUI...")
    print("=" * 50)
    
    # Check dependencies
    if not check_dependencies():
        input("Press Enter to exit...")
        return
    
    # Launch GUI
    try:
        print("✅ Dependencies OK")
        print("🎨 Launching GUI...")
        
        # Import and run the GUI
        from gui_scanner import VulnerabilityScannerGUI
        app = VulnerabilityScannerGUI()
        app.run()
        
    except Exception as e:
        print(f"❌ Error launching GUI: {str(e)}")
        print("\nTroubleshooting:")
        print("1. Make sure all files are in the same directory")
        print("2. Check that Python 3.7+ is installed")
        print("3. Try running: pip install -r requirements.txt")
        input("Press Enter to exit...")

if __name__ == "__main__":
    main()
