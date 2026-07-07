import sys
import subprocess
import os

print("Installing PyInstaller...")
subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])

print("\nBuilding Executable...")
cmd = [
    sys.executable, "-m", "PyInstaller",
    "--onefile",
    "--windowed",
    "--name", "AegisBotManager",
    "run.py"
]

subprocess.check_call(cmd)

print("\nBuild complete!")
if os.name == 'nt':
    print("Your AegisBotManager.exe can be found in the 'dist' folder.")
else:
    print("Your AegisBotManager executable can be found in the 'dist' folder.")
