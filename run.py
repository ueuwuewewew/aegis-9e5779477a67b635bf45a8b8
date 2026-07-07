import os
import sys
import subprocess
import tkinter as tk
from tkinter import messagebox, scrolledtext

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)

if os.name == 'nt':
    PYTHON_EXE = os.path.join(BASE_DIR, 'venv', 'Scripts', 'python.exe')
else:
    PYTHON_EXE = os.path.join(BASE_DIR, 'venv', 'bin', 'python')

if not os.path.exists(PYTHON_EXE):
    PYTHON_EXE = sys.executable

bot_process = None

def start_bot():
    global bot_process
    if bot_process and bot_process.poll() is None:
        return False
    
    bot_process = subprocess.Popen([PYTHON_EXE, "main.py"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return True

def stop_bot():
    global bot_process
    if bot_process and bot_process.poll() is None:
        bot_process.terminate()
        bot_process.wait()
        bot_process = None
        return True
    return False

def restart_bot():
    stop_bot()
    start_bot()

def launch_gui():
    root = tk.Tk()
    root.title("Aegis Bot Manager")
    root.geometry("400x300")
    
    status_label = tk.Label(root, text="Bot Status: Stopped", fg="red", font=("Arial", 14))
    status_label.pack(pady=15)
    
    def update_status():
        if bot_process and bot_process.poll() is None:
            status_label.config(text="Bot Status: Running", fg="green")
        else:
            status_label.config(text="Bot Status: Stopped", fg="red")
        root.after(1000, update_status)

    def on_start():
        if start_bot():
            messagebox.showinfo("Success", "Bot started successfully.")
        else:
            messagebox.showwarning("Warning", "Bot is already running.")
            
    def on_stop():
        if stop_bot():
            messagebox.showinfo("Success", "Bot stopped.")
        else:
            messagebox.showwarning("Warning", "Bot is not running.")
            
    def on_restart():
        restart_bot()
        messagebox.showinfo("Success", "Bot restarted.")
        
    def on_errors():
        error_window = tk.Toplevel(root)
        error_window.title("Bot Errors Log")
        error_window.geometry("600x400")
        
        text_area = scrolledtext.ScrolledText(error_window, wrap=tk.WORD, font=("Consolas", 10))
        text_area.pack(expand=True, fill='both')
        
        log_path = os.path.join(BASE_DIR, "logs", "aegis.log")
        if os.path.exists(log_path):
            with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
                errors = [line for line in lines if "ERROR" in line or "Traceback" in line]
                if errors:
                    text_area.insert(tk.END, "".join(errors[-100:]))
                else:
                    text_area.insert(tk.END, "No recent errors found in logs.")
        else:
            text_area.insert(tk.END, f"Log file not found at {log_path}.")
            
        text_area.config(state=tk.DISABLED)

    tk.Button(root, text="▶ Run Bot", command=on_start, width=20, height=2).pack(pady=5)
    tk.Button(root, text="⏹ Stop Bot", command=on_stop, width=20, height=2).pack(pady=5)
    tk.Button(root, text="🔄 Restart Bot", command=on_restart, width=20, height=2).pack(pady=5)
    tk.Button(root, text="⚠ View Errors", command=on_errors, width=20, height=2).pack(pady=5)
    
    update_status()
    root.protocol("WM_DELETE_WINDOW", lambda: (stop_bot(), root.destroy()))
    root.mainloop()

def main():
    if len(sys.argv) > 1:
        if sys.argv[1] == '--non-gui':
            print("Starting bot in non-GUI mode...")
            start_bot()
            if bot_process:
                bot_process.wait()
            return
        elif sys.argv[1] == '--gui':
            launch_gui()
            return

    print("=============================")
    print("    Aegis Bot Manager")
    print("=============================")
    print("1. GUI Mode (Manager Window)")
    print("2. Non-GUI Mode (Directly start bot)")
    print("=============================")
    choice = input("Enter your choice (1 or 2): ").strip()
    
    if choice == '2':
        print("Starting bot in non-GUI mode. Press Ctrl+C to stop.")
        start_bot()
        try:
            if bot_process:
                bot_process.wait()
        except KeyboardInterrupt:
            stop_bot()
    else:
        launch_gui()

if __name__ == "__main__":
    main()
