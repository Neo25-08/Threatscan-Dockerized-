#!/usr/bin/python

import os
import hashlib
import psutil
import time
import mysql.connector
import getpass

# ==============================
# CONFIG (FROM ENV)
# ==============================
MALWARE_HASH_FILE = "malwarehashes.txt"

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "db"),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", "root"),
    "database": os.getenv("DB_NAME", "threatscan")
}

# ==============================
# DATABASE CONNECTION (RETRY)
# ==============================
def connect_db():
    while True:
        try:
            conn = mysql.connector.connect(**DB_CONFIG)
            return conn
        except mysql.connector.Error:
            print("[INFO] Waiting for MySQL...")
            time.sleep(2)

# ==============================
# HASHING
# ==============================
def calculate_sha256(file_path):
    try:
        hash_sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_sha256.update(chunk)
        return hash_sha256.hexdigest()
    except Exception as e:
        print(f"Error hashing {file_path}: {e}")
        return None

# ==============================
# LOAD HASHES
# ==============================
def load_malware_hashes():
    try:
        with open(MALWARE_HASH_FILE, "r") as file:
            return set(line.strip() for line in file.readlines())
    except Exception as e:
        print(f"Error reading hash file: {e}")
        return set()

# ==============================
# PROCESS SCANNING
# ==============================
def get_running_processes():
    processes = {}

    for proc in psutil.process_iter(['pid', 'cmdline']):
        try:
            pid = proc.info['pid']
            cmdline = proc.info['cmdline']

            if isinstance(cmdline, str):
                cmdline = [cmdline]

            if cmdline:
                processes[pid] = cmdline

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

    return processes


def check_processes(processes, malware_hashes):
    for pid, cmdline in processes.items():
        for part in cmdline:
            if os.path.isfile(part):
                path = os.path.abspath(part)
                file_hash = calculate_sha256(path)

                if file_hash and file_hash in malware_hashes:
                    print(f"[ALERT] Malware detected: {path}")
                    print(f"[INFO] PID: {pid} | Hash: {file_hash}")

                    try:
                        os.kill(pid, 9)
                        print(f"[INFO] Process {pid} terminated")
                    except Exception as e:
                        print(f"[ERROR] Kill failed: {e}")

                    log_malware(path, file_hash)

# ==============================
# DATABASE SETUP
# ==============================
def init_db():
    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        file_path TEXT,
        hash TEXT,
        status TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(50) UNIQUE,
        password_hash TEXT
    )
    """)

    conn.commit()
    conn.close()

# ==============================
# AUTH
# ==============================
def register_user(username, password):
    password_hash = hashlib.sha256(password.encode()).hexdigest()

    conn = connect_db()
    cursor = conn.cursor()

    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
            (username, password_hash)
        )
        conn.commit()
        print("User registered!")

    except mysql.connector.IntegrityError:
        print("Username already exists.")

    conn.close()


def login_user(username, password):
    password_hash = hashlib.sha256(password.encode()).hexdigest()

    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM users WHERE username=%s AND password_hash=%s",
        (username, password_hash)
    )

    result = cursor.fetchone()
    conn.close()

    return result is not None

# ==============================
# LOGGING
# ==============================
def log_malware(path, file_hash):
    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO logs (file_path, hash, status) VALUES (%s, %s, 'INFECTED')",
        (path, file_hash)
    )

    conn.commit()
    conn.close()

# ==============================
# MONITOR
# ==============================
def monitor_processes():
    hashes = load_malware_hashes()

    if not hashes:
        print("[ERROR] No hashes loaded.")
        return

    print("[INFO] Monitoring started...")

    while True:
        processes = get_running_processes()
        check_processes(processes, hashes)
        time.sleep(2)

# ==============================
# MAIN
# ==============================
if __name__ == "__main__":
    init_db()

    print("1. Register\n2. Login")
    choice = input("Choose: ")

    if choice == "1":
        u = input("Username: ")
        p = getpass.getpass("Password: ")
        register_user(u, p)

    elif choice == "2":
        u = input("Username: ")
        p = getpass.getpass("Password: ")

        if login_user(u, p):
            print("Login success. Starting scanner...")
            monitor_processes()
        else:
            print("Invalid credentials.")
