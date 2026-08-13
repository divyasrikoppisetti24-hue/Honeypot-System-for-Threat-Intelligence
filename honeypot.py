import socket
import threading
import time
import os
import logging
from datetime import datetime
import database

# --- CONFIGURATION ---
HONEYPOT_HOST = "127.0.0.1"  # Bind to localhost by default for safe testing
HONEYPOT_PORT = 5050         # Default honeypot port
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "honeypot.log")

# Setup logging to both file and console
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)

def update_heartbeat_loop():
    """Background thread that updates the database heartbeat to keep status Active."""
    logging.info("Heartbeat thread started.")
    while True:
        try:
            database.update_honeypot_status("Active")
        except Exception as e:
            logging.error(f"Error updating heartbeat in DB: {e}")
        time.sleep(5)  # Update heartbeat every 5 seconds

def handle_client(client_socket, client_address, local_ip, local_port):
    """Handles an incoming connection attempt safely without executing inputs."""
    source_ip, source_port = client_address
    
    # Define connection metadata
    protocol = "TCP"
    event_type = "Connection Attempt"
    status = "Logged & Closed"
    
    # 1. Log to database
    try:
        database.add_event(
            source_ip=source_ip,
            source_port=source_port,
            destination_ip=local_ip,
            destination_port=local_port,
            protocol=protocol,
            event_type=event_type,
            status=status,
            is_demo=0
        )
    except Exception as e:
        logging.error(f"Failed to record event to database: {e}")
        
    # 2. Log to honeypot.log and console via logging handler
    log_msg = (f"THREAT DETECTED - Source: {source_ip}:{source_port} -> "
               f"Destination: {local_ip}:{local_port} | "
               f"Protocol: {protocol} | Event Type: {event_type} | Status: {status}")
    logging.warning(log_msg)

    try:
        # Send a standard safe banner (optional but nice)
        client_socket.sendall(b"Access Denied. Connection logged.\n")
    except Exception:
        pass
    finally:
        client_socket.close()

def start_honeypot():
    """Initializes and runs the TCP honeypot listener."""
    # Ensure database is initialized
    try:
        database.init_db()
    except Exception as e:
        logging.error(f"Database initialization failed: {e}")
        return

    # Start the status heartbeat thread
    heartbeat_thread = threading.Thread(target=update_heartbeat_loop, daemon=True)
    heartbeat_thread.start()

    # Create server socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_socket.bind((HONEYPOT_HOST, HONEYPOT_PORT))
        server_socket.listen(100)
        logging.info(f"Honeypot listener ACTIVE on {HONEYPOT_HOST}:{HONEYPOT_PORT}")
        logging.info("Awaiting connection attempts (safe testing mode bind to localhost)...")
    except Exception as e:
        logging.error(f"Failed to bind honeypot socket to {HONEYPOT_HOST}:{HONEYPOT_PORT} - {e}")
        # Update database status to Inactive before quitting
        try:
            database.update_honeypot_status("Inactive")
        except Exception:
            pass
        return

    try:
        while True:
            client_socket, client_address = server_socket.accept()
            # Handle client in a separate thread so listener is never blocked
            client_thread = threading.Thread(
                target=handle_client,
                args=(client_socket, client_address, HONEYPOT_HOST, HONEYPOT_PORT),
                daemon=True
            )
            client_thread.start()
    except KeyboardInterrupt:
        logging.info("Honeypot listener shutting down...")
    finally:
        # Mark inactive in DB
        try:
            database.update_honeypot_status("Inactive")
        except Exception:
            pass
        server_socket.close()
        logging.info("Honeypot listener stopped.")

if __name__ == "__main__":
    start_honeypot()
