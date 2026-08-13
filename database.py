import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "database.db")

def get_db_connection():
    """Establishes a connection to the SQLite database with row factory enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initializes the database schema if it doesn't already exist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create events table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT NOT NULL,
            source_port INTEGER NOT NULL,
            destination_ip TEXT NOT NULL,
            destination_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            event_type TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            status TEXT NOT NULL,
            is_demo INTEGER DEFAULT 0
        )
    ''')
    
    # Create system_status table to track whether the honeypot is running
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS system_status (
            component TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            last_heartbeat TEXT NOT NULL
        )
    ''')
    
    # Insert initial status row if empty
    cursor.execute('''
        INSERT OR IGNORE INTO system_status (component, status, last_heartbeat)
        VALUES ('honeypot', 'Inactive', ?)
    ''', (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),))
    
    conn.commit()
    conn.close()

def add_event(source_ip, source_port, destination_ip, destination_port, protocol, event_type, status, is_demo=0):
    """Inserts a new threat event log into the database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        INSERT INTO events (source_ip, source_port, destination_ip, destination_port, protocol, event_type, timestamp, status, is_demo)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (source_ip, source_port, destination_ip, destination_port, protocol, event_type, timestamp, status, is_demo))
    conn.commit()
    conn.close()

def update_honeypot_status(status):
    """Updates the honeypot heartbeat status (Active/Inactive) in the database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        INSERT INTO system_status (component, status, last_heartbeat)
        VALUES ('honeypot', ?, ?)
        ON CONFLICT(component) DO UPDATE SET
            status=excluded.status,
            last_heartbeat=excluded.last_heartbeat
    ''', (status, timestamp))
    conn.commit()
    conn.close()

def get_honeypot_status():
    """Checks the honeypot status and returns 'Active' if the heartbeat is within 10 seconds, else 'Inactive'."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT status, last_heartbeat FROM system_status WHERE component='honeypot'")
    row = cursor.fetchone()
    conn.close()
    
    if not row:
        return "Inactive"
        
    status = row['status']
    last_heartbeat_str = row['last_heartbeat']
    
    try:
        last_heartbeat = datetime.strptime(last_heartbeat_str, "%Y-%m-%d %H:%M:%S")
        delta = (datetime.now() - last_heartbeat).total_seconds()
        # If heartbeat is within 10 seconds and status is Active, then it is Active
        if status == "Active" and delta < 10:
            return "Active"
    except Exception:
        pass
        
    return "Inactive"

def get_stats(include_demo=False):
    """Retrieves high-level counts for the dashboard cards."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # SQL filter based on whether we include demo data or only show REAL events
    demo_filter = "" if include_demo else "AND is_demo = 0"
    demo_where = "WHERE 1=1" if include_demo else "WHERE is_demo = 0"
    
    # 1. Total Events
    cursor.execute(f"SELECT COUNT(*) FROM events {demo_where}")
    total_events = cursor.fetchone()[0]
    
    # 2. Events Today
    today_date = datetime.now().strftime("%Y-%m-%d")
    cursor.execute(f"SELECT COUNT(*) FROM events {demo_where} AND timestamp LIKE ?", (today_date + "%",))
    events_today = cursor.fetchone()[0]
    
    # 3. Unique Source IPs
    cursor.execute(f"SELECT COUNT(DISTINCT source_ip) FROM events {demo_where}")
    unique_ips = cursor.fetchone()[0]
    
    # 4. Honeypot Status
    honeypot_status = get_honeypot_status()
    
    conn.close()
    
    return {
        "honeypot_status": honeypot_status,
        "total_events": total_events,
        "events_today": events_today,
        "unique_ips": unique_ips
    }

def get_events(limit=10, offset=0, search_ip="", date_filter="", protocol_filter="", sort_order="desc", include_demo=False):
    """Queries threat events with full search, filter, sort, and pagination support."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = "SELECT * FROM events WHERE 1=1"
    params = []
    
    if not include_demo:
        query += " AND is_demo = 0"
        
    if search_ip:
        query += " AND source_ip LIKE ?"
        params.append(f"%{search_ip}%")
        
    if date_filter:
        # Expected format of date_filter is YYYY-MM-DD
        query += " AND timestamp LIKE ?"
        params.append(f"{date_filter}%")
        
    if protocol_filter:
        query += " AND protocol = ?"
        params.append(protocol_filter)
        
    # Sort ordering
    if sort_order.lower() == "asc":
        query += " ORDER BY timestamp ASC, id ASC"
    else:
        query += " ORDER BY timestamp DESC, id DESC"
        
    # Get total matching records for pagination meta
    count_query = f"SELECT COUNT(*) FROM ({query})"
    cursor.execute(count_query, params)
    total_filtered = cursor.fetchone()[0]
    
    # Add limit and offset
    query += " LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    
    events_list = []
    for r in rows:
        events_list.append({
            "id": r["id"],
            "source_ip": r["source_ip"],
            "source_port": r["source_port"],
            "destination_ip": r["destination_ip"],
            "destination_port": r["destination_port"],
            "protocol": r["protocol"],
            "event_type": r["event_type"],
            "timestamp": r["timestamp"],
            "status": r["status"],
            "is_demo": r["is_demo"]
        })
        
    return {
        "events": events_list,
        "total_count": total_filtered
    }

def get_chart_data(include_demo=False):
    """Gathers and aggregates connection details for charts."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    demo_where = "WHERE 1=1" if include_demo else "WHERE is_demo = 0"
    
    # 1. Events over time (grouped by date/hour) - last 10 records or group by last 7 days
    # For a simple, real-time friendly graph, let's group by date and count events
    cursor.execute(f"""
        SELECT substr(timestamp, 1, 10) as event_date, COUNT(*) as event_count 
        FROM events 
        {demo_where} 
        GROUP BY event_date 
        ORDER BY event_date ASC 
        LIMIT 15
    """)
    over_time_rows = cursor.fetchall()
    over_time = {r["event_date"]: r["event_count"] for r in over_time_rows}
    
    # 2. Events by protocol
    cursor.execute(f"""
        SELECT protocol, COUNT(*) as event_count 
        FROM events 
        {demo_where} 
        GROUP BY protocol
    """)
    protocol_rows = cursor.fetchall()
    by_protocol = {r["protocol"]: r["event_count"] for r in protocol_rows}
    
    # 3. Top source IPs
    cursor.execute(f"""
        SELECT source_ip, COUNT(*) as event_count 
        FROM events 
        {demo_where} 
        GROUP BY source_ip 
        ORDER BY event_count DESC 
        LIMIT 5
    """)
    ip_rows = cursor.fetchall()
    top_ips = {r["source_ip"]: r["event_count"] for r in ip_rows}
    
    # 4. Events by type
    cursor.execute(f"""
        SELECT event_type, COUNT(*) as event_count 
        FROM events 
        {demo_where} 
        GROUP BY event_type
    """)
    type_rows = cursor.fetchall()
    by_type = {r["event_type"]: r["event_count"] for r in type_rows}
    
    conn.close()
    
    return {
        "over_time": over_time,
        "by_protocol": by_protocol,
        "top_ips": top_ips,
        "by_type": by_type
    }

def generate_demo_data():
    """Generates premium cybersecurity-related mock data in the SQLite database."""
    demo_records = [
        ("192.168.1.150", 49152, "127.0.0.1", 22, "SSH", "Unauthorized Access Attempt", "Blocked", 1),
        ("10.0.0.45", 58312, "127.0.0.1", 80, "HTTP", "Web Crawl Scan", "Logged", 1),
        ("203.0.113.12", 60199, "127.0.0.1", 443, "HTTPS", "SSL Heartbleed Scan", "Blocked", 1),
        ("198.51.100.8", 34212, "127.0.0.1", 3306, "MySQL", "Brute Force Attempt", "Blocked", 1),
        ("172.16.254.1", 42100, "127.0.0.1", 23, "Telnet", "IoT Botnet Connection", "Logged", 1),
        ("10.0.0.89", 51230, "127.0.0.1", 21, "FTP", "Anonymous Login Probe", "Closed", 1),
        ("192.168.1.150", 49153, "127.0.0.1", 22, "SSH", "Credential Stuffing", "Blocked", 1),
        ("198.51.100.8", 34215, "127.0.0.1", 3389, "RDP", "Remote Desktop Probe", "Blocked", 1)
    ]
    
    conn = get_db_connection()
    cursor = conn.cursor()
    # To make timestamps diverse, let's insert them using dates spreading over today and yesterday
    today = datetime.now().strftime("%Y-%m-%d")
    yesterday = datetime.now().replace(day=max(1, datetime.now().day - 1)).strftime("%Y-%m-%d")
    
    for i, rec in enumerate(demo_records):
        ip, port, dip, dport, proto, etype, status, is_demo = rec
        # Alternate dates
        date_str = today if i % 2 == 0 else yesterday
        time_str = f"{date_str} {10 + i:02d}:15:30"
        
        cursor.execute('''
            INSERT INTO events (source_ip, source_port, destination_ip, destination_port, protocol, event_type, timestamp, status, is_demo)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (ip, port, dip, dport, proto, etype, time_str, status, is_demo))
        
    conn.commit()
    conn.close()

def clear_demo_data():
    """Deletes all demo events from the database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM events WHERE is_demo = 1")
    conn.commit()
    conn.close()

# When database.py is run directly, initialize the database
if __name__ == "__main__":
    print("Initializing Database...")
    init_db()
    print("Database Initialized Successfully!")
