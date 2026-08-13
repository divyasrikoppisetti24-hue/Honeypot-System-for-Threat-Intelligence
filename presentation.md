# College Project Presentation: Honeypot Sentinel

This document compiles the key presentation components and typical Viva Voce questions for the "Honeypot System for Threat Intelligence" project, formatted for quick reference, slides creation, and academic reviews.

---

## 📝 3-Line Project Description
Honeypot Sentinel is a real-time cybersecurity decoy listener and visualization dashboard designed to intercept local network socket connections. The system automatically records intruder characteristics (source IP, ports, and protocols) into a SQLite database, generating raw security alerts and dynamic analysis charts. It provides system owners with immediate, interactive, and risk-free threat intelligence about scanning behaviors in their environments.

---

## ⚠️ Problem Statement
Modern network infrastructures are constantly probed by automated malicious scanners, botnets, and intruders conducting reconnaissance. Traditional detection tools (such as complex IDSs or enterprise firewall managers) are often difficult for security beginners to deploy, configure, and parse. There is a lack of lightweight, easily-deployable decoy tools that capture actual threat footprints and visualize them clearly on a real-time interface without risking the security of the host machine.

---

## 🎯 Project Objectives
1. **Develop a Decoy Endpoint**: Create a safe, lightweight TCP socket listener that operates silently, logging unauthorized access attempts without running client payloads.
2. **Ensure Integrated Data Pipeline**: Bridge live socket connections directly to database records and physical text logs simultaneously.
3. **Build an Owner-Facing Interface**: Design a responsive, premium dark-themed SOC-style dashboard displaying critical metrics, logs, and visual analytics.
4. **Deliver Educational Value**: Maintain a beginner-friendly code structure and include a sandbox "Demo" feature to allow students to evaluate threat charts instantly.

---

## 🧱 System Modules

1. **Decoy Listener Module (`honeypot.py`)**
   - Spawns multi-threaded listeners for TCP handshakes.
   - Outputs logs to both database and `honeypot.log`.
   - Sends a background status heartbeat to confirm system health.
   
2. **Database Engine Module (`database.py`)**
   - Schema manager for SQLite.
   - Exposes clean methods for data insert, pagination, and multi-parameter filtering (date, protocol, IP search).
   - Generates summary statistics and data coordinates for dashboard charts.

3. **API & Routing Module (`app.py`)**
   - Configures the Flask framework server.
   - Defines JSON REST endpoints for charts, event lists, live stats, and demo simulations.
   
4. **Interactive UI Module (`index.html`, `style.css`, `script.js`)**
   - Front-end layout featuring glassmorphism design, responsive layouts, and status indicator animations.
   - Renders 4 separate Chart.js instances (Over Time, Protocol breakdown, Top Target IPs, and Classifications).
   - Detailed review modal with explanatory analysis of event signatures.

---

## 🏢 System Architecture

The data pipeline runs in a loop:
```text
[ Attacker Connects ]
         │
         ▼
[ honeypot.py Listener ] ──► (Generates raw line) ──► [ honeypot.log ]
         │
         ├──► (Saves record metadata)
         │          │
         │          ▼
         └──► [ database.db (SQLite) ]
                    ▲
                    │ (Reads stats, charts, & logs)
                    │
             [ app.py Flask ] ──► (Exposes JSON APIs)
                                        │
                                        ▼
                            [ Web UI (static/script.js) ]
```

---

## ⚡ Advantages & Limitations

### Advantages
* **Safe Decoy Design**: Binds to localhost by default, trapping scans without exposing the system to external networks.
* **Real-Time Responsiveness**: Utilizes a 3-second AJAX polling rate, showing new incidents without requiring page reloads.
* **Low System Overhead**: Written in vanilla Python/JS, SQLite, and Flask, requiring zero external server configuration or heavyweight databases.
* **Clean Data Isolation**: Separates "Real" connection logs from "Demo" simulations clearly in database schemas and UI markers.

### Limitations
* **Single Protocol Decoy**: The default active configuration supports TCP connections only; UDP scans are not captured by default.
* **No Inline Firewall Action**: The system documents security alerts but does not push blocking commands (e.g. `iptables` rules) to the host OS.
* **Polling Latency**: Frontend uses polling; while highly robust, it introduces up to a 3-second delay compared to direct WebSockets.

---

## 🔮 Future Enhancements
* **Multi-Port Scaffolding**: Support multi-socket listeners operating concurrently on ports like 21 (FTP), 22 (SSH), 23 (Telnet), and 80 (HTTP) to build a multi-port honeypot.
* **Active Firewall Integration**: Interface with system firewalls (like Windows Defender or `ufw` on Linux) to automatically blacklist source IPs that connect to the honeypot.
* **Geo-IP Mapping**: Integrate free IP location APIs (like ip-api) to render geographic attack maps directly on the owner dashboard.
* **SMS/Email Notifications**: Integrate alert integrations (e.g., SMTP or Twilio) to send direct texts or emails to administrators when critical ports are accessed.

---

## 🏁 Conclusion
Honeypot Sentinel succeeds in delivering a functional, real-time threat intelligence solution. It bridges the gap between active network trapping and beautiful security visualization. The software provides an entry point for students and security owners to safely observe, analyze, and learn from automated network reconnaissance.

---

## ❓ 10 Viva Voce Questions & Answers

#### Q1: What is a Honeypot, and how does it differ from a firewall?
**A**: A firewall is a defensive tool that filters incoming traffic based on predefined rules to block unauthorized connections. A honeypot, on the other hand, is a decoy resource designed to attract, log, and study unauthorized connections. It has no valid production usage, so any interaction with it indicates scanning or malicious intent.

#### Q2: Why did you choose SQLite over MySQL or PostgreSQL for this project?
**A**: SQLite is a serverless, single-file database. It requires zero configuration, no external running database service, and has high performance for local apps. This makes it beginner-friendly and portable, fitting the project requirement of easy deployment.

#### Q3: How does the web dashboard display updates in "real-time"?
**A**: The web interface (`script.js`) utilizes `setInterval` to send background AJAX requests to Flask's `/api/stats`, `/api/events`, and `/api/charts` endpoints every 3 seconds. New events registered in SQLite by the honeypot listener are fetched and dynamically updated on the UI without reloading the webpage.

#### Q4: Why is the honeypot listener configured to bind to "127.0.0.1" (localhost) by default?
**A**: Bounding to `127.0.0.1` restricts connection attempts to the host computer itself. This creates a safe sandbox for local academic testing, ensuring the honeypot is not publicly exposed to malicious internet crawlers during evaluation. In production, this can be configured to bind to `0.0.0.0` or a public IP.

#### Q5: How does the system ensure safety and prevent attackers from using it to compromise the host?
**A**: The listener (`honeypot.py`) accepts connection handshakes, logs connection metadata (IP, port, protocol), sends a static banner text, and immediately closes the socket. It never accepts payloads, evaluates command inputs, or runs scripts received from clients.

#### Q6: How does the dashboard determine if the Honeypot process is active or offline?
**A**: The honeypot runs a background thread that updates its heartbeat status ("Active" and current timestamp) in the `system_status` database table every 5 seconds. The Flask server checks this table. If the database shows "Active" and the timestamp is less than 10 seconds old, the dashboard displays "ACTIVE". Otherwise, it shows "OFFLINE".

#### Q7: What is the purpose of the `is_demo` database flag?
**A**: The `is_demo` flag (0 for real connection attempts, 1 for mock data) helps categorize records. This allows the system to segregate actual security events from simulated demo data in SQL metrics queries and dashboard cards, adhering to the requirement that demo data must be optional and clearly labeled.

#### Q8: How did you implement multi-threading in the Honeypot socket server?
**A**: We used Python's `threading.Thread`. When a connection is accepted in `server_socket.accept()`, a thread is spawned to handle that specific socket transaction. This allows the main listener loop to immediately return to accepting new connections, preventing one slow scan from locking up the decoy server.

#### Q9: What happens to a client when it connects to port 5050?
**A**: The honeypot records the source details into SQLite and `honeypot.log`. It then sends a short text banner (`Access Denied. Connection logged.`) and calls `socket.close()` to cleanly terminate the session.

#### Q10: How are the charts rendered and updated on the dashboard?
**A**: The charts are generated using **Chart.js** via canvas context bindings. In `script.js`, we store references to the chart objects. When the polling function fetches the latest aggregated dataset from `/api/charts`, it updates the chart dataset values and calls `chart.update()`, triggering smooth animations.
