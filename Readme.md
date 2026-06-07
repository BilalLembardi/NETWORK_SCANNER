# CYBER_SCOPE

**Network Monitoring & Real-Time Dashboard**

A PyQt6 desktop application for scanning local networks, collecting live system metrics from remote agents, and visualising everything in a real-time dashboard — all backed by a MySQL database.

---

## Features

### Network Discovery
- ARP scan of any IPv4 network (manual CIDR entry or interface selection)
- Automatic interface detection — picks the best physical interface at startup
- Hostname resolution via reverse DNS
- New-host counter updated live during each scan

### Real-Time Dashboard (Tab 1)
| Widget | Description |
|---|---|
| **KPI Cards** | Total hosts · Online · Offline · Unknown · Agents active |
| **Circular Gauges** | Average CPU / RAM / Disk across all active agents |
| **Sparklines** | 60-point rolling history for CPU, RAM and Disk averages |
| **Top-5 Bars** | Highest CPU / RAM / Disk hosts with colour-coded bars |
| **Activity Timeline** | Online vs Offline host count over the last 60 poll ticks |

All widgets are drawn with **QPainter** — no external charting library required.

### Hosts Table (Tab 2)
- Sortable, colour-coded table (IP, MAC, hostname, status, agent, last seen, CPU %, RAM %, Disk %, services)
- Real-time filter across all columns
- Selection preserved across refreshes
- Export to CSV (filtered rows only)

### Agent Metrics Server
- Embedded TCP server on port `9999`
- Newline-delimited JSON framing — handles fragmented packets correctly
- Automatic `online` / `offline` status management via SQL (`TIMESTAMPDIFF`)

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                    NetworkScanner (QMainWindow)      │
│                                                      │
│  ┌──────────────┐   ┌──────────────────────────┐   │
│  │ DashboardPanel│   │ QTableWidget (Hosts Tab) │   │
│  └──────┬───────┘   └──────────┬───────────────┘   │
│         │                      │                     │
│         └──────────┬───────────┘                     │
│               QTimer (5 s)                           │
│                    │                                 │
│             _poll_database()                         │
│                    │                                 │
│  ┌─────────────────┼────────────────┐               │
│  │         Database (MySQL pool)    │               │
│  │  insert_host · update_metrics    │               │
│  │  get_all_hosts · check_statuses  │               │
│  └─────────────────┬────────────────┘               │
│                    │                                 │
│  ┌─────────────────┼──────────┐                     │
│  │  ScanThread     │  Server  │                     │
│  │  (ARP / scapy)  │  (TCP)   │                     │
│  └─────────────────┴──────────┘                     │
└─────────────────────────────────────────────────────┘
```

The database is the **single source of truth**. The GUI never receives data directly from the scanner or TCP server — everything flows through MySQL and is read by the QTimer poll.

---

## Requirements

### System
- Python 3.11+
- MySQL 8+ (or MariaDB 10.6+)
- Root / administrator privileges (required for ARP scan with Scapy)

### Python packages

```bash
pip install PyQt6 scapy psutil mysql-connector-python
```

### On Linux, Scapy also needs:
```bash
sudo apt install libpcap-dev
```

---

## Database Setup

```sql
CREATE DATABASE NETWORK;
CREATE USER 'root'@'localhost' IDENTIFIED BY 'snow';
GRANT ALL PRIVILEGES ON NETWORK.* TO 'root'@'localhost';
FLUSH PRIVILEGES;
```

The application creates and auto-migrates the `HOSTS` table on first run.

To use different credentials, edit the `Database.__init__` call in `cyber_scope.py`:

```python
self.db = Database(
    host="localhost",
    user="your_user",
    password="your_password",
    database="NETWORK"
)
```

---

## Running

```bash
# Linux / macOS — ARP scan requires root
sudo python cyber_scope.py

# Windows — run as Administrator
python cyber_scope.py
```

---

## Agent Protocol

Any host running an agent should open a persistent TCP connection to port `9999` on the monitoring machine and send newline-delimited JSON every few seconds:

```json
{"cpu": 45.2, "ram": 61.8, "disk": 72.0, "services": ["nginx", "sshd"]}
```

Field details:

| Field | Type | Description |
|---|---|---|
| `cpu` | float | CPU usage percentage (0–100) |
| `ram` | float | RAM usage percentage (0–100) |
| `disk` | float | Disk usage percentage (0–100) |
| `services` | string or list | Running services (comma-separated or JSON array) |

### Minimal Python agent example

```python
import socket, json, time, psutil

HOST = "192.168.1.100"  # IP of the monitoring machine
PORT = 9999

while True:
    try:
        with socket.create_connection((HOST, PORT), timeout=10) as s:
            while True:
                payload = {
                    "cpu":      psutil.cpu_percent(interval=1),
                    "ram":      psutil.virtual_memory().percent,
                    "disk":     psutil.disk_usage("/").percent,
                    "services": [],
                }
                s.sendall((json.dumps(payload) + "\n").encode())
                time.sleep(5)
    except Exception as e:
        print(f"Reconnecting: {e}")
        time.sleep(5)
```

---

## Status Logic

| Condition | Status |
|---|---|
| Agent never connected (`agent = FALSE`) | `UNKNOWN` (yellow) |
| Agent connected, `last_seen` within 15 s | `online` (green) |
| Agent connected, `last_seen` older than 15 s | `offline` (red) |

The threshold (15 seconds) is configured in `_poll_database`:

```python
self.db.check_and_update_statuses(offline_threshold=15)
```

---

## File Structure

```
cyber_scope.py        # Main application (single file)
README.md             # This file
```

---

## Customisation

| What | Where |
|---|---|
| Poll interval | `self.poll_timer.start(5000)` → change `5000` (ms) |
| TCP server port | `Server(self.db, port=9999)` |
| Offline threshold | `check_and_update_statuses(offline_threshold=15)` |
| DB credentials | `Database(host=…, user=…, password=…, database=…)` |
| Sparkline history length | `SparklineWidget.MAXPTS = 60` |
| Timeline history length | `TimelineWidget.MAXPTS = 60` |

---

## Keyboard Shortcuts

| Key | Action |
|---|---|
| `Ctrl+F` | Focus the filter box |
| Click column header | Sort table by that column |
| Click tab | Switch between Dashboard and Hosts Table |

---

