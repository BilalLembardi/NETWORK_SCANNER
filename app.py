

import collections
import csv
import ipaddress
import socket
import threading
import json
import datetime
import math
import sys

from scapy.all import ARP, Ether, srp
import psutil
import mysql.connector
from mysql.connector import Error as MySQLError, pooling

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QLineEdit, QMessageBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QGroupBox,
    QComboBox, QFileDialog, QFrame, QTabWidget, QScrollArea,
    QGridLayout, QSizePolicy,
)
from PyQt6.QtCore  import QThread, pyqtSignal, QTimer, Qt, QRect, QPoint, QSize
from PyQt6.QtGui   import (
    QFont, QColor, QPainter, QPen, QBrush,
    QLinearGradient, QPainterPath, QRadialGradient, QPolygonF,
)

# ══════════════════════════════════════════════════════════════
#  INTERFACE AUTO-DETECTION
# ══════════════════════════════════════════════════════════════

def get_interfaces() -> list[dict]:
    results = []
    for name, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family != 2:
                continue
            if addr.address.startswith("127."):
                continue
            if not addr.netmask:
                continue
            try:
                iface = ipaddress.IPv4Interface(f"{addr.address}/{addr.netmask}")
                results.append({"name": name, "ip": addr.address,
                                 "netmask": addr.netmask, "network": iface.network})
            except ValueError:
                pass
    return results


def best_interface(interfaces: list[dict]) -> dict | None:
    if not interfaces:
        return None
    SKIP = ("tun", "tap", "vmnet", "vethernet", "virbr", "docker", "br-", "vbox", "wsl")
    def score(i):
        n = i["name"].lower()
        if any(n.startswith(p) for p in SKIP):
            return -100
        s = 10 if n.startswith(("eth","en","wlan","wi","eno","enp","wlp")) else 0
        p = i["network"].prefixlen
        s += 5 if p in (24,16) else (2 if p in (8,23,25) else 0)
        return s
    return max(interfaces, key=score)


# ══════════════════════════════════════════════════════════════
#  DATABASE
# ══════════════════════════════════════════════════════════════

class Database:
    def __init__(self, host="localhost", user="root",
                 password="snow", database="NETWORK"):
        self._lock   = threading.Lock()
        self._config = dict(host=host, user=user, password=password, database=database)
        try:
            self._pool = pooling.MySQLConnectionPool(
                pool_name="cyber_scope_pool", pool_size=5, **self._config)
            self._ensure_table()
            print("[DB] Pool created ✓")
        except MySQLError as e:
            print(f"[DB] Pool failed: {e}")
            self._pool = None

    def _get_conn(self):
        if not self._pool:
            return None
        try:
            return self._pool.get_connection()
        except MySQLError as e:
            print(f"[DB] get_conn: {e}")
            return None

    def is_connected(self) -> bool:
        return self._pool is not None

    def _ensure_table(self):
        conn = self._get_conn()
        if not conn: return
        try:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS HOSTS (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    IP VARCHAR(45) NOT NULL UNIQUE,
                    MAC VARCHAR(17) NOT NULL,
                    hostname VARCHAR(255) DEFAULT NULL,
                    cpu FLOAT DEFAULT NULL,
                    ram FLOAT DEFAULT NULL,
                    disk FLOAT DEFAULT NULL,
                    services TEXT DEFAULT NULL,
                    status_ VARCHAR(20) DEFAULT 'UNKNOWN',
                    agent VARCHAR(10) DEFAULT 'FALSE',
                    last_seen DATETIME DEFAULT NULL,
                    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP
                )""")
            conn.commit()
            for sql in [
                "ALTER TABLE HOSTS ADD COLUMN hostname VARCHAR(255) DEFAULT NULL",
                "ALTER TABLE HOSTS ADD COLUMN services TEXT DEFAULT NULL",
                "ALTER TABLE HOSTS ADD COLUMN agent VARCHAR(10) DEFAULT 'FALSE'",
                "ALTER TABLE HOSTS ADD COLUMN first_seen DATETIME DEFAULT CURRENT_TIMESTAMP",
                "ALTER TABLE HOSTS MODIFY COLUMN agent VARCHAR(10) DEFAULT 'FALSE'",
            ]:
                try:
                    cur.execute(sql); conn.commit()
                except MySQLError:
                    pass
        except MySQLError as e:
            print(f"[DB] schema: {e}")
        finally:
            conn.close()

    def insert_host(self, ip, mac, hostname=None) -> bool:
        conn = self._get_conn()
        if not conn: return False
        try:
            with self._lock:
                cur = conn.cursor()
                cur.execute("INSERT IGNORE INTO HOSTS (IP,MAC,hostname) VALUES (%s,%s,%s)",
                            (ip, mac, hostname))
                conn.commit()
                return cur.rowcount > 0
        except MySQLError as e:
            print(f"[DB] insert_host: {e}")
            return False
        finally:
            conn.close()

    def update_metrics(self, ip, cpu, ram, disk, services, status, last_seen):
        conn = self._get_conn()
        if not conn: return
        try:
            with self._lock:
                cur = conn.cursor()
                cur.execute("""
                    UPDATE HOSTS SET cpu=%s,ram=%s,disk=%s,services=%s,
                    status_=%s,agent='TRUE',last_seen=%s WHERE IP=%s""",
                    (cpu, ram, disk, services, status, last_seen, ip))
                conn.commit()
        except MySQLError as e:
            print(f"[DB] update_metrics: {e}")
        finally:
            conn.close()

    def get_all_hosts(self) -> list[dict]:
        conn = self._get_conn()
        if not conn: return []
        try:
            with self._lock:
                cur = conn.cursor(dictionary=True)
                cur.execute("""SELECT IP,MAC,hostname,cpu,ram,disk,services,
                    status_,agent,last_seen FROM HOSTS ORDER BY INET_ATON(IP)""")
                return cur.fetchall()
        except MySQLError as e:
            print(f"[DB] get_all_hosts: {e}")
            return []
        finally:
            conn.close()

    def check_and_update_statuses(self, offline_threshold=15):
        conn = self._get_conn()
        if not conn: return
        try:
            with self._lock:
                cur = conn.cursor()
                cur.execute("""UPDATE HOSTS SET status_='offline'
                    WHERE agent='TRUE' AND last_seen IS NOT NULL
                    AND TIMESTAMPDIFF(SECOND,last_seen,NOW()) > %s""", (offline_threshold,))
                cur.execute("""UPDATE HOSTS SET status_='online'
                    WHERE agent='TRUE' AND last_seen IS NOT NULL
                    AND TIMESTAMPDIFF(SECOND,last_seen,NOW()) <= %s""", (offline_threshold,))
                conn.commit()
        except MySQLError as e:
            print(f"[DB] statuses: {e}")
        finally:
            conn.close()


# ══════════════════════════════════════════════════════════════
#  TCP SERVER
# ══════════════════════════════════════════════════════════════

class Server(QThread):
    def __init__(self, db: Database, port=9999):
        super().__init__()
        self.db = db; self.port = port
        self._running = True; self._sock = None

    def run(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", self.port))
        self._sock.listen(50); self._sock.settimeout(1.0)
        print(f"[Server] Listening :{self.port}")
        while self._running:
            try:
                client, addr = self._sock.accept()
                client.settimeout(5.0)
                threading.Thread(target=self._handle, args=(client, addr), daemon=True).start()
            except socket.timeout:
                continue
            except Exception as e:
                if self._running: print(f"[Server] accept: {e}")
                break

    def _handle(self, client, addr):
        ip = addr[0]; buf = ""
        while self._running:
            try:
                chunk = client.recv(4096).decode("utf-8")
                if not chunk: break
                buf += chunk
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line: continue
                    try:
                        self._process(ip, json.loads(line))
                    except json.JSONDecodeError:
                        pass
            except socket.timeout:
                continue
            except Exception:
                break
        try: client.close()
        except Exception: pass

    def _process(self, ip, data):
        try:
            cpu  = float(data.get("cpu",  0))
            ram  = float(data.get("ram",  0))
            disk = float(data.get("disk", 0))
            svc  = data.get("services", "")
            if isinstance(svc, list): svc = ", ".join(svc)
            now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.db.update_metrics(ip, cpu, ram, disk, svc, "online", now)
        except (ValueError, TypeError) as e:
            print(f"[Server] bad data from {ip}: {e}")

    def stop(self):
        self._running = False
        if self._sock:
            try: self._sock.close()
            except Exception: pass


# ══════════════════════════════════════════════════════════════
#  SCAN THREAD
# ══════════════════════════════════════════════════════════════

class ScanThread(QThread):
    scan_finished  = pyqtSignal(bool)
    new_host_found = pyqtSignal(str)

    def __init__(self, db: Database, network):
        super().__init__()
        self.db = db; self.network = network

    def run(self):
        try:
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(self.network))
            answered, _ = srp(pkt, timeout=3, verbose=0)
            for _, rx in answered:
                ip  = rx.psrc; mac = rx.hwsrc
                hostname = None
                try: hostname = socket.gethostbyaddr(ip)[0]
                except socket.herror: pass
                if self.db.insert_host(ip, mac, hostname):
                    self.new_host_found.emit(ip)
            self.scan_finished.emit(True)
        except PermissionError:
            print("[Scan] need root"); self.scan_finished.emit(False)
        except Exception as e:
            print(f"[Scan] {e}"); self.scan_finished.emit(False)


# ══════════════════════════════════════════════════════════════
#  CUSTOM WIDGETS — Dashboard components
# ══════════════════════════════════════════════════════════════

class KpiCard(QWidget):
    """Carte KPI avec valeur grande, label, et couleur d'accent."""

    def __init__(self, label: str, value: str = "0",
                 accent: str = "#3b82f6", parent=None):
        super().__init__(parent)
        self._accent = QColor(accent)
        self.setMinimumSize(160, 100)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(4)

        self._val_lbl = QLabel(value)
        f = QFont("Consolas", 36)
        f.setBold(True)
        self._val_lbl.setFont(f)
        self._val_lbl.setStyleSheet(f"color: {accent}; border: none;")
        self._val_lbl.setAlignment(Qt.AlignmentFlag.AlignLeft)

        self._lbl = QLabel(label)
        self._lbl.setStyleSheet("color: #888; font-size: 12px; border: none;")

        lay.addWidget(self._val_lbl)
        lay.addWidget(self._lbl)

    def set_value(self, v: str):
        self._val_lbl.setText(v)

    def paintEvent(self, ev):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        # Fond
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#252535"))
        p.drawRoundedRect(self.rect(), 12, 12)
        # Barre accent gauche
        p.setBrush(self._accent)
        p.drawRoundedRect(0, 0, 4, self.height(), 2, 2)
        super().paintEvent(ev)


class GaugeWidget(QWidget):
    """Jauge circulaire arc-style avec valeur centrale."""

    def __init__(self, label: str, color: str = "#3b82f6", parent=None):
        super().__init__(parent)
        self._value = 0.0
        self._label = label
        self._color = QColor(color)
        self.setFixedSize(150, 150)

    def set_value(self, v: float):
        self._value = max(0.0, min(100.0, v))
        self.update()

    def paintEvent(self, ev):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h   = self.width(), self.height()
        margin = 14
        rect   = QRect(margin, margin, w - 2*margin, h - 2*margin)

        # Fond arc (gris)
        pen = QPen(QColor("#333344"), 10, Qt.PenStyle.SolidLine,
                   Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(rect, 225*16, -270*16)

        # Arc valeur
        if self._value > 0:
            # Couleur dynamique selon seuil
            if self._value > 90:
                col = QColor("#f87171")
            elif self._value > 70:
                col = QColor("#fb923c")
            else:
                col = self._color
            pen2 = QPen(col, 10, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap)
            p.setPen(pen2)
            span = int(-270 * self._value / 100) * 16
            p.drawArc(rect, 225*16, span)

        # Texte valeur
        p.setPen(QColor("white"))
        f = QFont("Consolas", 20)
        f.setBold(True)
        p.setFont(f)
        p.drawText(QRect(0, h//2 - 20, w, 30),
                   Qt.AlignmentFlag.AlignCenter,
                   f"{self._value:.0f}%")

        # Label
        p.setPen(QColor("#888"))
        f2 = QFont("Consolas", 10)
        p.setFont(f2)
        p.drawText(QRect(0, h//2 + 12, w, 20),
                   Qt.AlignmentFlag.AlignCenter, self._label)


class SparklineWidget(QWidget):
    """Mini graphe de type sparkline avec gradient sous la courbe."""

    MAXPTS = 60

    def __init__(self, label: str, color: str = "#3b82f6",
                 unit: str = "%", parent=None):
        super().__init__(parent)
        self._label  = label
        self._color  = QColor(color)
        self._unit   = unit
        self._data: collections.deque = collections.deque(maxlen=self.MAXPTS)
        self.setMinimumSize(220, 90)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,
                           QSizePolicy.Policy.Fixed)

    def push(self, value: float):
        self._data.append(value)
        self.update()

    def paintEvent(self, ev):
        p  = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        # Fond
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#252535"))
        p.drawRoundedRect(self.rect(), 10, 10)

        pad = 10
        gw  = w - 2*pad
        gh  = h - 2*pad - 18   # 18 px pour le label

        data = list(self._data)
        if len(data) < 2:
            # Afficher quand même le label
            p.setPen(QColor("#555"))
            p.setFont(QFont("Consolas", 9))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter,
                       f"{self._label}  —  no data")
            return

        mn, mx = min(data), max(data)
        rng = mx - mn if mx != mn else 1.0

        def pt(i, v):
            x = pad + i * gw / (len(data) - 1)
            y = pad + gh - (v - mn) / rng * gh
            return x, y

        # Aire sous la courbe (gradient)
        path = QPainterPath()
        x0, y0 = pt(0, data[0])
        path.moveTo(x0, pad + gh)
        path.lineTo(x0, y0)
        for i, v in enumerate(data[1:], 1):
            xp, yp = pt(i, v)
            path.lineTo(xp, yp)
        xl, _ = pt(len(data)-1, data[-1])
        path.lineTo(xl, pad + gh)
        path.closeSubpath()

        grad = QLinearGradient(0, pad, 0, pad + gh)
        c1 = QColor(self._color); c1.setAlpha(80)
        c2 = QColor(self._color); c2.setAlpha(0)
        grad.setColorAt(0, c1); grad.setColorAt(1, c2)
        p.setBrush(QBrush(grad))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawPath(path)

        # Ligne principale
        pen = QPen(self._color, 2, Qt.PenStyle.SolidLine,
                   Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        for i in range(len(data) - 1):
            x1, y1 = pt(i,   data[i])
            x2, y2 = pt(i+1, data[i+1])
            p.drawLine(int(x1), int(y1), int(x2), int(y2))

        # Point courant
        cx, cy = pt(len(data)-1, data[-1])
        p.setBrush(QBrush(self._color))
        p.setPen(QPen(QColor("white"), 1))
        p.drawEllipse(QPoint(int(cx), int(cy)), 4, 4)

        # Label + valeur courante
        p.setPen(QColor("#aaa"))
        p.setFont(QFont("Consolas", 9))
        p.drawText(QRect(pad, h - 18, gw // 2, 16),
                   Qt.AlignmentFlag.AlignLeft, self._label)
        p.setPen(self._color)
        f = QFont("Consolas", 9); f.setBold(True); p.setFont(f)
        p.drawText(QRect(pad, h - 18, gw, 16),
                   Qt.AlignmentFlag.AlignRight,
                   f"{data[-1]:.1f}{self._unit}")


class TopHostsWidget(QWidget):
    """Tableau compact des top-N hôtes avec barre horizontale."""

    def __init__(self, title: str = "Top CPU Hosts", n: int = 5,
                 color: str = "#3b82f6", parent=None):
        super().__init__(parent)
        self._title = title
        self._n     = n
        self._color = QColor(color)
        self._rows: list[tuple[str, float]] = []   # (label, pct)
        self.setMinimumSize(260, 180)

    def set_data(self, rows: list[tuple[str, float]]):
        self._rows = rows[:self._n]
        self.update()

    def paintEvent(self, ev):
        p  = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#252535"))
        p.drawRoundedRect(self.rect(), 10, 10)

        # Titre
        p.setPen(QColor("#ccc"))
        f = QFont("Consolas", 10); f.setBold(True); p.setFont(f)
        p.drawText(QRect(12, 10, w - 24, 20),
                   Qt.AlignmentFlag.AlignLeft, self._title)

        if not self._rows:
            p.setPen(QColor("#555"))
            p.setFont(QFont("Consolas", 9))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "no data")
            return

        row_h    = (h - 36) / self._n
        bar_w    = w - 24
        bar_full = bar_w - 60   # réserver 60 px pour label + valeur

        for i, (label, pct) in enumerate(self._rows):
            y = 34 + i * row_h
            bh = max(6, row_h * 0.35)
            by = y + (row_h - bh) / 2 + 4

            # Fond barre
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#333344"))
            p.drawRoundedRect(QRect(12, int(by), int(bar_full), int(bh)), 3, 3)

            # Barre valeur
            fill = bar_full * pct / 100
            col  = (QColor("#f87171") if pct > 90
                    else QColor("#fb923c") if pct > 70
                    else self._color)
            p.setBrush(col)
            p.drawRoundedRect(QRect(12, int(by), int(fill), int(bh)), 3, 3)

            # Label
            p.setPen(QColor("#aaa"))
            p.setFont(QFont("Consolas", 9))
            short = label if len(label) <= 15 else label[:13] + "…"
            p.drawText(QRect(12, int(y), int(bar_full - 4), int(row_h * 0.5)),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                       short)

            # Valeur
            p.setPen(col)
            f2 = QFont("Consolas", 9); f2.setBold(True); p.setFont(f2)
            p.drawText(QRect(int(bar_full + 14), int(y), 50, int(row_h)),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                       f"{pct:.0f}%")


class TimelineWidget(QWidget):
    """Mini timeline : nombre d'hôtes online au fil du temps (60 derniers ticks)."""

    MAXPTS = 60

    def __init__(self, parent=None):
        super().__init__(parent)
        self._online:  collections.deque = collections.deque(maxlen=self.MAXPTS)
        self._offline: collections.deque = collections.deque(maxlen=self.MAXPTS)
        self.setMinimumSize(400, 90)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,
                           QSizePolicy.Policy.Fixed)

    def push(self, online: int, offline: int):
        self._online.append(online)
        self._offline.append(offline)
        self.update()

    def paintEvent(self, ev):
        p  = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#252535"))
        p.drawRoundedRect(self.rect(), 10, 10)

        pad = 12
        gw  = w - 2*pad
        gh  = h - 2*pad - 18

        all_data = list(self._online) + list(self._offline)
        if len(all_data) < 2:
            p.setPen(QColor("#555"))
            p.setFont(QFont("Consolas", 9))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter,
                       "Online/Offline timeline  —  no data")
            return

        mx = max(all_data) if max(all_data) > 0 else 1

        def pt(data, i, v):
            x = pad + i * gw / (len(data) - 1)
            y = pad + gh - v / mx * gh
            return x, y

        for series, color in [(self._online, "#4ade80"), (self._offline, "#f87171")]:
            data = list(series)
            if len(data) < 2:
                continue
            pen = QPen(QColor(color), 2, Qt.PenStyle.SolidLine,
                       Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            for i in range(len(data)-1):
                x1, y1 = pt(data, i,   data[i])
                x2, y2 = pt(data, i+1, data[i+1])
                p.drawLine(int(x1), int(y1), int(x2), int(y2))

        # Légende
        p.setPen(QColor("#aaa"))
        p.setFont(QFont("Consolas", 9))
        p.drawText(QRect(pad, h-18, gw, 16),
                   Qt.AlignmentFlag.AlignLeft, "Online/Offline timeline (60 ticks)")
        # Dernières valeurs
        if self._online and self._offline:
            p.setPen(QColor("#4ade80"))
            p.drawText(QRect(pad, h-18, gw//2, 16),
                       Qt.AlignmentFlag.AlignRight,
                       f"🟢{self._online[-1]}")
            p.setPen(QColor("#f87171"))
            p.drawText(QRect(pad+gw//2+4, h-18, gw//2, 16),
                       Qt.AlignmentFlag.AlignLeft,
                       f"  🔴{self._offline[-1]}")


# ══════════════════════════════════════════════════════════════
#  DASHBOARD PANEL
# ══════════════════════════════════════════════════════════════

class DashboardPanel(QWidget):
    """Panneau dashboard complet, mis à jour via update_stats()."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(14)

        # ── Row 1 : KPI cards ──────────────────────────────────
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)
        self.kpi_total   = KpiCard("TOTAL HOSTS",   "0", "#3b82f6")
        self.kpi_online  = KpiCard("ONLINE",         "0", "#4ade80")
        self.kpi_offline = KpiCard("OFFLINE",        "0", "#f87171")
        self.kpi_unknown = KpiCard("UNKNOWN",        "0", "#facc15")
        self.kpi_agents  = KpiCard("AGENTS ACTIVE",  "0", "#a78bfa")
        for card in (self.kpi_total, self.kpi_online, self.kpi_offline,
                     self.kpi_unknown, self.kpi_agents):
            kpi_row.addWidget(card)
        root.addLayout(kpi_row)

        # ── Row 2 : Jauges + sparklines ───────────────────────
        mid_row = QHBoxLayout()
        mid_row.setSpacing(14)

        # Jauges
        gauge_box = QGroupBox("Average Metrics (agents)")
        gauge_box.setStyleSheet(self._gstyle())
        gauge_lay = QHBoxLayout(gauge_box)
        gauge_lay.setSpacing(10)
        self.gauge_cpu  = GaugeWidget("CPU",  "#3b82f6")
        self.gauge_ram  = GaugeWidget("RAM",  "#a78bfa")
        self.gauge_disk = GaugeWidget("DISK", "#fb923c")
        for g in (self.gauge_cpu, self.gauge_ram, self.gauge_disk):
            gauge_lay.addWidget(g)
        mid_row.addWidget(gauge_box, 2)

        # Sparklines
        spark_box = QGroupBox("History (last 60 polls)")
        spark_box.setStyleSheet(self._gstyle())
        spark_lay = QVBoxLayout(spark_box)
        spark_lay.setSpacing(8)
        self.spark_cpu  = SparklineWidget("CPU avg",  "#3b82f6")
        self.spark_ram  = SparklineWidget("RAM avg",  "#a78bfa")
        self.spark_disk = SparklineWidget("DISK avg", "#fb923c")
        for s in (self.spark_cpu, self.spark_ram, self.spark_disk):
            spark_lay.addWidget(s)
        mid_row.addWidget(spark_box, 3)

        root.addLayout(mid_row)

        # ── Row 3 : Top hosts + Timeline ─────────────────────
        bot_row = QHBoxLayout()
        bot_row.setSpacing(14)

        self.top_cpu  = TopHostsWidget(" Top CPU",  color="#3b82f6")
        self.top_ram  = TopHostsWidget(" Top RAM",  color="#a78bfa")
        self.top_disk = TopHostsWidget(" Top Disk", color="#fb923c")
        for w in (self.top_cpu, self.top_ram, self.top_disk):
            bot_row.addWidget(w, 1)

        # Timeline
        tl_box = QGroupBox("Activity Timeline")
        tl_box.setStyleSheet(self._gstyle())
        tl_lay = QVBoxLayout(tl_box)
        self.timeline = TimelineWidget()
        tl_lay.addWidget(self.timeline)
        bot_row.addWidget(tl_box, 2)

        root.addLayout(bot_row)

        # ── Timestamp ─────────────────────────────────────────
        self.ts_label = QLabel("Last update: —")
        self.ts_label.setStyleSheet("color:#555; font-size:11px; border:none;")
        self.ts_label.setAlignment(Qt.AlignmentFlag.AlignRight)
        root.addWidget(self.ts_label)

    def _gstyle(self):
        return """
            QGroupBox {
                color: #aaa; font-size: 12px; font-weight: bold;
                border: 1px solid #333; border-radius: 10px;
                margin-top: 10px; padding-top: 18px;
                background-color: #1e1e2e;
            }
            QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
        """

    # ── Public update ──────────────────────────────────────────

    def update_stats(self, hosts: list[dict]):
        """Appelé après chaque poll DB."""
        total   = len(hosts)
        online  = sum(1 for h in hosts if h.get("status_") == "online")
        offline = sum(1 for h in hosts if h.get("status_") == "offline")
        unknown = total - online - offline
        agents  = sum(1 for h in hosts if h.get("agent") == "TRUE")

        # KPI
        self.kpi_total.set_value(str(total))
        self.kpi_online.set_value(str(online))
        self.kpi_offline.set_value(str(offline))
        self.kpi_unknown.set_value(str(unknown))
        self.kpi_agents.set_value(str(agents))

        # Métriques moyennes (agents seulement)
        agent_hosts = [h for h in hosts if h.get("agent") == "TRUE"
                       and h.get("cpu") is not None]

        def avg(key):
            vals = [h[key] for h in agent_hosts if h.get(key) is not None]
            return sum(vals) / len(vals) if vals else 0.0

        avg_cpu  = avg("cpu")
        avg_ram  = avg("ram")
        avg_disk = avg("disk")

        self.gauge_cpu.set_value(avg_cpu)
        self.gauge_ram.set_value(avg_ram)
        self.gauge_disk.set_value(avg_disk)

        self.spark_cpu.push(avg_cpu)
        self.spark_ram.push(avg_ram)
        self.spark_disk.push(avg_disk)

        # Top hosts
        def top(key):
            rows = [(h.get("hostname") or h.get("IP","?"),
                     h.get(key) or 0.0)
                    for h in agent_hosts if h.get(key) is not None]
            return sorted(rows, key=lambda x: x[1], reverse=True)

        self.top_cpu.set_data(top("cpu"))
        self.top_ram.set_data(top("ram"))
        self.top_disk.set_data(top("disk"))

        # Timeline
        self.timeline.push(online, offline)

        # Timestamp
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.ts_label.setText(f"Last update: {now}")


# ══════════════════════════════════════════════════════════════
#  COLUMNS LIST
# ══════════════════════════════════════════════════════════════

_COLS = ["IP Address","MAC Address","Hostname","Status","Agent",
         "Last Seen","CPU %","Memory %","Disk %","Services"]


# ══════════════════════════════════════════════════════════════
#  MAIN WINDOW
# ══════════════════════════════════════════════════════════════

class NetworkScanner(QMainWindow):

    def __init__(self):
        super().__init__()
        self.network       = None
        self.db            = Database()
        self.server        = None
        self._interfaces   = []
        self._new_hosts    = 0

        if not self.db.is_connected():
            QMessageBox.warning(self, "DB Warning",
                "Database unavailable — metrics will not be saved.")

        self._init_ui()
        self.resize(1400, 860)

        self.poll_timer = QTimer()
        self.poll_timer.timeout.connect(self._poll_database)

        self._detect_interfaces(auto=True)

    # ══════════════════════════════════════════
    #  UI Construction
    # ══════════════════════════════════════════

    def _init_ui(self):
        self.setWindowTitle("CYBER_SCOPE  v3  —  Network Monitor")
        self._apply_global_style()

        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── Header ───────────────────────────────────────────
        header = QWidget()
        header.setFixedHeight(70)
        header.setStyleSheet("background-color: #12121e;")
        hlay = QHBoxLayout(header)
        hlay.setContentsMargins(30, 0, 30, 0)

        title = QLabel("CYBER_SCOPE")
        tf = QFont("Consolas", 26); tf.setBold(True)
        title.setFont(tf)
        title.setStyleSheet("color: #3b82f6; border: none;")

        sub = QLabel("Network Monitoring & Real-Time Dashboard")
        sub.setStyleSheet("color: #555; font-size: 12px; border: none;")

        self.db_badge = QLabel("● DB OK" if self.db.is_connected() else "● DB OFF")
        self.db_badge.setStyleSheet(
            f"color: {'#4ade80' if self.db.is_connected() else '#f87171'};"
            "font-size: 12px; border: none;")

        hlay.addWidget(title)
        hlay.addWidget(sub)
        hlay.addStretch()
        hlay.addWidget(self.db_badge)
        root.addWidget(header)

        # ── Config bande ─────────────────────────────────────
        cfg_band = QWidget()
        cfg_band.setStyleSheet("background-color: #1a1a2a; border-bottom: 1px solid #2a2a3a;")
        cfg_lay = QHBoxLayout(cfg_band)
        cfg_lay.setContentsMargins(20, 10, 20, 10)
        cfg_lay.setSpacing(10)

        self.address   = QLineEdit(placeholderText="Network (e.g. 192.168.1.0)")
        self.mask_r    = QLineEdit(placeholderText="Mask (/24 or 255.255.255.0)")
        self.iface_combo = QComboBox()
        self.iface_combo.setMinimumWidth(280)
        self.iface_badge = QLabel("AUTO")
        self.iface_badge.setStyleSheet(
            "background:#1a3a1a;color:#4ade80;border:1px solid #4ade80;"
            "border-radius:4px;padding:2px 6px;font-size:10px;font-weight:bold;")
        self.iface_badge.hide()

        btn_manual  = QPushButton(" Scan Manual")
        btn_iface   = QPushButton(" Scan Interface")
        btn_refresh_if = QPushButton("↻ Interfaces")
        self.btn_refresh = QPushButton("↻ Re-scan")
        self.btn_refresh.hide()
        btn_export  = QPushButton("⬇ CSV")

        btn_manual.clicked.connect(self._on_manual_scan)
        btn_iface.clicked.connect(self._on_interface_scan)
        btn_refresh_if.clicked.connect(lambda: self._detect_interfaces(auto=False))
        self.btn_refresh.clicked.connect(self._refresh_scan)
        btn_export.clicked.connect(self._export_csv)

        self.iface_combo.setStyleSheet("""
            QComboBox {
                background:#2a2a3a;color:white;border:1px solid #444;
                border-radius:6px;padding:6px 10px;font-size:12px;
            }
            QComboBox QAbstractItemView {
                background:#2a2a3a;color:white;
                selection-background-color:#3b82f6;
            }""")

        for w in (self.address, self.mask_r):
            w.setFixedHeight(34)

        cfg_lay.addWidget(self.address, 2)
        cfg_lay.addWidget(self.mask_r,  2)
        cfg_lay.addWidget(btn_manual,   1)
        cfg_lay.addWidget(self._sep())
        cfg_lay.addWidget(self.iface_combo, 3)
        cfg_lay.addWidget(self.iface_badge)
        cfg_lay.addWidget(btn_refresh_if,   1)
        cfg_lay.addWidget(btn_iface,         1)
        cfg_lay.addWidget(self._sep())
        cfg_lay.addWidget(self.btn_refresh,  1)
        cfg_lay.addWidget(btn_export,        1)

        root.addWidget(cfg_band)

        # ── Filtre ─────────────────────────────────────────────
        filter_band = QWidget()
        filter_band.setStyleSheet("background:#1a1a2a;")
        fl = QHBoxLayout(filter_band)
        fl.setContentsMargins(20, 6, 20, 6)
        self.filter_box = QLineEdit(placeholderText="  Filter hosts …")
        self.filter_box.textChanged.connect(self._apply_filter)
        self.filter_box.setFixedHeight(30)
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color:#888;font-size:12px;border:none;")
        fl.addWidget(self.filter_box, 3)
        fl.addStretch()
        fl.addWidget(self.status_label)
        root.addWidget(filter_band)

        # ── Tabs ───────────────────────────────────────────────
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: none;
                background-color: #1e1e2e;
            }
            QTabBar::tab {
                background: #1a1a2a; color: #777;
                padding: 10px 28px; font-size: 13px;
                border-bottom: 2px solid transparent;
            }
            QTabBar::tab:selected {
                color: #3b82f6;
                border-bottom: 2px solid #3b82f6;
                background: #1e1e2e;
            }
            QTabBar::tab:hover { color: #ccc; }
        """)

        # Tab 1 : Dashboard
        self.dashboard = DashboardPanel()
        scroll = QScrollArea()
        scroll.setWidget(self.dashboard)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;background:#1e1e2e;}")
        self.tabs.addTab(scroll, "  Dashboard")

        # Tab 2 : Hosts Table
        table_widget = QWidget()
        table_widget.setStyleSheet("background:#1e1e2e;")
        tw_lay = QVBoxLayout(table_widget)
        tw_lay.setContentsMargins(12, 12, 12, 12)

        self.table = QTableWidget()
        self.table.setColumnCount(len(_COLS))
        self.table.setHorizontalHeaderLabels(_COLS)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSortingEnabled(True)
        self._apply_table_style()

        self.host_count_label = QLabel("")
        self.host_count_label.setStyleSheet("color:#888;font-size:12px;border:none;")

        tw_lay.addWidget(self.table)
        tw_lay.addWidget(self.host_count_label)

        self.tabs.addTab(table_widget, "🖥️  Hosts Table")
        root.addWidget(self.tabs, 1)

    # ── Style helpers ──────────────────────────────────────────

    def _sep(self):
        f = QFrame(); f.setFrameShape(QFrame.Shape.VLine)
        f.setFixedWidth(1)
        f.setStyleSheet("color:#333;border:none;border-left:1px solid #333;")
        return f

    def _apply_global_style(self):
        self.setStyleSheet("""
            QMainWindow,QWidget { background-color:#1e1e2e; }
            QPushButton {
                background:#3b82f6;color:white;border-radius:6px;
                font-size:12px;padding:7px 12px;font-weight:bold;
            }
            QPushButton:hover   { background:#2563eb; }
            QPushButton:pressed { background:#1d4ed8; }
            QLineEdit {
                background:#2a2a3a;color:white;border:1px solid #444;
                border-radius:6px;padding:6px;font-size:13px;
            }
            QLineEdit:focus { border-color:#3b82f6; }
        """)

    def _apply_table_style(self):
        self.table.setStyleSheet("""
            QTableWidget {
                background:#2a2a3a;color:white;gridline-color:#333;
                border:none;font-size:13px;
                alternate-background-color:#252535;
            }
            QHeaderView::section {
                background:#3b82f6;color:white;padding:6px;
                border:none;font-weight:bold;font-size:12px;
            }
            QTableWidget::item { padding:4px; }
            QTableWidget::item:selected { background:#2563eb;color:white; }
        """)

    # ══════════════════════════════════════════
    #  Interface detection
    # ══════════════════════════════════════════

    def _detect_interfaces(self, auto: bool = False):
        self._interfaces = get_interfaces()
        self.iface_combo.clear()
        if not self._interfaces:
            self.iface_combo.addItem("No interface found")
            return
        best = best_interface(self._interfaces)
        for i, iface in enumerate(self._interfaces):
            self.iface_combo.addItem(
                f"{iface['name']}  —  {iface['ip']}  /  {iface['netmask']}"
                f"  ({iface['network']})")
            if auto and best and iface is best:
                self.iface_combo.setCurrentIndex(i)
                self.iface_badge.show()
        if not auto:
            self.iface_badge.hide()

    def _selected_interface(self) -> dict | None:
        idx = self.iface_combo.currentIndex()
        return self._interfaces[idx] if 0 <= idx < len(self._interfaces) else None

    # ══════════════════════════════════════════
    #  Scan
    # ══════════════════════════════════════════

    def _on_manual_scan(self):
        ip_t = self.address.text().strip(); mk_t = self.mask_r.text().strip()
        if not ip_t or not mk_t:
            QMessageBox.warning(self, "Input Required", "Enter both IP and mask."); return
        try:
            network = ipaddress.IPv4Interface(f"{ip_t}/{mk_t}").network
        except ValueError as e:
            QMessageBox.critical(self, "Invalid Input", str(e)); return
        self._start_scan(network)

    def _on_interface_scan(self):
        iface = self._selected_interface()
        if not iface:
            QMessageBox.warning(self, "Error", "No interface selected."); return
        self._start_scan(iface["network"])

    def _start_scan(self, network):
        self.network = network; self._new_hosts = 0
        self.status_label.setText(f" Scanning {network} …")
        self.scan_thread = ScanThread(self.db, network)
        self.scan_thread.scan_finished.connect(self._on_scan_done)
        self.scan_thread.new_host_found.connect(self._on_new_host)
        self.scan_thread.start()

    def _on_new_host(self, ip: str):
        self._new_hosts += 1
        self.status_label.setText(
            f" Scanning {self.network} … ({self._new_hosts} new)")

    def _on_scan_done(self, ok: bool):
        msg = f" Scan complete — {self.network}"
        if self._new_hosts: msg += f"  (+{self._new_hosts} new)"
        self.status_label.setText(msg if ok else " Scan failed.")
        self.btn_refresh.show()
        self._poll_database()
        if self.server is None:
            self.server = Server(self.db); self.server.start()
        if not self.poll_timer.isActive():
            self.poll_timer.start(5000)

    def _refresh_scan(self):
        if self.network: self._start_scan(self.network)

    # ══════════════════════════════════════════
    #  Filter
    # ══════════════════════════════════════════

    def _apply_filter(self, text: str):
        text = text.lower()
        for row in range(self.table.rowCount()):
            match = any(
                (item := self.table.item(row, c)) and text in item.text().lower()
                for c in range(self.table.columnCount())
            )
            self.table.setRowHidden(row, not match)

    # ══════════════════════════════════════════
    #  DB polling — SOURCE UNIQUE DE VÉRITÉ
    # ══════════════════════════════════════════

    def _poll_database(self):
        self.db.check_and_update_statuses(offline_threshold=15)
        hosts = self.db.get_all_hosts()
        if not hosts:
            return

        # ── Dashboard ──────────────────────────────────────────
        self.dashboard.update_stats(hosts)

        # ── Table ─────────────────────────────────────────────
        selected_ips = {
            self.table.item(self.table.row(i), 0).text()
            for i in self.table.selectedItems()
            if self.table.item(self.table.row(i), 0)
        }

        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)

        online_c = offline_c = unknown_c = 0

        for host in hosts:
            row = self.table.rowCount()
            self.table.insertRow(row)

            ip        = host.get("IP", "")
            mac       = host.get("MAC", "")
            hostname  = host.get("hostname") or "—"
            status    = host.get("status_", "UNKNOWN")
            agent     = host.get("agent", "FALSE")
            last_seen = host.get("last_seen")
            cpu       = host.get("cpu")
            ram       = host.get("ram")
            disk      = host.get("disk")
            services  = host.get("services") or "—"

            if   status == "online":  online_c  += 1
            elif status == "offline": offline_c += 1
            else:                     unknown_c += 1

            ls_str   = last_seen.strftime("%Y-%m-%d %H:%M:%S") if last_seen else "—"
            cpu_str  = f"{cpu:.1f}"  if cpu  is not None else "—"
            ram_str  = f"{ram:.1f}"  if ram  is not None else "—"
            disk_str = f"{disk:.1f}" if disk is not None else "—"

            for col, text in enumerate([ip, mac, hostname, status, agent,
                                         ls_str, cpu_str, ram_str, disk_str, services]):
                item = QTableWidgetItem(text)
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if col == 3:
                    if   text == "online":  item.setForeground(QColor("#4ade80")); item.setBackground(QColor("#1a3a1a"))
                    elif text == "offline": item.setForeground(QColor("#f87171")); item.setBackground(QColor("#3a1a1a"))
                    else:                   item.setForeground(QColor("#facc15")); item.setBackground(QColor("#3a3a1a"))
                if col == 4:
                    item.setForeground(QColor("#4ade80") if text == "TRUE" else QColor("#f87171"))
                if col in (6, 7, 8) and text != "—":
                    try:
                        v = float(text)
                        item.setForeground(
                            QColor("#f87171") if v > 90
                            else QColor("#fb923c") if v > 70
                            else QColor("#4ade80"))
                    except ValueError:
                        pass
                self.table.setItem(row, col, item)

            if ip in selected_ips:
                self.table.selectRow(row)

        self.table.setSortingEnabled(True)
        self._apply_filter(self.filter_box.text())

        total = len(hosts)
        self.host_count_label.setText(
            f"Hosts: {total}  |  🟢 Online: {online_c}  |  "
            f"🔴 Offline: {offline_c}  |  🟡 Unknown: {unknown_c}")

    # ══════════════════════════════════════════
    #  Export CSV
    # ══════════════════════════════════════════

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Export CSV", "cyber_scope_export.csv", "CSV Files (*.csv)")
        if not path: return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(_COLS)
                for row in range(self.table.rowCount()):
                    if self.table.isRowHidden(row): continue
                    w.writerow(
                        self.table.item(row, c).text()
                        if self.table.item(row, c) else ""
                        for c in range(self.table.columnCount()))
            QMessageBox.information(self, "Export OK", f"Saved:\n{path}")
        except OSError as e:
            QMessageBox.critical(self, "Export Failed", str(e))

    # ══════════════════════════════════════════
    #  Cleanup
    # ══════════════════════════════════════════

    def closeEvent(self, ev):
        self.poll_timer.stop()
        if self.server:
            self.server.stop(); self.server.wait(2000)
        ev.accept()


# ══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app = QApplication(sys.argv)
    win = NetworkScanner()
    win.show()
    sys.exit(app.exec())