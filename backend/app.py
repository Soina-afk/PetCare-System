"""
宠物寄养与健康护理档案管理系统 (PetCare) - 后端服务
基于 Python 标准库 (http.server + sqlite3)，零第三方依赖。
"""

import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import sqlite3
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "petcare.db")
SCHEMA_PATH = os.path.join(BASE_DIR, "database", "schema_sqlite.sql")
SEED_PATH = os.path.join(BASE_DIR, "database", "seed_data.sql")
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

SESSIONS = {}
LOGIN_FAILURES = {}
SESSION_TTL_SECONDS = 7200
MAX_LOGIN_ATTEMPTS = 5
LOCK_DURATION_SECONDS = 300

PACKAGE_EXTRA = {
    "基础寄养": 0.0,
    "精致洗护": 80.0,
    "医疗陪护": 150.0,
}


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return f"pbkdf2_sha256${salt}${dk}"


def verify_password(password: str, stored_hash: str) -> tuple[bool, bool]:
    """返回 (是否匹配, 是否需要升级为加盐PBKDF2)"""
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$", 2)
        if len(parts) != 3:
            return False, False
        _, salt, expected = parts
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
        return hmac.compare_digest(dk, expected), False
    legacy = hashlib.sha256(password.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored_hash), True


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_database() -> None:
    if os.path.exists(DB_PATH):
        return
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        with open(SEED_PATH, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        admin_pwd = os.environ.get("ADMIN_PASSWORD", "PetCare@2026")
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE role = 'admin'",
            (hash_password(admin_pwd),),
        )
        conn.commit()
        print(f"[PetCare] 数据库初始化成功: {DB_PATH}")
    finally:
        conn.close()


def rows_to_list(rows) -> list:
    return [dict(r) for r in rows]


class PetCareHandler(BaseHTTPRequestHandler):
    server_version = "PetCareHTTP/1.0"

    def log_message(self, format, *args):
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {self.address_string()} - {format % args}")

    def send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw.strip() else {}

    def get_current_user(self):
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return None
        token = auth_header[7:].strip()
        sess = SESSIONS.get(token)
        if not sess:
            return None
        if sess["expires_at"] < time.time():
            SESSIONS.pop(token, None)
            return None
        return sess["user"]

    def require_auth(self):
        user = self.get_current_user()
        if not user:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "请先登录系统"})
            return None
        return user

    def require_admin(self):
        user = self.require_auth()
        if not user:
            return None
        if user["role"] != "admin":
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "权限不足：仅门店管理员可执行此操作"})
            return None
        return user

    def do_OPTIONS(self):
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            self.handle_api_get(parsed.path, parse_qs(parsed.query))
        else:
            self.serve_static(parsed.path)

    def do_POST(self):
        self.handle_api_post(urlparse(self.path).path)

    def do_PUT(self):
        self.handle_api_put(urlparse(self.path).path)

    def do_DELETE(self):
        self.handle_api_delete(urlparse(self.path).path)

    def serve_static(self, path: str) -> None:
        rel_path = "index.html" if path in ("/", "") else path.lstrip("/")
        safe_path = os.path.normpath(os.path.join(FRONTEND_DIR, rel_path))
        if not safe_path.startswith(os.path.normpath(FRONTEND_DIR)) or not os.path.isfile(safe_path):
            self.send_error(HTTPStatus.NOT_FOUND, "File Not Found")
            return

        mime_type, _ = mimetypes.guess_type(safe_path)
        if safe_path.endswith(".css"):
            mime_type = "text/css; charset=utf-8"
        elif safe_path.endswith(".js"):
            mime_type = "application/javascript; charset=utf-8"
        elif safe_path.endswith(".html"):
            mime_type = "text/html; charset=utf-8"
        elif not mime_type:
            mime_type = "application/octet-stream"

        with open(safe_path, "rb") as f:
            content = f.read()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    # ---------------- API GET ----------------
    def handle_api_get(self, path: str, query: dict) -> None:
        if path == "/api/me":
            user = self.require_auth()
            if user:
                self.send_json(HTTPStatus.OK, {"user": user})
            return

        if path == "/api/owners":
            admin = self.require_admin()
            if not admin:
                return
            with get_conn() as conn:
                rows = rows_to_list(conn.execute(
                    "SELECT user_id, username, real_name, phone FROM users ORDER BY user_id ASC"
                ).fetchall())
            self.send_json(HTTPStatus.OK, {"owners": rows})
            return

        if path == "/api/dashboard":
            user = self.require_auth()
            if not user:
                return
            with get_conn() as conn:
                pet_summary = dict(conn.execute("""
                    SELECT
                        COUNT(*) AS total_pets,
                        ROUND(COALESCE(AVG(weight_kg), 0), 2) AS avg_weight,
                        SUM(CASE WHEN vaccine_status = '已接种' THEN 1 ELSE 0 END) AS vaccinated_pets
                    FROM pets
                """).fetchone())

                zone_summary = dict(conn.execute("""
                    SELECT
                        COALESCE(SUM(capacity), 0) AS total_capacity,
                        COALESCE(SUM(available_slots), 0) AS total_available
                    FROM kennel_zones
                """).fetchone())

                order_summary = dict(conn.execute("""
                    SELECT
                        COUNT(*) AS total_orders,
                        ROUND(COALESCE(SUM(CASE WHEN order_status IN ('boarding','completed') THEN total_fee ELSE 0 END), 0), 2) AS total_revenue,
                        ROUND(COALESCE(AVG(total_fee), 0), 2) AS avg_order_fee
                    FROM boarding_orders
                """).fetchone())

                # 聚合统计查询：按寄养分区统计订单量、寄养中数量、平均客单价与累计营收
                by_zone = rows_to_list(conn.execute("""
                    SELECT
                        kz.zone_id,
                        kz.zone_name,
                        kz.pet_type,
                        kz.daily_price,
                        kz.capacity,
                        kz.available_slots,
                        COUNT(bo.order_id) AS order_count,
                        SUM(CASE WHEN bo.order_status = 'boarding' THEN 1 ELSE 0 END) AS active_boarding,
                        ROUND(COALESCE(AVG(bo.total_fee), 0), 2) AS avg_fee,
                        ROUND(COALESCE(SUM(CASE WHEN bo.order_status IN ('boarding','completed') THEN bo.total_fee ELSE 0 END), 0), 2) AS zone_revenue
                    FROM kennel_zones kz
                    LEFT JOIN boarding_orders bo ON kz.zone_id = bo.zone_id
                    GROUP BY kz.zone_id, kz.zone_name, kz.pet_type, kz.daily_price, kz.capacity, kz.available_slots
                    ORDER BY kz.zone_id ASC
                """).fetchall())

                status_rows = conn.execute("""
                    SELECT order_status, COUNT(*) AS cnt
                    FROM boarding_orders
                    GROUP BY order_status
                """).fetchall()
                order_stats = {r["order_status"]: r["cnt"] for r in status_rows}

            self.send_json(HTTPStatus.OK, {
                "summary": {**pet_summary, **zone_summary, **order_summary},
                "by_zone": by_zone,
                "order_stats": order_stats,
            })
            return

        if path == "/api/zones":
            user = self.require_auth()
            if not user:
                return
            with get_conn() as conn:
                rows = rows_to_list(conn.execute("""
                    SELECT
                        kz.*,
                        COUNT(bo.order_id) AS order_count
                    FROM kennel_zones kz
                    LEFT JOIN boarding_orders bo ON kz.zone_id = bo.zone_id
                    GROUP BY kz.zone_id
                    ORDER BY kz.zone_id ASC
                """).fetchall())
            self.send_json(HTTPStatus.OK, {"zones": rows})
            return

        if path == "/api/pets":
            user = self.require_auth()
            if not user:
                return
            keyword = query.get("keyword", [""])[0].strip()
            species = query.get("species", [""])[0].strip()
            vaccine_status = query.get("vaccine_status", [""])[0].strip()
            min_weight = query.get("min_weight", [""])[0].strip()

            # 多表连接查询（pets + users）+ 多条件 WHERE 组合
            sql = """
                SELECT
                    p.pet_id,
                    p.pet_code,
                    p.pet_name,
                    p.species,
                    p.breed,
                    p.owner_id,
                    u.real_name AS owner_name,
                    u.phone AS owner_phone,
                    p.age_months,
                    p.weight_kg,
                    p.vaccine_status,
                    p.checkup_date,
                    p.health_notes,
                    p.created_at
                FROM pets p
                INNER JOIN users u ON p.owner_id = u.user_id
                WHERE 1=1
            """
            params = []
            if user["role"] != "admin":
                sql += " AND p.owner_id = ?"
                params.append(user["user_id"])
            if keyword:
                sql += " AND (p.pet_name LIKE ? OR p.pet_code LIKE ? OR p.breed LIKE ? OR u.real_name LIKE ?)"
                lk = f"%{keyword}%"
                params.extend([lk, lk, lk, lk])
            if species:
                sql += " AND p.species = ?"
                params.append(species)
            if vaccine_status:
                sql += " AND p.vaccine_status = ?"
                params.append(vaccine_status)
            if min_weight:
                sql += " AND p.weight_kg >= ?"
                params.append(float(min_weight))

            sql += " ORDER BY p.pet_id DESC"
            with get_conn() as conn:
                rows = rows_to_list(conn.execute(sql, params).fetchall())
            self.send_json(HTTPStatus.OK, {"pets": rows})
            return

        if path.startswith("/api/pets/"):
            user = self.require_auth()
            if not user:
                return
            try:
                pet_id = int(path.split("/")[-1])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的宠物ID"})
                return
            with get_conn() as conn:
                pet = conn.execute("""
                    SELECT p.*, u.real_name AS owner_name, u.phone AS owner_phone
                    FROM pets p
                    INNER JOIN users u ON p.owner_id = u.user_id
                    WHERE p.pet_id = ?
                """, (pet_id,)).fetchone()
                if not pet:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "未找到该宠物档案"})
                    return
                if user["role"] != "admin" and pet["owner_id"] != user["user_id"]:
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "无权查看他人宠物档案"})
                    return
                recent_orders = rows_to_list(conn.execute("""
                    SELECT bo.order_id, kz.zone_name, bo.checkin_date, bo.checkout_date,
                           bo.care_package, bo.total_fee, bo.order_status
                    FROM boarding_orders bo
                    INNER JOIN kennel_zones kz ON bo.zone_id = kz.zone_id
                    WHERE bo.pet_id = ?
                    ORDER BY bo.order_id DESC
                    LIMIT 5
                """, (pet_id,)).fetchall())
            self.send_json(HTTPStatus.OK, {"pet": dict(pet), "recent_orders": recent_orders})
            return

        if path == "/api/orders":
            user = self.require_auth()
            if not user:
                return
            status = query.get("order_status", [""])[0].strip()
            keyword = query.get("keyword", [""])[0].strip()
            date_from = query.get("date_from", [""])[0].strip()
            date_to = query.get("date_to", [""])[0].strip()

            # 4表连接查询（订单 + 宠主 + 宠物 + 分区 + 经办管理员）
            sql = """
                SELECT
                    bo.order_id,
                    bo.user_id,
                    u.real_name AS owner_name,
                    u.phone AS owner_phone,
                    bo.pet_id,
                    p.pet_code,
                    p.pet_name,
                    p.species,
                    p.breed,
                    bo.zone_id,
                    kz.zone_name,
                    kz.daily_price,
                    bo.checkin_date,
                    bo.checkout_date,
                    bo.actual_checkout,
                    bo.care_package,
                    bo.total_fee,
                    bo.order_status,
                    bo.handled_by,
                    h.real_name AS handler_name,
                    bo.remark,
                    bo.created_at
                FROM boarding_orders bo
                INNER JOIN users u ON bo.user_id = u.user_id
                INNER JOIN pets p ON bo.pet_id = p.pet_id
                INNER JOIN kennel_zones kz ON bo.zone_id = kz.zone_id
                LEFT JOIN users h ON bo.handled_by = h.user_id
                WHERE 1=1
            """
            params = []
            if user["role"] != "admin":
                sql += " AND bo.user_id = ?"
                params.append(user["user_id"])
            if status:
                sql += " AND bo.order_status = ?"
                params.append(status)
            if keyword:
                sql += " AND (p.pet_name LIKE ? OR p.pet_code LIKE ? OR u.real_name LIKE ? OR kz.zone_name LIKE ?)"
                lk = f"%{keyword}%"
                params.extend([lk, lk, lk, lk])
            if date_from:
                sql += " AND bo.checkin_date >= ?"
                params.append(date_from)
            if date_to:
                sql += " AND bo.checkin_date <= ?"
                params.append(date_to)

            sql += " ORDER BY bo.order_id DESC"
            with get_conn() as conn:
                rows = rows_to_list(conn.execute(sql, params).fetchall())
            self.send_json(HTTPStatus.OK, {"orders": rows})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "API 接口不存在"})

    # ---------------- API POST ----------------
    def handle_api_post(self, path: str) -> None:
        try:
            data = self.read_json_body()
        except json.JSONDecodeError:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "请求体不是有效的 JSON"})
            return

        if path == "/api/login":
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", "")).strip()
            if not username or not password:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "用户名和密码不能为空"})
                return

            client_ip = self.client_address[0]
            fail_key = (username, client_ip)
            now = time.time()
            rec = LOGIN_FAILURES.get(fail_key)
            if rec and rec["locked_until"] > now:
                wait_sec = int(rec["locked_until"] - now) + 1
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": f"密码错误次数过多，请 {wait_sec} 秒后再试"})
                return

            with get_conn() as conn:
                row = conn.execute(
                    "SELECT user_id, username, password_hash, real_name, role, phone, address FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
                matched, needs_upgrade = verify_password(password, row["password_hash"]) if row else (False, False)
                if not row or not matched:
                    cur_count = (rec["count"] + 1) if rec and rec["locked_until"] <= now else 1
                    locked_until = now + LOCK_DURATION_SECONDS if cur_count >= MAX_LOGIN_ATTEMPTS else 0
                    LOGIN_FAILURES[fail_key] = {"count": cur_count, "locked_until": locked_until}
                    if locked_until:
                        self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "连续输错 5 次密码，账号已临时锁定 5 分钟"})
                    else:
                        left = MAX_LOGIN_ATTEMPTS - cur_count
                        self.send_json(HTTPStatus.UNAUTHORIZED, {"error": f"账号或密码错误（还剩 {left} 次尝试机会）"})
                    return

                LOGIN_FAILURES.pop(fail_key, None)
                if needs_upgrade:
                    conn.execute("UPDATE users SET password_hash = ? WHERE user_id = ?", (hash_password(password), row["user_id"]))
                    conn.commit()

            user_info = {
                "user_id": row["user_id"],
                "username": row["username"],
                "real_name": row["real_name"],
                "role": row["role"],
                "phone": row["phone"],
                "address": row["address"],
            }
            token = secrets.token_hex(24)
            SESSIONS[token] = {"user": user_info, "expires_at": now + SESSION_TTL_SECONDS}
            self.send_json(HTTPStatus.OK, {"token": token, "user": user_info})
            return

        if path == "/api/change-password":
            user = self.require_auth()
            if not user:
                return
            old_pwd = str(data.get("old_password", "")).strip()
            new_pwd = str(data.get("new_password", "")).strip()
            if not old_pwd or len(new_pwd) < 6:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "请输入原密码，且新密码长度不能少于 6 位"})
                return
            with get_conn() as conn:
                row = conn.execute("SELECT password_hash FROM users WHERE user_id = ?", (user["user_id"],)).fetchone()
                matched, _ = verify_password(old_pwd, row["password_hash"]) if row else (False, False)
                if not matched:
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "原密码不正确"})
                    return
                conn.execute("UPDATE users SET password_hash = ? WHERE user_id = ?", (hash_password(new_pwd), user["user_id"]))
                conn.commit()
            self.send_json(HTTPStatus.OK, {"message": "密码修改成功"})
            return

        if path == "/api/logout":
            auth_header = self.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                SESSIONS.pop(auth_header[7:].strip(), None)
            self.send_json(HTTPStatus.OK, {"message": "已退出登录"})
            return

        if path == "/api/register":
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", "")).strip()
            real_name = str(data.get("real_name", "")).strip()
            phone = str(data.get("phone", "")).strip()
            address = str(data.get("address", "校内/市区自送")).strip() or "校内/市区自送"
            if not username or not password or not real_name or not phone:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "用户名、密码、姓名和联系电话均为必填项"})
                return
            if len(password) < 6:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "密码长度不能少于 6 位"})
                return
            try:
                with get_conn() as conn:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, real_name, role, phone, address) VALUES (?, ?, ?, 'owner', ?, ?)",
                        (username, hash_password(password), real_name, phone, address),
                    )
                    conn.commit()
                self.send_json(HTTPStatus.CREATED, {"message": "宠主账号注册成功，请登录"})
            except sqlite3.IntegrityError:
                self.send_json(HTTPStatus.CONFLICT, {"error": f"用户名 {username} 已存在"})
            return

        if path == "/api/zones":
            admin = self.require_admin()
            if not admin:
                return
            err = self._validate_zone_payload(data)
            if err:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": err})
                return
            try:
                with get_conn() as conn:
                    cur = conn.execute(
                        """
                        INSERT INTO kennel_zones (zone_name, pet_type, daily_price, capacity, available_slots, facilities)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            data["zone_name"].strip(),
                            data["pet_type"].strip(),
                            float(data["daily_price"]),
                            int(data["capacity"]),
                            int(data["available_slots"]),
                            str(data.get("facilities", "")).strip(),
                        ),
                    )
                    conn.commit()
                self.send_json(HTTPStatus.CREATED, {"zone_id": cur.lastrowid, "message": "寄养分区添加成功"})
            except sqlite3.IntegrityError:
                self.send_json(HTTPStatus.CONFLICT, {"error": f"分区名称 '{data['zone_name']}' 已存在"})
            return

        if path == "/api/pets":
            user = self.require_auth()
            if not user:
                return
            err = self._validate_pet_payload(data)
            if err:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": err})
                return
            owner_id = int(data["owner_id"]) if (user["role"] == "admin" and data.get("owner_id")) else user["user_id"]
            try:
                with get_conn() as conn:
                    cur = conn.execute(
                        """
                        INSERT INTO pets
                            (pet_code, pet_name, species, breed, owner_id, age_months, weight_kg, vaccine_status, checkup_date, health_notes)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            data["pet_code"].strip(),
                            data["pet_name"].strip(),
                            data["species"].strip(),
                            data["breed"].strip(),
                            owner_id,
                            int(data["age_months"]),
                            float(data["weight_kg"]),
                            data.get("vaccine_status", "已接种"),
                            data["checkup_date"].strip(),
                            str(data.get("health_notes", "")).strip(),
                        ),
                    )
                    conn.commit()
                self.send_json(HTTPStatus.CREATED, {"pet_id": cur.lastrowid, "message": "宠物健康档案创建成功"})
            except sqlite3.IntegrityError as e:
                self.send_json(HTTPStatus.CONFLICT, {"error": f"档案编号重复或所属主人不存在: {e}"})
            return

        if path == "/api/orders":
            user = self.require_auth()
            if not user:
                return
            try:
                pet_id = int(data.get("pet_id", 0))
                zone_id = int(data.get("zone_id", 0))
            except (TypeError, ValueError):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "宠物和寄养分区选择无效"})
                return
            checkin_date = str(data.get("checkin_date", "")).strip()
            checkout_date = str(data.get("checkout_date", "")).strip()
            care_package = str(data.get("care_package", "基础寄养")).strip()
            remark = str(data.get("remark", "")).strip()

            if pet_id <= 0 or zone_id <= 0 or not checkin_date or not checkout_date:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "宠物、分区、入住日期和离店日期均为必填项"})
                return
            if checkout_date < checkin_date:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "预计离店日期不能早于入住日期"})
                return
            if care_package not in PACKAGE_EXTRA:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "护理套餐不合法"})
                return

            d1 = datetime.strptime(checkin_date, "%Y-%m-%d")
            d2 = datetime.strptime(checkout_date, "%Y-%m-%d")
            days = max(1, (d2 - d1).days)

            with get_conn() as conn:
                pet = conn.execute("SELECT pet_id, owner_id, species FROM pets WHERE pet_id = ?", (pet_id,)).fetchone()
                if not pet:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "所选宠物档案不存在"})
                    return
                if user["role"] != "admin" and pet["owner_id"] != user["user_id"]:
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "仅可为自己的宠物预约寄养"})
                    return
                zone = conn.execute(
                    "SELECT zone_id, zone_name, daily_price, available_slots FROM kennel_zones WHERE zone_id = ?",
                    (zone_id,),
                ).fetchone()
                if not zone:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "所选寄养分区不存在"})
                    return
                if zone["available_slots"] <= 0:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"分区「{zone['zone_name']}」当前已满房"})
                    return

                total_fee = round(days * float(zone["daily_price"]) + PACKAGE_EXTRA[care_package], 2)
                cur = conn.execute(
                    """
                    INSERT INTO boarding_orders
                        (user_id, pet_id, zone_id, checkin_date, checkout_date, care_package, total_fee, order_status, remark)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                    """,
                    (pet["owner_id"], pet_id, zone_id, checkin_date, checkout_date, care_package, total_fee, remark),
                )
                conn.commit()
            self.send_json(HTTPStatus.CREATED, {
                "order_id": cur.lastrowid,
                "total_fee": total_fee,
                "message": f"寄养预约已提交（预计 {days} 天，费用 ¥{total_fee:.2f}），等待管理员确认入住",
            })
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "API 接口不存在"})

    # ---------------- API PUT ----------------
    def handle_api_put(self, path: str) -> None:
        try:
            data = self.read_json_body()
        except json.JSONDecodeError:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "请求体不是有效的 JSON"})
            return

        if path.startswith("/api/zones/"):
            admin = self.require_admin()
            if not admin:
                return
            try:
                zone_id = int(path.split("/")[-1])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的分区ID"})
                return
            err = self._validate_zone_payload(data)
            if err:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": err})
                return
            try:
                with get_conn() as conn:
                    cur = conn.execute(
                        """
                        UPDATE kennel_zones
                        SET zone_name = ?, pet_type = ?, daily_price = ?, capacity = ?, available_slots = ?, facilities = ?
                        WHERE zone_id = ?
                        """,
                        (
                            data["zone_name"].strip(),
                            data["pet_type"].strip(),
                            float(data["daily_price"]),
                            int(data["capacity"]),
                            int(data["available_slots"]),
                            str(data.get("facilities", "")).strip(),
                            zone_id,
                        ),
                    )
                    conn.commit()
                if cur.rowcount == 0:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "分区不存在"})
                    return
                self.send_json(HTTPStatus.OK, {"message": "寄养分区信息已更新"})
            except sqlite3.IntegrityError:
                self.send_json(HTTPStatus.CONFLICT, {"error": f"分区名称 '{data['zone_name']}' 已存在"})
            return

        if path.startswith("/api/pets/"):
            user = self.require_auth()
            if not user:
                return
            try:
                pet_id = int(path.split("/")[-1])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的宠物ID"})
                return
            err = self._validate_pet_payload(data)
            if err:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": err})
                return
            with get_conn() as conn:
                existing = conn.execute("SELECT owner_id FROM pets WHERE pet_id = ?", (pet_id,)).fetchone()
                if not existing:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "宠物档案不存在"})
                    return
                if user["role"] != "admin" and existing["owner_id"] != user["user_id"]:
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "无权修改他人宠物档案"})
                    return
                owner_id = int(data["owner_id"]) if (user["role"] == "admin" and data.get("owner_id")) else existing["owner_id"]
                try:
                    conn.execute(
                        """
                        UPDATE pets
                        SET pet_code = ?, pet_name = ?, species = ?, breed = ?, owner_id = ?,
                            age_months = ?, weight_kg = ?, vaccine_status = ?, checkup_date = ?, health_notes = ?
                        WHERE pet_id = ?
                        """,
                        (
                            data["pet_code"].strip(),
                            data["pet_name"].strip(),
                            data["species"].strip(),
                            data["breed"].strip(),
                            owner_id,
                            int(data["age_months"]),
                            float(data["weight_kg"]),
                            data.get("vaccine_status", "已接种"),
                            data["checkup_date"].strip(),
                            str(data.get("health_notes", "")).strip(),
                            pet_id,
                        ),
                    )
                    conn.commit()
                except sqlite3.IntegrityError as e:
                    self.send_json(HTTPStatus.CONFLICT, {"error": f"修改失败（编号重复或约束冲突）: {e}"})
                    return
            self.send_json(HTTPStatus.OK, {"message": "宠物档案已更新"})
            return

        if path.startswith("/api/orders/") and path.endswith("/approve"):
            admin = self.require_admin()
            if not admin:
                return
            try:
                order_id = int(path.split("/")[-2])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的订单ID"})
                return
            action = str(data.get("action", "boarding")).strip()
            remark = str(data.get("remark", "")).strip()
            if action not in ("boarding", "cancelled"):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "操作必须为 boarding 或 cancelled"})
                return

            with get_conn() as conn:
                order = conn.execute(
                    "SELECT order_id, zone_id, order_status FROM boarding_orders WHERE order_id = ?",
                    (order_id,),
                ).fetchone()
                if not order:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "订单不存在"})
                    return
                if order["order_status"] != "pending":
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "仅待确认(pending)订单可执行入住或取消"})
                    return

                if action == "boarding":
                    cur = conn.execute(
                        "UPDATE kennel_zones SET available_slots = available_slots - 1 WHERE zone_id = ? AND available_slots > 0",
                        (order["zone_id"],),
                    )
                    if cur.rowcount == 0:
                        self.send_json(HTTPStatus.BAD_REQUEST, {"error": "该分区当前已无空闲房位，无法办理入住"})
                        return

                conn.execute(
                    "UPDATE boarding_orders SET order_status = ?, handled_by = ?, remark = ? WHERE order_id = ?",
                    (action, admin["user_id"], remark or ("已办理入住" if action == "boarding" else "门店取消预约"), order_id),
                )
                conn.commit()
            self.send_json(HTTPStatus.OK, {"message": "办理入住成功，房位已扣减" if action == "boarding" else "订单已取消"})
            return

        if path.startswith("/api/orders/") and path.endswith("/complete"):
            admin = self.require_admin()
            if not admin:
                return
            try:
                order_id = int(path.split("/")[-2])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的订单ID"})
                return
            with get_conn() as conn:
                order = conn.execute(
                    "SELECT order_id, zone_id, order_status FROM boarding_orders WHERE order_id = ?",
                    (order_id,),
                ).fetchone()
                if not order:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "订单不存在"})
                    return
                if order["order_status"] != "boarding":
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "仅寄养中(boarding)订单可办理结清离店"})
                    return

                today = datetime.now().strftime("%Y-%m-%d")
                conn.execute(
                    "UPDATE boarding_orders SET order_status = 'completed', actual_checkout = ?, handled_by = ? WHERE order_id = ?",
                    (today, admin["user_id"], order_id),
                )
                conn.execute(
                    "UPDATE kennel_zones SET available_slots = MIN(capacity, available_slots + 1) WHERE zone_id = ?",
                    (order["zone_id"],),
                )
                conn.commit()
            self.send_json(HTTPStatus.OK, {"message": "已办理结清离店，寄养房位已释放"})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "API 接口不存在"})

    # ---------------- API DELETE ----------------
    def handle_api_delete(self, path: str) -> None:
        if path.startswith("/api/zones/"):
            admin = self.require_admin()
            if not admin:
                return
            try:
                zone_id = int(path.split("/")[-1])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的分区ID"})
                return
            try:
                with get_conn() as conn:
                    cur = conn.execute("DELETE FROM kennel_zones WHERE zone_id = ?", (zone_id,))
                    conn.commit()
                if cur.rowcount == 0:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "分区不存在"})
                    return
                self.send_json(HTTPStatus.OK, {"message": "寄养分区已删除"})
            except sqlite3.IntegrityError:
                self.send_json(HTTPStatus.CONFLICT, {"error": "该分区存在历史寄养订单，受外键约束保护不可删除"})
            return

        if path.startswith("/api/pets/"):
            user = self.require_auth()
            if not user:
                return
            try:
                pet_id = int(path.split("/")[-1])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的宠物ID"})
                return
            with get_conn() as conn:
                pet = conn.execute("SELECT owner_id FROM pets WHERE pet_id = ?", (pet_id,)).fetchone()
                if not pet:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "宠物档案不存在"})
                    return
                if user["role"] != "admin" and pet["owner_id"] != user["user_id"]:
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "无权删除他人宠物档案"})
                    return
                try:
                    conn.execute("DELETE FROM pets WHERE pet_id = ?", (pet_id,))
                    conn.commit()
                except sqlite3.IntegrityError:
                    self.send_json(HTTPStatus.CONFLICT, {"error": "该宠物存在寄养订单记录，受外键约束保护不可删除"})
                    return
            self.send_json(HTTPStatus.OK, {"message": "宠物档案已删除"})
            return

        if path.startswith("/api/orders/"):
            user = self.require_auth()
            if not user:
                return
            try:
                order_id = int(path.split("/")[-1])
            except ValueError:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "无效的订单ID"})
                return
            with get_conn() as conn:
                order = conn.execute(
                    "SELECT user_id, order_status FROM boarding_orders WHERE order_id = ?",
                    (order_id,),
                ).fetchone()
                if not order:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "订单不存在"})
                    return
                if user["role"] != "admin":
                    if order["user_id"] != user["user_id"] or order["order_status"] != "pending":
                        self.send_json(HTTPStatus.FORBIDDEN, {"error": "宠主仅可撤销自己处于待确认状态的预约"})
                        return
                elif order["order_status"] == "boarding":
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "寄养中订单不可直接删除，请先办理离店结算"})
                    return
                conn.execute("DELETE FROM boarding_orders WHERE order_id = ?", (order_id,))
                conn.commit()
            self.send_json(HTTPStatus.OK, {"message": "寄养订单已撤销/删除"})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "API 接口不存在"})

    @staticmethod
    def _validate_zone_payload(data: dict):
        if not str(data.get("zone_name", "")).strip():
            return "分区名称不能为空"
        if data.get("pet_type") not in ("猫", "犬", "通用"):
            return "适用宠物类型必须为 猫、犬 或 通用"
        try:
            price = float(data["daily_price"])
            cap = int(data["capacity"])
            avail = int(data["available_slots"])
        except (KeyError, TypeError, ValueError):
            return "单价、容量和空闲房位必须为有效数字"
        if price < 0 or cap <= 0 or avail < 0 or avail > cap:
            return "单价不能为负，容量须大于 0，空闲房位须在 0 到总容量之间"
        return None

    @staticmethod
    def _validate_pet_payload(data: dict):
        for f in ("pet_code", "pet_name", "breed", "checkup_date"):
            if not str(data.get(f, "")).strip():
                return f"字段 {f} 不能为空"
        if data.get("species") not in ("猫", "犬", "异宠"):
            return "物种类别必须为 猫、犬 或 异宠"
        try:
            age = int(data["age_months"])
            weight = float(data["weight_kg"])
        except (KeyError, TypeError, ValueError):
            return "年龄和体重必须为有效数字"
        if age < 0 or weight <= 0:
            return "年龄不能为负且体重必须大于 0"
        return None


def main():
    import socket

    init_database()
    host = "0.0.0.0"
    port = int(os.environ.get("PORT", 8000))
    server = ThreadingHTTPServer((host, port), PetCareHandler)
    print(f"[PetCare] 本地访问: http://127.0.0.1:{port}/login.html")
    try:
        ips = [
            ip
            for ip in socket.gethostbyname_ex(socket.gethostname())[2]
            if not ip.startswith("127.") and not ip.startswith("198.18.")
        ]
        for ip in ips:
            print(f"[PetCare] 局域网访问: http://{ip}:{port}/login.html")
    except Exception:
        pass
    print("[PetCare] 按 Ctrl+C 停止服务")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[PetCare] 服务已停止")
        server.server_close()


if __name__ == "__main__":
    main()
