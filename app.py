import base64, hashlib, hmac, html, os, random, re, secrets, sqlite3, time, unicodedata
from datetime import datetime
from urllib.parse import quote

import pandas as pd
import streamlit as st

st.set_page_config("Bếp Nhà Mình", "🍜", layout="wide")

# ============ CẤU HÌNH ============
OWNER = dict(bank="VCB", label="Vietcombank", acc="9934774656", name="NGUYEN QUOC VIET")
BANKS = ["Vietcombank", "VietinBank", "BIDV", "Agribank", "MB Bank", "Techcombank", "ACB", "VPBank", "TPBank",
         "Sacombank", "VIB", "SHB", "HDBank", "OCB", "MSB", "SeABank", "Eximbank", "LPBank", "Nam A Bank", "Ví MoMo / ZaloPay"]
CATS = ["Món chính", "Ăn vặt", "Đồ uống", "Tráng miệng"]
STAT = ["Chờ thanh toán", "Chờ xác nhận", "Đang nấu", "Đang giao", "Hoàn tất"]
PROMOS = {"GIAM10": "Giảm 10% (tối đa 30.000đ)", "WELCOME": "Giảm 20.000đ cho đơn từ 100.000đ", "FREESHIP": "Miễn phí giao hàng"}
SHIP, FREE_FROM = 15000, 150000
SEED = [
    ("Phở bò tái", 0, 55000, "🍜", 25, "Nước dùng hầm xương 12 tiếng, bò tái mềm."),
    ("Cơm tấm sườn bì chả", 0, 52000, "🍚", 40, "Sườn nướng mật ong, bì, chả trứng, mỡ hành."),
    ("Bún chả Hà Nội", 0, 50000, "🍲", 15, "Chả nướng than hoa, nước chấm đậm vị."),
    ("Bún bò Huế", 0, 52000, "🍜", 8, "Cay nhẹ sả ớt, giò heo, bò bắp."),
    ("Gỏi cuốn tôm thịt", 1, 35000, "🌯", 120, "4 cuốn tươi mát, tương đậu phộng."),
    ("Chả giò chiên giòn", 1, 40000, "🥟", 30, "6 cuốn vàng giòn, rau sống, nước mắm."),
    ("Bánh mì thịt nướng", 1, 28000, "🥖", 38, "Bánh mì giòn, thịt nướng sả, đồ chua."),
    ("Cánh gà nước mắm", 1, 55000, "🍗", 28, "6 cánh gà chiên, sốt nước mắm tỏi ớt."),
    ("Trà đào cam sả", 2, 39000, "🍑", 18, "Trà thơm, đào miếng, cam tươi, sả."),
    ("Trà sữa trân châu", 2, 35000, "🧋", 28, "Trà đậm vị, sữa béo, trân châu dẻo."),
    ("Cà phê sữa đá", 2, 29000, "☕", 30, "Cà phê phin truyền thống, sữa đặc."),
    ("Sinh tố bơ", 2, 42000, "🥑", 95, "Bơ sáp xay mịn, sữa đặc, đá xay."),
    ("Bánh flan caramel", 3, 20000, "🍮", 33, "Flan mềm mịn, caramel đắng nhẹ."),
    ("Chè khúc bạch", 3, 32000, "🍧", 330, "Khúc bạch mềm, nhãn, hạnh nhân, vải."),
]

# ============ DATABASE (SQLite) ============
@st.cache_resource
def conn():
    c = sqlite3.connect("bep.db", check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, phone TEXT,
        salt TEXT, pw TEXT, role TEXT DEFAULT 'user', fails INT DEFAULT 0, locked REAL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT, cat TEXT, price INT, emoji TEXT,
        hue INT, descr TEXT, active INT DEFAULT 1);
    CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, uid INT, ts REAL, items TEXT, total INT, mode TEXT,
        addr TEXT, pay TEXT, bank TEXT, note TEXT, status TEXT);""")
    if not c.execute("SELECT 1 FROM products").fetchone():
        c.executemany("INSERT INTO products(name,cat,price,emoji,hue,descr) VALUES(?,?,?,?,?,?)",
                      [(n, CATS[k], p, e, h, d) for n, k, p, e, h, d in SEED])
    c.commit()
    return c

def q(sql, a=(), one=False, w=False):
    cur = conn().execute(sql, a)
    if w:
        conn().commit()
        return cur
    return cur.fetchone() if one else cur.fetchall()

# ============ BẢO MẬT ============
def hp(pw, salt):  # PBKDF2-HMAC-SHA256, 200k vòng, salt ngẫu nhiên mỗi người
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()

def add_user(email, name, phone, pw, role="user"):
    salt = secrets.token_hex(16)
    q("INSERT INTO users(email,name,phone,salt,pw,role) VALUES(?,?,?,?,?,?)", (email, name, phone, salt, hp(pw, salt), role), w=True)

def register(email, name, phone, pw):
    email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email): return "Email không hợp lệ"
    if len(name.strip()) < 2: return "Vui lòng nhập họ tên"
    if not re.fullmatch(r"0\d{9}", phone.strip()): return "Số điện thoại phải gồm 10 số, bắt đầu bằng 0"
    if len(pw) < 8 or not re.search(r"\d", pw) or not re.search(r"[A-Za-z]", pw): return "Mật khẩu tối thiểu 8 ký tự, gồm chữ và số"
    if q("SELECT 1 FROM users WHERE email=?", (email,), one=True): return "Email đã được đăng ký"
    add_user(email, name.strip(), phone.strip(), pw)

def login(email, pw):  # khoá 5 phút sau 5 lần sai (chống dò mật khẩu)
    u = q("SELECT * FROM users WHERE email=?", (email.strip().lower(),), one=True)
    if not u: hp(pw, "00" * 16); return None, "Sai email hoặc mật khẩu"
    if u["locked"] > time.time(): return None, f"Tài khoản bị khoá tạm, thử lại sau {int(u['locked'] - time.time()) // 60 + 1} phút"
    if hmac.compare_digest(hp(pw, u["salt"]), u["pw"]):
        q("UPDATE users SET fails=0 WHERE id=?", (u["id"],), w=True)
        return dict(id=u["id"], name=u["name"], phone=u["phone"], role=u["role"]), None
    f = u["fails"] + 1
    q("UPDATE users SET fails=?, locked=? WHERE id=?", (0 if f >= 5 else f, time.time() + 300 if f >= 5 else 0, u["id"]), w=True)
    return None, "Sai email hoặc mật khẩu"

try:  # tài khoản admin lấy từ Secrets, không ghi cứng trong code
    ae, ap = st.secrets["ADMIN_EMAIL"], st.secrets["ADMIN_PASSWORD"]
    if not q("SELECT 1 FROM users WHERE email=?", (ae.lower(),), one=True): add_user(ae.lower(), "Chủ quán", "0000000000", ap, "admin")
except Exception:
    pass

# ============ TIỆN ÍCH ============
e = lambda s: html.escape(str(s))
vnd = lambda n: f"{int(n):,}".replace(",", ".") + "đ"
norm = lambda s: unicodedata.normalize("NFD", s.lower().replace("đ", "d")).encode("ascii", "ignore").decode()

@st.cache_data
def img(pid, emoji, hue):  # có ảnh thật images/<id>.jpg thì dùng, không thì vẽ ảnh minh hoạ
    f = f"images/{pid}.jpg"
    if os.path.exists(f):
        return "data:image/jpeg;base64," + base64.b64encode(open(f, "rb").read()).decode()
    svg = (f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 400 300'><rect width='400' height='300' fill='hsl({hue},90%,80%)'/>"
           f"<circle cx='340' cy='50' r='100' fill='hsl({hue},90%,70%)'/><circle cx='40' cy='280' r='90' fill='hsl({hue},80%,89%)'/>"
           f"<text x='200' y='195' font-size='130' text-anchor='middle'>{emoji}</text></svg>")
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()

S = st.session_state
S.setdefault("cart", {}); S.setdefault("user", None); S.setdefault("chat", [])

st.markdown("""<style>
@import url('https://fonts.googleapis.com/css2?family=Baloo+2:wght@700;800&display=swap');
h1,h2,h3{font-family:'Baloo 2',sans-serif!important;letter-spacing:-.5px}
.stButton>button,.stDownloadButton>button{border:2.5px solid #17130f;border-radius:14px;box-shadow:3px 3px 0 #17130f;font-weight:700}
.stButton>button:active{transform:translate(2px,2px);box-shadow:none}
.hero{background:#ff3d2e;color:#fff;border:2.5px solid #17130f;box-shadow:7px 7px 0 #17130f;border-radius:24px;padding:26px;margin-bottom:18px}
.hero h1{color:#fff;font-size:clamp(32px,6vw,58px);text-transform:uppercase;line-height:1;margin:0 0 8px}
.hero mark{background:#ffc931;color:#17130f;padding:0 10px;border-radius:10px;border:2.5px solid #17130f}
.card{background:#fffdf5;border:2.5px solid #17130f;border-radius:18px;box-shadow:4px 4px 0 #17130f;overflow:hidden;margin-top:8px}
.card img{width:100%;display:block;border-bottom:2.5px solid #17130f}
.card .in{padding:10px 14px}.card p{margin:2px 0;color:#6f6455;font-size:13px;min-height:36px}
.card .pr{font-family:'Baloo 2';font-size:21px;font-weight:800;color:#ff3d2e}
</style>""", unsafe_allow_html=True)

# ============ ĐƠN HÀNG / THANH TOÁN ============
def products(active=True):
    return {p["id"]: p for p in q("SELECT * FROM products" + (" WHERE active=1" if active else ""))}

def totals(P, mode, code):
    sub = sum(P[i]["price"] * n for i, n in S.cart.items() if i in P)
    d = min(sub // 10, 30000) if code == "GIAM10" else 20000 if code == "WELCOME" and sub >= 100000 else 0
    ship = 0 if mode != "Giao tận nơi" or sub >= FREE_FROM or code == "FREESHIP" or not sub else SHIP
    return sub, d, ship, sub - d + ship

def pay_box(o):
    url = (f"https://img.vietqr.io/image/{OWNER['bank']}-{OWNER['acc']}-compact2.png?amount={o['total']}"
           f"&addInfo={quote(o['id'])}&accountName={quote(OWNER['name'])}")
    a, b = st.columns(2)
    a.image(url, caption="Quét bằng app của bất kỳ ngân hàng nào", use_container_width=True)
    b.markdown(f"**Ngân hàng nhận:** {OWNER['label']}  \n**Chủ tài khoản:** {OWNER['name']}")
    b.caption("Số tài khoản"); b.code(OWNER["acc"], language=None)
    b.caption("Số tiền"); b.code(str(o["total"]), language=None)
    b.caption("Nội dung chuyển khoản (giữ nguyên)"); b.code(o["id"], language=None)

def chg(pid, d):
    n = S.cart.get(pid, 0) + d
    S.cart.pop(pid, None) if n <= 0 else S.cart.__setitem__(pid, n)

# ============ TRANG ============
def page_menu():
    st.markdown("<div class='hero'><h1>Đói chưa?<br><mark>Đặt món</mark> là có!</h1>Món Việt nấu mới mỗi ngày · Giao ~30 phút · "
                "Tiền mặt, QR chuyển khoản, quẹt thẻ</div>", unsafe_allow_html=True)
    c1, c2 = st.columns([3, 1])
    s = c1.text_input("Tìm món", placeholder="🔍 Tìm món: phở, trà đào...", label_visibility="collapsed")
    cat = c2.selectbox("Nhóm", ["Tất cả"] + CATS, label_visibility="collapsed")
    rows = [p for p in products().values() if cat in ("Tất cả", p["cat"]) and norm(s) in norm(p["name"] + p["descr"])]
    cols = st.columns(3)
    for i, p in enumerate(rows):
        with cols[i % 3]:
            st.markdown(f"<div class='card'><img src='{img(p['id'], p['emoji'], p['hue'])}'><div class='in'><b>{e(p['name'])}</b>"
                        f"<p>{e(p['descr'])}</p><span class='pr'>{vnd(p['price'])}</span></div></div>", unsafe_allow_html=True)
            if st.button("➕ Thêm vào giỏ", key=f"a{p['id']}", use_container_width=True):
                chg(p["id"], 1); st.toast(f"Đã thêm {p['name']}", icon=p["emoji"])
    if not rows: st.info("Không tìm thấy món phù hợp.")

def page_cart():
    st.header("🛒 Giỏ hàng")
    P = products()
    S.cart = {i: n for i, n in S.cart.items() if i in P}
    if not S.cart:
        r = q("SELECT * FROM orders WHERE id=?", (S.get("last", ""),), one=True)
        if r:
            st.success(f"🎉 Đặt món thành công! Mã đơn **#{r['id']}** (xem tiến độ ở mục Đơn của tôi).")
            if r["status"] == STAT[0]: pay_box(r)
            return
        return st.info("Giỏ hàng trống. Qua mục Thực đơn chọn món nhé!")
    for pid, n in S.cart.items():
        a, b, c, d = st.columns([5, 1, 1, 1])
        a.markdown(f"{P[pid]['emoji']} **{e(P[pid]['name'])}** · {vnd(P[pid]['price'] * n)}")
        b.button("➖", key=f"m{pid}", on_click=chg, args=(pid, -1)); c.markdown(f"**{n}**"); d.button("➕", key=f"p{pid}", on_click=chg, args=(pid, 1))
    code = st.text_input("Mã giảm giá", placeholder="GIAM10 · WELCOME · FREESHIP").strip().upper()
    if code and code not in PROMOS: st.warning("Mã không hợp lệ"); code = ""
    mode = st.radio("Nhận món", ["Giao tận nơi", "Tự đến lấy", "Ăn tại quán"], horizontal=True)
    addr = st.text_input("Địa chỉ giao / số bàn", max_chars=150)
    pay = st.radio("Thanh toán", ["💵 Tiền mặt", "📲 Chuyển khoản QR", "💳 Quẹt thẻ POS khi nhận"], horizontal=True)
    bank = st.selectbox("Ngân hàng của bạn (để quét QR/chuyển nhanh)", BANKS) if "QR" in pay else ""
    note = st.text_input("Ghi chú cho quán", max_chars=120)
    sub, d, ship, total = totals(P, mode, code)
    st.progress(min(1.0, sub / FREE_FROM), text="🛵 Đã đủ freeship!" if sub >= FREE_FROM else f"Mua thêm {vnd(FREE_FROM - sub)} để freeship")
    st.markdown(f"Tạm tính **{vnd(sub)}** · Giảm **−{vnd(d)}** · Phí giao **{vnd(ship)}**")
    st.subheader(f"Tổng: {vnd(total)}")
    if st.button("✅ Đặt món", type="primary", use_container_width=True):
        if not S.user: return st.error("Vui lòng đăng nhập/đăng ký ở thanh bên trước khi đặt món.")
        if mode != "Tự đến lấy" and len(addr.strip()) < 1: return st.error("Vui lòng nhập địa chỉ / số bàn.")
        oid = "BNM" + str(secrets.randbelow(900000) + 100000)
        items = "; ".join(f"{n}x {P[i]['name']}" for i, n in S.cart.items())
        q("INSERT INTO orders VALUES(?,?,?,?,?,?,?,?,?,?,?)", (oid, S.user["id"], time.time(), items, total, mode, addr.strip(), pay, bank, note.strip(),
          STAT[0] if "QR" in pay else STAT[1]), w=True)
        S.cart = {}; S.last = oid; st.balloons(); st.rerun()

def page_orders():
    st.header("🧾 Đơn của tôi")
    if not S.user: return st.info("Đăng nhập để xem đơn hàng.")
    rows = q("SELECT * FROM orders WHERE uid=? ORDER BY ts DESC", (S.user["id"],))
    xu = sum(r["total"] // 10000 for r in rows if r["status"] == STAT[-1])
    st.metric("🏅 Điểm xu (1 xu / 10.000đ, đơn hoàn tất)", xu)
    for r in rows:
        with st.expander(f"#{r['id']} · {vnd(r['total'])} · {r['status']}", expanded=r["id"] == S.get("last")):
            st.write(f"🕒 {datetime.fromtimestamp(r['ts']):%d/%m/%Y %H:%M} · {r['mode']} · {r['pay']}"); st.write(r["items"])
            st.progress(STAT.index(r["status"]) / (len(STAT) - 1) if r["status"] in STAT else 0, text=r["status"])
            if r["status"] == STAT[0]:
                pay_box(r)
                if st.button("Tôi đã chuyển khoản", key=f"ok{r['id']}"):
                    q("UPDATE orders SET status=? WHERE id=?", (STAT[1], r["id"]), w=True); st.rerun()

def bot(m):
    t, P = norm(m), list(products().values())
    if o := re.search(r"bnm\d{6}", t):
        r = q("SELECT status FROM orders WHERE id=?", (o.group().upper(),), one=True)
        return f"Đơn {o.group().upper()}: **{r['status']}**" if r else "Mình không tìm thấy mã đơn này."
    if (n := re.search(r"(\d+)\s*(k|nghin|ngan)?", t)) and re.search(r"\d", t) and re.search(r"ngan sach|budget|co|\dk|tien", t):
        n = int(n.group(1)); n = n * 1000 if n < 1000 else n
        combos = [(a, b) for a in P if a["cat"] in CATS[:2] for b in P if b["cat"] == CATS[2] and a["price"] + b["price"] <= n]
        if not combos: return "Ngân sách hơi thấp, thử từ 50k nhé!"
        a, b = random.choice(combos)
        return f"Combo hợp {vnd(n)}: {a['emoji']} **{a['name']}** + {b['emoji']} **{b['name']}** = {vnd(a['price'] + b['price'])}"
    if re.search(r"ship|giao", t): return f"Phí giao {vnd(SHIP)}, miễn phí từ {vnd(FREE_FROM)} hoặc dùng mã FREESHIP. Giao trung bình ~30 phút."
    if re.search(r"thanh toan|chuyen khoan|qr|the|tien mat", t): return "Có 3 cách: 💵 tiền mặt, 📲 chuyển khoản QR (mọi ngân hàng), 💳 quẹt thẻ POS khi nhận."
    if re.search(r"khuyen mai|ma giam|voucher|uu dai", t): return "Mã đang có:\n" + "\n".join(f"- **{k}**: {v}" for k, v in PROMOS.items())
    if re.search(r"gio|mo cua|dia chi", t): return "Quán mở 07:00–22:00 mỗi ngày."
    if re.search(r"goi y|an gi|ngon|ban chay", t):
        p = random.choice(P); return f"Hôm nay thử {p['emoji']} **{p['name']}** ({vnd(p['price'])}) nhé: {p['descr']}"
    return "Mình giúp được: gợi ý món, combo theo ngân sách (VD: *tôi có 100k*), phí ship, thanh toán, mã giảm giá, tra đơn (gửi mã BNM123456)."

def page_chat():
    st.header("🤖 Trợ lý Bếp Nhà Mình")
    for r, m in S.chat:
        st.chat_message(r).markdown(m)
    if m := st.chat_input("Hỏi gì cũng được: 'tôi có 100k', 'ship bao nhiêu'..."):
        S.chat += [("user", m), ("assistant", bot(m[:200]))]; st.rerun()

def page_admin():
    st.header("🛠️ Quản trị")
    t1, t2, t3 = st.tabs(["Đơn hàng", "Doanh thu", "Thực đơn"])
    df = pd.DataFrame([dict(r) for r in q("SELECT * FROM orders ORDER BY ts DESC")])
    with t1:
        if df.empty: st.info("Chưa có đơn.")
        else:
            df["Thời gian"] = pd.to_datetime(df.ts, unit="s")
            st.dataframe(df[["id", "Thời gian", "items", "total", "mode", "pay", "bank", "status"]], use_container_width=True)
            c1, c2 = st.columns(2); oid = c1.selectbox("Mã đơn", df.id); st_ = c2.selectbox("Trạng thái", STAT)
            if st.button("Cập nhật"): q("UPDATE orders SET status=? WHERE id=?", (st_, oid), w=True); st.rerun()
            st.download_button("⬇️ Sao lưu đơn (CSV)", df.to_csv(index=False).encode("utf-8-sig"), "orders.csv")
    with t2:
        done = df[df.status == STAT[-1]] if not df.empty else df
        c1, c2 = st.columns(2); c1.metric("Đơn hoàn tất", len(done)); c2.metric("Doanh thu", vnd(done.total.sum() if len(done) else 0))
        if len(done): st.bar_chart(done.groupby(pd.to_datetime(done.ts, unit="s").dt.date).total.sum())
    with t3:
        pdf = pd.DataFrame([dict(r) for r in q("SELECT id,name,price,active FROM products")])
        ed = st.data_editor(pdf, disabled=["id"], use_container_width=True)
        if st.button("Lưu thay đổi"):
            for _, r in ed.iterrows(): q("UPDATE products SET name=?,price=?,active=? WHERE id=?", (str(r["name"]), int(r["price"]), int(r["active"]), int(r["id"])), w=True)
            st.success("Đã lưu")
        with st.form("new"):
            c = st.columns(4); n = c[0].text_input("Tên món"); k = c[1].selectbox("Nhóm", CATS); pr = c[2].number_input("Giá", 0, 1_000_000, 30000, 1000); em = c[3].text_input("Emoji", "🍽️")
            if st.form_submit_button("Thêm món") and n.strip():
                q("INSERT INTO products(name,cat,price,emoji,hue,descr) VALUES(?,?,?,?,?,?)", (n.strip(), k, pr, em, random.randint(0, 360), "Món mới của quán"), w=True); st.rerun()
        st.caption("Ảnh thật: đặt file images/<id>.jpg (id ở bảng trên) vào repo.")

# ============ SIDEBAR + ĐIỀU HƯỚNG ============
with st.sidebar:
    st.title("🍜 Bếp Nhà Mình")
    pages = ["🍽️ Thực đơn", "🛒 Giỏ hàng", "🧾 Đơn của tôi", "🤖 Trợ lý"] + (["🛠️ Quản trị"] if S.user and S.user["role"] == "admin" else [])
    page = st.radio("Điều hướng", pages, label_visibility="collapsed")
    badge = st.empty()
    if st.button("🎲 Hôm nay ăn gì?", use_container_width=True):
        p = random.choice(list(products().values())); st.toast(f"Thử {p['name']} ({vnd(p['price'])}) nhé!", icon=p["emoji"])
    st.divider()
    if S.user:
        st.write(f"👋 **{e(S.user['name'])}**")
        if st.button("Đăng xuất"): S.user = None; st.rerun()
    else:
        t1, t2 = st.tabs(["Đăng nhập", "Đăng ký"])
        with t1, st.form("li"):
            em_, pw_ = st.text_input("Email"), st.text_input("Mật khẩu", type="password")
            if st.form_submit_button("Đăng nhập"):
                u, err = login(em_, pw_)
                if u: S.user = u; st.rerun()
                else: st.error(err)
        with t2, st.form("rg"):
            r_ = [st.text_input("Email "), st.text_input("Họ tên"), st.text_input("Số điện thoại"), st.text_input("Mật khẩu (≥8, chữ+số)", type="password")]
            if st.form_submit_button("Tạo tài khoản"):
                err = register(*r_)
                st.error(err) if err else st.success("Đã tạo tài khoản, mời đăng nhập!")

{"🍽️ Thực đơn": page_menu, "🛒 Giỏ hàng": page_cart, "🧾 Đơn của tôi": page_orders, "🤖 Trợ lý": page_chat, "🛠️ Quản trị": page_admin}[page]()
badge.markdown(f"🛒 **{sum(S.cart.values())}** món trong giỏ")
