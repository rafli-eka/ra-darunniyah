import csv
import io
import os
import secrets
from datetime import date, datetime, timedelta
from functools import wraps
from flask import (
    Flask,
    Response,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from db import DB_NAME, get_db, init_db
from security import (
    RateLimiter,
    get_client_ip,
    load_secret_key,
    terapkan_header_keamanan,
    validasi_gambar_asli,
)

app = Flask(__name__)

# Mode produksi otomatis aktif di Vercel atau jika FLASK_ENV=production
IS_VERCEL = os.environ.get("VERCEL") == "1"
IS_PRODUCTION = os.environ.get("FLASK_ENV") == "production" or IS_VERCEL

app.secret_key = load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

UPLOAD_FOLDER = "/tmp/uploads" if IS_VERCEL else os.path.join("static", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # Maksimal 5 MB
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

POSISI_FOTO_VALID = {"object-center", "object-top", "object-bottom"}
URUTAN_SLOT_FOTO = ("foto_hero", "foto_guru", "foto_pendiri", "foto_ketua", "foto_kepala")
DEFAULT_FOTO_UTAMA = {
    "foto_hero": ("wisuda-ra.jpeg", "object-center"),
    "foto_guru": ("guru-ra.jpeg", "object-top"),
    "foto_pendiri": (None, "object-top"),
    "foto_ketua": (None, "object-top"),
    "foto_kepala": (None, "object-top"),
}

# Jalankan inisialisasi database saat aplikasi dimulai
init_db()

rate_limiter = RateLimiter()


# ==========================================
# KEAMANAN: CSRF, CONTEXT & HTTP HEADERS
# ==========================================

def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.context_processor
def inject_security_helpers():
    ppdb_baru = 0
    if "user_id" in session:
        try:
            conn = get_db()
            ppdb_baru = conn.execute(
                "SELECT COUNT(*) FROM siswa WHERE status = 'Calon'"
            ).fetchone()[0]
            conn.close()
        except Exception:
            ppdb_baru = 0
    return {
        "csrf_token": get_csrf_token,
        "jumlah_ppdb_baru": ppdb_baru,
    }


@app.before_request
def validasi_csrf():
    if request.method == "POST":
        token_sesi = session.get("csrf_token")
        token_form = request.form.get("csrf_token")
        if not token_sesi or not token_form or not secrets.compare_digest(token_sesi, token_form):
            flash("Sesi keamanan formulir tidak valid atau kedaluwarsa. Silakan ulangi kembali.", "error")
            return redirect(request.referrer or url_for("index"))


@app.after_request
def tambah_header_keamanan(response):
    return terapkan_header_keamanan(response, is_production=IS_PRODUCTION)


# ==========================================
# FILTER TEMPLATE, DEKORATOR & HELPER
# ==========================================

@app.template_filter("rupiah")
def format_rupiah(angka):
    try:
        angka = int(angka or 0)
        return f"Rp {angka:,.0f}".replace(",", ".")
    except (ValueError, TypeError):
        return "Rp 0"


@app.template_filter("wa_link")
def format_wa_link(nomor):
    angka = "".join(ch for ch in str(nomor or "") if ch.isdigit())
    if angka.startswith("0"):
        angka = "62" + angka[1:]
    return f"https://wa.me/{angka}"


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu untuk mengakses portal internal.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if session.get("role") not in roles:
                flash("Anda tidak memiliki izin untuk mengakses halaman tersebut.", "error")
                return redirect(url_for("dashboard"))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def buat_respon_csv(nama_file, header, baris_data):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows(baris_data)
    konten = "\ufeff" + buffer.getvalue()
    return Response(
        konten,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{nama_file}"'},
    )


def ambil_pengaturan_foto(conn):
    baris = conn.execute("SELECT * FROM pengaturan_foto").fetchall()
    return {row["kunci"]: row for row in baris}


# ==========================================
# HALAMAN PUBLIK, UPLOAD & PPDB
# ==========================================

@app.route("/")
def index():
    conn = get_db()
    siswa_aktif = conn.execute(
        "SELECT COUNT(*) FROM siswa WHERE status = 'Aktif'"
    ).fetchone()[0]
    jumlah_guru = conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'guru'"
    ).fetchone()[0]
    daftar_galeri = conn.execute(
        "SELECT * FROM galeri ORDER BY id DESC"
    ).fetchall()
    berita_terbaru = conn.execute(
        "SELECT * FROM berita_galeri ORDER BY tanggal DESC, id DESC LIMIT 6"
    ).fetchall()
    foto_utama = ambil_pengaturan_foto(conn)
    conn.close()

    return render_template(
        "index.html",
        siswa_aktif=siswa_aktif,
        jumlah_guru=jumlah_guru,
        daftar_galeri=daftar_galeri,
        berita_terbaru=berita_terbaru,
        foto_utama=foto_utama,
    )


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_FOLDER, filename)


@app.route("/ppdb", methods=["POST"])
def daftar_ppdb():
    kunci_ppdb = f"ppdb:{get_client_ip(request)}"
    if not rate_limiter.cek_batas(kunci_ppdb, maks_percobaan=5, jendela_detik=600):
        flash("Terlalu banyak percobaan pendaftaran dari perangkat ini. Silakan tunggu 10 menit lagi.", "error")
        return redirect(url_for("index") + "#ppdb")

    nama_lengkap = request.form.get("nama_lengkap", "").strip()
    tempat_lahir = request.form.get("tempat_lahir", "").strip()
    tanggal_lahir = request.form.get("tanggal_lahir", "").strip()
    jenis_kelamin = request.form.get("jenis_kelamin", "").strip()
    kelompok = request.form.get("kelompok", "RA A").strip()
    nama_ortu = request.form.get("nama_ortu", "").strip()
    no_wa = request.form.get("no_wa", "").strip()
    alamat = request.form.get("alamat", "").strip()

    if not nama_lengkap or not nama_ortu or not no_wa:
        flash("Mohon lengkapi nama anak, nama orang tua, dan nomor WhatsApp.", "error")
        return redirect(url_for("index") + "#ppdb")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        """INSERT INTO siswa
           (nama_lengkap, tempat_lahir, tanggal_lahir, jenis_kelamin, kelompok, nama_ortu, no_wa, alamat, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Calon')""",
        (nama_lengkap, tempat_lahir, tanggal_lahir, jenis_kelamin, kelompok, nama_ortu, no_wa, alamat),
    )
    siswa_id = cursor.lastrowid
    conn.commit()
    conn.close()

    rate_limiter.catat(kunci_ppdb)

    no_daftar = f"PPDB-{date.today().year}-{siswa_id:03d}"
    session["ppdb_sukses"] = {
        "no_daftar": no_daftar,
        "nama_lengkap": nama_lengkap,
        "kelompok": kelompok,
        "nama_ortu": nama_ortu,
        "no_wa": no_wa,
    }
    return redirect(url_for("ppdb_sukses"))


@app.route("/ppdb/sukses")
def ppdb_sukses():
    data = session.get("ppdb_sukses")
    if not data:
        return redirect(url_for("index"))

    pesan_wa = (
        f"Assalamu'alaikum Panitia PPDB RA Darunniyah.\n"
        f"Saya ingin mengonfirmasi pendaftaran PPDB online:\n"
        f"- No. Registrasi: {data['no_daftar']}\n"
        f"- Nama Calon Siswa: {data['nama_lengkap']}\n"
        f"- Kelompok: {data['kelompok']}\n"
        f"- Nama Orang Tua: {data['nama_ortu']}\n"
        f"Mohon informasi tahap selanjutnya. Terima kasih."
    )
    return render_template("ppdb_sukses.html", data=data, pesan_wa=pesan_wa)


# ==========================================
# AUTENTIKASI (LOGIN & LOGOUT)
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        ip = get_client_ip(request)
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        kunci_ip = f"login_ip:{ip}"
        kunci_user = f"login_user:{username}"

        if not rate_limiter.cek_batas(kunci_ip, maks_percobaan=10, jendela_detik=300) or \
           not rate_limiter.cek_batas(kunci_user, maks_percobaan=5, jendela_detik=300):
            flash("Terlalu banyak percobaan login gagal. Demi keamanan, tunggu 5 menit lalu coba lagi.", "error")
            return redirect(url_for("login"))

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = ?", (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            rate_limiter.reset(kunci_ip)
            rate_limiter.reset(kunci_user)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["nama"] = user["nama"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["jabatan"] = user["jabatan"]
            session["csrf_token"] = secrets.token_hex(32)
            flash(f"Selamat datang kembali, {user['nama']}!", "success")
            return redirect(url_for("dashboard"))
        else:
            rate_limiter.catat(kunci_ip)
            if username:
                rate_limiter.catat(kunci_user)
            flash("Username atau password salah. Silakan coba lagi.", "error")

    return render_template("login.html")


@app.route("/portal-login")
def login_sementara():
    return redirect(url_for("login"))


@app.route("/logout")
def logout():
    session.clear()
    flash("Anda telah keluar dari portal internal.", "info")
    return redirect(url_for("login"))


# ==========================================
# DASHBOARD INTERNAL
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():
    hari_ini = date.today().isoformat()
    conn = get_db()

    siswa_aktif = conn.execute(
        "SELECT COUNT(*) FROM siswa WHERE status = 'Aktif'"
    ).fetchone()[0]
    calon_ppdb = conn.execute(
        "SELECT COUNT(*) FROM siswa WHERE status = 'Calon'"
    ).fetchone()[0]
    absen_hari_ini = conn.execute(
        "SELECT COUNT(*) FROM absensi_guru WHERE tanggal = ?", (hari_ini,)
    ).fetchone()[0]
    absen_saya = conn.execute(
        "SELECT * FROM absensi_guru WHERE user_id = ? AND tanggal = ?",
        (session["user_id"], hari_ini),
    ).fetchone()

    total_masuk = conn.execute(
        "SELECT COALESCE(SUM(nominal), 0) FROM keuangan WHERE jenis = 'Masuk'"
    ).fetchone()[0]
    total_keluar = conn.execute(
        "SELECT COALESCE(SUM(nominal), 0) FROM keuangan WHERE jenis = 'Keluar'"
    ).fetchone()[0]
    conn.close()

    stats = {
        "siswa_aktif": siswa_aktif,
        "calon_ppdb": calon_ppdb,
        "absen_hari_ini": absen_hari_ini,
        "saldo_kas": total_masuk - total_keluar,
    }

    return render_template(
        "dashboard/home.html",
        active_menu="dashboard",
        stats=stats,
        absen_saya=absen_saya,
        tanggal_hari_ini=hari_ini,
    )


# ==========================================
# MODUL 1: DAFTAR SISWA & PPDB
# ==========================================

@app.route("/dashboard/siswa")
@login_required
def daftar_siswa():
    q = request.args.get("q", "").strip()
    kelompok = request.args.get("kelompok", "").strip()
    status = request.args.get("status", "").strip()

    query = "SELECT * FROM siswa WHERE 1=1"
    params = []

    if q:
        query += " AND (nama_lengkap LIKE ? OR nama_ortu LIKE ? OR nis LIKE ?)"
        kata = f"%{q}%"
        params.extend([kata, kata, kata])
    if kelompok:
        query += " AND kelompok = ?"
        params.append(kelompok)
    if status:
        query += " AND status = ?"
        params.append(status)

    query += " ORDER BY CASE WHEN status = 'Calon' THEN 0 ELSE 1 END, id DESC"

    conn = get_db()
    daftar = conn.execute(query, params).fetchall()
    conn.close()

    return render_template(
        "dashboard/siswa.html",
        active_menu="siswa",
        daftar=daftar,
        filter_q=q,
        filter_kelompok=kelompok,
        filter_status=status,
    )


@app.route("/dashboard/siswa/export")
@login_required
def export_siswa():
    q = request.args.get("q", "").strip()
    kelompok = request.args.get("kelompok", "").strip()
    status = request.args.get("status", "").strip()

    query = "SELECT * FROM siswa WHERE 1=1"
    params = []

    if q:
        query += " AND (nama_lengkap LIKE ? OR nama_ortu LIKE ? OR nis LIKE ?)"
        kata = f"%{q}%"
        params.extend([kata, kata, kata])
    if kelompok:
        query += " AND kelompok = ?"
        params.append(kelompok)
    if status:
        query += " AND status = ?"
        params.append(status)

    query += " ORDER BY kelompok ASC, nama_lengkap ASC"

    conn = get_db()
    daftar = conn.execute(query, params).fetchall()
    conn.close()

    header = [
        "No", "NIS", "Nama Lengkap", "NIK", "Jenis Kelamin",
        "Tempat Lahir", "Tanggal Lahir", "Kelompok",
        "Nama Orang Tua", "No WhatsApp", "Alamat", "Status",
    ]
    baris = [
        [
            idx, s["nis"] or "-", s["nama_lengkap"], s["nik"] or "-",
            s["jenis_kelamin"] or "-", s["tempat_lahir"] or "-",
            s["tanggal_lahir"] or "-", s["kelompok"], s["nama_ortu"],
            s["no_wa"], s["alamat"] or "-", s["status"],
        ]
        for idx, s in enumerate(daftar, start=1)
    ]

    nama_file = f"daftar_siswa_ra_darunniyah_{date.today().isoformat()}.csv"
    return buat_respon_csv(nama_file, header, baris)


@app.route("/dashboard/siswa/tambah", methods=["POST"])
@login_required
@role_required("admin")
def tambah_siswa():
    nis = request.form.get("nis", "").strip()
    nama_lengkap = request.form.get("nama_lengkap", "").strip()
    nik = request.form.get("nik", "").strip()
    tempat_lahir = request.form.get("tempat_lahir", "").strip()
    tanggal_lahir = request.form.get("tanggal_lahir", "").strip()
    jenis_kelamin = request.form.get("jenis_kelamin", "Laki-laki").strip()
    kelompok = request.form.get("kelompok", "RA A").strip()
    nama_ortu = request.form.get("nama_ortu", "").strip()
    no_wa = request.form.get("no_wa", "").strip()
    alamat = request.form.get("alamat", "").strip()
    status = request.form.get("status", "Aktif").strip()

    if not nama_lengkap or not nama_ortu or not no_wa:
        flash("Nama siswa, nama orang tua, dan nomor WhatsApp wajib diisi.", "error")
        return redirect(url_for("daftar_siswa"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        """INSERT INTO siswa
           (nis, nama_lengkap, nik, tempat_lahir, tanggal_lahir, jenis_kelamin, kelompok, nama_ortu, no_wa, alamat, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (nis, nama_lengkap, nik, tempat_lahir, tanggal_lahir, jenis_kelamin, kelompok, nama_ortu, no_wa, alamat, status),
    )

    if not nis and status == "Aktif":
        siswa_id = cursor.lastrowid
        nis_baru = f"{date.today().year}{siswa_id:03d}"
        cursor.execute("UPDATE siswa SET nis = ? WHERE id = ?", (nis_baru, siswa_id))

    conn.commit()
    conn.close()

    flash(f"Data siswa {nama_lengkap} berhasil ditambahkan.", "success")
    return redirect(url_for("daftar_siswa"))


@app.route("/dashboard/siswa/terima/<int:siswa_id>", methods=["POST"])
@login_required
@role_required("admin")
def terima_ppdb(siswa_id):
    conn = get_db()
    siswa = conn.execute("SELECT * FROM siswa WHERE id = ?", (siswa_id,)).fetchone()
    if siswa:
        nis_baru = siswa["nis"] or f"{date.today().year}{siswa_id:03d}"
        conn.execute(
            "UPDATE siswa SET status = 'Aktif', nis = ? WHERE id = ?",
            (nis_baru, siswa_id),
        )
        conn.commit()
        flash(f"Pendaftar {siswa['nama_lengkap']} resmi diterima menjadi Siswa Aktif (NIS: {nis_baru}).", "success")
    conn.close()
    return redirect(url_for("daftar_siswa"))


@app.route("/dashboard/siswa/edit/<int:siswa_id>", methods=["GET", "POST"])
@login_required
@role_required("admin")
def edit_siswa(siswa_id):
    conn = get_db()
    siswa = conn.execute("SELECT * FROM siswa WHERE id = ?", (siswa_id,)).fetchone()
    if not siswa:
        conn.close()
        flash("Data siswa tidak ditemukan.", "error")
        return redirect(url_for("daftar_siswa"))

    if request.method == "POST":
        nis = request.form.get("nis", "").strip()
        nik = request.form.get("nik", "").strip()
        nama_lengkap = request.form.get("nama_lengkap", "").strip()
        tempat_lahir = request.form.get("tempat_lahir", "").strip()
        tanggal_lahir = request.form.get("tanggal_lahir", "").strip()
        jenis_kelamin = request.form.get("jenis_kelamin", "Laki-laki").strip()
        kelompok = request.form.get("kelompok", "RA A").strip()
        nama_ortu = request.form.get("nama_ortu", "").strip()
        no_wa = request.form.get("no_wa", "").strip()
        alamat = request.form.get("alamat", "").strip()
        status = request.form.get("status", "Aktif").strip()

        if not nama_lengkap or not nama_ortu or not no_wa:
            conn.close()
            flash("Nama siswa, nama orang tua, dan nomor WhatsApp wajib diisi.", "error")
            return redirect(url_for("edit_siswa", siswa_id=siswa_id))

        conn.execute(
            """UPDATE siswa
               SET nis = ?, nik = ?, nama_lengkap = ?, tempat_lahir = ?, tanggal_lahir = ?,
                   jenis_kelamin = ?, kelompok = ?, nama_ortu = ?, no_wa = ?, alamat = ?, status = ?
               WHERE id = ?""",
            (nis, nik, nama_lengkap, tempat_lahir, tanggal_lahir, jenis_kelamin, kelompok, nama_ortu, no_wa, alamat, status, siswa_id),
        )
        conn.commit()
        conn.close()
        flash(f"Data siswa {nama_lengkap} berhasil diperbarui.", "success")
        return redirect(url_for("daftar_siswa"))

    conn.close()
    return render_template("dashboard/edit_siswa.html", active_menu="siswa", s=siswa)


@app.route("/dashboard/siswa/hapus/<int:siswa_id>", methods=["POST"])
@login_required
@role_required("admin")
def hapus_siswa(siswa_id):
    conn = get_db()
    conn.execute("DELETE FROM siswa WHERE id = ?", (siswa_id,))
    conn.commit()
    conn.close()
    flash("Data siswa berhasil dihapus.", "info")
    return redirect(url_for("daftar_siswa"))


# ==========================================
# MODUL 2: ABSENSI GURU
# ==========================================

@app.route("/dashboard/absensi")
@login_required
@role_required("admin", "guru")
def absensi_guru():
    hari_ini = date.today().isoformat()
    bulan = request.args.get("bulan", date.today().strftime("%Y-%m")).strip()
    user_id = session["user_id"]
    role = session["role"]

    conn = get_db()

    absen_hari_ini = conn.execute(
        "SELECT * FROM absensi_guru WHERE user_id = ? AND tanggal = ?",
        (user_id, hari_ini),
    ).fetchone()

    if role == "admin":
        riwayat = conn.execute(
            """SELECT a.*, u.nama, u.jabatan
               FROM absensi_guru a
               JOIN users u ON a.user_id = u.id
               WHERE a.tanggal LIKE ?
               ORDER BY a.tanggal DESC, a.id DESC""",
            (f"{bulan}%",),
        ).fetchall()

        rekap_guru = conn.execute(
            """SELECT u.nama, u.jabatan,
                      SUM(CASE WHEN a.status = 'Hadir' THEN 1 ELSE 0 END) AS total_hadir,
                      SUM(CASE WHEN a.status = 'Izin' THEN 1 ELSE 0 END) AS total_izin,
                      SUM(CASE WHEN a.status = 'Sakit' THEN 1 ELSE 0 END) AS total_sakit
               FROM users u
               LEFT JOIN absensi_guru a ON u.id = a.user_id AND a.tanggal LIKE ?
               WHERE u.role IN ('admin', 'guru')
               GROUP BY u.id
               ORDER BY u.nama ASC""",
            (f"{bulan}%",),
        ).fetchall()
    else:
        riwayat = conn.execute(
            """SELECT a.*, u.nama, u.jabatan
               FROM absensi_guru a
               JOIN users u ON a.user_id = u.id
               WHERE a.user_id = ? AND a.tanggal LIKE ?
               ORDER BY a.tanggal DESC""",
            (user_id, f"{bulan}%"),
        ).fetchall()
        rekap_guru = []

    conn.close()

    return render_template(
        "dashboard/absensi.html",
        active_menu="absensi",
        hari_ini=hari_ini,
        filter_bulan=bulan,
        absen_hari_ini=absen_hari_ini,
        riwayat=riwayat,
        rekap_guru=rekap_guru,
    )


@app.route("/dashboard/absensi/export")
@login_required
@role_required("admin", "guru")
def export_absensi():
    bulan = request.args.get("bulan", date.today().strftime("%Y-%m")).strip()
    conn = get_db()

    if session["role"] == "admin":
        riwayat = conn.execute(
            """SELECT a.tanggal, u.nama, u.jabatan, a.jam_masuk, a.jam_pulang, a.status, a.keterangan
               FROM absensi_guru a
               JOIN users u ON a.user_id = u.id
               WHERE a.tanggal LIKE ?
               ORDER BY a.tanggal ASC, u.nama ASC""",
            (f"{bulan}%",),
        ).fetchall()
    else:
        riwayat = conn.execute(
            """SELECT a.tanggal, u.nama, u.jabatan, a.jam_masuk, a.jam_pulang, a.status, a.keterangan
               FROM absensi_guru a
               JOIN users u ON a.user_id = u.id
               WHERE a.user_id = ? AND a.tanggal LIKE ?
               ORDER BY a.tanggal ASC""",
            (session["user_id"], f"{bulan}%"),
        ).fetchall()
    conn.close()

    header = ["No", "Tanggal", "Nama Guru", "Jabatan", "Jam Masuk", "Jam Pulang", "Status", "Keterangan"]
    baris = [
        [
            idx, r["tanggal"], r["nama"], r["jabatan"] or "-",
            r["jam_masuk"] or "-", r["jam_pulang"] or "-",
            r["status"], r["keterangan"] or "-",
        ]
        for idx, r in enumerate(riwayat, start=1)
    ]

    nama_file = f"absensi_guru_ra_darunniyah_{bulan}.csv"
    return buat_respon_csv(nama_file, header, baris)


@app.route("/dashboard/absensi/masuk", methods=["POST"])
@login_required
@role_required("admin", "guru")
def absen_masuk():
    hari_ini = date.today().isoformat()
    jam_sekarang = datetime.now().strftime("%H:%M")
    status = request.form.get("status", "Hadir").strip()
    keterangan = request.form.get("keterangan", "").strip()
    user_id = session["user_id"]

    conn = get_db()
    sudah_absen = conn.execute(
        "SELECT id FROM absensi_guru WHERE user_id = ? AND tanggal = ?",
        (user_id, hari_ini),
    ).fetchone()

    if sudah_absen:
        flash("Anda sudah mengisi absensi hari ini.", "info")
    else:
        jam_masuk = jam_sekarang if status == "Hadir" else None
        conn.execute(
            """INSERT INTO absensi_guru (user_id, tanggal, jam_masuk, status, keterangan)
               VALUES (?, ?, ?, ?, ?)""",
            (user_id, hari_ini, jam_masuk, status, keterangan),
        )
        conn.commit()
        flash(f"Absensi hari ini ({status}) berhasil dicatat.", "success")

    conn.close()
    return redirect(url_for("absensi_guru"))


@app.route("/dashboard/absensi/pulang", methods=["POST"])
@login_required
@role_required("admin", "guru")
def absen_pulang():
    hari_ini = date.today().isoformat()
    jam_sekarang = datetime.now().strftime("%H:%M")
    user_id = session["user_id"]

    conn = get_db()
    conn.execute(
        """UPDATE absensi_guru
           SET jam_pulang = ?
           WHERE user_id = ? AND tanggal = ? AND status = 'Hadir'""",
        (jam_sekarang, user_id, hari_ini),
    )
    conn.commit()
    conn.close()

    flash(f"Absen pulang berhasil dicatat pukul {jam_sekarang}. Terima kasih atas pengabdiannya hari ini!", "success")
    return redirect(url_for("absensi_guru"))


# ==========================================
# MODUL 3: JURNAL GURU HARIAN
# ==========================================

@app.route("/dashboard/jurnal")
@login_required
@role_required("admin", "guru")
def jurnal_guru():
    hari_ini = date.today().isoformat()
    bulan = request.args.get("bulan", date.today().strftime("%Y-%m")).strip()
    kelompok = request.args.get("kelompok", "").strip()

    query = """
        SELECT j.*, u.nama AS nama_guru
        FROM jurnal_guru j
        JOIN users u ON j.user_id = u.id
        WHERE j.tanggal LIKE ?
    """
    params = [f"{bulan}%"]

    if session["role"] != "admin":
        query += " AND j.user_id = ?"
        params.append(session["user_id"])

    if kelompok:
        query += " AND j.kelompok = ?"
        params.append(kelompok)

    query += " ORDER BY j.tanggal DESC, j.id DESC"

    conn = get_db()
    daftar_jurnal = conn.execute(query, params).fetchall()
    conn.close()

    return render_template(
        "dashboard/jurnal.html",
        active_menu="jurnal",
        hari_ini=hari_ini,
        filter_bulan=bulan,
        filter_kelompok=kelompok,
        daftar_jurnal=daftar_jurnal,
    )


@app.route("/dashboard/jurnal/tambah", methods=["POST"])
@login_required
@role_required("admin", "guru")
def tambah_jurnal():
    tanggal = request.form.get("tanggal", date.today().isoformat()).strip()
    kelompok = request.form.get("kelompok", "RA A").strip()
    tema = request.form.get("tema", "").strip()
    kegiatan = request.form.get("kegiatan", "").strip()
    catatan = request.form.get("catatan", "").strip()

    try:
        jumlah_hadir = int(request.form.get("jumlah_hadir", 0) or 0)
    except ValueError:
        jumlah_hadir = 0

    if not tema or not kegiatan:
        flash("Tema dan ringkasan kegiatan wajib diisi.", "error")
        return redirect(url_for("jurnal_guru"))

    conn = get_db()
    conn.execute(
        """INSERT INTO jurnal_guru (user_id, tanggal, kelompok, tema, kegiatan, jumlah_hadir, catatan)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (session["user_id"], tanggal, kelompok, tema, kegiatan, jumlah_hadir, catatan),
    )
    conn.commit()
    conn.close()

    flash("Jurnal KBM harian berhasil disimpan.", "success")
    return redirect(url_for("jurnal_guru"))


@app.route("/dashboard/jurnal/edit/<int:jurnal_id>", methods=["GET", "POST"])
@login_required
@role_required("admin", "guru")
def edit_jurnal(jurnal_id):
    conn = get_db()
    jurnal = conn.execute("SELECT * FROM jurnal_guru WHERE id = ?", (jurnal_id,)).fetchone()
    if not jurnal or (session["role"] != "admin" and jurnal["user_id"] != session["user_id"]):
        conn.close()
        flash("Jurnal tidak ditemukan atau Anda tidak memiliki izin mengubahnya.", "error")
        return redirect(url_for("jurnal_guru"))

    if request.method == "POST":
        tanggal = request.form.get("tanggal", jurnal["tanggal"]).strip()
        kelompok = request.form.get("kelompok", "RA A").strip()
        tema = request.form.get("tema", "").strip()
        kegiatan = request.form.get("kegiatan", "").strip()
        catatan = request.form.get("catatan", "").strip()
        try:
            jumlah_hadir = int(request.form.get("jumlah_hadir", 0) or 0)
        except ValueError:
            jumlah_hadir = 0

        if not tema or not kegiatan:
            conn.close()
            flash("Tema dan ringkasan kegiatan wajib diisi.", "error")
            return redirect(url_for("edit_jurnal", jurnal_id=jurnal_id))

        conn.execute(
            """UPDATE jurnal_guru
               SET tanggal = ?, kelompok = ?, tema = ?, kegiatan = ?, jumlah_hadir = ?, catatan = ?
               WHERE id = ?""",
            (tanggal, kelompok, tema, kegiatan, jumlah_hadir, catatan, jurnal_id),
        )
        conn.commit()
        conn.close()
        flash("Jurnal KBM harian berhasil diperbarui.", "success")
        return redirect(url_for("jurnal_guru", bulan=tanggal[:7]))

    conn.close()
    return render_template("dashboard/edit_jurnal.html", active_menu="jurnal", j=jurnal)


@app.route("/dashboard/jurnal/hapus/<int:jurnal_id>", methods=["POST"])
@login_required
@role_required("admin", "guru")
def hapus_jurnal(jurnal_id):
    conn = get_db()
    jurnal = conn.execute("SELECT * FROM jurnal_guru WHERE id = ?", (jurnal_id,)).fetchone()
    if jurnal and (session["role"] == "admin" or jurnal["user_id"] == session["user_id"]):
        conn.execute("DELETE FROM jurnal_guru WHERE id = ?", (jurnal_id,))
        conn.commit()
        flash("Jurnal berhasil dihapus.", "info")
    else:
        flash("Anda tidak memiliki izin menghapus jurnal ini.", "error")
    conn.close()
    return redirect(url_for("jurnal_guru"))


# ==========================================
# MODUL 4: RPM (RENCANA PEMBELAJARAN MINGGUAN)
# ==========================================

@app.route("/dashboard/rpm")
@login_required
@role_required("admin", "guru")
def kelola_rpm():
    kelompok = request.args.get("kelompok", "").strip()
    status = request.args.get("status", "").strip()

    query = """
        SELECT r.*, u.nama AS nama_guru
        FROM rpm r
        JOIN users u ON r.user_id = u.id
        WHERE 1=1
    """
    params = []

    if session["role"] != "admin":
        query += " AND r.user_id = ?"
        params.append(session["user_id"])

    if kelompok:
        query += " AND r.kelompok = ?"
        params.append(kelompok)

    if status:
        query += " AND r.status_validasi = ?"
        params.append(status)

    query += " ORDER BY r.id DESC"

    conn = get_db()
    daftar_rpm = conn.execute(query, params).fetchall()
    conn.close()

    return render_template(
        "dashboard/rpm.html",
        active_menu="rpm",
        daftar_rpm=daftar_rpm,
        filter_kelompok=kelompok,
        filter_status=status,
    )


@app.route("/dashboard/rpm/tambah", methods=["POST"])
@login_required
@role_required("admin", "guru")
def tambah_rpm():
    semester = request.form.get("semester", "Semester 1 (Ganjil)").strip()
    minggu_ke = request.form.get("minggu_ke", "").strip()
    kelompok = request.form.get("kelompok", "RA A").strip()
    topik = request.form.get("topik", "").strip()
    tujuan = request.form.get("tujuan_pembelajaran", "").strip()
    kegiatan = request.form.get("rencana_kegiatan", "").strip()
    alat_bahan = request.form.get("alat_bahan", "").strip()

    if not minggu_ke or not topik or not tujuan or not kegiatan:
        flash("Mohon lengkapi minggu, topik, tujuan pembelajaran, dan rencana kegiatan.", "error")
        return redirect(url_for("kelola_rpm"))

    conn = get_db()
    conn.execute(
        """INSERT INTO rpm
           (user_id, semester, minggu_ke, kelompok, topik, tujuan_pembelajaran, rencana_kegiatan, alat_bahan, status_validasi)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Menunggu')""",
        (session["user_id"], semester, minggu_ke, kelompok, topik, tujuan, kegiatan, alat_bahan),
    )
    conn.commit()
    conn.close()

    flash(f"RPM topik '{topik}' berhasil disimpan.", "success")
    return redirect(url_for("kelola_rpm"))


@app.route("/dashboard/rpm/validasi/<int:rpm_id>", methods=["POST"])
@login_required
@role_required("admin")
def validasi_rpm(rpm_id):
    conn = get_db()
    rpm = conn.execute("SELECT * FROM rpm WHERE id = ?", (rpm_id,)).fetchone()
    if rpm:
        status_baru = "Menunggu" if rpm["status_validasi"] == "Disetujui" else "Disetujui"
        conn.execute(
            "UPDATE rpm SET status_validasi = ? WHERE id = ?",
            (status_baru, rpm_id),
        )
        conn.commit()
        flash(f"Status RPM '{rpm['topik']}' diubah menjadi: {status_baru}.", "success")
    conn.close()
    return redirect(url_for("kelola_rpm"))


@app.route("/dashboard/rpm/edit/<int:rpm_id>", methods=["GET", "POST"])
@login_required
@role_required("admin", "guru")
def edit_rpm(rpm_id):
    conn = get_db()
    rpm = conn.execute("SELECT * FROM rpm WHERE id = ?", (rpm_id,)).fetchone()
    if not rpm or (session["role"] != "admin" and rpm["user_id"] != session["user_id"]):
        conn.close()
        flash("Data RPM tidak ditemukan atau Anda tidak memiliki izin mengubahnya.", "error")
        return redirect(url_for("kelola_rpm"))

    if request.method == "POST":
        semester = request.form.get("semester", "Semester 1 (Ganjil)").strip()
        minggu_ke = request.form.get("minggu_ke", "").strip()
        kelompok = request.form.get("kelompok", "RA A").strip()
        topik = request.form.get("topik", "").strip()
        tujuan = request.form.get("tujuan_pembelajaran", "").strip()
        kegiatan = request.form.get("rencana_kegiatan", "").strip()
        alat_bahan = request.form.get("alat_bahan", "").strip()

        if not minggu_ke or not topik or not tujuan or not kegiatan:
            conn.close()
            flash("Minggu, topik, tujuan, dan rencana kegiatan wajib diisi.", "error")
            return redirect(url_for("edit_rpm", rpm_id=rpm_id))

        conn.execute(
            """UPDATE rpm
               SET semester = ?, minggu_ke = ?, kelompok = ?, topik = ?,
                   tujuan_pembelajaran = ?, rencana_kegiatan = ?, alat_bahan = ?
               WHERE id = ?""",
            (semester, minggu_ke, kelompok, topik, tujuan, kegiatan, alat_bahan, rpm_id),
        )
        conn.commit()
        conn.close()
        flash(f"RPM '{topik}' berhasil diperbarui.", "success")
        return redirect(url_for("kelola_rpm"))

    conn.close()
    return render_template("dashboard/edit_rpm.html", active_menu="rpm", r=rpm)


@app.route("/dashboard/rpm/hapus/<int:rpm_id>", methods=["POST"])
@login_required
@role_required("admin", "guru")
def hapus_rpm(rpm_id):
    conn = get_db()
    rpm = conn.execute("SELECT * FROM rpm WHERE id = ?", (rpm_id,)).fetchone()
    if rpm and (session["role"] == "admin" or rpm["user_id"] == session["user_id"]):
        conn.execute("DELETE FROM rpm WHERE id = ?", (rpm_id,))
        conn.commit()
        flash("Data RPM berhasil dihapus.", "info")
    else:
        flash("Anda tidak memiliki izin menghapus RPM ini.", "error")
    conn.close()
    return redirect(url_for("kelola_rpm"))


@app.route("/dashboard/rpm/cetak/<int:rpm_id>")
@login_required
@role_required("admin", "guru")
def cetak_rpm(rpm_id):
    conn = get_db()
    rpm = conn.execute(
        """SELECT r.*, u.nama AS nama_guru, u.jabatan
           FROM rpm r
           JOIN users u ON r.user_id = u.id
           WHERE r.id = ?""",
        (rpm_id,),
    ).fetchone()
    conn.close()

    if not rpm:
        flash("Data RPM tidak ditemukan.", "error")
        return redirect(url_for("kelola_rpm"))

    return render_template(
        "dashboard/rpm_cetak.html",
        rpm=rpm,
        tanggal_cetak=date.today().strftime("%d-%m-%Y"),
    )


# ==========================================
# MODUL 5: BENDAHARA KEUANGAN & SPP
# ==========================================

@app.route("/dashboard/keuangan")
@login_required
@role_required("admin", "bendahara")
def bendahara_keuangan():
    hari_ini = date.today().isoformat()
    bulan = request.args.get("bulan", date.today().strftime("%Y-%m")).strip()
    jenis = request.args.get("jenis", "").strip()

    conn = get_db()

    masuk_bulan = conn.execute(
        "SELECT COALESCE(SUM(nominal), 0) FROM keuangan WHERE jenis = 'Masuk' AND tanggal LIKE ?",
        (f"{bulan}%",),
    ).fetchone()[0]
    keluar_bulan = conn.execute(
        "SELECT COALESCE(SUM(nominal), 0) FROM keuangan WHERE jenis = 'Keluar' AND tanggal LIKE ?",
        (f"{bulan}%",),
    ).fetchone()[0]

    total_masuk = conn.execute(
        "SELECT COALESCE(SUM(nominal), 0) FROM keuangan WHERE jenis = 'Masuk'"
    ).fetchone()[0]
    total_keluar = conn.execute(
        "SELECT COALESCE(SUM(nominal), 0) FROM keuangan WHERE jenis = 'Keluar'"
    ).fetchone()[0]

    ringkasan = {
        "masuk_bulan": masuk_bulan,
        "keluar_bulan": keluar_bulan,
        "selisih_bulan": masuk_bulan - keluar_bulan,
        "saldo_total": total_masuk - total_keluar,
    }

    daftar_siswa_aktif = conn.execute(
        "SELECT id, nis, nama_lengkap, kelompok, nama_ortu, no_wa FROM siswa WHERE status = 'Aktif' ORDER BY kelompok ASC, nama_lengkap ASC"
    ).fetchall()

    status_spp = conn.execute(
        """SELECT s.id, s.nis, s.nama_lengkap, s.kelompok, s.nama_ortu, s.no_wa,
                  k.id AS id_transaksi, k.nominal AS nominal_spp
           FROM siswa s
           LEFT JOIN keuangan k
             ON k.siswa_id = s.id
            AND k.kategori = 'SPP Bulanan'
            AND k.bulan_spp = ?
           WHERE s.status = 'Aktif'
           ORDER BY s.kelompok ASC, s.nama_lengkap ASC""",
        (bulan,),
    ).fetchall()

    jumlah_lunas = sum(1 for item in status_spp if item["id_transaksi"])
    jumlah_belum_bayar = len(status_spp) - jumlah_lunas

    query = """
        SELECT k.*, s.nama_lengkap AS nama_siswa, s.kelompok
        FROM keuangan k
        LEFT JOIN siswa s ON k.siswa_id = s.id
        WHERE k.tanggal LIKE ?
    """
    params = [f"{bulan}%"]

    if jenis:
        query += " AND k.jenis = ?"
        params.append(jenis)

    query += " ORDER BY k.tanggal DESC, k.id DESC"
    transaksi = conn.execute(query, params).fetchall()

    conn.close()

    return render_template(
        "dashboard/keuangan.html",
        active_menu="keuangan",
        hari_ini=hari_ini,
        filter_bulan=bulan,
        filter_jenis=jenis,
        ringkasan=ringkasan,
        daftar_siswa_aktif=daftar_siswa_aktif,
        status_spp=status_spp,
        jumlah_lunas=jumlah_lunas,
        jumlah_belum_bayar=jumlah_belum_bayar,
        transaksi=transaksi,
    )


@app.route("/dashboard/keuangan/export")
@login_required
@role_required("admin", "bendahara")
def export_keuangan():
    bulan = request.args.get("bulan", date.today().strftime("%Y-%m")).strip()
    jenis = request.args.get("jenis", "").strip()

    query = """
        SELECT k.tanggal, k.jenis, k.kategori, s.nama_lengkap AS nama_siswa, s.kelompok,
               k.bulan_spp, k.nominal, k.keterangan, k.dicatat_oleh
        FROM keuangan k
        LEFT JOIN siswa s ON k.siswa_id = s.id
        WHERE k.tanggal LIKE ?
    """
    params = [f"{bulan}%"]

    if jenis:
        query += " AND k.jenis = ?"
        params.append(jenis)

    query += " ORDER BY k.tanggal ASC, k.id ASC"

    conn = get_db()
    transaksi = conn.execute(query, params).fetchall()
    conn.close()

    header = [
        "No", "Tanggal", "Jenis", "Kategori", "Nama Siswa",
        "Kelompok", "Periode SPP", "Nominal (Rp)", "Keterangan", "Dicatat Oleh",
    ]
    baris = [
        [
            idx, t["tanggal"], t["jenis"], t["kategori"],
            t["nama_siswa"] or "-", t["kelompok"] or "-",
            t["bulan_spp"] or "-", t["nominal"],
            t["keterangan"] or "-", t["dicatat_oleh"] or "-",
        ]
        for idx, t in enumerate(transaksi, start=1)
    ]

    nama_file = f"laporan_keuangan_ra_darunniyah_{bulan}.csv"
    return buat_respon_csv(nama_file, header, baris)


@app.route("/dashboard/keuangan/tambah", methods=["POST"])
@login_required
@role_required("admin", "bendahara")
def tambah_keuangan():
    tanggal = request.form.get("tanggal", date.today().isoformat()).strip()
    jenis = request.form.get("jenis", "Masuk").strip()
    kategori = request.form.get("kategori", "").strip()
    siswa_id_raw = request.form.get("siswa_id", "").strip()
    bulan_spp = request.form.get("bulan_spp", "").strip() or None
    keterangan = request.form.get("keterangan", "").strip()

    try:
        nominal = int(request.form.get("nominal", 0) or 0)
    except ValueError:
        nominal = 0

    siswa_id = int(siswa_id_raw) if siswa_id_raw.isdigit() else None

    if not kategori or nominal <= 0:
        flash("Kategori dan nominal (lebih dari 0) wajib diisi dengan benar.", "error")
        return redirect(url_for("bendahara_keuangan"))

    conn = get_db()

    if kategori == "SPP Bulanan" and siswa_id and bulan_spp:
        sudah_bayar = conn.execute(
            "SELECT id FROM keuangan WHERE siswa_id = ? AND kategori = 'SPP Bulanan' AND bulan_spp = ?",
            (siswa_id, bulan_spp),
        ).fetchone()
        if sudah_bayar:
            conn.close()
            flash(f"SPP siswa tersebut untuk bulan {bulan_spp} sudah tercatat lunas sebelumnya.", "error")
            return redirect(url_for("bendahara_keuangan", bulan=bulan_spp))

    conn.execute(
        """INSERT INTO keuangan
           (tanggal, jenis, kategori, siswa_id, bulan_spp, nominal, keterangan, dicatat_oleh)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (tanggal, jenis, kategori, siswa_id, bulan_spp, nominal, keterangan, session["nama"]),
    )
    conn.commit()
    conn.close()

    flash(f"Transaksi {jenis} ({kategori}) berhasil dicatat.", "success")
    return redirect(url_for("bendahara_keuangan", bulan=tanggal[:7]))


@app.route("/dashboard/keuangan/edit/<int:transaksi_id>", methods=["GET", "POST"])
@login_required
@role_required("admin", "bendahara")
def edit_keuangan(transaksi_id):
    conn = get_db()
    transaksi = conn.execute("SELECT * FROM keuangan WHERE id = ?", (transaksi_id,)).fetchone()
    if not transaksi:
        conn.close()
        flash("Data transaksi tidak ditemukan.", "error")
        return redirect(url_for("bendahara_keuangan"))

    if request.method == "POST":
        tanggal = request.form.get("tanggal", transaksi["tanggal"]).strip()
        jenis = request.form.get("jenis", "Masuk").strip()
        kategori = request.form.get("kategori", "").strip()
        siswa_id_raw = request.form.get("siswa_id", "").strip()
        bulan_spp = request.form.get("bulan_spp", "").strip() or None
        keterangan = request.form.get("keterangan", "").strip()

        try:
            nominal = int(request.form.get("nominal", 0) or 0)
        except ValueError:
            nominal = 0

        siswa_id = int(siswa_id_raw) if siswa_id_raw.isdigit() else None

        if not kategori or nominal <= 0:
            conn.close()
            flash("Kategori dan nominal (lebih dari 0) wajib diisi.", "error")
            return redirect(url_for("edit_keuangan", transaksi_id=transaksi_id))

        if kategori == "SPP Bulanan" and siswa_id and bulan_spp:
            duplikat = conn.execute(
                "SELECT id FROM keuangan WHERE siswa_id = ? AND kategori = 'SPP Bulanan' AND bulan_spp = ? AND id != ?",
                (siswa_id, bulan_spp, transaksi_id),
            ).fetchone()
            if duplikat:
                conn.close()
                flash(f"SPP siswa tersebut untuk bulan {bulan_spp} sudah tercatat di transaksi lain.", "error")
                return redirect(url_for("edit_keuangan", transaksi_id=transaksi_id))

        conn.execute(
            """UPDATE keuangan
               SET tanggal = ?, jenis = ?, kategori = ?, siswa_id = ?, bulan_spp = ?, nominal = ?, keterangan = ?
               WHERE id = ?""",
            (tanggal, jenis, kategori, siswa_id, bulan_spp, nominal, keterangan, transaksi_id),
        )
        conn.commit()
        conn.close()
        flash("Transaksi keuangan berhasil diperbarui.", "success")
        return redirect(url_for("bendahara_keuangan", bulan=tanggal[:7]))

    daftar_siswa = conn.execute(
        "SELECT id, nama_lengkap, kelompok FROM siswa ORDER BY kelompok ASC, nama_lengkap ASC"
    ).fetchall()
    conn.close()
    return render_template(
        "dashboard/edit_keuangan.html",
        active_menu="keuangan",
        t=transaksi,
        daftar_siswa=daftar_siswa,
    )


@app.route("/dashboard/keuangan/hapus/<int:transaksi_id>", methods=["POST"])
@login_required
@role_required("admin", "bendahara")
def hapus_keuangan(transaksi_id):
    conn = get_db()
    conn.execute("DELETE FROM keuangan WHERE id = ?", (transaksi_id,))
    conn.commit()
    conn.close()
    flash("Data transaksi keuangan berhasil dihapus.", "info")
    return redirect(url_for("bendahara_keuangan"))


@app.route("/dashboard/keuangan/kuitansi/<int:transaksi_id>")
@login_required
@role_required("admin", "bendahara")
def cetak_kuitansi(transaksi_id):
    conn = get_db()
    transaksi = conn.execute(
        """SELECT k.*, s.nama_lengkap AS nama_siswa, s.kelompok, s.nama_ortu
           FROM keuangan k
           LEFT JOIN siswa s ON k.siswa_id = s.id
           WHERE k.id = ?""",
        (transaksi_id,),
    ).fetchone()
    conn.close()

    if not transaksi:
        flash("Data kuitansi tidak ditemukan.", "error")
        return redirect(url_for("bendahara_keuangan"))

    return render_template("dashboard/kuitansi_cetak.html", t=transaksi)


# ==========================================
# MODUL 6: AKUN GURU, PASSWORD & BACKUP DB
# ==========================================

@app.route("/dashboard/akun")
@login_required
@role_required("admin")
def kelola_akun():
    conn = get_db()
    daftar_akun = conn.execute(
        "SELECT id, nama, username, role, jabatan FROM users ORDER BY id ASC"
    ).fetchall()
    conn.close()

    return render_template(
        "dashboard/akun.html",
        active_menu="akun",
        daftar_akun=daftar_akun,
    )


@app.route("/dashboard/akun/tambah", methods=["POST"])
@login_required
@role_required("admin")
def tambah_akun():
    nama = request.form.get("nama", "").strip()
    jabatan = request.form.get("jabatan", "").strip()
    role = request.form.get("role", "guru").strip()
    username = request.form.get("username", "").strip().lower().replace(" ", "")
    password = request.form.get("password", "")

    if not nama or not username or len(password) < 6:
        flash("Nama, username, dan password (minimal 6 karakter) wajib diisi.", "error")
        return redirect(url_for("kelola_akun"))

    if role not in ("admin", "guru", "bendahara"):
        role = "guru"

    conn = get_db()
    cek = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if cek:
        conn.close()
        flash(f"Username '{username}' sudah dipakai. Gunakan username lain.", "error")
        return redirect(url_for("kelola_akun"))

    conn.execute(
        "INSERT INTO users (nama, username, password_hash, role, jabatan) VALUES (?, ?, ?, ?, ?)",
        (nama, username, generate_password_hash(password), role, jabatan),
    )
    conn.commit()
    conn.close()

    flash(f"Akun {nama} (username: {username}) berhasil dibuat.", "success")
    return redirect(url_for("kelola_akun"))


@app.route("/dashboard/akun/reset/<int:user_id>", methods=["POST"])
@login_required
@role_required("admin")
def reset_password_akun(user_id):
    password_baru = "ra123456"
    conn = get_db()
    user = conn.execute("SELECT username, nama FROM users WHERE id = ?", (user_id,)).fetchone()
    if user:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(password_baru), user_id),
        )
        conn.commit()
        flash(f"Password akun {user['nama']} ({user['username']}) berhasil direset menjadi: {password_baru}", "success")
    conn.close()
    return redirect(url_for("kelola_akun"))


@app.route("/dashboard/akun/hapus/<int:user_id>", methods=["POST"])
@login_required
@role_required("admin")
def hapus_akun(user_id):
    if user_id == session["user_id"]:
        flash("Anda tidak dapat menghapus akun yang sedang digunakan untuk login.", "error")
        return redirect(url_for("kelola_akun"))

    conn = get_db()
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    flash("Akun berhasil dihapus.", "info")
    return redirect(url_for("kelola_akun"))


@app.route("/dashboard/ganti-password", methods=["GET", "POST"])
@login_required
def ganti_password():
    if request.method == "POST":
        password_lama = request.form.get("password_lama", "")
        password_baru = request.form.get("password_baru", "")
        konfirmasi = request.form.get("konfirmasi_password", "")

        if len(password_baru) < 6:
            flash("Password baru minimal harus 6 karakter.", "error")
            return redirect(url_for("ganti_password"))

        if password_baru != konfirmasi:
            flash("Konfirmasi password baru tidak cocok.", "error")
            return redirect(url_for("ganti_password"))

        conn = get_db()
        user = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()

        if not user or not check_password_hash(user["password_hash"], password_lama):
            conn.close()
            flash("Password saat ini salah.", "error")
            return redirect(url_for("ganti_password"))

        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(password_baru), session["user_id"]),
        )
        conn.commit()
        conn.close()

        flash("Alhamdulillah, password akun Anda berhasil diperbarui!", "success")
        return redirect(url_for("ganti_password"))

    return render_template("dashboard/ganti_password.html", active_menu="password")


@app.route("/dashboard/backup-db")
@login_required
@role_required("admin")
def backup_database():
    if not os.path.exists(DB_NAME):
        flash("File database belum ditemukan.", "error")
        return redirect(url_for("dashboard"))

    nama_backup = f"backup_ra_darunniyah_{date.today().isoformat()}.db"
    return send_file(DB_NAME, as_attachment=True, download_name=nama_backup)


# ==========================================
# MODUL 7: FOTO UTAMA, GALERI & BERITA (CMS)
# ==========================================

@app.route("/dashboard/konten")
@login_required
@role_required("admin")
def kelola_konten():
    conn = get_db()
    daftar_galeri = conn.execute(
        "SELECT * FROM galeri ORDER BY id DESC"
    ).fetchall()
    daftar_konten = conn.execute(
        "SELECT * FROM berita_galeri ORDER BY tanggal DESC, id DESC"
    ).fetchall()
    semua_slot = ambil_pengaturan_foto(conn)
    daftar_slot_foto = [semua_slot[k] for k in URUTAN_SLOT_FOTO if k in semua_slot]
    conn.close()

    return render_template(
        "dashboard/konten.html",
        active_menu="konten",
        hari_ini=date.today().isoformat(),
        daftar_galeri=daftar_galeri,
        daftar_konten=daftar_konten,
        daftar_slot_foto=daftar_slot_foto,
    )


@app.route("/dashboard/foto-utama/update/<kunci>", methods=["POST"])
@login_required
@role_required("admin")
def update_foto_utama(kunci):
    if kunci not in URUTAN_SLOT_FOTO:
        flash("Slot foto tidak dikenali.", "error")
        return redirect(url_for("kelola_konten"))

    posisi_foto = request.form.get("posisi_foto", "object-center").strip()
    if posisi_foto not in POSISI_FOTO_VALID:
        posisi_foto = "object-center"

    file_gambar = request.files.get("gambar")

    conn = get_db()
    slot = conn.execute(
        "SELECT * FROM pengaturan_foto WHERE kunci = ?", (kunci,)
    ).fetchone()
    if not slot:
        conn.close()
        flash("Data pengaturan foto tidak ditemukan.", "error")
        return redirect(url_for("kelola_konten"))

    nama_file_baru = slot["nama_file"]
    sumber_baru = slot["sumber"]

    if file_gambar and file_gambar.filename:
        valid, hasil = validasi_gambar_asli(file_gambar)
        if not valid:
            conn.close()
            flash(hasil, "error")
            return redirect(url_for("kelola_konten"))

        os.makedirs(UPLOAD_FOLDER, exist_ok=True)
        file_gambar.save(os.path.join(UPLOAD_FOLDER, hasil))

        if slot["sumber"] == "upload" and slot["nama_file"]:
            path_lama = os.path.join(UPLOAD_FOLDER, os.path.basename(slot["nama_file"]))
            if os.path.exists(path_lama):
                os.remove(path_lama)

        nama_file_baru = hasil
        sumber_baru = "upload"

    conn.execute(
        """UPDATE pengaturan_foto
           SET nama_file = ?, sumber = ?, posisi_foto = ?, updated_at = CURRENT_TIMESTAMP
           WHERE kunci = ?""",
        (nama_file_baru, sumber_baru, posisi_foto, kunci),
    )
    conn.commit()
    conn.close()

    flash(f"{slot['judul']} berhasil diperbarui.", "success")
    return redirect(url_for("kelola_konten"))


@app.route("/dashboard/foto-utama/reset/<kunci>", methods=["POST"])
@login_required
@role_required("admin")
def reset_foto_utama(kunci):
    if kunci not in URUTAN_SLOT_FOTO:
        flash("Slot foto tidak dikenali.", "error")
        return redirect(url_for("kelola_konten"))

    conn = get_db()
    slot = conn.execute(
        "SELECT * FROM pengaturan_foto WHERE kunci = ?", (kunci,)
    ).fetchone()
    if slot:
        if slot["sumber"] == "upload" and slot["nama_file"]:
            path_lama = os.path.join(UPLOAD_FOLDER, os.path.basename(slot["nama_file"]))
            if os.path.exists(path_lama):
                os.remove(path_lama)

        nama_default, posisi_default = DEFAULT_FOTO_UTAMA[kunci]
        conn.execute(
            """UPDATE pengaturan_foto
               SET nama_file = ?, sumber = 'static', posisi_foto = ?, updated_at = CURRENT_TIMESTAMP
               WHERE kunci = ?""",
            (nama_default, posisi_default, kunci),
        )
        conn.commit()
        flash(f"{slot['judul']} dikembalikan ke tampilan bawaan.", "info")
    conn.close()
    return redirect(url_for("kelola_konten"))


@app.route("/dashboard/galeri/tambah", methods=["POST"])
@login_required
@role_required("admin")
def tambah_galeri():
    judul = request.form.get("judul", "").strip()
    label = request.form.get("label", "Kegiatan").strip() or "Kegiatan"
    deskripsi = request.form.get("deskripsi", "").strip()
    posisi_foto = request.form.get("posisi_foto", "object-center").strip()
    if posisi_foto not in POSISI_FOTO_VALID:
        posisi_foto = "object-center"

    file_gambar = request.files.get("gambar")

    if not judul:
        flash("Judul foto galeri wajib diisi.", "error")
        return redirect(url_for("kelola_konten"))

    if not file_gambar or not file_gambar.filename:
        flash("Pilih file foto terlebih dahulu sebelum mengunggah ke galeri.", "error")
        return redirect(url_for("kelola_konten"))

    valid, hasil = validasi_gambar_asli(file_gambar)
    if not valid:
        flash(hasil, "error")
        return redirect(url_for("kelola_konten"))

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    file_gambar.save(os.path.join(UPLOAD_FOLDER, hasil))

    conn = get_db()
    conn.execute(
        """INSERT INTO galeri (judul, label, deskripsi, nama_file, sumber, posisi_foto, penulis)
           VALUES (?, ?, ?, ?, 'upload', ?, ?)""",
        (judul, label, deskripsi, hasil, posisi_foto, session["nama"]),
    )
    conn.commit()
    conn.close()

    flash(f"Foto '{judul}' berhasil ditambahkan ke Galeri Kegiatan website.", "success")
    return redirect(url_for("kelola_konten"))


@app.route("/dashboard/galeri/edit/<int:galeri_id>", methods=["GET", "POST"])
@login_required
@role_required("admin")
def edit_galeri(galeri_id):
    conn = get_db()
    item = conn.execute("SELECT * FROM galeri WHERE id = ?", (galeri_id,)).fetchone()
    if not item:
        conn.close()
        flash("Foto galeri tidak ditemukan.", "error")
        return redirect(url_for("kelola_konten"))

    if request.method == "POST":
        judul = request.form.get("judul", "").strip()
        label = request.form.get("label", "Kegiatan").strip() or "Kegiatan"
        deskripsi = request.form.get("deskripsi", "").strip()
        posisi_foto = request.form.get("posisi_foto", "object-center").strip()
        if posisi_foto not in POSISI_FOTO_VALID:
            posisi_foto = "object-center"

        if not judul:
            conn.close()
            flash("Judul foto galeri wajib diisi.", "error")
            return redirect(url_for("edit_galeri", galeri_id=galeri_id))

        nama_file_baru = item["nama_file"]
        sumber_baru = item["sumber"]

        file_gambar = request.files.get("gambar")
        if file_gambar and file_gambar.filename:
            valid, hasil = validasi_gambar_asli(file_gambar)
            if not valid:
                conn.close()
                flash(hasil, "error")
                return redirect(url_for("edit_galeri", galeri_id=galeri_id))

            os.makedirs(UPLOAD_FOLDER, exist_ok=True)
            file_gambar.save(os.path.join(UPLOAD_FOLDER, hasil))

            if item["sumber"] == "upload" and item["nama_file"]:
                path_lama = os.path.join(UPLOAD_FOLDER, os.path.basename(item["nama_file"]))
                if os.path.exists(path_lama):
                    os.remove(path_lama)

            nama_file_baru = hasil
            sumber_baru = "upload"

        conn.execute(
            """UPDATE galeri
               SET judul = ?, label = ?, deskripsi = ?, nama_file = ?, sumber = ?, posisi_foto = ?
               WHERE id = ?""",
            (judul, label, deskripsi, nama_file_baru, sumber_baru, posisi_foto, galeri_id),
        )
        conn.commit()
        conn.close()

        flash(f"Foto '{judul}' berhasil diperbarui.", "success")
        return redirect(url_for("kelola_konten"))

    conn.close()
    return render_template("dashboard/edit_galeri.html", active_menu="konten", g=item)


@app.route("/dashboard/galeri/hapus/<int:galeri_id>", methods=["POST"])
@login_required
@role_required("admin")
def hapus_galeri(galeri_id):
    conn = get_db()
    item = conn.execute("SELECT * FROM galeri WHERE id = ?", (galeri_id,)).fetchone()
    if item:
        if item["sumber"] == "upload" and item["nama_file"]:
            path_file = os.path.join(UPLOAD_FOLDER, os.path.basename(item["nama_file"]))
            if os.path.exists(path_file):
                os.remove(path_file)
        conn.execute("DELETE FROM galeri WHERE id = ?", (galeri_id,))
        conn.commit()
        flash("Foto berhasil dihapus dari galeri website.", "info")
    conn.close()
    return redirect(url_for("kelola_konten"))


@app.route("/dashboard/konten/tambah", methods=["POST"])
@login_required
@role_required("admin")
def tambah_konten():
    judul = request.form.get("judul", "").strip()
    kategori = request.form.get("kategori", "Kegiatan").strip()
    tanggal = request.form.get("tanggal", date.today().isoformat()).strip()
    isi = request.form.get("isi", "").strip()
    file_gambar = request.files.get("gambar")

    if not judul or not isi:
        flash("Judul dan isi berita/kegiatan wajib diisi.", "error")
        return redirect(url_for("kelola_konten"))

    nama_file_simpan = None
    if file_gambar and file_gambar.filename:
        valid, hasil = validasi_gambar_asli(file_gambar)
        if not valid:
            flash(hasil, "error")
            return redirect(url_for("kelola_konten"))

        os.makedirs(UPLOAD_FOLDER, exist_ok=True)
        nama_file_simpan = hasil
        file_gambar.save(os.path.join(UPLOAD_FOLDER, nama_file_simpan))

    conn = get_db()
    conn.execute(
        """INSERT INTO berita_galeri (judul, kategori, isi, gambar, tanggal, penulis)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (judul, kategori, isi, nama_file_simpan, tanggal, session["nama"]),
    )
    conn.commit()
    conn.close()

    flash(f"Konten '{judul}' berhasil dipublikasikan ke halaman depan website.", "success")
    return redirect(url_for("kelola_konten"))


@app.route("/dashboard/konten/hapus/<int:konten_id>", methods=["POST"])
@login_required
@role_required("admin")
def hapus_konten(konten_id):
    conn = get_db()
    konten = conn.execute("SELECT * FROM berita_galeri WHERE id = ?", (konten_id,)).fetchone()
    if konten:
        if konten["gambar"]:
            path_file = os.path.join(UPLOAD_FOLDER, os.path.basename(konten["gambar"]))
            if os.path.exists(path_file):
                os.remove(path_file)
        conn.execute("DELETE FROM berita_galeri WHERE id = ?", (konten_id,))
        conn.commit()
        flash("Konten berhasil dihapus.", "info")
    conn.close()
    return redirect(url_for("kelola_konten"))


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG") == "1" and not IS_PRODUCTION
    app.run(debug=debug_mode)
