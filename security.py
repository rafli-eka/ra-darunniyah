import os
import secrets
import time
from collections import defaultdict

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB


def load_secret_key():
    """Ambil SECRET_KEY dari environment variable atau buat kunci lokal acak (tidak di-hardcode)."""
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if len(env_key) >= 32:
        return env_key

    key_file = "/tmp/.secret_key" if os.environ.get("VERCEL") == "1" else ".secret_key"
    if os.path.exists(key_file):
        with open(key_file, "r", encoding="utf-8") as f:
            stored = f.read().strip()
            if len(stored) >= 32:
                return stored

    new_key = secrets.token_hex(32)
    with open(key_file, "w", encoding="utf-8") as f:
        f.write(new_key)
    return new_key


def get_client_ip(req):
    """
    Hanya baca X-Forwarded-For jika aplikasi benar-benar berjalan di balik reverse proxy tepercaya
    (aktifkan dengan environment variable TRUST_PROXY=1).
    Ambil IP paling kanan yang ditambahkan proxy agar tidak bisa dipalsukan penyerang.
    """
    if os.environ.get("TRUST_PROXY") == "1" or os.environ.get("VERCEL") == "1":
        forwarded = req.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[-1].strip()
    return req.remote_addr or "unknown"


class RateLimiter:
    def __init__(self):
        self._store = defaultdict(list)

    def cek_batas(self, kunci, maks_percobaan, jendela_detik):
        sekarang = time.time()
        riwayat = [t for t in self._store[kunci] if sekarang - t < jendela_detik]
        if riwayat:
            self._store[kunci] = riwayat
        else:
            self._store.pop(kunci, None)
        return len(riwayat) < maks_percobaan

    def catat(self, kunci):
        self._store[kunci].append(time.time())

    def reset(self, kunci):
        self._store.pop(kunci, None)


def validasi_gambar_asli(file_storage):
    """
    Verifikasi file unggahan: cek ekstensi, ukuran, magic bytes asli (JPEG/PNG/WEBP),
    dan tolak file yang mengandung sisipan tag PHP/JavaScript (polyglot webshell).
    Mengembalikan (True, nama_file_acak_aman) atau (False, pesan_error).
    """
    filename = file_storage.filename or ""
    if "." not in filename:
        return False, "File tidak memiliki ekstensi yang valid."

    ext = filename.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False, "Format foto harus JPG, JPEG, PNG, atau WEBP."

    data = file_storage.read()
    file_storage.seek(0)

    if not data:
        return False, "File foto kosong."
    if len(data) > MAX_IMAGE_BYTES:
        return False, "Ukuran foto melebihi batas maksimal 5 MB."

    # Cek tanda tangan biner asli (Magic Bytes)
    ext_valid = None
    if data.startswith(b"\xff\xd8\xff"):
        ext_valid = ".jpg"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        ext_valid = ".png"
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        ext_valid = ".webp"

    if not ext_valid:
        return False, "Isi file bukan gambar asli (file ditolak demi keamanan)."

    # Tolak sisipan skrip PHP / HTML berbahaya di dalam metadata gambar
    data_lower = data.lower()
    tanda_bahaya = (b"<?php", b"<?=", b"<script", b"javascript:")
    if any(tanda in data_lower for tanda in tanda_bahaya):
        return False, "Terdeteksi kode mencurigakan di dalam file. Unggahan dibatalkan."

    # Ganti nama file sepenuhnya dengan nama acak aman
    nama_aman = f"{secrets.token_hex(16)}{ext_valid}"
    return True, nama_aman


def terapkan_header_keamanan(response, is_production=False):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

    # Content-Security-Policy: blokir skrip/iframe asing, tetap izinkan CDN resmi yang dipakai
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "frame-src https://maps.google.com https://www.google.com; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'self';"
    )
    response.headers["Content-Security-Policy"] = csp

    if is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    return response
