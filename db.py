import os
import sqlite3
from werkzeug.security import generate_password_hash

IS_VERCEL = os.environ.get("VERCEL") == "1"
DB_NAME = os.path.join("/tmp", "ra_darunniyah.db") if IS_VERCEL else "ra_darunniyah.db"



def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # 1. Tabel Pengguna (Admin/Kepala RA, Guru, Bendahara)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nama TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            jabatan TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 2. Tabel Daftar Siswa & Calon PPDB
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS siswa (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nis TEXT,
            nama_lengkap TEXT NOT NULL,
            nik TEXT,
            tempat_lahir TEXT,
            tanggal_lahir TEXT,
            jenis_kelamin TEXT,
            kelompok TEXT DEFAULT 'RA A',
            nama_ortu TEXT NOT NULL,
            no_wa TEXT NOT NULL,
            alamat TEXT,
            status TEXT DEFAULT 'Calon',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 3. Tabel Absensi Guru
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS absensi_guru (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            tanggal TEXT NOT NULL,
            jam_masuk TEXT,
            jam_pulang TEXT,
            status TEXT NOT NULL,
            keterangan TEXT,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    # 4. Tabel Jurnal Guru Harian
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS jurnal_guru (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            tanggal TEXT NOT NULL,
            kelompok TEXT NOT NULL,
            tema TEXT NOT NULL,
            kegiatan TEXT NOT NULL,
            jumlah_hadir INTEGER DEFAULT 0,
            catatan TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    # 5. Tabel RPM (Rencana Pembelajaran Mingguan)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rpm (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            semester TEXT NOT NULL,
            minggu_ke TEXT NOT NULL,
            kelompok TEXT NOT NULL,
            topik TEXT NOT NULL,
            tujuan_pembelajaran TEXT NOT NULL,
            rencana_kegiatan TEXT NOT NULL,
            alat_bahan TEXT,
            status_validasi TEXT DEFAULT 'Menunggu',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    # 6. Tabel Bendahara Keuangan (SPP & Kas Operasional)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS keuangan (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tanggal TEXT NOT NULL,
            jenis TEXT NOT NULL,
            kategori TEXT NOT NULL,
            siswa_id INTEGER,
            bulan_spp TEXT,
            nominal INTEGER NOT NULL,
            keterangan TEXT,
            dicatat_oleh TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (siswa_id) REFERENCES siswa (id)
        )
    """)
    # 7. Tabel Berita, Pengumuman & Galeri Kegiatan (CMS Admin)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS berita_galeri (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            judul TEXT NOT NULL,
            kategori TEXT NOT NULL,
            isi TEXT NOT NULL,
            gambar TEXT,
            tanggal TEXT NOT NULL,
            penulis TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # 8. Tabel Galeri Kegiatan RA (Dikelola Admin)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS galeri (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            judul TEXT NOT NULL,
            label TEXT NOT NULL,
            deskripsi TEXT,
            nama_file TEXT NOT NULL,
            sumber TEXT NOT NULL DEFAULT 'upload',
            posisi_foto TEXT DEFAULT 'object-center',
            penulis TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Isi foto bawaan hanya jika tabel galeri masih kosong
    jumlah_galeri = cursor.execute("SELECT COUNT(*) FROM galeri").fetchone()[0]
    if jumlah_galeri == 0:
        foto_bawaan = [
            (
                "GERNASRATIK & Milad IGRA ke-23",
                "Kreativitas Guru",
                "Partisipasi aktif Dewan Guru RA Darunniyah dalam kegiatan membatik GERNASRATIK Milad IGRA ke-23 di Sunrise Mall Mojokerto.",
                "milad-igra.jpeg",
                "static",
                "object-center",
                "Admin",
            ),
            (
                "Wisuda & Pelepasan Siswa",
                "Wisuda & Prestasi",
                "Perayaan kelulusan siswa RA Darunniyah beserta pemberian piala penghargaan atas capaian belajar anak.",
                "wisuda-ra.jpeg",
                "static",
                "object-center",
                "Admin",
            ),
            (
                "Berbagi Zakat & Ramadhan",
                "Karakter & Zakat",
                "Melatih empati dan semangat berbagi sejak dini melalui penyaluran zakat dan bingkisan Ramadhan.",
                "zakat-ramadhan.jpeg",
                "static",
                "object-[42%_45%]",
                "Admin",
            ),
            (
                "Pawai Peringatan Hari Santri",
                "Hari Besar Islam",
                "Menanamkan kebanggaan sebagai generasi santri yang beradab, ceria, dan cinta tanah air.",
                "hari-santri.jpeg",
                "static",
                "object-[62%_45%]",
                "Admin",
            ),
            (
                "Kunjungan Edukatif ke Yakult",
                "Outing Class",
                "Mengenalkan proses produksi minuman sehat secara langsung bersama siswa, guru, dan orang tua wali murid.",
                "kunjungan-yakult.jpeg",
                "static",
                "object-center",
                "Admin",
            ),
            (
                "Akhirussanah & Pelepasan Siswa",
                "Akhirussanah",
                "Foto bersama siswa, Dewan Guru, dan wali murid di panggung utama Yayasan Pendidikan Islam Darunniyah.",
                "akhirrussanah-ra.jpeg",
                "static",
                "object-center",
                "Admin",
            ),
        ]
        cursor.executemany(
            """INSERT INTO galeri (judul, label, deskripsi, nama_file, sumber, posisi_foto, penulis)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            foto_bawaan,
        )


    # Isi akun bawaan jika tabel users masih kosong
    cek_user = cursor.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if cek_user == 0:
        akun_awal = [
            ("Ika Nurhayati, S.Pd", "admin", generate_password_hash("admin123"), "admin", "Kepala RA Darunniyah"),
            ("Ustadzah Siti Aminah", "guru1", generate_password_hash("guru123"), "guru", "Wali Kelas RA A"),
            ("Ibu Nurul Hidayah", "bendahara", generate_password_hash("bendahara123"), "bendahara", "Bendahara RA"),
        ]

        cursor.executemany(
            "INSERT INTO users (nama, username, password_hash, role, jabatan) VALUES (?, ?, ?, ?, ?)",
            akun_awal,
        )

    # Isi 2 contoh siswa aktif agar statistik beranda langsung terlihat
    cek_siswa = cursor.execute("SELECT COUNT(*) FROM siswa").fetchone()[0]
    if cek_siswa == 0:
        contoh_siswa = [
            ("2026001", "Aisyah Putri Rahma", "35160001", "Mojokerto", "2021-05-12", "Perempuan", "RA A", "Bapak Ahmad Fauzi", "081234567890", "Desa Sidorejo, Jetis", "Aktif"),
            ("2026002", "Muhammad Rayyan", "35160002", "Mojokerto", "2020-08-20", "Laki-laki", "RA B", "Ibu Dewi Kartika", "081298765432", "Desa Sidorejo, Jetis", "Aktif"),
        ]
        cursor.executemany(
            """INSERT INTO siswa 
               (nis, nama_lengkap, nik, tempat_lahir, tanggal_lahir, jenis_kelamin, kelompok, nama_ortu, no_wa, alamat, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            contoh_siswa,
        )

    conn.commit()
    conn.close()
