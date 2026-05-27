from pathlib import Path
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps

from flask import (Flask, flash, make_response, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / 'frontend'
DATABASE = BASE_DIR / 'ncc_portal.db'
IMAGE_DIR = FRONTEND_DIR / 'static' / 'images'
GALLERY_EXCLUDES = {'college.png', 'ncclogo.png', 'vijay sir ncc.png'}
GALLERY_EVENTS = {
    'Republic Day Camp': [
        '8f8853f9-8129-4567-bacc-8d5376acea04.jpg',
        'c85b290e-dfb6-4c96-8088-3222353aad64.jpg',
        'e15616d7-3791-4baa-bfc9-85cf713497e1.jpg',
        'IMG-20250117-WA0008.jpg'
    ],
    'Tree Plantation': [
        'WhatsApp Image 2025-01-18 at 07.43.10_173a3add.jpg',
        'WhatsApp Image 2025-01-18 at 08.32.53_9ddd20d8.jpg',
        'WhatsApp Image 2025-01-18 at 08.32.54_c5a28575.jpg'
    ],
    'AIDS Awareness': [
        'WhatsApp Image 2025-01-20 at 19.47.51_165014b9.jpg',
        'WhatsApp Image 2025-01-20 at 21.48.51_b43f39ec.jpg',
        'WhatsApp Image 2025-01-18 at 11.56.43_384d7131.jpg'
    ],
    'NCC Activities': [
        'ncc-new1.PNG',
        'ncc-new2.png',
        'ncc2.png',
        'nccarmy1.png',
        'WhatsApp Image 2025-01-24 at 17.35.05_29335c1a.jpg',
        'WhatsApp Image 2025-01-24 at 17.35.06_d0aa239c.jpg',
        'WhatsApp Image 2025-01-24 at 18.23.36_b57cbfb1.jpg',
        'WhatsApp Image 2025-01-24 at 18.24.19_0d5983fe.jpg'
    ]
}

app = Flask(__name__,
            template_folder=str(FRONTEND_DIR / 'templates'),
            static_folder=str(FRONTEND_DIR / 'static'))
app.config['SECRET_KEY'] = os.environ.get('NCC_SECRET_KEY', 'change-this-dev-secret-key')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS cadets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cadet_id TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            unit TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS login_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_identifier TEXT,
            user_type TEXT NOT NULL DEFAULT 'cadet',
            success INTEGER NOT NULL,
            ip_address TEXT,
            created_at TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS attendance_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attendance_date TEXT NOT NULL UNIQUE,
            code TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (created_by) REFERENCES admins(id)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS attendance_marks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cadet_id INTEGER NOT NULL,
            code_id INTEGER NOT NULL,
            attendance_date TEXT NOT NULL,
            marked_at TEXT NOT NULL,
            ip_address TEXT,
            UNIQUE(cadet_id, attendance_date),
            FOREIGN KEY (cadet_id) REFERENCES cadets(id),
            FOREIGN KEY (code_id) REFERENCES attendance_codes(id)
        )
    """)

    columns = {
        row['name']
        for row in db.execute('PRAGMA table_info(login_audit)').fetchall()
    }
    if 'cadet_id' in columns and 'user_identifier' not in columns:
        db.execute('ALTER TABLE login_audit RENAME COLUMN cadet_id TO user_identifier')
    if 'user_type' not in columns:
        db.execute("ALTER TABLE login_audit ADD COLUMN user_type TEXT NOT NULL DEFAULT 'cadet'")

    demo_cadets = [
        ('NCC001', 'Demo Cadet', 'cadet@ncc.local'),
        ('NCC002', 'Akhil Cadet', 'akhil@ncc.local'),
        ('NCC003', 'Sneha Cadet', 'sneha@ncc.local'),
        ('NCC004', 'Rahul Cadet', 'rahul@ncc.local'),
        ('NCC005', 'Priya Cadet', 'priya@ncc.local')
    ]

    for cadet_id, name, email in demo_cadets:
        demo_cadet = db.execute(
            'SELECT id FROM cadets WHERE cadet_id = ?',
            (cadet_id,)
        ).fetchone()

        if demo_cadet is None:
            db.execute("""
                INSERT INTO cadets
                    (cadet_id, name, email, unit, password_hash, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                cadet_id,
                name,
                email,
                '1(T), CTR Warangal',
                generate_password_hash('Cadet@12345'),
                1,
                datetime.now(timezone.utc).isoformat()
            ))

    demo_admin = db.execute(
        'SELECT id FROM admins WHERE username = ?',
        ('ADMIN',)
    ).fetchone()

    if demo_admin is None:
        db.execute("""
            INSERT INTO admins (username, name, password_hash, active, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            'ADMIN',
            'NCC Admin',
            generate_password_hash('Admin@12345'),
            1,
            datetime.now(timezone.utc).isoformat()
        ))

    db.commit()


def record_login(user_identifier, success, user_type='cadet'):
    db = get_db()
    db.execute("""
        INSERT INTO login_audit
            (user_identifier, user_type, success, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (
        user_identifier,
        user_type,
        1 if success else 0,
        request.headers.get('X-Forwarded-For', request.remote_addr),
        datetime.now(timezone.utc).isoformat()
    ))
    db.commit()


def mark_cadet_attendance(cadet_id, code):
    code = code.strip().upper()
    today = today_key()

    if not code:
        return False, 'Enter the attendance code shared by admin.'

    db = get_db()
    attendance_code = db.execute("""
        SELECT id
        FROM attendance_codes
        WHERE attendance_date = ? AND code = ? AND active = 1
    """, (today, code)).fetchone()

    if attendance_code is None:
        return False, 'Invalid attendance code for today.'

    try:
        db.execute("""
            INSERT INTO attendance_marks
                (cadet_id, code_id, attendance_date, marked_at, ip_address)
            VALUES (?, ?, ?, ?, ?)
        """, (
            cadet_id,
            attendance_code['id'],
            today,
            datetime.now(timezone.utc).isoformat(),
            request.headers.get('X-Forwarded-For', request.remote_addr)
        ))
        db.commit()
        return True, 'Attendance marked successfully.'
    except sqlite3.IntegrityError:
        return False, 'Your attendance is already marked for today.'


def attendance_report_for_date(attendance_date):
    report = get_db().execute("""
        SELECT
            c.cadet_id,
            c.name,
            c.email,
            c.unit,
            am.marked_at
        FROM cadets c
        LEFT JOIN attendance_marks am
            ON am.cadet_id = c.id AND am.attendance_date = ?
        WHERE c.active = 1
        ORDER BY c.cadet_id
    """, (attendance_date,)).fetchall()
    present_count = sum(1 for row in report if row['marked_at'])
    return report, len(report), present_count


def escape_pdf_text(text):
    return str(text).replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')


def build_simple_pdf(title, lines):
    pages = []
    for start in range(0, len(lines), 42):
        page_lines = lines[start:start + 42]
        content = ['BT', '/F1 11 Tf', '50 780 Td', '14 TL']
        for line in page_lines:
            content.append(f'({escape_pdf_text(line)}) Tj')
            content.append('T*')
        content.append('ET')
        pages.append('\n'.join(content).encode('latin-1', 'replace'))

    if not pages:
        pages = [b'BT /F1 11 Tf 50 780 Td (No report data) Tj ET']

    objects = [
        b'<< /Type /Catalog /Pages 2 0 R >>',
        None,
        b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'
    ]
    page_refs = []

    for page_content in pages:
        page_obj_id = len(objects) + 1
        content_obj_id = page_obj_id + 1
        page_refs.append(f'{page_obj_id} 0 R')
        objects.append(
            f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] '
            f'/Resources << /Font << /F1 3 0 R >> >> '
            f'/Contents {content_obj_id} 0 R >>'.encode('ascii')
        )
        objects.append(
            b'<< /Length ' + str(len(page_content)).encode('ascii') +
            b' >>\nstream\n' + page_content + b'\nendstream'
        )

    objects[1] = (
        f'<< /Type /Pages /Kids [{" ".join(page_refs)}] /Count {len(page_refs)} >>'
        .encode('ascii')
    )

    pdf = bytearray(b'%PDF-1.4\n')
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f'{index} 0 obj\n'.encode('ascii'))
        pdf.extend(obj)
        pdf.extend(b'\nendobj\n')

    xref_offset = len(pdf)
    pdf.extend(f'xref\n0 {len(objects) + 1}\n'.encode('ascii'))
    pdf.extend(b'0000000000 65535 f \n')
    for offset in offsets[1:]:
        pdf.extend(f'{offset:010d} 00000 n \n'.encode('ascii'))
    pdf.extend(
        f'trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Title ({escape_pdf_text(title)}) >>\n'
        f'startxref\n{xref_offset}\n%%EOF'.encode('latin-1', 'replace')
    )
    return bytes(pdf)


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if session.get('user_type') != 'cadet' or 'cadet_id' not in session:
            flash('Please login as a cadet to continue.', 'error')
            return redirect(url_for('home'))
        return view(*args, **kwargs)
    return wrapped_view


def auth_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if session.get('user_type') not in {'cadet', 'admin'}:
            flash('Please login to continue.', 'error')
            return redirect(url_for('home'))
        return view(*args, **kwargs)
    return wrapped_view


def admin_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if session.get('user_type') != 'admin' or 'admin_id' not in session:
            flash('Please login as admin to continue.', 'error')
            return redirect(url_for('home'))
        return view(*args, **kwargs)
    return wrapped_view


def today_key():
    return datetime.now().strftime('%Y-%m-%d')


def gallery_image_files():
    if not IMAGE_DIR.exists():
        return []

    allowed = {'.jpg', '.jpeg', '.png', '.webp', '.gif'}
    images = []
    for image_path in sorted(IMAGE_DIR.iterdir(), key=lambda path: path.name.lower()):
        if image_path.suffix.lower() not in allowed:
            continue
        if image_path.name.lower() in GALLERY_EXCLUDES:
            continue
        images.append(f'images/{image_path.name}')
    return images


def gallery_event_groups():
    groups = []
    for name, filenames in GALLERY_EVENTS.items():
        images = [
            f'images/{filename}'
            for filename in filenames
            if (IMAGE_DIR / filename).exists()
        ]
        if images:
            groups.append({'name': name, 'images': images})
    return groups


@app.before_request
def load_logged_in_cadet():
    g.cadet = None
    g.admin = None

    if session.get('user_type') == 'cadet' and session.get('cadet_id') is not None:
        g.cadet = get_db().execute(
            'SELECT id, cadet_id, name, email, unit FROM cadets WHERE id = ? AND active = 1',
            (session['cadet_id'],)
        ).fetchone()

        if g.cadet is None:
            session.clear()
    elif session.get('user_type') == 'admin' and session.get('admin_id') is not None:
        g.admin = get_db().execute(
            'SELECT id, username, name FROM admins WHERE id = ? AND active = 1',
            (session['admin_id'],)
        ).fetchone()

        if g.admin is None:
            session.clear()


@app.context_processor
def inject_auth_context():
    current_attendance_mark = None
    if g.get('cadet') is not None:
        current_attendance_mark = get_db().execute("""
            SELECT marked_at
            FROM attendance_marks
            WHERE cadet_id = ? AND attendance_date = ?
        """, (g.cadet['id'], today_key())).fetchone()

    return {
        'current_cadet': g.get('cadet'),
        'current_admin': g.get('admin'),
        'current_attendance_mark': current_attendance_mark,
        'today': today_key(),
        'gallery_images': gallery_image_files(),
        'gallery_events': gallery_event_groups()
    }


with app.app_context():
    init_db()

@app.route('/')
def home():
    return render_template('index.html')


@app.route('/login', methods=['POST'])
def login():
    user_identifier = request.form.get('cadet_id', '').strip().upper()
    password = request.form.get('password', '')
    login_type = request.form.get('login_type', 'cadet')

    if not user_identifier or not password:
        flash('User ID and password are required.', 'error')
        return redirect(url_for('home'))

    if login_type == 'admin':
        admin = get_db().execute("""
            SELECT id, username, name, password_hash, active
            FROM admins
            WHERE username = ?
        """, (user_identifier,)).fetchone()

        if admin is None or not admin['active']:
            record_login(user_identifier, False, 'admin')
            flash('Invalid admin login details.', 'error')
            return redirect(url_for('home'))

        if not check_password_hash(admin['password_hash'], password):
            record_login(admin['username'], False, 'admin')
            flash('Invalid admin login details.', 'error')
            return redirect(url_for('home'))

        session.clear()
        session['user_type'] = 'admin'
        session['admin_id'] = admin['id']
        session['session_token'] = secrets.token_urlsafe(32)
        record_login(admin['username'], True, 'admin')
        flash(f'Welcome, {admin["name"]}.', 'success')
        return redirect(url_for('admin_dashboard'))

    cadet = get_db().execute("""
        SELECT id, cadet_id, name, password_hash, active
        FROM cadets
        WHERE cadet_id = ? OR UPPER(email) = ?
    """, (user_identifier, user_identifier)).fetchone()

    if cadet is None or not cadet['active']:
        record_login(user_identifier, False, 'cadet')
        flash('Invalid cadet login details.', 'error')
        return redirect(url_for('home'))

    if not check_password_hash(cadet['password_hash'], password):
        record_login(cadet['cadet_id'], False, 'cadet')
        flash('Invalid cadet login details.', 'error')
        return redirect(url_for('home'))

    session.clear()
    session['user_type'] = 'cadet'
    session['cadet_id'] = cadet['id']
    session['session_token'] = secrets.token_urlsafe(32)
    record_login(cadet['cadet_id'], True, 'cadet')
    flash(f'Welcome, {cadet["name"]}.', 'success')

    return redirect(url_for('cadet_dashboard'))


@app.route('/cadet-dashboard')
@login_required
def cadet_dashboard():
    today = today_key()
    attendance_mark = get_db().execute("""
        SELECT marked_at
        FROM attendance_marks
        WHERE cadet_id = ? AND attendance_date = ?
    """, (g.cadet['id'], today)).fetchone()
    return render_template(
        'cadet_dashboard.html',
        attendance_mark=attendance_mark,
        today=today
    )


@app.route('/officer')
def officer_profile():
    return render_template('officer.html')


@app.route('/mark-attendance', methods=['POST'])
@login_required
def mark_attendance():
    marked, message = mark_cadet_attendance(
        g.cadet['id'],
        request.form.get('attendance_code', '')
    )
    flash(message, 'success' if marked else 'error')

    return redirect(url_for('cadet_dashboard'))


@app.route('/admin')
@admin_required
def admin_dashboard():
    selected_date = request.args.get('date', today_key())
    db = get_db()
    active_code = db.execute("""
        SELECT code, created_at
        FROM attendance_codes
        WHERE attendance_date = ?
    """, (selected_date,)).fetchone()
    report, total_cadets, present_count = attendance_report_for_date(selected_date)
    return render_template(
        'admin_dashboard.html',
        selected_date=selected_date,
        active_code=active_code,
        report=report,
        total_cadets=total_cadets,
        present_count=present_count
    )


@app.route('/admin/attendance-code', methods=['POST'])
@admin_required
def create_attendance_code():
    attendance_date = request.form.get('attendance_date') or today_key()
    code = request.form.get('attendance_code', '').strip().upper()

    if not code:
        code = secrets.token_hex(3).upper()

    db = get_db()
    db.execute("""
        INSERT INTO attendance_codes
            (attendance_date, code, active, created_by, created_at)
        VALUES (?, ?, 1, ?, ?)
        ON CONFLICT(attendance_date) DO UPDATE SET
            code = excluded.code,
            active = 1,
            created_by = excluded.created_by,
            created_at = excluded.created_at
    """, (
        attendance_date,
        code,
        g.admin['id'],
        datetime.now(timezone.utc).isoformat()
    ))
    db.commit()
    flash(f'Attendance code for {attendance_date} is {code}.', 'success')
    return redirect(url_for('admin_dashboard', date=attendance_date))


@app.route('/admin/report.pdf')
@admin_required
def attendance_report_pdf():
    selected_date = request.args.get('date', today_key())
    report, total_cadets, present_count = attendance_report_for_date(selected_date)
    absent_count = total_cadets - present_count

    lines = [
        'NCC Attendance Report',
        f'Date: {selected_date}',
        f'Present: {present_count}',
        f'Absent: {absent_count}',
        f'Total Cadets: {total_cadets}',
        '',
        'Cadet ID | Name | Status | Marked At'
    ]

    for cadet in report:
        status = 'Present' if cadet['marked_at'] else 'Absent'
        marked_at = cadet['marked_at'] or '-'
        lines.append(f'{cadet["cadet_id"]} | {cadet["name"]} | {status} | {marked_at}')

    pdf = build_simple_pdf(f'NCC Attendance Report {selected_date}', lines)
    response = make_response(pdf)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = (
        f'attachment; filename="attendance-report-{selected_date}.pdf"'
    )
    return response


@app.route('/logout', methods=['POST'])
@auth_required
def logout():
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('home'))

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/camps')
def camps():
    return render_template('camps.html')

@app.route('/syllabus')
def syllabus():
    return render_template('syllabus.html')

@app.route('/events')
def events():
    return render_template('events.html')

@app.route('/enrollment')
def enrollment():
    return render_template('enrollment.html')

@app.route('/gallery')
def gallery():
    return render_template('gallery.html')

@app.route('/contact')
def contact():
    return render_template('contact.html')

if __name__ == '__main__':
    app.run(debug=True)
