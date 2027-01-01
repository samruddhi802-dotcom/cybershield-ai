import os, re, sqlite3
from datetime import datetime
from urllib.parse import urlparse
from flask import Flask, render_template, request, redirect, url_for, flash
from werkzeug.utils import secure_filename

try:
    from PIL import Image
    import numpy as np
    from rapidocr_onnxruntime import RapidOCR
    _ocr_engine = RapidOCR()
    OCR_AVAILABLE = True
except Exception:
    OCR_AVAILABLE = False

BASE = os.path.abspath(os.path.dirname(__file__))
DB = os.path.join(BASE, 'cybershield.db')
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'local-demo-key-change-before-deployment')
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024
URL_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)

def init_db():
    with sqlite3.connect(DB) as con:
        con.execute('''CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, kind TEXT, target TEXT, verdict TEXT, score INTEGER, reasons TEXT, created TEXT)''')

init_db()

def save_scan(kind, target, verdict, score, reasons):
    with sqlite3.connect(DB) as con:
        con.execute('INSERT INTO scans(kind,target,verdict,score,reasons,created) VALUES(?,?,?,?,?,?)',
                    (kind, target[:250], verdict, score, '; '.join(reasons), datetime.now().strftime('%d-%m-%Y %H:%M')))

def analyse(text):
    t = (text or '').lower()
    score = 0
    reasons = []
    checks = [
        (r'\b(verify|confirm|update)\s+(your\s+)?(account|password|details|identity)\b', 25, 'Requests account or identity verification'),
        (r'\b(urgent|immediately|act now|within 24 hours|suspended)\b', 15, 'Uses urgency or pressure language'),
        (r'\b(password|otp|cvv|pin|bank details)\b', 20, 'Mentions sensitive credentials or banking details'),
        (r'\b(prize|winner|lottery|free gift|claim now)\b', 15, 'Uses unexpected prize or reward language'),
        (r'\b(click here|login now|sign in now)\b', 10, 'Pressures the reader to click or sign in'),
        (r'\b(account|access).{0,30}\b(locked|suspended|restricted|blocked|disabled)\b', 25, 'Claims account is locked or restricted'),
        (r'\bsuspicious (content|activity|login|transaction)\b', 15, 'Mentions suspicious activity'),
        (r'\b(contact support|secure your account|restore access|unlock your account)\b', 15, 'Asks user to contact support or restore access')]
    for pattern, points, reason in checks:
        if re.search(pattern, t):
            score += points
            reasons.append(reason)
    for raw in URL_RE.findall(text or '')[:10]:
        u = raw if raw.lower().startswith(('http://', 'https://')) else 'https://' + raw
        p = urlparse(u)
        host = (p.hostname or '').lower()
        if p.scheme == 'http':
            score += 15
            reasons.append('Link uses unencrypted HTTP')
        if re.fullmatch(r'\d+(\.\d+){3}', host):
            score += 25
            reasons.append('Link uses a raw IP address')
        if host.startswith('xn--') or '.xn--' in host:
            score += 20
            reasons.append('Domain contains punycode')
        if host.count('-') >= 2:
            score += 10
            reasons.append('Domain contains several hyphens')
        if len(host) > 45:
            score += 10
            reasons.append('Unusually long domain name')
        if any(x in host for x in ('secure-login', 'verify-account', 'update-bank', 'free-prize')):
            score += 20
            reasons.append('Domain contains suspicious wording')
    score = min(score, 100)
    verdict = 'High Risk' if score >= 50 else 'Suspicious' if score >= 25 else 'Low Risk'
    if not reasons:
        reasons = ['No common warning signs detected by these local checks.']
    return verdict, score, list(dict.fromkeys(reasons))

def analyse_url(url):
    url = url.strip()
    candidate = url if url.lower().startswith(('http://', 'https://')) else 'https://' + url
    if not urlparse(candidate).hostname:
        return 'Suspicious', 50, ['URL format could not be understood.']
    return analyse(candidate)

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/scan/email', methods=['GET', 'POST'])
def email_scan():
    result = None
    if request.method == 'POST':
        content = request.form.get('content', '').strip()
        if not content:
            flash('Paste an email or message first.')
        else:
            v, s, r = analyse(content)
            save_scan('Email', 'Pasted message', v, s, r)
            result = {'verdict': v, 'score': s, 'reasons': r}
    return render_template('email.html', result=result)

@app.route('/scan/website', methods=['GET', 'POST'])
def website_scan():
    result = None
    if request.method == 'POST':
        url = request.form.get('url', '').strip()
        if not url:
            flash('Enter a website URL first.')
        else:
            v, s, r = analyse_url(url)
            save_scan('Website', url, v, s, r)
            result = {'verdict': v, 'score': s, 'reasons': r}
    return render_template('website.html', result=result)

@app.route('/scan/image', methods=['GET', 'POST'])
@app.route('/image-scan', methods=['GET', 'POST'])
def image_scan():
    result = None
    if request.method == 'POST':
        f = request.files.get('image') or request.files.get('file')
        if not f or f.filename == '':
            flash('Please choose an image first.')
        elif not OCR_AVAILABLE:
            flash('OCR engine not available on server.')
        else:
            try:
                im = Image.open(f.stream).convert('RGB')
                im.thumbnail((1200, 1200))
                ocr_result, _ = _ocr_engine(np.array(im))
                extracted = ' '.join(item[1] for item in ocr_result).strip() if ocr_result else ''
                if not extracted:
                    flash('No text found in image. Try a clearer screenshot.')
                else:
                    v, s, r = analyse(extracted)
                    for link in re.findall(r'https?://\S+|www\.\S+', extracted):
                        v2, s2, r2 = analyse_url(link.strip('.,);]'))
                        if s2 > s:
                            v, s, r = v2, s2, r2
                    name = secure_filename(f.filename)
                    save_scan('Image OCR', name, v, s, r)
                    result = {'verdict': v, 'score': s, 'reasons': r, 'text': extracted}
            except Exception as e:
                flash('Image scan failed. ' + str(e))
    return render_template('image.html', result=result, ocr_available=OCR_AVAILABLE)

@app.route('/history')
def history():
    with sqlite3.connect(DB) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute('SELECT * FROM scans ORDER BY id DESC LIMIT 50').fetchall()
    return render_template('history.html', rows=rows)

@app.route('/support')
def support():
    return render_template('support.html')

@app.errorhandler(413)
def too_large(_):
    flash('Image is too large. Maximum upload size is 5 MB.')
    return redirect(url_for('image_scan'))

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)