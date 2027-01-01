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
        (r'\b(warning|alert|notice|attention|important)\b.{0,40}\b(account|bank|payment|verify|blocked|suspended|action)\b', 15, 'Warning or alert style message'),
        (r'\b(verify|confirm|update|complete)\s+(your\s+)?(account|password|details|identity|kyc|pan|aadhaar|aadhar)\b', 25, 'Requests account, KYC or identity verification'),
        (r'\b(kyc|pan card|aadhaar|aadhar)\b.{0,40}\b(expired|pending|update|verify|blocked|suspended|incomplete)\b', 25, 'KYC, PAN or Aadhaar update scam pattern'),
        (r'\b(urgent|immediately|act now|within 24 hours|today itself|last chance|final warning|hurry)\b', 15, 'Uses urgency or pressure language'),
        (r'\b(password|otp|cvv|pin|upi pin|bank details|card number|expiry date)\b', 20, 'Mentions sensitive credentials or banking details'),
        (r'\b(share|send|tell|enter)\b.{0,25}\b(otp|pin|password|cvv|code)\b', 30, 'Asks to share OTP, PIN or password'),
        (r'\b(prize|winner|lottery|lucky draw|free gift|claim now|won|congratulations)\b', 15, 'Uses unexpected prize or reward language'),
        (r'\b(click here|click the link|login now|sign in now|tap here|open link)\b', 10, 'Pressures the reader to click or sign in'),
        (r'\b(account|access|sim|card|upi|wallet).{0,30}\b(locked|suspended|restricted|blocked|disabled|deactivated|freeze|frozen)\b', 25, 'Claims account, SIM or card is locked or blocked'),
        (r'\bsuspicious (content|activity|login|transaction|attempt)\b', 15, 'Mentions suspicious activity'),
        (r'\b(contact support|secure your account|restore access|unlock your account|customer care|helpline)\b', 10, 'Asks user to contact support or restore access'),
        (r'\b(electricity|light bill|power|meter)\b.{0,50}\b(disconnect|disconnection|cut|pending|unpaid|pay now)\b', 25, 'Electricity bill disconnection scam pattern'),
        (r'\b(courier|parcel|package|delivery|customs|post office)\b.{0,50}\b(held|stuck|fee|charge|pay|address|verify|failed)\b', 20, 'Courier or parcel delivery scam pattern'),
        (r'\b(refund|cashback|money back)\b.{0,40}\b(claim|pending|approved|process|link|upi)\b', 20, 'Refund or cashback scam pattern'),
        (r'\b(job|work from home|part time|hiring|vacancy)\b.{0,50}\b(earn|salary|per day|whatsapp|telegram|registration fee)\b', 20, 'Fake job offer pattern'),
        (r'\b(investment|trading|crypto|bitcoin|stock|profit|double money|guaranteed return)\b', 20, 'Investment or guaranteed profit scam pattern'),
        (r'\b(loan|credit card)\b.{0,40}\b(approved|instant|pre-approved|no documents|low interest|apply now)\b', 15, 'Instant loan or credit card offer pattern'),
        (r'\b(challan|traffic fine|e-challan|penalty)\b.{0,40}\b(pay|pending|link|overdue)\b', 20, 'Traffic challan payment scam pattern'),
        (r'\b(sim|mobile number|phone number)\b.{0,40}\b(block|deactivate|verify|re-verify|disconnect)\b', 20, 'SIM block or re-verification scam pattern'),
        (r'\b(dear customer|dear user|valued customer)\b', 10, 'Generic greeting, no real name used'),
        (r'\b(download|install)\b.{0,30}\b(app|apk|anydesk|teamviewer|quicksupport)\b', 25, 'Asks to download an app or remote access tool'),
        (r'\b(scan|qr code|qr)\b.{0,30}\b(receive|refund|money|payment|prize)\b', 25, 'QR code payment scam pattern'),
        (r'\b(gift card|voucher|coupon)\b.{0,30}\b(free|won|claim|redeem)\b', 15, 'Free gift card or voucher pattern'),
        (r'\b(legal action|police|court|arrest|fir|case filed)\b', 20, 'Threatens legal or police action'),
        (r'\b(your account will be|will be blocked|will be suspended|will be closed|will be disconnected)\b', 20, 'Threatens account closure or disconnection')]
    for pattern, points, reason in checks:
        if re.search(pattern, t):
            score += points
            reasons.append(reason)
    if re.search(r'\b\d{10}\b', t) and re.search(r'\b(call|whatsapp|contact)\b', t):
        score += 10
        reasons.append('Asks to call or WhatsApp an unknown number')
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
        if host.endswith(('.xyz', '.top', '.click', '.online', '.site', '.icu', '.buzz')):
            score += 15
            reasons.append('Link uses a commonly abused domain ending')
        if any(x in host for x in ('secure-login', 'verify-account', 'update-bank', 'free-prize', 'kyc-update', 'refund', 'claim')):
            score += 20
            reasons.append('Domain contains suspicious wording')
    if URL_RE.search(text or '') and score >= 25:
        score += 10
        reasons.append('Suspicious message also contains a link')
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