# CyberShield AI – Ready Flask Project

## Included features
- Email/message text scanner
- Website URL pattern scanner (does not open the URL)
- Screenshot text scanner using OCR (requires Tesseract installation)
- SQLite scan history
- Support page with India's cyber-fraud helpline 1930 and official cybercrime portal

## Run on Windows / VS Code
1. Extract the ZIP and open the `CyberShield_AI_Ready` folder in VS Code.
2. Open Terminal in VS Code.
3. Create virtual environment: `py -m venv venv`
4. Activate it: `venv\\Scripts\\activate` (Command Prompt) or `venv\\Scripts\\Activate.ps1` (PowerShell).
5. Install packages: `pip install -r requirements.txt`
6. Start website: `python app.py`
7. Open `http://127.0.0.1:5000` in browser.

## Image scanner setup
Image OCR requires both Python packages (`Pillow`, `pytesseract`) and the Tesseract OCR Windows application. Install Tesseract from https://github.com/UB-Mannheim/tesseract/wiki. If not detected automatically, uncomment the `tesseract_cmd` line in `app.py` and correct the path.

## Important project limitation
This is a local educational prototype using transparent rule-based checks, not a trained AI/ML model or online threat-intelligence service. It can make mistakes. A Low Risk result does not guarantee safety. OCR only reads visible image text and cannot identify hidden image content or verify a logo. Do not enter passwords, OTPs or banking information.

## Customer support
The support page lists 1930, India's national cyber-fraud reporting helpline. It is not a project customer-care number. Project email and WhatsApp details are intentionally marked not configured because no verified contact details were provided. Add your own details before public use.
