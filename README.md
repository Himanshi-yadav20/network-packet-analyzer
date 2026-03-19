# 🛡️ VulnScanner — Web Vulnerability Scanner

A lightweight web application that scans any website for common security vulnerabilities. Built with Python (Flask) and vanilla JavaScript.

> **Built by Himanshi Yadav** · CSE @ LPU · [GitHub](https://github.com/Himanshi-yadav20)

---

## 🔍 What It Checks

| Check | Description |
|-------|-------------|
| ✅ HTTPS | Verifies encrypted connection |
| 🔐 SSL Certificate | Checks validity and expiry date |
| 🌐 Open Ports | Scans 11 common ports for exposure |
| 🛡️ Security Headers | Checks 6 critical HTTP headers |
| 🖥️ Server Info | Detects version/tech disclosure |
| ⚠️ XSS Indicators | Detects script injection patterns |
| 💉 SQL Injection | Error-based SQL vulnerability detection |

---

## 🚀 How to Run

### 1. Clone the repo
```bash
git clone https://github.com/Himanshi-yadav20/vuln-scanner.git
cd vuln-scanner
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the app
```bash
python app.py
```

### 4. Open in browser
```
http://localhost:5000
```

---

## 📸 Features

- 🔎 **7 automated security checks**
- 📊 **Security grade** (A to F) based on risk score
- 📄 **Downloadable text report** for each scan
- 🎨 **Modern dark UI** with animated scan steps
- ⚡ **Fast** — results in seconds

---

## 🗂️ Project Structure

```
vuln-scanner/
├── app.py              # Flask backend + scanner logic
├── requirements.txt    # Dependencies
├── templates/
│   └── index.html      # Main HTML page
├── static/
│   ├── css/style.css   # Styling
│   └── js/main.js      # Frontend logic
└── reports/            # Auto-generated scan reports
```

---

## ⚠️ Disclaimer

> This tool is for **educational purposes only**.  
> Only scan websites you **own** or have **explicit permission** to test.  
> Unauthorized scanning may be illegal.

---

## 🛠️ Tech Stack

`Python` · `Flask` · `JavaScript` · `HTML/CSS` · `Socket` · `SSL` · `Requests` · `OWASP`

---

## 📬 Connect

- 📧 himanshiyadav7677@gmail.com  
- 💼 [LinkedIn](https://www.linkedin.com/in/himanshi-yadav)  
- 🐙 [GitHub](https://github.com/Himanshi-yadav20)
