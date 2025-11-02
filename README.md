# appling-cyber-defense-system-README.md-LICENSE-acds_full.py-Main-Python-script-with-AI-alerts
appling-cyber-defense-system/ ├── README.md ├── LICENSE ├── acds_full.py          # Main Python script with AI, alerts, dashboard ├── requirements.txt └── .gitignore
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from datetime import datetime
import json, os, subprocess, requests
import smtplib
from email.mime.text import MIMEText
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError

# ------------------------------
# Config
# ------------------------------
EVENTS_FILE = "login_events.json"
GIT_REPO_PATH = os.getcwd()
GIT_BRANCH = "main"
GIT_COMMIT_MSG = "Auto-update events + AI retrain + alerts"

# Email settings
EMAIL_SENDER = "youremail@gmail.com"
EMAIL_PASSWORD = "your_app_password"
EMAIL_RECEIVER = "receiver@gmail.com"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587

# Slack settings
SLACK_TOKEN = "xoxb-your-slack-token"
SLACK_CHANNEL = "#alerts"

# ------------------------------
# Helper Functions
# ------------------------------
def load_events():
    if os.path.exists(EVENTS_FILE):
        with open(EVENTS_FILE, "r") as f:
            return json.load(f)
    return []

def save_events(events):
    with open(EVENTS_FILE, "w") as f:
        json.dump(events, f, indent=2)

def git_commit_push():
    try:
        subprocess.run(["git", "add", EVENTS_FILE], cwd=GIT_REPO_PATH)
        subprocess.run(["git", "commit", "-m", GIT_COMMIT_MSG], cwd=GIT_REPO_PATH)
        subprocess.run(["git", "push", "origin", GIT_BRANCH], cwd=GIT_REPO_PATH)
        print(f"[{datetime.utcnow()}] Git push complete")
    except Exception as e:
        print(f"[Git Error] {e}")

# ------------------------------
# Alerts
# ------------------------------
def send_email_alert(subject, body):
    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = EMAIL_SENDER
    msg['To'] = EMAIL_RECEIVER
    try:
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(EMAIL_SENDER, EMAIL_PASSWORD)
        server.send_message(msg)
        server.quit()
        print(f"[{datetime.utcnow()}] Email alert sent.")
    except Exception as e:
        print(f"[Email Alert Error] {e}")

def send_slack_alert(message):
    client = WebClient(token=SLACK_TOKEN)
    try:
        client.chat_postMessage(channel=SLACK_CHANNEL, text=message)
        print(f"[{datetime.utcnow()}] Slack alert sent.")
    except SlackApiError as e:
        print(f"[Slack Alert Error] {e.response['error']}")

# ------------------------------
# AI & Security Logic
# ------------------------------
def get_geolocation(ip):
    try:
        response = requests.get(f"https://ipapi.co/{ip}/json/").json()
        return {
            "ip": ip,
            "country": response.get("country_name", "Unknown"),
            "region": response.get("region", "Unknown"),
            "city": response.get("city", "Unknown")
        }
    except:
        return {"ip": ip, "country": "Unknown", "region": "Unknown", "city": "Unknown"}

def detect_anomaly(record, events):
    score = 0
    if record["country"] != "US":
        score += 5
    ip_count = sum(1 for e in events if e["ip"] == record["ip"])
    if ip_count > 3:
        score += 2
    hour = datetime.fromisoformat(record["timestamp"]).hour
    if hour in [2,3,4,5]:
        score += 1
    return score >= 5

def retrain_model():
    print(f"[{datetime.utcnow()}] Retraining AI model... (stub)")

def nightly_update(events):
    print(f"[{datetime.utcnow()}] Nightly update starting...")
    retrain_model()
    git_commit_push()
    print(f"[{datetime.utcnow()}] Nightly update complete.")

# ------------------------------
# FastAPI App
# ------------------------------
app = FastAPI(title="Appling Cyber Defense System")

@app.get("/", response_class=HTMLResponse)
def dashboard():
    events = load_events()
    html = """
    <html><head><title>ACDS Dashboard</title><style>
    body{font-family:Arial;padding:20px;}table{border-collapse:collapse;width:100%;}
    th,td{border:1px solid #ddd;padding:8px;text-align:left;}
    th{background-color:#f2f2f2;}
    </style></head><body>
    <h1>Appling Cyber Defense Dashboard</h1>
    <table><tr><th>IP</th><th>Country</th><th>Region</th><th>City</th><th>Timestamp</th><th>Anomaly</th></tr>
    """
    for e in events:
        html += f"<tr><td>{e['ip']}</td><td>{e['country']}</td><td>{e['region']}</td><td>{e['city']}</td><td>{e['timestamp']}</td><td>{'⚠️' if e['anomaly'] else '✅'}</td></tr>"
    html += "</table></body></html>"
    return html

@app.post("/login-event")
async def login_event(data: dict):
    events = load_events()
    ip = data.get("ip")
    geo = get_geolocation(ip)
    record = {
        "ip": ip,
        "country": geo["country"],
        "region": geo["region"],
        "city": geo["city"],
        "timestamp": datetime.utcnow().isoformat()
    }
    record["anomaly"] = detect_anomaly(record, events)
    events.append(record)
    save_events(events)

    if record["anomaly"]:
        alert_message = f"Suspicious login detected!\nIP: {record['ip']}\nCountry: {record['country']}\nRegion: {record['region']}\nCity: {record['city']}\nTime: {record['timestamp']}"
        print(f"[ALERT] {alert_message}")
        send_email_alert("ACDS Suspicious Login Alert", alert_message)
        send_slack_alert(alert_message)

    retrain_model()
    git_commit_push()
    return {"record": record, "anomaly_detected": record["anomaly"]}

@app.get("/nightly-update")
def run_nightly_update():
    events = load_events()
    nightly_update(events)
    return {"status": "Nightly update complete"}

# ------------------------------
# Run App
# ------------------------------
if __name__ == "__main__":
    print("[ACDS] Starting enhanced combined backend + dashboard...")
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)

    
