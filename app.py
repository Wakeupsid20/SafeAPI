import streamlit as st
import requests
from urllib.parse import urlparse
import json
from datetime import datetime

# -------------------- PAGE CONFIG --------------------
st.set_page_config(
    page_title="SafeAPI - Advanced API Security Monitor",
    page_icon="🛡️",
    layout="centered",
)

# -------------------- CUSTOM CSS --------------------
st.markdown("""
    <style>
    /* Background gradient and fonts */
    body {
        background: radial-gradient(circle at top, #0f2027, #203a43, #2c5364);
        color: white !important;
        font-family: 'Poppins', sans-serif;
    }
    .main {
        background-color: #0e1117;
        padding: 2rem;
        border-radius: 12px;
        box-shadow: 0px 0px 20px #00b4d8;
    }
    h1, h2, h3 {
        color: #4cc9f0;
        text-align: center;
    }
    .metric-card {
        background-color: rgba(255,255,255,0.05);
        border-left: 4px solid #00b4d8;
        border-radius: 10px;
        padding: 15px;
        margin: 10px 0;
    }
    .stButton>button {
        background: linear-gradient(90deg, #00b4d8, #0077b6);
        color: white;
        border: none;
        border-radius: 8px;
        font-weight: 600;
        padding: 0.5rem 1rem;
        transition: 0.3s;
    }
    .stButton>button:hover {
        background: linear-gradient(90deg, #48cae4, #00b4d8);
        transform: scale(1.05);
    }
    .report-box {
        background-color: rgba(255,255,255,0.1);
        border-radius: 10px;
        padding: 10px 20px;
        margin-top: 15px;
    }
    .footer {
        text-align: center;
        margin-top: 30px;
        font-size: 13px;
        color: #aaa;
    }
    </style>
""", unsafe_allow_html=True)

# -------------------- HEADER --------------------
st.markdown("<h1>🛡️ SafeAPI - Advanced API Security Monitor</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align:center; color:#adb5bd;'>Analyze APIs for HTTPS, CORS, Authentication & Token Security in real time.</p>", unsafe_allow_html=True)
st.divider()

# -------------------- INPUT --------------------
st.subheader("🔗 Enter API Endpoint")
url = st.text_input("Example: https://api.example.com/users", placeholder="Paste your API endpoint here...")

# -------------------- MAIN ANALYSIS --------------------
if st.button("🚀 Start Security Scan"):
    if not url:
        st.warning("Please enter a valid API URL.")
    else:
        parsed = urlparse(url)
        results = []
        score = 100

        # 1️⃣ HTTPS Check
        if parsed.scheme != "https":
            results.append(("❌ Insecure Protocol", "Use HTTPS instead of HTTP"))
            score -= 25

        # 2️⃣ Response Check
        headers = {"User-Agent": "SafeAPI-Security-Scanner"}
        try:
            response = requests.get(url, headers=headers, timeout=5)
        except Exception as e:
            st.error(f"❌ Unable to connect: {e}")
            st.stop()

        # 3️⃣ Authorization Header
        if "Authorization" not in response.request.headers:
            results.append(("⚠️ Missing Auth Header", "Add token or API key authentication"))
            score -= 20

        # 4️⃣ CORS Policy
        cors = response.headers.get("Access-Control-Allow-Origin")
        if not cors:
            results.append(("⚠️ No CORS Policy", "Set explicit allowed origins"))
            score -= 10
        elif cors == "*":
            results.append(("⚠️ Open CORS Policy", "Restrict to specific domains"))
            score -= 15

        # 5️⃣ Token Exposure
        if any(x in url.lower() for x in ["apikey", "token", "secret"]):
            results.append(("❌ Token Exposed in URL", "Never include API keys or tokens in query params"))
            score -= 30

        # -------------------- RESULTS SECTION --------------------
        st.markdown("## 🧠 Security Report Summary")

        col1, col2 = st.columns(2)
        col1.metric("🧾 Endpoints Scanned", "1")
        col2.metric("🔒 Security Score", f"{score}/100")

        st.markdown("---")

        if results:
            st.markdown("### 🚨 Vulnerabilities Found")
            for title, desc in results:
                st.markdown(f"<div class='metric-card'><b>{title}</b><br><span style='color:#ccc;'>{desc}</span></div>", unsafe_allow_html=True)
        else:
            st.success("✅ Excellent! No major security issues detected.")
        
        # Gauge-like progress
        st.markdown("### 🧮 Security Gauge")
        st.progress(score / 100)

        # Export report
        report = {
            "url": url,
            "score": score,
            "issues": [r[0] for r in results],
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        report_json = json.dumps(report, indent=4)
        st.download_button("⬇️ Download Security Report (JSON)", report_json, "safeapi_report.json", "application/json")

        # Threat level summary
        st.markdown("### ⚡ Threat Level")
        if score >= 80:
            st.success("🟢 Secure: Minimal risk detected.")
        elif 50 <= score < 80:
            st.warning("🟡 Moderate: Review and fix key security headers.")
        else:
            st.error("🔴 High Risk: Multiple vulnerabilities found!")

# -------------------- SIDEBAR --------------------
st.sidebar.image("https://cdn-icons-png.flaticon.com/512/10337/10337903.png", width=100)
st.sidebar.title("📘 Quick Security Checklist")
st.sidebar.markdown("""
✅ Always use HTTPS  
✅ Secure tokens with headers  
✅ Limit CORS domains  
✅ Implement rate-limiting  
✅ Sanitize all input  
""")

st.sidebar.markdown("---")
st.sidebar.info("🔐 Built with ❤️ using Streamlit, Python & Requests")

st.markdown("<div class='footer'>© 2025 SafeAPI | Powered by Streamlit</div>", unsafe_allow_html=True)

st.sidebar.markdown("Made with ❤️ by [Sid](https://github.com/Wakeupsid20")