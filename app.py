import streamlit as st
import pandas as pd
import json

from scanner import analyze_message
from url_scanner import analyze_url

from database import (
    create_table,
    save_scan,
    get_history,
    save_url_scan,
    get_url_history
)


# ----------------------------------
# PAGE CONFIGURATION
# ----------------------------------

st.set_page_config(
    page_title="CyberShield | Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

create_table()


# ----------------------------------
# CUSTOM DARK THEME
# ----------------------------------

st.markdown("""
<style>

.stApp {
    background-color: #080F1E;
    color: #E5EFFF;
}

[data-testid="stHeader"] {
    background-color: #080F1E;
}

h1 {
    color: #38BDF8 !important;
    font-size: 42px !important;
    font-weight: 800 !important;
}

h2, h3 {
    color: #7DD3FC !important;
}

p, label {
    color: #CBD5E1 !important;
}

[data-testid="stMetric"] {
    background-color: #111D33;
    border: 1px solid #1E4265;
    padding: 20px;
    border-radius: 14px;
}

[data-testid="stMetricValue"] {
    color: #38BDF8;
}

.stButton > button {
    background: linear-gradient(90deg, #0878C9, #06B6D4);
    color: white;
    border: none;
    border-radius: 10px;
    padding: 10px 25px;
    font-weight: bold;
}

.stButton > button:hover {
    border: 1px solid #38BDF8;
    color: white;
}

textarea {
    background-color: #111D33 !important;
    color: white !important;
}

hr {
    border-color: #1E4265;
}

</style>
""", unsafe_allow_html=True)


# ----------------------------------
# APPLICATION HEADING
# ----------------------------------

st.title("🛡️ CyberShield")

st.subheader(
    "Digital Fraud & Phishing Detection System"
)

st.write(
    "Your intelligent security dashboard "
    "for identifying suspicious messages "
    "and monitoring digital threats."
)

st.divider()


# ==================================
# MESSAGE SCANNER
# ==================================

st.header("🔍 Message Scanner")

message = st.text_area(
    "Enter a suspicious message",
    placeholder="Paste your suspicious message here...",
    height=130
)

if st.button("🔎 Analyse Message", width="stretch"):

    if message.strip():

        result = analyze_message(message)

        save_scan(
            message,
            result["score"],
            result["risk"]
        )

        st.subheader("Analysis Results")

        st.metric(
            "Risk Score",
            f"{result['score']}/100"
        )

        if result["risk"] == "High Risk":
            st.error("🚨 High Risk Detected")

        elif result["risk"] == "Medium Risk":
            st.warning("⚠️ Medium Risk Detected")

        else:
            st.success("✅ Low Risk Detected")

        st.write("### Detection Reasons")

        if result["reasons"]:
            for reason in result["reasons"]:
                st.write("•", reason)
        else:
            st.write("No suspicious patterns detected.")

        st.info(
            "Safety Tip: Never share your OTP, "
            "password or banking details with unknown people."
        )

    else:
        st.warning("Please enter a message first.")


st.divider()


# ==================================
# NEW URL SCANNER
# ==================================

st.header("🌐 URL Security Scanner")

st.write(
    "Check suspicious links and identify "
    "potential phishing indicators."
)

url = st.text_input(
    "Enter URL to scan",
    placeholder="https://example.com"
)

if st.button("🛡️ Scan URL", width="stretch"):

    if url.strip():

        result = analyze_url(url)

        # Save URL scan in database
        save_url_scan(
            result["url"],
            result["risk_score"],
            result["risk_level"],
            result["reasons"]
        )

        st.subheader("URL Analysis Results")

        col1, col2 = st.columns(2)

        with col1:
            st.metric(
                "Risk Score",
                f"{result['risk_score']}/100"
            )

        with col2:
            st.metric(
                "Risk Level",
                result["risk_level"]
            )

        # Risk indicators
        if result["risk_level"] == "High Risk":
            st.error("🚨 High Risk URL Detected!")

        elif result["risk_level"] == "Medium Risk":
            st.warning("⚠️ Medium Risk URL Detected!")

        elif result["risk_level"] == "Low Risk":
            st.success("✅ Low Risk URL")

        else:
            st.error("Invalid URL")

        # Detection reasons
        st.write("### 🔍 Detection Reasons")

        for reason in result["reasons"]:
            st.write("•", reason)

        st.info(
            "Safety Tip: Never open unknown links "
            "or enter personal information on suspicious websites."
        )

        st.caption(
            "This scanner uses URL pattern analysis. "
            "A low risk score does not guarantee that a website is safe."
        )

    else:
        st.warning("Please enter a URL first.")


st.divider()


# ==================================
# FETCH MESSAGE HISTORY
# ==================================

history = get_history()

if history:

    df = pd.DataFrame(
        history,
        columns=[
            "ID",
            "Message",
            "Risk Score",
            "Risk Level",
            "Scan Time"
        ]
    )

    total_scans = len(df)

    high_risk = len(
        df[df["Risk Level"] == "High Risk"]
    )

    medium_risk = len(
        df[df["Risk Level"] == "Medium Risk"]
    )

    low_risk = len(
        df[df["Risk Level"] == "Low Risk"]
    )

    suspicious_items = high_risk + medium_risk

else:

    df = pd.DataFrame(
        columns=[
            "ID",
            "Message",
            "Risk Score",
            "Risk Level",
            "Scan Time"
        ]
    )

    total_scans = 0
    high_risk = 0
    medium_risk = 0
    low_risk = 0
    suspicious_items = 0


# ==================================
# FETCH URL HISTORY
# ==================================

url_history = get_url_history()

if url_history:

    url_df = pd.DataFrame(
        url_history,
        columns=[
            "ID",
            "URL",
            "Risk Score",
            "Risk Level",
            "Detection Reasons",
            "Scan Time"
        ]
    )

    # Convert saved JSON reasons into readable text
    def format_reasons(value):
        try:
            reasons = json.loads(value)
            return "; ".join(reasons)
        except (TypeError, ValueError):
            return str(value)

    url_df["Detection Reasons"] = (
        url_df["Detection Reasons"].apply(format_reasons)
    )

    total_url_scans = len(url_df)

    url_high = len(
        url_df[url_df["Risk Level"] == "High Risk"]
    )

    url_medium = len(
        url_df[url_df["Risk Level"] == "Medium Risk"]
    )

    url_low = len(
        url_df[url_df["Risk Level"] == "Low Risk"]
    )

else:

    url_df = pd.DataFrame(
        columns=[
            "ID",
            "URL",
            "Risk Score",
            "Risk Level",
            "Detection Reasons",
            "Scan Time"
        ]
    )

    total_url_scans = 0
    url_high = 0
    url_medium = 0
    url_low = 0


# ==================================
# DASHBOARD STATISTICS
# ==================================

st.header("📊 Security Overview")

st.subheader("Message Scan Statistics")

col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.metric("Total Scans", total_scans)

with col2:
    st.metric("Suspicious Items", suspicious_items)

with col3:
    st.metric("High Risk", high_risk)

with col4:
    st.metric("Medium Risk", medium_risk)

with col5:
    st.metric("Low Risk", low_risk)


st.divider()

st.subheader("URL Scan Statistics")

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Total URL Scans", total_url_scans)

with col2:
    st.metric("High Risk URLs", url_high)

with col3:
    st.metric("Medium Risk URLs", url_medium)

with col4:
    st.metric("Low Risk URLs", url_low)


# ==================================
# RISK ANALYTICS
# ==================================

st.divider()

st.header("📈 Risk Analytics")

st.subheader("Message Risk Analytics")

if total_scans > 0:

    chart_data = pd.DataFrame({
        "Risk Level": [
            "High Risk",
            "Medium Risk",
            "Low Risk"
        ],
        "Number of Scans": [
            high_risk,
            medium_risk,
            low_risk
        ]
    })

    st.bar_chart(
        chart_data.set_index("Risk Level")
    )

else:

    st.info("Analyse a message to generate security analytics.")


st.subheader("URL Risk Analytics")

if total_url_scans > 0:

    url_chart = pd.DataFrame({
        "Risk Level": [
            "High Risk",
            "Medium Risk",
            "Low Risk"
        ],
        "Number of URLs": [
            url_high,
            url_medium,
            url_low
        ]
    })

    st.bar_chart(
        url_chart.set_index("Risk Level")
    )

else:

    st.info("Scan a URL to generate URL analytics.")


# ==================================
# MESSAGE SCAN HISTORY
# ==================================

st.divider()

st.header("📋 Message Scan History")

if not df.empty:

    st.dataframe(
        df,
        width="stretch",
        hide_index=True
    )

else:

    st.info("No message scan history available yet.")


# ==================================
# URL SCAN HISTORY
# ==================================

st.divider()

st.header("🌐 URL Scan History")

if not url_df.empty:

    st.dataframe(
        url_df,
        width="stretch",
        hide_index=True
    )

else:

    st.info("No URL scan history available yet.")


# ==================================
# FOOTER
# ==================================

st.divider()

st.caption(
    "🛡️ CyberShield | Digital Fraud & "
    "Phishing Detection System"
)

st.caption(
    "Stay Alert. Stay Protected."
)