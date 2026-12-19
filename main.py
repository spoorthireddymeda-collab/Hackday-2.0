
import streamlit as st
import pandas as pd

from detection_engine.risk_analyzer import analyze
from database.history import (
    initialise_database,
    save_scan,
    get_history
)

st.set_page_config(
    page_title="ScamShield",
    page_icon="🛡️",
    layout="wide"
)

initialise_database()

# Custom styling
st.markdown("""
<style>
.main {
    background-color: #0b1220;
}
.stApp {
    background-color: #0b1220;
}
h1, h2, h3, p, label {
    color: #f1f5f9;
}
div[data-testid="stMetric"] {
    background: #172438;
    padding: 18px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ SCAMSHIELD")
st.caption("AI-assisted Regional Language Scam Detection & Protection")

st.divider()

# Sidebar
st.sidebar.title("🛡️ ScamShield")
page = st.sidebar.radio(
    "Navigation",
    ["Message Scanner", "Scan History", "About"]
)

if page == "Message Scanner":

    st.header("Message Security Scanner")

    st.write(
        "Analyse suspicious loan messages, payment requests "
        "and links in English or Telugu."
    )

    message = st.text_area(
        "Enter or paste a suspicious message",
        height=180,
        placeholder=(
            "Example: Your instant loan is approved. "
            "Pay processing fee immediately..."
        )
    )

    if st.button("🔍 Analyse Message", type="primary"):

        if not message.strip():
            st.warning("Please enter a message first.")

        else:
            result = analyze(message)

            save_scan(
                message,
                result["score"],
                result["risk"]
            )

            st.divider()
            st.subheader("Analysis Results")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Risk Score",
                f'{result["score"]}/100'
            )

            col2.metric(
                "Risk Level",
                result["risk"]
            )

            col3.metric(
                "Warning Signs",
                len(result["warnings"])
            )

            if result["risk"] == "HIGH":
                st.error("🚨 HIGH RISK: Suspicious patterns detected!")

            elif result["risk"] == "MEDIUM":
                st.warning("⚠️ MEDIUM RISK: Be cautious!")

            else:
                st.success("No major known warning patterns detected.")

            st.subheader("Why was this message flagged?")

            if result["warnings"]:
                for warning in result["warnings"]:
                    st.write("🔴", warning)
            else:
                st.info("No known warning indicators were found.")

            st.subheader("URL Analysis")

            if result["urls"]:
                for url in result["urls"]:
                    st.write("🔗", url["url"])

                    if url["flags"]:
                        for flag in url["flags"]:
                            st.write("⚠️", flag)
                    else:
                        st.write("No basic URL warning indicators found.")
            else:
                st.write("No URLs detected.")

            st.subheader("Recommended Action")
            st.info(result["recommendation"])

            st.caption(
                "This is a prototype pattern-based screening tool. "
                "Its score is not a probability of fraud and cannot "
                "guarantee that a message or link is safe."
            )

elif page == "Scan History":

    st.header("📊 Scan History")

    history = get_history()

    if history:
        df = pd.DataFrame(
            history,
            columns=[
                "ID",
                "Message",
                "Risk Score",
                "Risk Level",
                "Date"
            ]
        )

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Scans", len(df))
        col2.metric(
            "High Risk",
            int((df["Risk Level"] == "HIGH").sum())
        )
        col3.metric(
            "Medium Risk",
            int((df["Risk Level"] == "MEDIUM").sum())
        )

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Risk Distribution")

        chart_data = df["Risk Level"].value_counts()
        st.bar_chart(chart_data)

    else:
        st.info("No scan history available yet.")

elif page == "About":

    st.header("About ScamShield")

    st.write("""
    ScamShield is an experimental digital safety platform
    designed to identify suspicious loan messages, phishing
    patterns and potentially misleading URLs.

    Core capabilities:

    - English and Telugu scam phrase detection
    - Suspicious payment request analysis
    - URL warning indicators
    - Explainable risk scoring
    - Local scan history

    Future development:

    - Android notification monitoring
    - Advanced NLP and machine learning
    - Community scam reporting
    - Expanded regional language support
    - Cloud-based threat intelligence
    """)

    st.success("Building a safer digital environment.")
