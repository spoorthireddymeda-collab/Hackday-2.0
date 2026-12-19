import streamlit as st
import pandas as pd

from detection_engine.risk_analyzer import analyze

from database.storage import (
    initialise_database,
    create_user,
    authenticate_user,
    save_scan,
    get_history
)


# ---------------- PAGE CONFIGURATION ----------------

st.set_page_config(
    page_title="ScamShield",
    page_icon="🛡️",
    layout="wide"
)

initialise_database()


# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>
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

.stButton button {
    border-radius: 8px;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)


# ---------------- SESSION INITIALISATION ----------------

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False

if "user_id" not in st.session_state:
    st.session_state.user_id = None

if "username" not in st.session_state:
    st.session_state.username = None

if "last_result" not in st.session_state:
    st.session_state.last_result = None


# ---------------- LOGIN AND REGISTRATION ----------------

def show_authentication():

    st.title("🛡️ SCAMSHIELD")

    st.subheader("Regional Language Scam Detection Platform")

    st.write(
        "Create your own account or log in to access "
        "your private ScamShield dashboard."
    )

    login_tab, register_tab = st.tabs([
        "Login",
        "Create Account"
    ])

    # LOGIN

    with login_tab:

        st.subheader("Welcome Back")

        with st.form("login_form"):

            login_username = st.text_input(
                "Username",
                key="login_username"
            )

            login_password = st.text_input(
                "Password",
                type="password",
                key="login_password"
            )

            login_submit = st.form_submit_button(
                "Login",
                type="primary",
                use_container_width=True
            )

        if login_submit:

            if not login_username.strip() or not login_password:
                st.warning("Please enter your username and password.")

            else:
                user = authenticate_user(
                    login_username,
                    login_password
                )

                if user:

                    st.session_state.logged_in = True
                    st.session_state.user_id = user["id"]
                    st.session_state.username = user["username"]
                    st.session_state.last_result = None

                    st.success("Login successful!")
                    st.rerun()

                else:
                    st.error("Invalid username or password.")

    # REGISTRATION

    with register_tab:

        st.subheader("Create Your Personal Account")

        with st.form("register_form"):

            new_username = st.text_input(
                "Choose a username",
                help="3–30 characters: letters, numbers or underscores."
            )

            new_password = st.text_input(
                "Create password",
                type="password"
            )

            confirm_password = st.text_input(
                "Confirm password",
                type="password"
            )

            register_submit = st.form_submit_button(
                "Create Account",
                type="primary",
                use_container_width=True
            )

        if register_submit:

            if not new_username.strip():
                st.warning("Please enter a username.")

            elif new_password != confirm_password:
                st.error("Passwords do not match.")

            else:
                success, message = create_user(
                    new_username,
                    new_password
                )

                if success:
                    st.success(message)
                    st.info("Please go to the Login tab and sign in.")

                else:
                    st.error(message)

    st.divider()

    st.caption(
        "Your account and scan history are stored separately. "
        "Never share your password or OTP with anyone."
    )


# ---------------- MAIN APPLICATION ----------------

def show_dashboard():

    st.title("🛡️ SCAMSHIELD")

    st.caption(
        "Regional Language Scam Detection & Protection"
    )

    st.sidebar.title("🛡️ ScamShield")

    st.sidebar.success(
        f"Logged in as: {st.session_state.username}"
    )

    page = st.sidebar.radio(
        "Navigation",
        [
            "Dashboard",
            "Message Scanner",
            "My Scan History",
            "About"
        ]
    )

    if st.sidebar.button(
        "Logout",
        use_container_width=True
    ):

        st.session_state.logged_in = False
        st.session_state.user_id = None
        st.session_state.username = None
        st.session_state.last_result = None

        st.rerun()

    st.divider()

    # ---------------- DASHBOARD ----------------

    if page == "Dashboard":

        st.header("Welcome to Your Dashboard")

        history = get_history(st.session_state.user_id)

        total_scans = len(history)

        high_risk = sum(
            1 for item in history if item[3] == "HIGH"
        )

        medium_risk = sum(
            1 for item in history if item[3] == "MEDIUM"
        )

        low_risk = sum(
            1 for item in history if item[3] == "LOW"
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Scans", total_scans)
        col2.metric("High Risk", high_risk)
        col3.metric("Medium Risk", medium_risk)
        col4.metric("Low Risk", low_risk)

        st.subheader("Your Recent Activity")

        if history:

            recent = pd.DataFrame(
                history[:5],
                columns=[
                    "ID",
                    "Message",
                    "Risk Score",
                    "Risk Level",
                    "Warnings",
                    "Date"
                ]
            )

            st.dataframe(
                recent,
                use_container_width=True,
                hide_index=True
            )

        else:
            st.info(
                "You have not scanned any messages yet."
            )

    # ---------------- MESSAGE SCANNER ----------------

    elif page == "Message Scanner":

        st.header("Message Security Scanner")

        st.write(
            "Analyse suspicious loan messages, payment requests "
            "and links in English or Telugu."
        )

        message = st.text_area(
            "Enter or paste a suspicious message",
            height=180,
            placeholder=(
                "మీకు తక్షణ రుణం మంజూరైంది. "
                "ప్రాసెసింగ్ ఫీజు వెంటనే చెల్లించండి."
            )
        )

        if st.button(
            "🔍 Analyse Message",
            type="primary"
        ):

            if not message.strip():

                st.warning("Please enter a message first.")

            else:

                result = analyze(message)

                save_scan(
                    st.session_state.user_id,
                    message,
                    result["score"],
                    result["risk"],
                    result["warnings"]
                )

                st.session_state.last_result = result

        result = st.session_state.last_result

        if result:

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

                st.error(
                    "🚨 HIGH RISK: Suspicious patterns detected!"
                )

            elif result["risk"] == "MEDIUM":

                st.warning(
                    "⚠️ MEDIUM RISK: Be cautious!"
                )

            else:

                st.success(
                    "No major known warning patterns detected."
                )

            st.subheader("Why Was This Message Flagged?")

            if result["warnings"]:

                for warning in result["warnings"]:
                    st.write("🔴", warning)

            else:

                st.info(
                    "No known warning indicators were found."
                )

            st.subheader("URL Analysis")

            if result["urls"]:

                for url in result["urls"]:

                    st.write("🔗", url["url"])

                    if url["flags"]:

                        for flag in url["flags"]:
                            st.write("⚠️", flag)

                    else:

                        st.write(
                            "No basic URL warning indicators found."
                        )

            else:

                st.write("No URLs detected.")

            st.subheader("Recommended Action")

            st.info(result["recommendation"])

            st.caption(
                "ScamShield is a rule-based screening prototype. "
                "Its score is not a probability of fraud and cannot "
                "guarantee that a message or link is safe."
            )

    # ---------------- PERSONAL HISTORY ----------------

    elif page == "My Scan History":

        st.header("📊 My Scan History")

        history = get_history(st.session_state.user_id)

        if history:

            df = pd.DataFrame(
                history,
                columns=[
                    "ID",
                    "Message",
                    "Risk Score",
                    "Risk Level",
                    "Warnings",
                    "Date"
                ]
            )

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

            st.subheader("My Risk Distribution")

            chart_data = df["Risk Level"].value_counts()

            st.bar_chart(chart_data)

            csv_data = df.to_csv(index=False).encode("utf-8")

            st.download_button(
                "Download My Scan History",
                data=csv_data,
                file_name="my_scamshield_history.csv",
                mime="text/csv"
            )

        else:

            st.info(
                "No scan history available for your account."
            )

    # ---------------- ABOUT ----------------

    elif page == "About":

        st.header("About ScamShield")

        st.write("""
        ScamShield is an experimental digital safety platform
        designed to identify suspicious loan messages, phishing
        patterns and potentially misleading URLs.

        **Current capabilities**

        - Individual user registration and login
        - Separate scan histories for each account
        - English and Telugu scam phrase detection
        - Advance payment request analysis
        - OTP and sensitive information warning detection
        - URL warning indicators
        - Explainable risk scoring
        - Personal dashboard and history export

        **Future development**

        - Android notification monitoring
        - Advanced NLP and machine learning
        - Community scam reporting
        - More Indian regional languages
        - External threat intelligence integration
        """)

        st.info(
            "Your scan history is associated with your account."
        )


# ---------------- APPLICATION ENTRY POINT ----------------

if st.session_state.logged_in:

    show_dashboard()

else:

    show_authentication()
