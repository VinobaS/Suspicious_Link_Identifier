import streamlit as st
from urllib.parse import urlparse
import re

st.set_page_config(
    page_title="Suspicious Link Identifier",
    page_icon="🔗"
)

st.title("🔗 Suspicious Link Identifier")
st.write("Check whether a URL looks suspicious or safe.")

# -------------------------------
# Function to check URL
# -------------------------------
def check_url(url):

    score = 0
    reasons = []

    # Add scheme if missing
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    # 1. HTTPS check
    if parsed.scheme != "https":
        score += 1
        reasons.append("❌ Website does not use HTTPS")

    # 2. IP address check
    if hostname:
        ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"

        if re.match(ip_pattern, hostname):
            score += 2
            reasons.append("⚠️ URL uses an IP address instead of a domain name")

    # 3. @ symbol
    if "@" in url:
        score += 2
        reasons.append("⚠️ URL contains '@' symbol")

    # 4. URL length
    if len(url) > 75:
        score += 1
        reasons.append("⚠️ URL is unusually long")

    # 5. Suspicious words
    suspicious_words = [
        "login",
        "verify",
        "verification",
        "password",
        "account",
        "update",
        "free",
        "winner",
        "prize",
        "bank",
        "secure",
        "confirm"
    ]

    found_words = []

    for word in suspicious_words:
        if word in url.lower():
            found_words.append(word)

    if found_words:
        score += 1
        reasons.append(
            "⚠️ Suspicious words found: " + ", ".join(found_words)
        )

    # 6. URL shorteners
    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "is.gd",
        "cutt.ly"
    ]

    if hostname:
        for shortener in shorteners:
            if shortener in hostname.lower():
                score += 2
                reasons.append("⚠️ URL uses a shortened-link service")
                break

    # 7. Too many subdomains
    if hostname:
        parts = hostname.split(".")

        if len(parts) > 4:
            score += 1
            reasons.append("⚠️ URL contains many subdomains")

    # -------------------------------
    # Final result
    # -------------------------------

    if score >= 4:
        result = "🚨 Suspicious Link"
    elif score >= 2:
        result = "⚠️ Potentially Suspicious"
    else:
        result = "✅ Probably Safe"

    return result, score, reasons


# -------------------------------
# Streamlit UI
# -------------------------------

url = st.text_input(
    "Enter a URL",
    placeholder="https://example.com"
)

if st.button("🔍 Check URL"):

    if url.strip() == "":
        st.warning("Please enter a URL.")

    else:
        result, score, reasons = check_url(url)

        st.subheader("Result")

        if score >= 4:
            st.error(result)
        elif score >= 2:
            st.warning(result)
        else:
            st.success(result)

        st.write("### Risk Score")
        st.write(f"**{score} / 10+**")

        if reasons:
            st.write("### Why?")
            for reason in reasons:
                st.write(reason)
        else:
            st.write("No obvious suspicious patterns were detected.")