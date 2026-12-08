import streamlit as st
from ml_models.detection.combined_detector import CombinedPhishingDetector

st.set_page_config(page_title="PhishCatcher", page_icon="🛡️", layout="centered")
st.title("🛡️ PhishCatcher - Phishing URL Detector")
st.markdown("""
A modern, web-based interface for client-side defense against web spoofing attacks using machine learning.

*Enter a URL below and click **Analyze** to check if it's legitimate or phishing.*
""")

if 'detector' not in st.session_state:
    detector = CombinedPhishingDetector()
    detector.load_models()
    st.session_state.detector = detector
else:
    detector = st.session_state.detector

url = st.text_input("Enter URL to analyze", "", help="Paste the URL you want to check.")

if st.button("Analyze", type="primary"):
    if not url.strip():
        st.warning("Please enter a URL.")
    else:
        with st.spinner("Analyzing URL..."):
            try:
                result = detector.analyze_comprehensive(url)
                final = result.get("final_decision", {})
                verdict = final.get("prediction", "Unknown")
                confidence = final.get("confidence", 0.0)
                reasoning = final.get("reasoning", "")
                url_analysis = result.get("url_analysis", {})
                html_analysis = result.get("html_analysis", {})

                # Display main verdict
                if verdict == "Legitimate":
                    st.success(f"✅ Legitimate\nConfidence: {confidence:.2%}\nReasoning: {reasoning}")
                    # Show features that indicated legitimacy
                    legit_features = []
                    if url_analysis and url_analysis.get("prediction") == "Legitimate":
                        legit_features.append("URL structure appears safe")
                    if html_analysis and html_analysis.get("prediction") == "Legitimate":
                        legit_features.append("HTML content appears safe")
                    if legit_features:
                        st.markdown("**Why this URL is considered legitimate:**")
                        st.markdown("\n".join(f"- {f}" for f in legit_features))
                    st.info("**Tip:** Even legitimate-looking URLs can be spoofed. Always double-check before entering sensitive information.")
                elif verdict == "Phishing":
                    st.error(f"⚠️ Phishing\nConfidence: {confidence:.2%}\nReasoning: {reasoning}")
                    # Show suspicious features
                    suspicious_features = []
                    if url_analysis and url_analysis.get("prediction") == "Phishing":
                        url_prob = url_analysis.get("phishing_probability", 0)
                        if url_prob > 0.5:
                            suspicious_features.append("URL structure is suspicious (e.g., strange domain, many special characters, or known phishing patterns)")
                    if html_analysis and html_analysis.get("prediction") == "Phishing":
                        key_feats = html_analysis.get("key_features", {})
                        if key_feats:
                            suspicious_features.append(f"HTML content contains suspicious elements: {', '.join(list(key_feats.keys())[:5])}")
                    if suspicious_features:
                        st.markdown("**Why this URL is flagged as phishing:**")
                        st.markdown("\n".join(f"- {f}" for f in suspicious_features))
                    st.warning("**Warning:** This URL shows signs of phishing. Do not enter any personal information!")
                else:
                    st.info(f"❓ Unable to determine\nConfidence: {confidence:.2%}\nReasoning: {reasoning}")

                # Advanced details (collapsible)
                with st.expander("Show advanced details"):
                    st.markdown("**URL Analysis:**")
                    st.json(url_analysis)
                    st.markdown("**HTML Analysis:**")
                    st.json(html_analysis)
            except Exception as e:
                st.error(f"Error: {e}")

st.markdown("""
---
Project by Vinay Kumar K (USN: 1NT23MC112) | Guide: Mr. Channabasava
""")
