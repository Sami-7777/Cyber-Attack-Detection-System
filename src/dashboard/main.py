"""
Futuristic high-tech cybersecurity dashboard for cyberattack detection.
"""
import streamlit as st
import requests
import json
from datetime import datetime
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
from fpdf import FPDF
import base64
import io


class CyberattackDashboard:
    """Futuristic dashboard for URL scanning."""

    def __init__(self):
        self.api_url = "http://127.0.0.1:8000/detect"
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json"
        })

    def check_connection(self) -> bool:
        """Check if API is connected."""
        try:
            response = self.session.post(self.api_url, json={"url": "https://example.com"}, timeout=5)
            return response.status_code in [200, 422]
        except:
            return False

    def scan_url(self, url: str) -> dict:
        """Scan URL using the API."""
        try:
            payload = {"url": url}
            response = self.session.post(self.api_url, json=payload, timeout=10)

            if response.status_code == 200:
                return response.json()
            else:
                return {"error": f"API returned status {response.status_code}"}
        except requests.exceptions.RequestException as e:
            return {"error": f"Connection error: {str(e)}"}

    def generate_pdf_report(self, result: dict, url: str) -> bytes:
        """Generate PDF report for scan."""
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Arial", size=12)
        pdf.cell(200, 10, txt="Cyberattack Detection Report", ln=True, align='C')
        pdf.cell(200, 10, txt=f"URL: {url}", ln=True)
        pdf.cell(200, 10, txt=f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)
        pdf.cell(200, 10, txt=f"Attack Type: {result.get('attack_type', 'Unknown')}", ln=True)
        pdf.cell(200, 10, txt=f"Severity: {result.get('severity', 'Unknown')}", ln=True)
        pdf.cell(200, 10, txt=f"Risk Score: {result.get('risk_score', 0.0):.2f}", ln=True)
        pdf.cell(200, 10, txt=f"Confidence: {result.get('confidence', 0.0):.2%}", ln=True)
        buffer = io.BytesIO()
        pdf.output(buffer)
        buffer.seek(0)
        return buffer.read()

    def run(self):
        """Run the dashboard."""
        st.set_page_config(
            page_title="Cyberattack Detection",
            page_icon="🛡️",
            layout="wide"
        )

        # Dark neon cyber theme CSS
        st.markdown("""
        <style>
        body {
            background-color: #0a0a0a;
            color: #00ff41;
            font-family: 'Courier New', monospace;
        }
        .stApp {
            background-color: #0a0a0a;
        }
        .css-1d391kg {
            background-color: #0a0a0a;
        }
        .css-1v0mbdj {
            background-color: #0a0a0a;
        }
        h1, h2, h3 {
            color: #00ff41;
            text-shadow: 0 0 10px #00ff41;
        }
        .metric {
            background-color: #1a1a1a;
            border: 1px solid #00ff41;
            border-radius: 5px;
            padding: 10px;
            text-align: center;
        }
        .severity-low { color: #00ff41; }
        .severity-medium { color: #ffff00; }
        .severity-high { color: #ff8000; }
        .severity-critical { color: #ff0000; }
        .neon-text {
            color: #00ff41;
            text-shadow: 0 0 10px #00ff41, 0 0 20px #00ff41;
        }
        </style>
        """, unsafe_allow_html=True)

        st.title("🛡️ CYBERATTACK DETECTION SYSTEM")
        st.markdown("---")

        # Initialize session state for history
        if 'history' not in st.session_state:
            st.session_state.history = []

        # System Status with animation
        col1, col2, col3 = st.columns([1, 2, 1])

        with col1:
            status_placeholder = st.empty()
            if self.check_connection():
                status_placeholder.markdown('<div class="neon-text">🟢 SYSTEM ONLINE</div>', unsafe_allow_html=True)
                # Simple animation effect
                import time
                for _ in range(3):
                    status_placeholder.markdown('<div class="neon-text">🟢 SYSTEM ONLINE</div>', unsafe_allow_html=True)
                    time.sleep(0.5)
                    status_placeholder.markdown('<div class="neon-text">🟢 SYSTEM ONLINE</div>', unsafe_allow_html=True)
            else:
                status_placeholder.error("🔴 SYSTEM OFFLINE")

        with col2:
            st.markdown("**API ENDPOINT:** `http://127.0.0.1:8000/detect`")

        with col3:
            st.markdown("**VERSION:** 2.0")

        st.markdown("---")

        # URL Input
        st.subheader("🔍 URL SCANNER")

        url_input = st.text_input(
            "Enter URL to scan:",
            placeholder="https://example.com",
            help="Enter a complete URL including http:// or https://"
        )

        # Scan Button
        if st.button("🔎 SCAN URL", type="primary", use_container_width=True):
            if not url_input:
                st.error("Please enter a URL to scan.")
            elif not url_input.startswith(('http://', 'https://')):
                st.error("URL must start with http:// or https://")
            else:
                with st.spinner("Scanning URL..."):
                    result = self.scan_url(url_input)

                    if "error" in result:
                        st.error(f"Scan failed: {result['error']}")
                    else:
                        # Store in history
                        scan_entry = {
                            'timestamp': datetime.now(),
                            'url': url_input,
                            'attack_type': result.get("attack_type", "Unknown"),
                            'severity': result.get("severity", "Unknown"),
                            'risk_score': result.get("risk_score", 0.0),
                            'confidence': result.get("confidence", 0.0)
                        }
                        st.session_state.history.append(scan_entry)

                        st.success("Scan completed!")

                        # Results in columns
                        col1, col2, col3, col4 = st.columns(4)

                        with col1:
                            attack_type = result.get("attack_type", "Unknown").title()
                            st.metric("Attack Type", attack_type)

                        with col2:
                            severity = result.get("severity", "unknown").title()
                            color_class = f"severity-{severity.lower()}"
                            st.markdown(f'<div class="metric {color_class}">Severity: {severity}</div>', unsafe_allow_html=True)

                        with col3:
                            risk_score = result.get("risk_score", 0.0)
                            # Radial gauge for risk score
                            fig = go.Figure(go.Indicator(
                                mode="gauge+number",
                                value=risk_score,
                                domain={'x': [0, 1], 'y': [0, 1]},
                                title={'text': "Risk Score"},
                                gauge={'axis': {'range': [0, 1]},
                                       'bar': {'color': "#00ff41"},
                                       'bgcolor': "#1a1a1a",
                                       'borderwidth': 2,
                                       'bordercolor': "#00ff41"}
                            ))
                            fig.update_layout(paper_bgcolor="#0a0a0a", font_color="#00ff41")
                            st.plotly_chart(fig, use_container_width=True)

                        with col4:
                            confidence = result.get("confidence", 0.0)
                            st.progress(confidence, text=f"Confidence: {confidence:.2%}")

                        # Download PDF Report
                        pdf_data = self.generate_pdf_report(result, url_input)
                        st.download_button(
                            label="📄 Download PDF Report",
                            data=pdf_data,
                            file_name=f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                            mime="application/pdf"
                        )

                        # Additional details
                        with st.expander("📋 Scan Details"):
                            st.json(result)

        # Scan History Table
        if st.session_state.history:
            st.subheader("📊 SCAN HISTORY")
            df = pd.DataFrame(st.session_state.history)
            df['timestamp'] = df['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
            st.dataframe(df, use_container_width=True)

            # Risk Trend Line Chart
            st.subheader("📈 RISK TREND")
            fig = px.line(df, x='timestamp', y='risk_score', title='Risk Score Over Time')
            fig.update_layout(paper_bgcolor="#0a0a0a", plot_bgcolor="#1a1a1a", font_color="#00ff41")
            st.plotly_chart(fig, use_container_width=True)

        # Instructions
        with st.expander("ℹ️ HOW TO USE"):
            st.markdown("""
            1. **Check Connection**: Ensure the system status shows "SYSTEM ONLINE" (green)
            2. **Enter URL**: Type or paste a complete URL including http:// or https://
            3. **Scan**: Click the "SCAN URL" button to analyze the URL
            4. **Review Results**: Check the attack type, severity, risk score gauge, and confidence bar
            5. **Download Report**: Get a PDF report of the scan
            6. **View History**: See past scans in the table and trend chart

            **Result Explanations:**
            - **Attack Type**: The type of threat detected (if any)
            - **Severity**: How serious the threat is (Low: Green, Medium: Yellow, High: Orange, Critical: Red)
            - **Risk Score**: Numerical risk assessment (0.0 to 1.0) shown on radial gauge
            - **Confidence**: How confident the system is in the assessment (0% to 100%) shown on progress bar
            """)

        # Footer
        st.markdown("---")
        st.caption("Cyberattack Detection System - Futuristic UI v2.0")


def main():
    """Main function to run the dashboard."""
    dashboard = CyberattackDashboard()
    dashboard.run()


if __name__ == "__main__":
    main()
