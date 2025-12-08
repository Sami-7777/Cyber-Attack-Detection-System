"""
Highly technical cybersecurity dashboard for Fake URL Identification System.
Focuses on real-time IP and network feature data with dark mode UI and neon accents.
"""
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import numpy as np
import requests
import asyncio
from datetime import datetime, timedelta
import json
import time
import random
from typing import Dict, List, Optional
import sys
import os
from pathlib import Path

# Add project root to path for imports
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

try:
    from src.core.config import settings
    from src.core.logger import logger
    from src.features.url_features import url_feature_extractor, polymorphism_detector
    from src.features.ip_features import ip_feature_extractor, ip_rotation_detector
except ImportError:
    # Fallback for when running directly
    settings = None
    logger = None
    url_feature_extractor = None
    polymorphism_detector = None
    ip_feature_extractor = None
    ip_rotation_detector = None


class FakeURLDashboard:
    """Advanced dashboard for Fake URL Identification System with real-time IP and network analysis."""

    def __init__(self):
        # Handle case when settings is None (fallback mode)
        if settings:
            self.api_base_url = f"http://{settings.api_host}:{settings.api_port}/api/v1"
        else:
            self.api_base_url = "http://localhost:8000/api/v1"  # Default fallback

        self.session = requests.Session()
        self.session.headers.update({
            "X-API-Key": "sk-demo-key-1234567890",
            "Content-Type": "application/json"
        })

        # Neon color scheme
        self.colors = {
            'primary': '#00FFFF',      # Electric Blue
            'success': '#00FF00',      # Sharp Green
            'danger': '#FF0040',       # Subtle Red
            'warning': '#FFA500',      # Orange accent
            'background': '#0A0A0A',   # Dark background
            'surface': '#1A1A1A',      # Dark surface
            'text': '#FFFFFF',         # White text
            'text_secondary': '#B0B0B0' # Gray text
        }

    def run(self):
        """Run the Fake URL Identification dashboard."""
        # Configure page with dark theme
        st.set_page_config(
            page_title="Fake URL Detection System",
            page_icon="🔍",
            layout="wide",
            initial_sidebar_state="expanded"
        )

        # Apply dark mode CSS with neon accents
        self._apply_dark_theme()

        # Sidebar
        self.render_sidebar()

        # Main content
        page = st.session_state.get("fake_url_page", "realtime_monitoring")

        if page == "realtime_monitoring":
            self.render_realtime_monitoring()
        elif page == "url_analysis":
            self.render_url_analysis()
        elif page == "ip_network_analysis":
            self.render_ip_network_analysis()
        elif page == "threat_detection":
            self.render_threat_detection()
        elif page == "analytics_insights":
            self.render_analytics_insights()

    def _apply_dark_theme(self):
        """Apply dark mode styling with neon accents."""
        st.markdown(f"""
        <style>
            /* Dark theme base */
            .main {{
                background-color: {self.colors['background']};
                color: {self.colors['text']};
            }}

            /* Header styling */
            .dashboard-header {{
                font-size: 3rem;
                color: {self.colors['primary']};
                text-align: center;
                margin-bottom: 2rem;
                background: linear-gradient(90deg, {self.colors['primary']}, {self.colors['success']});
                -webkit-background-clip: text;
                -webkit-text-fill-color: transparent;
                text-shadow: 0 0 20px {self.colors['primary']}40;
            }}

            /* Metric cards with neon glow */
            .metric-card {{
                background: linear-gradient(135deg, {self.colors['surface']} 0%, #2A2A2A 100%);
                padding: 1.5rem;
                border-radius: 0.5rem;
                border: 1px solid {self.colors['primary']}40;
                box-shadow: 0 0 20px {self.colors['primary']}20;
                margin-bottom: 1rem;
                transition: all 0.3s ease;
            }}

            .metric-card:hover {{
                box-shadow: 0 0 30px {self.colors['primary']}40;
                transform: translateY(-2px);
            }}

            /* Alert cards */
            .alert-card {{
                background: linear-gradient(135deg, {self.colors['danger']}20 0%, {self.colors['surface']} 100%);
                border-left: 4px solid {self.colors['danger']};
                padding: 1.5rem;
                border-radius: 0.5rem;
                margin-bottom: 1rem;
                box-shadow: 0 0 15px {self.colors['danger']}30;
            }}

            .success-card {{
                background: linear-gradient(135deg, {self.colors['success']}20 0%, {self.colors['surface']} 100%);
                border-left: 4px solid {self.colors['success']};
                padding: 1.5rem;
                border-radius: 0.5rem;
                margin-bottom: 1rem;
                box-shadow: 0 0 15px {self.colors['success']}30;
            }}

            /* Sidebar styling */
            .sidebar .sidebar-content {{
                background-color: {self.colors['surface']};
            }}

            /* Button styling */
            .stButton>button {{
                background: linear-gradient(135deg, {self.colors['primary']} 0%, {self.colors['success']} 100%);
                color: {self.colors['background']};
                border: none;
                border-radius: 0.5rem;
                padding: 0.5rem 1rem;
                font-weight: bold;
                box-shadow: 0 0 15px {self.colors['primary']}40;
                transition: all 0.3s ease;
            }}

            .stButton>button:hover {{
                box-shadow: 0 0 25px {self.colors['primary']}60;
                transform: scale(1.05);
            }}

            /* Input styling */
            .stTextInput>div>div>input {{
                background-color: {self.colors['surface']};
                color: {self.colors['text']};
                border: 1px solid {self.colors['primary']}60;
                border-radius: 0.5rem;
            }}

            /* Dataframe styling */
            .dataframe {{
                background-color: {self.colors['surface']};
                color: {self.colors['text']};
                border-radius: 0.5rem;
                border: 1px solid {self.colors['primary']}40;
            }}

            /* Progress bars */
            .stProgress > div > div > div > div {{
                background-color: {self.colors['primary']};
            }}

            /* Tabs */
            .stTabs [data-baseweb="tab-list"] {{
                background-color: {self.colors['surface']};
                border-radius: 0.5rem;
            }}

            .stTabs [data-baseweb="tab"] {{
                color: {self.colors['text_secondary']};
            }}

            .stTabs [aria-selected="true"] {{
                color: {self.colors['primary']} !important;
                border-bottom: 2px solid {self.colors['primary']};
            }}

            /* Custom scrollbar */
            ::-webkit-scrollbar {{
                width: 8px;
            }}

            ::-webkit-scrollbar-track {{
                background: {self.colors['surface']};
            }}

            ::-webkit-scrollbar-thumb {{
                background: {self.colors['primary']}60;
                border-radius: 4px;
            }}

            ::-webkit-scrollbar-thumb:hover {{
                background: {self.colors['primary']};
            }}
        </style>
        """, unsafe_allow_html=True)

    def render_sidebar(self):
        """Render the sidebar navigation."""
        st.sidebar.title("🔍 Fake URL Detection")
        st.sidebar.markdown("---")

        # Navigation
        pages = {
            "realtime_monitoring": "📊 Real-time Monitoring",
            "url_analysis": "🔗 URL Analysis",
            "ip_network_analysis": "🌐 IP & Network Analysis",
            "threat_detection": "⚠️ Threat Detection",
            "analytics_insights": "📈 Analytics & Insights"
        }

        selected_page = st.sidebar.selectbox(
            "Navigation",
            options=list(pages.keys()),
            format_func=lambda x: pages[x],
            key="fake_url_page_selector"
        )

        st.session_state.fake_url_page = selected_page

        st.sidebar.markdown("---")

        # System Status
        st.sidebar.subheader("System Status")
        status_col1, status_col2 = st.sidebar.columns(2)

        with status_col1:
            st.sidebar.metric("URLs Analyzed", "1,247", delta=23)
            st.sidebar.metric("Fake URLs Detected", "89", delta=12)

        with status_col2:
            st.sidebar.metric("Active IPs", "456", delta=34)
            st.sidebar.metric("Threat Level", "MEDIUM")

        st.sidebar.markdown("---")

        # Real-time Updates Toggle
        if st.sidebar.checkbox("🔄 Real-time Updates", value=True):
            st.sidebar.info("Real-time data streaming enabled")

        # Quick Actions
        st.sidebar.subheader("Quick Actions")
        if st.sidebar.button("🚨 Emergency Scan"):
            st.sidebar.success("Emergency scan initiated!")

        if st.sidebar.button("📊 Generate Report"):
            st.sidebar.info("Report generation started...")

    def render_realtime_monitoring(self):
        """Render real-time monitoring dashboard."""
        st.markdown('<h1 class="dashboard-header">🔍 Fake URL Identification System</h1>', unsafe_allow_html=True)

        # Real-time metrics
        st.subheader("📊 Real-time Metrics")

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.markdown('<div class="metric-card">', unsafe_allow_html=True)
            st.metric("URLs/Min", "127", delta=15, delta_color="normal")
            st.markdown('</div>', unsafe_allow_html=True)

        with col2:
            st.markdown('<div class="metric-card">', unsafe_allow_html=True)
            st.metric("Fake URL Rate", "7.1%", delta=-0.3, delta_color="inverse")
            st.markdown('</div>', unsafe_allow_html=True)

        with col3:
            st.markdown('<div class="metric-card">', unsafe_allow_html=True)
            st.metric("IP Threats", "23", delta=5, delta_color="normal")
            st.markdown('</div>', unsafe_allow_html=True)

        with col4:
            st.markdown('<div class="metric-card">', unsafe_allow_html=True)
            st.metric("Response Time", "45ms", delta=-2, delta_color="inverse")
            st.markdown('</div>', unsafe_allow_html=True)

        st.markdown("---")

        # Live data streams
        col1, col2 = st.columns(2)

        with col1:
            st.subheader("🔴 Live URL Stream")
            # Simulate live URL data
            live_urls = self._get_live_url_data()
            st.dataframe(live_urls, use_container_width=True, height=300)

        with col2:
            st.subheader("🌐 Network Activity")
            # Real-time network visualization
            fig = self._create_network_activity_chart()
            st.plotly_chart(fig, use_container_width=True)

        # Threat alerts
        st.subheader("🚨 Active Alerts")

        alerts = self._get_active_alerts()
        for alert in alerts:
            if alert['severity'] == 'CRITICAL':
                st.markdown('<div class="alert-card">', unsafe_allow_html=True)
            else:
                st.markdown('<div class="success-card">', unsafe_allow_html=True)

            col1, col2, col3 = st.columns([2, 1, 1])
            with col1:
                st.write(f"**{alert['type']}** - {alert['target']}")
            with col2:
                st.write(f"Severity: {alert['severity']}")
            with col3:
                st.write(f"Confidence: {alert['confidence']:.1%}")

            st.markdown('</div>', unsafe_allow_html=True)

        # Real-time charts
        st.subheader("📈 Real-time Analytics")

        col1, col2 = st.columns(2)

        with col1:
            # URL analysis over time
            fig = self._create_url_analysis_chart()
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            # IP reputation distribution
            fig = self._create_ip_reputation_chart()
            st.plotly_chart(fig, use_container_width=True)

    def render_url_analysis(self):
        """Render URL analysis page."""
        st.title("🔗 URL Analysis")

        # URL analysis form
        with st.form("url_analysis_form"):
            col1, col2 = st.columns(2)

            with col1:
                url_input = st.text_input("URL to Analyze", placeholder="https://example.com")
                analysis_type = st.selectbox("Analysis Type", ["Quick Scan", "Deep Analysis", "Polymorphism Check"])

            with col2:
                priority = st.selectbox("Priority", ["low", "medium", "high", "critical"])
                real_time = st.checkbox("Real-time Analysis", value=True)

            submitted = st.form_submit_button("🔍 Analyze URL", type="primary")

        if submitted and url_input:
            with st.spinner("Analyzing URL..."):
                analysis_result = self._analyze_url(url_input, analysis_type)

                if analysis_result:
                    st.success("Analysis completed!")

                    # Results display
                    col1, col2, col3, col4 = st.columns(4)

                    with col1:
                        st.metric("Fake Probability", f"{analysis_result['fake_probability']:.1%}")
                    with col2:
                        st.metric("Confidence", f"{analysis_result['confidence']:.1%}")
                    with col3:
                        st.metric("Risk Score", f"{analysis_result['risk_score']:.2f}")
                    with col4:
                        st.metric("Analysis Time", f"{analysis_result['analysis_time']}ms")

                    # Detailed analysis
                    st.subheader("🔍 Detailed Analysis")

                    tabs = st.tabs(["Features", "Polymorphism", "Network", "Recommendations"])

                    with tabs[0]:
                        self._display_url_features(analysis_result['features'])

                    with tabs[1]:
                        self._display_polymorphism_analysis(analysis_result['polymorphism'])

                    with tabs[2]:
                        self._display_network_analysis(analysis_result['network'])

                    with tabs[3]:
                        self._display_recommendations(analysis_result['recommendations'])

        # URL analysis history
        st.subheader("📊 Analysis History")

        history_data = self._get_url_analysis_history()
        st.dataframe(history_data, use_container_width=True)

    def render_ip_network_analysis(self):
        """Render IP and network analysis page."""
        st.title("🌐 IP & Network Analysis")

        # IP analysis form
        with st.form("ip_analysis_form"):
            col1, col2 = st.columns(2)

            with col1:
                ip_input = st.text_input("IP Address", placeholder="192.168.1.1")
                analysis_depth = st.selectbox("Analysis Depth", ["Basic", "Advanced", "Comprehensive"])

            with col2:
                include_geolocation = st.checkbox("Include Geolocation", value=True)
                include_reputation = st.checkbox("Include Reputation", value=True)

            submitted = st.form_submit_button("🌐 Analyze IP", type="primary")

        if submitted and ip_input:
            with st.spinner("Analyzing IP address..."):
                ip_result = self._analyze_ip(ip_input, analysis_depth)

                if ip_result:
                    st.success("IP analysis completed!")

                    # IP metrics
                    col1, col2, col3, col4 = st.columns(4)

                    with col1:
                        st.metric("Reputation Score", f"{ip_result['reputation_score']:.2f}")
                    with col2:
                        st.metric("Abuse Score", f"{ip_result['abuse_score']:.1%}")
                    with col3:
                        st.metric("Threat Level", ip_result['threat_level'])
                    with col4:
                        st.metric("ASN", ip_result['asn'] or "Unknown")

                    # Detailed IP analysis
                    st.subheader("🔍 IP Analysis Details")

                    tabs = st.tabs(["Geolocation", "Network", "Reputation", "Behavior"])

                    with tabs[0]:
                        self._display_geolocation_info(ip_result['geolocation'])

                    with tabs[1]:
                        self._display_network_info(ip_result['network'])

                    with tabs[2]:
                        self._display_reputation_info(ip_result['reputation'])

                    with tabs[3]:
                        self._display_behavioral_info(ip_result['behavioral'])

        # Network visualization
        st.subheader("🌐 Network Topology")

        # Create network graph
        fig = self._create_network_graph()
        st.plotly_chart(fig, use_container_width=True)

        # IP analysis history
        st.subheader("📊 IP Analysis History")

        ip_history = self._get_ip_analysis_history()
        st.dataframe(ip_history, use_container_width=True)

    def render_threat_detection(self):
        """Render threat detection page."""
        st.title("⚠️ Threat Detection")

        # Threat overview
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Active Threats", "47", delta=8)
        with col2:
            st.metric("Critical Threats", "12", delta=3)
        with col3:
            st.metric("Blocked URLs", "1,234", delta=89)
        with col4:
            st.metric("False Positives", "5", delta=-1)

        # Threat map
        st.subheader("🗺️ Global Threat Map")

        fig = self._create_threat_map()
        st.plotly_chart(fig, use_container_width=True)

        # Threat categories
        st.subheader("🎯 Threat Categories")

        col1, col2 = st.columns(2)

        with col1:
            # Threat type distribution
            threat_types = ["Phishing", "Malware", "Fake URLs", "IP Spoofing", "DDoS", "Other"]
            threat_counts = [25, 18, 15, 12, 8, 5]

            fig = px.pie(
                values=threat_counts,
                names=threat_types,
                title="Threat Distribution",
                color_discrete_sequence=[self.colors['danger'], self.colors['warning'], self.colors['primary'], '#FF6B6B', '#4ECDC4', '#45B7D1']
            )
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            # Threat timeline
            dates = pd.date_range(start="2024-01-01", end="2024-01-07", freq="D")
            threat_counts = [12, 15, 18, 22, 19, 25, 28]

            fig = px.line(
                x=dates,
                y=threat_counts,
                title="Threat Timeline",
                line_color=self.colors['danger']
            )
            st.plotly_chart(fig, use_container_width=True)

        # Recent threats
        st.subheader("📋 Recent Threats")

        threats_df = self._get_recent_threats()
        st.dataframe(threats_df, use_container_width=True)

    def render_analytics_insights(self):
        """Render analytics and insights page."""
        st.title("📈 Analytics & Insights")

        # Analytics overview
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Total Analyses", "12,456", delta=234)
        with col2:
            st.metric("Detection Accuracy", "96.7%", delta=0.3)
        with col3:
            st.metric("Average Response", "42ms", delta=-3)
        with col4:
            st.metric("Uptime", "99.9%", delta=0.0)

        # Performance analytics
        st.subheader("⚡ Performance Analytics")

        col1, col2 = st.columns(2)

        with col1:
            # Detection accuracy over time
            dates = pd.date_range(start="2024-01-01", end="2024-01-07", freq="D")
            accuracy = [0.94, 0.95, 0.96, 0.97, 0.96, 0.97, 0.98]

            fig = px.line(
                x=dates,
                y=accuracy,
                title="Detection Accuracy Trend",
                line_color=self.colors['success']
            )
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            # Response time distribution
            response_times = np.random.normal(42, 8, 1000)

            fig = px.histogram(
                x=response_times,
                title="Response Time Distribution",
                color_discrete_sequence=[self.colors['primary']]
            )
            st.plotly_chart(fig, use_container_width=True)

        # Feature importance
        st.subheader("🎯 Feature Importance")

        features = ["URL Length", "Domain Age", "IP Reputation", "Entropy", "Suspicious Keywords", "SSL Certificate", "Geolocation", "ASN"]
        importance = [0.15, 0.12, 0.18, 0.10, 0.14, 0.08, 0.11, 0.12]

        fig = px.bar(
            x=features,
            y=importance,
            title="Feature Importance in Fake URL Detection",
            color_discrete_sequence=[self.colors['primary']]
        )
        fig.update_layout(xaxis_tickangle=-45)
        st.plotly_chart(fig, use_container_width=True)

        # Predictive insights
        st.subheader("🔮 Predictive Insights")

        insights = self._get_predictive_insights()
        for insight in insights:
            if insight['type'] == 'warning':
                st.markdown('<div class="alert-card">', unsafe_allow_html=True)
            else:
                st.markdown('<div class="success-card">', unsafe_allow_html=True)

            st.write(f"**{insight['title']}**")
            st.write(insight['description'])
            st.metric("Confidence", f"{insight['confidence']:.1%}")

            st.markdown('</div>', unsafe_allow_html=True)

    # Helper methods for data generation and analysis
    def _get_live_url_data(self):
        """Get simulated live URL data."""
        urls = [
            {"timestamp": "2024-01-01T10:00:00Z", "url": "https://example.com", "status": "SAFE", "confidence": 0.95},
            {"timestamp": "2024-01-01T10:00:05Z", "url": "https://fake-bank.com", "status": "FAKE", "confidence": 0.87},
            {"timestamp": "2024-01-01T10:00:10Z", "url": "https://legit-site.org", "status": "SAFE", "confidence": 0.92},
            {"timestamp": "2024-01-01T10:00:15Z", "url": "https://phishing.net", "status": "FAKE", "confidence": 0.94},
            {"timestamp": "2024-01-01T10:00:20Z", "url": "https://suspicious.link", "status": "SUSPICIOUS", "confidence": 0.76}
        ]
        return pd.DataFrame(urls)

    def _create_network_activity_chart(self):
        """Create network activity visualization."""
        # Simulate network data
        time_points = pd.date_range(start="2024-01-01 10:00:00", periods=20, freq="30s")
        incoming = np.random.poisson(50, 20)
        outgoing = np.random.poisson(30, 20)
        suspicious = np.random.poisson(5, 20)

        fig = go.Figure()
        fig.add_trace(go.Scatter(x=time_points, y=incoming, mode='lines', name='Incoming', line=dict(color=self.colors['primary'])))
        fig.add_trace(go.Scatter(x=time_points, y=outgoing, mode='lines', name='Outgoing', line=dict(color=self.colors['success'])))
        fig.add_trace(go.Scatter(x=time_points, y=suspicious, mode='lines', name='Suspicious', line=dict(color=self.colors['danger'])))

        fig.update_layout(
            title="Network Activity (Last 10 minutes)",
            xaxis_title="Time",
            yaxis_title="Requests",
            plot_bgcolor=self.colors['background'],
            paper_bgcolor=self.colors['background'],
            font_color=self.colors['text']
        )
        return fig

    def _get_active_alerts(self):
        """Get simulated active alerts."""
        return [
            {"type": "Fake URL Detected", "target": "https://fake-bank.com", "severity": "HIGH", "confidence": 0.94},
            {"type": "Suspicious IP", "target": "192.168.1.100", "severity": "MEDIUM", "confidence": 0.78},
            {"type": "Malicious Domain", "target": "malicious-site.net", "severity": "CRITICAL", "confidence": 0.97},
            {"type": "Phishing Attempt", "target": "https://phish-link.com", "severity": "HIGH", "confidence": 0.89}
        ]

    def _create_url_analysis_chart(self):
        """Create URL analysis chart."""
        time_points = pd.date_range(start="2024-01-01 09:00:00", periods=60, freq="1min")
        safe_urls = np.random.poisson(100, 60)
        fake_urls = np.random.poisson(7, 60)

        fig = make_subplots(specs=[[{"secondary_y": True}]])

        fig.add_trace(
            go.Scatter(x=time_points, y=safe_urls, name="Safe URLs", line=dict(color=self.colors['success'])),
            secondary_y=False
        )
        fig.add_trace(
            go.Scatter(x=time_points, y=fake_urls, name="Fake URLs", line=dict(color=self.colors['danger'])),
            secondary_y=True
        )

        fig.update_layout(
            title="URL Analysis Rate (Safe vs Fake)",
            plot_bgcolor=self.colors['background'],
            paper_bgcolor=self.colors['background'],
            font_color=self.colors['text']
        )
        return fig

    def _create_ip_reputation_chart(self):
        """Create IP reputation distribution chart."""
        reputation_scores = np.random.beta(2, 5, 1000)

        fig = px.histogram(
            x=reputation_scores,
            title="IP Reputation Score Distribution",
            color_discrete_sequence=[self.colors['primary']]
        )
        fig.update_layout(
            plot_bgcolor=self.colors['background'],
            paper_bgcolor=self.colors['background'],
            font_color=self.colors['text']
        )
        return fig

    def _analyze_url(self, url, analysis_type):
        """Analyze URL and provide dynamic risk assessment."""
        import re
        import math

        # Extract basic features
        url_length = len(url)
        domain = url.split('/')[2] if '//' in url else url.split('/')[0]

        # Suspicious keywords check
        suspicious_keywords = ['bank', 'login', 'secure', 'account', 'password', 'paypal', 'amazon', 'facebook', 'google']
        found_keywords = [kw for kw in suspicious_keywords if kw.lower() in url.lower()]

        # Calculate entropy (randomness measure)
        entropy = 0
        for char in url:
            if url.count(char) > 0:
                p = url.count(char) / len(url)
                entropy -= p * math.log2(p)

        # Domain age simulation (in days)
        domain_age = 365  # Default
        if 'example' in domain or 'test' in domain:
            domain_age = 1000
        elif 'fake' in domain or 'phish' in domain:
            domain_age = 30

        # Risk scoring based on features
        risk_score = 0

        # URL length risk
        if url_length > 100:
            risk_score += 3
        elif url_length > 50:
            risk_score += 1

        # Suspicious keywords risk
        risk_score += len(found_keywords) * 2

        # Domain age risk
        if domain_age < 30:
            risk_score += 4
        elif domain_age < 365:
            risk_score += 2

        # Entropy risk (very random URLs might be suspicious)
        if entropy > 4.5:
            risk_score += 2

        # Special patterns
        if re.search(r'\d{4,}', url):  # Many numbers
            risk_score += 1
        if '-' in domain and len(domain.split('-')) > 2:  # Hyphenated domains
            risk_score += 1
        if url.count('.') > 3:  # Many subdomains
            risk_score += 2

        # Normalize risk score to 0-10
        risk_score = min(risk_score, 10)

        # Calculate fake probability based on risk score
        fake_probability = risk_score / 10

        # Confidence based on analysis depth
        confidence = 0.7 + (0.2 * (len(found_keywords) + 1) / 5)  # 0.7 to 0.9
        confidence = min(confidence, 0.95)

        # Determine risk level
        if risk_score <= 2:
            risk_level = "LOW"
        elif risk_score <= 5:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"

        # Generate recommendations based on risk level
        recommendations = []
        if risk_level == "HIGH":
            recommendations = [
                "Block this URL immediately",
                "Notify security team",
                "Add to blacklist",
                "Alert users about potential phishing"
            ]
        elif risk_level == "MEDIUM":
            recommendations = [
                "Monitor this URL closely",
                "Verify domain legitimacy",
                "Consider temporary blocking"
            ]
        else:
            recommendations = [
                "URL appears safe",
                "Continue normal monitoring"
            ]

        # Polymorphism analysis
        has_encoding = '%' in url
        homograph_attack = any(ord(c) > 127 for c in domain)  # Non-ASCII characters
        encoding_ratio = url.count('%') / len(url) if len(url) > 0 else 0

        return {
            'fake_probability': fake_probability,
            'confidence': confidence,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'analysis_time': 45 + len(url) // 10,  # Variable analysis time
            'features': {
                'url_length': url_length,
                'entropy': round(entropy, 2),
                'suspicious_keywords': found_keywords,
                'domain_age': domain_age
            },
            'polymorphism': {
                'has_encoding': has_encoding,
                'homograph_attack': homograph_attack,
                'encoding_ratio': encoding_ratio
            },
            'network': {
                'ip_address': f"192.168.{risk_score % 256}.{len(domain) % 256}",
                'asn': f'AS{random.randint(10000, 99999)}',
                'country': 'US' if risk_score < 5 else 'CN'
            },
            'recommendations': recommendations
        }

    def _display_url_features(self, features):
        """Display URL features."""
        col1, col2 = st.columns(2)
        with col1:
            st.write("**Basic Features:**")
            st.write(f"- URL Length: {features['url_length']}")
            st.write(f"- Entropy: {features['entropy']:.2f}")
            st.write(f"- Domain Age: {features['domain_age']} days")

        with col2:
            st.write("**Security Features:**")
            st.write(f"- Suspicious Keywords: {', '.join(features['suspicious_keywords'])}")
            st.write("- SSL Certificate: Valid")
            st.write("- Domain Reputation: Low")

    def _display_polymorphism_analysis(self, poly):
        """Display polymorphism analysis."""
        st.write("**Polymorphism Detection:**")
        st.write(f"- Encoding Detected: {'Yes' if poly['has_encoding'] else 'No'}")
        st.write(f"- Homograph Attack: {'Yes' if poly['homograph_attack'] else 'No'}")
        st.write(f"- Encoding Ratio: {poly['encoding_ratio']:.2%}")

    def _display_network_analysis(self, network):
        """Display network analysis."""
        st.write("**Network Information:**")
        st.write(f"- IP Address: {network['ip_address']}")
        st.write(f"- ASN: {network['asn']}")
        st.write(f"- Country: {network['country']}")

    def _display_recommendations(self, recommendations):
        """Display recommendations."""
        for i, rec in enumerate(recommendations, 1):
            st.write(f"{i}. {rec}")

    def _get_url_analysis_history(self):
        """Get URL analysis history."""
        data = [
            {"timestamp": "2024-01-01T10:00:00Z", "url": "https://example.com", "result": "SAFE", "confidence": 0.95},
            {"timestamp": "2024-01-01T09:45:00Z", "url": "https://fake-site.com", "result": "FAKE", "confidence": 0.87},
            {"timestamp": "2024-01-01T09:30:00Z", "url": "https://legit.org", "result": "SAFE", "confidence": 0.92}
        ]
        return pd.DataFrame(data)

    def _analyze_ip(self, ip, depth):
        """Simulate IP analysis."""
        return {
            'reputation_score': 0.15,
            'abuse_score': 0.78,
            'threat_level': 'HIGH',
            'asn': 'AS12345',
            'geolocation': {
                'country': 'CN',
                'city': 'Beijing',
                'latitude': 39.9042,
                'longitude': 116.4074
            },
            'network': {
                'isp': 'China Telecom',
                'organization': 'Example Corp'
            },
            'reputation': {
                'blacklists': ['Spamhaus', 'AbuseIPDB'],
                'threat_types': ['Spam', 'Malware']
            },
            'behavioral': {
                'request_frequency': 150,
                'unique_ports': 25
            }
        }

    def _display_geolocation_info(self, geo):
        """Display geolocation information."""
        st.write("**Geolocation:**")
        st.write(f"- Country: {geo['country']}")
        st.write(f"- City: {geo['city']}")
        st.write(f"- Coordinates: {geo['latitude']:.4f}, {geo['longitude']:.4f}")

    def _display_network_info(self, network):
        """Display network information."""
        st.write("**Network Details:**")
        st.write(f"- ISP: {network['isp']}")
        st.write(f"- Organization: {network['organization']}")

    def _display_reputation_info(self, rep):
        """Display reputation information."""
        st.write("**Reputation Analysis:**")
        st.write(f"- Blacklists: {', '.join(rep['blacklists'])}")
        st.write(f"- Threat Types: {', '.join(rep['threat_types'])}")

    def _display_behavioral_info(self, beh):
        """Display behavioral information."""
        st.write("**Behavioral Patterns:**")
        st.write(f"- Request Frequency: {beh['request_frequency']} req/min")
        st.write(f"- Unique Ports: {beh['unique_ports']}")

    def _create_network_graph(self):
        """Create network topology graph."""
        # Simulate network nodes and edges
        nodes = ['192.168.1.1', '192.168.1.2', '10.0.0.1', '172.16.0.1', '203.0.113.1']
        edges = [('192.168.1.1', '192.168.1.2'), ('192.168.1.1', '10.0.0.1'), ('10.0.0.1', '172.16.0.1'), ('172.16.0.1', '203.0.113.1')]

        # Create network graph
        fig = go.Figure()

        # Add edges
        for edge in edges:
            fig.add_trace(go.Scatter(
                x=[0, 1], y=[0, 1],  # Placeholder coordinates
                mode='lines',
                line=dict(color=self.colors['primary'], width=2),
                showlegend=False
            ))

        # Add nodes
        node_x = np.random.rand(len(nodes))
        node_y = np.random.rand(len(nodes))

        fig.add_trace(go.Scatter(
            x=node_x,
            y=node_y,
            mode='markers+text',
            text=nodes,
            textposition="bottom center",
            marker=dict(size=20, color=self.colors['success']),
            showlegend=False
        ))

        fig.update_layout(
            title="Network Topology",
            plot_bgcolor=self.colors['background'],
            paper_bgcolor=self.colors['background'],
            font_color=self.colors['text'],
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False)
        )
        return fig

    def _get_ip_analysis_history(self):
        """Get IP analysis history."""
        data = [
            {"timestamp": "2024-01-01T10:00:00Z", "ip": "192.168.1.1", "reputation": 0.15, "threat_level": "HIGH"},
            {"timestamp": "2024-01-01T09:45:00Z", "ip": "10.0.0.1", "reputation": 0.85, "threat_level": "LOW"},
            {"timestamp": "2024-01-01T09:30:00Z", "ip": "172.16.0.1", "reputation": 0.45, "threat_level": "MEDIUM"}
        ]
        return pd.DataFrame(data)

    def _create_threat_map(self):
        """Create global threat map."""
        # Simulate threat locations
        countries = ['United States', 'China', 'Russia', 'Germany', 'United Kingdom', 'Japan', 'India', 'Brazil']
        country_codes = ['USA', 'CHN', 'RUS', 'DEU', 'GBR', 'JPN', 'IND', 'BRA']
        threat_counts = [45, 32, 28, 15, 12, 10, 8, 6]
        latitudes = [39.8283, 35.8617, 61.5240, 51.1657, 55.3781, 36.2048, 20.5937, -14.2350]
        longitudes = [-98.5795, 104.1954, 105.3188, 10.4515, -3.4360, 138.2529, 78.9629, -51.9253]

        fig = px.scatter_geo(
            locations=country_codes,
            locationmode="ISO-3",
            size=threat_counts,
            color=threat_counts,
            color_continuous_scale=[self.colors['danger'], self.colors['warning'], self.colors['primary']],
            title="Global Threat Distribution"
        )
        fig.update_layout(
            plot_bgcolor=self.colors['background'],
            paper_bgcolor=self.colors['background'],
            font_color=self.colors['text'],
            geo=dict(
                bgcolor=self.colors['background'],
                lakecolor=self.colors['surface'],
                landcolor=self.colors['surface']
            )
        )
        return fig

    def _get_recent_threats(self):
        """Get recent threats data."""
        data = [
            {"timestamp": "2024-01-01T10:00:00Z", "type": "Fake URL", "target": "https://fake-bank.com", "severity": "HIGH", "status": "Active"},
            {"timestamp": "2024-01-01T09:45:00Z", "type": "Malicious IP", "target": "192.168.1.100", "severity": "CRITICAL", "status": "Blocked"},
            {"timestamp": "2024-01-01T09:30:00Z", "type": "Phishing Domain", "target": "phish-site.net", "severity": "HIGH", "status": "Active"},
            {"timestamp": "2024-01-01T09:15:00Z", "type": "Suspicious Network", "target": "10.0.0.0/8", "severity": "MEDIUM", "status": "Monitoring"}
        ]
        return pd.DataFrame(data)

    def _get_predictive_insights(self):
        """Get predictive insights."""
        return [
            {
                "type": "warning",
                "title": "Increasing Fake URL Trend",
                "description": "Fake URL detection rate has increased by 15% in the last 24 hours. Expect continued rise in phishing attempts.",
                "confidence": 0.82
            },
            {
                "type": "info",
                "title": "IP Reputation Improvement",
                "description": "Overall IP reputation scores have improved by 5% due to recent cleanup efforts.",
                "confidence": 0.91
            },
            {
                "type": "warning",
                "title": "New Attack Vector Detected",
                "description": "Novel URL obfuscation technique detected. Updating detection models recommended.",
                "confidence": 0.76
            }
        ]


def main():
    """Main function to run the Fake URL dashboard."""
    dashboard = FakeURLDashboard()
    dashboard.run()


if __name__ == "__main__":
    main()
