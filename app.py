import streamlit as st
import requests
import pandas as pd
import plotly.express as px

# ---------------------------------------------------------
# PAGE CONFIGURATION
# ---------------------------------------------------------
st.set_page_config(
    page_title="Threat Intel Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Cyber Threat Intelligence (CTI) Dashboard")
st.caption("Student Mini-Project | Real-Time CISA Known Exploited Vulnerabilities Feed")

# ---------------------------------------------------------
# DATA FETCHING MODULE (API Integration)
# ---------------------------------------------------------
@st.cache_data(ttl=3600)  # Caches JSON data for 1 hour to optimize performance
def load_threat_feed():
    """Fetch live CISA KEV JSON feed."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            json_data = response.json()
            return pd.DataFrame(json_data.get("vulnerabilities", []))
        else:
            st.error(f"Failed to retrieve feed. HTTP Status: {response.status_code}")
            return pd.DataFrame()
    except Exception as e:
        st.error(f"API Connection Error: {e}")
        return pd.DataFrame()

df = load_threat_feed()

if df.empty:
    st.warning("No data retrieved from API feed. Verify network connection.")
    st.stop()

# ---------------------------------------------------------
# SIDEBAR FILTERS (Best Practice: Industry & Vendor Filtering)
# ---------------------------------------------------------
st.sidebar.header("🎯 Threat Intelligence Filters")

# Vendor Filter
all_vendors = sorted(df['vendorProject'].dropna().unique().tolist())
default_vendors = [v for v in ["Microsoft", "Cisco", "Apple", "Google"] if v in all_vendors]

selected_vendors = st.sidebar.multiselect(
    "Filter by Vendor / Technology:",
    options=all_vendors,
    default=default_vendors if default_vendors else all_vendors[:3]
)

# Ransomware Filter
ransomware_filter = st.sidebar.checkbox("Ransomware Campaign Linked Only")

# Search Bar Filter
search_term = st.sidebar.text_input("Search CVE ID or Keyword:", "")

# ---------------------------------------------------------
# DATA FILTERING LOGIC
# ---------------------------------------------------------
filtered_df = df.copy()

if selected_vendors:
    filtered_df = filtered_df[filtered_df['vendorProject'].isin(selected_vendors)]

if ransomware_filter and 'knownRansomwareCampaignUse' in filtered_df.columns:
    filtered_df = filtered_df[filtered_df['knownRansomwareCampaignUse'].str.lower() == 'known']

if search_term:
    filtered_df = filtered_df[
        filtered_df['shortDescription'].str.contains(search_term, case=False, na=False) |
        filtered_df['cveID'].str.contains(search_term, case=False, na=False)
    ]

# ---------------------------------------------------------
# EXECUTIVE METRICS
# ---------------------------------------------------------
m1, m2, m3, m4 = st.columns(4)

m1.metric("Total Catalog CVEs", len(df))
m2.metric("Filtered Vulnerabilities", len(filtered_df))

if 'knownRansomwareCampaignUse' in filtered_df.columns:
    ransom_count = (filtered_df['knownRansomwareCampaignUse'].str.lower() == 'known').sum()
    m3.metric("Ransomware Threats", ransom_count)

m4.metric("Active Vendors Selected", len(filtered_df['vendorProject'].unique()))

st.divider()

# ---------------------------------------------------------
# VISUALIZATION CHARTS
# ---------------------------------------------------------
col_left, col_right = st.columns(2)

with col_left:
    st.subheader("Top Targeted Vendors (Filtered)")
    top_vendors = filtered_df['vendorProject'].value_counts().head(10).reset_index()
    top_vendors.columns = ['Vendor', 'Exploit Count']
    
    fig_bar = px.bar(
        top_vendors, x='Exploit Count', y='Vendor', orientation='h',
        color='Exploit Count', color_continuous_scale='Reds',
        title="Most Exploited Vendors"
    )
    fig_bar.update_layout(yaxis={'categoryorder': 'total ascending'})
    st.plotly_chart(fig_bar, use_container_width=True)

with col_right:
    st.subheader("Ransomware Exploitation Share")
    if 'knownRansomwareCampaignUse' in filtered_df.columns:
        ransom_df = filtered_df['knownRansomwareCampaignUse'].value_counts().reset_index()
        ransom_df.columns = ['Ransomware Link', 'Count']
        
        fig_pie = px.pie(
            ransom_df, values='Count', names='Ransomware Link',
            hole=0.4, color_discrete_sequence=px.colors.qualitative.Set1
        )
        st.plotly_chart(fig_pie, use_container_width=True)

st.divider()

# ---------------------------------------------------------
# INTERACTIVE DATA MATRIX
# ---------------------------------------------------------
st.subheader("📋 Threat Feed Matrix & Remediation Actions")

st.dataframe(
    filtered_df[[
        'cveID', 'vendorProject', 'product', 'vulnerabilityName', 
        'dateAdded', 'requiredAction', 'shortDescription'
    ]],
    use_container_width=True,
    column_config={
        "cveID": "CVE ID",
        "vendorProject": "Vendor",
        "product": "Product",
        "vulnerabilityName": "Vulnerability Name",
        "dateAdded": "Added Date",
        "requiredAction": "Required Action"
    }
)