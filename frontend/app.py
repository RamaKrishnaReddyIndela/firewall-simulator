import streamlit as st
from backend.firewall_core import Firewall
from backend.packet import Packet
import pandas as pd

st.set_page_config(page_title="Firewall Rule Simulator", layout="centered")
st.title("🧱 Firewall Rule Simulator")
st.markdown(
    "Simulate firewall rules, visualize packet acceptance/rejection, with CSV support, logs, and rule management."
)

# --- Safe rerun function for Streamlit v1.26+ ---
def rerun():
    """
    Trigger a rerun by updating a session_state counter.
    Works in Streamlit v1.26+ without using deprecated experimental_rerun.
    """
    if "_rerun_counter" not in st.session_state:
        st.session_state["_rerun_counter"] = 0
    st.session_state["_rerun_counter"] += 1
    # Streamlit automatically reruns when session_state changes
    return

# --- Initialize Firewall safely ---
if "firewall" not in st.session_state or not hasattr(st.session_state.firewall, "log"):
    st.session_state.firewall = Firewall()

# --- Add Firewall Rules ---
st.subheader("Add Firewall Rule")
col1, col2, col3, col4, col5 = st.columns(5)
with col1:
    action = st.selectbox("Action", ["ALLOW", "DENY"], label_visibility="visible")
with col2:
    protocol = st.selectbox("Protocol", ["ANY", "TCP", "UDP"], label_visibility="visible")
with col3:
    src_ip = st.text_input("Source IP", "ANY", key="rule_src")
with col4:
    dest_ip = st.text_input("Destination IP", "ANY", key="rule_dest")
with col5:
    port = st.text_input("Port", "ANY", key="rule_port")

if st.button("Add Rule"):
    st.session_state.firewall.add_rule(action, protocol, src_ip, dest_ip, port)
    st.success("✅ Rule added successfully!")
    rerun()

# --- Display, Edit, Delete, Reorder Firewall Rules ---
st.subheader("Current Firewall Rules")
if st.session_state.firewall.rules:
    rules_df = pd.DataFrame([vars(rule) for rule in st.session_state.firewall.rules])
    st.dataframe(rules_df)

    st.markdown("### Edit/Delete/Reorder Rules")
    for i, rule in enumerate(st.session_state.firewall.rules):
        col1, col2, col3, col4, col5, col6, col7 = st.columns([1, 1, 1, 1, 1, 1, 1])
        with col1:
            new_action = st.selectbox(
                "Action",
                ["ALLOW", "DENY"],
                index=0 if rule.action == "ALLOW" else 1,
                key=f"action_{i}",
                label_visibility="collapsed",
            )
        with col2:
            new_protocol = st.selectbox(
                "Protocol",
                ["ANY", "TCP", "UDP"],
                index=["ANY", "TCP", "UDP"].index(rule.protocol),
                key=f"protocol_{i}",
                label_visibility="collapsed",
            )
        with col3:
            new_src = st.text_input(
                "Source IP", rule.src_ip, key=f"src_{i}", label_visibility="collapsed"
            )
        with col4:
            new_dest = st.text_input(
                "Destination IP", rule.dest_ip, key=f"dest_{i}", label_visibility="collapsed"
            )
        with col5:
            new_port = st.text_input(
                "Port", rule.port, key=f"port_{i}", label_visibility="collapsed"
            )
        with col6:
            if st.button(f"Save {i}", key=f"save_{i}"):
                rule.action = new_action
                rule.protocol = new_protocol
                rule.src_ip = new_src.upper()
                rule.dest_ip = new_dest.upper()
                rule.port = new_port.upper()
                st.success(f"✅ Rule {i} updated!")
        with col6:
            if st.button(f"Delete {i}", key=f"del_{i}"):
                st.session_state.firewall.rules.pop(i)
                rerun()
        with col7:
            if st.button("↑", key=f"up_{i}") and i > 0:
                st.session_state.firewall.rules[i], st.session_state.firewall.rules[i - 1] = (
                    st.session_state.firewall.rules[i - 1],
                    st.session_state.firewall.rules[i],
                )
                rerun()
            if st.button("↓", key=f"down_{i}") and i < len(st.session_state.firewall.rules) - 1:
                st.session_state.firewall.rules[i], st.session_state.firewall.rules[i + 1] = (
                    st.session_state.firewall.rules[i + 1],
                    st.session_state.firewall.rules[i],
                )
                rerun()

# --- Export Rules ---
st.subheader("Export / Import Firewall Rules")
if st.session_state.firewall.rules:
    export_df = pd.DataFrame([vars(rule) for rule in st.session_state.firewall.rules])
    csv_rules = export_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download Rules as CSV", data=csv_rules, file_name="firewall_rules.csv", mime="text/csv"
    )

# --- Import Rules ---
uploaded_rules = st.file_uploader("Upload Firewall Rules CSV", type=["csv"])
if uploaded_rules:
    try:
        df_rules = pd.read_csv(uploaded_rules)
        required_cols = {"action", "protocol", "src_ip", "dest_ip", "port"}
        if not required_cols.issubset(df_rules.columns):
            st.error(f"CSV must contain columns: {required_cols}")
        else:
            st.session_state.firewall.rules.clear()
            for _, row in df_rules.iterrows():
                st.session_state.firewall.add_rule(
                    row["action"], row["protocol"], row["src_ip"], row["dest_ip"], row["port"]
                )
            st.success("✅ Firewall rules imported successfully!")
            rerun()
    except Exception as e:
        st.error(f"Error importing rules: {e}")

# --- Single Packet Simulation ---
st.subheader("Simulate Packet")
col1, col2, col3, col4 = st.columns(4)
with col1:
    p_src = st.text_input("Source IP", "192.168.1.10", key="p_src")
with col2:
    p_dest = st.text_input("Destination IP", "10.0.0.1", key="p_dest")
with col3:
    p_proto = st.selectbox("Protocol", ["TCP", "UDP"], key="p_proto")
with col4:
    p_port = st.text_input("Port", "80", key="p_port")

if st.button("Simulate Packet"):
    packet = Packet(p_src, p_dest, p_proto, p_port)
    result = st.session_state.firewall.evaluate_packet(packet)
    st.success(
        f"{'✅ ACCEPTED' if result=='ALLOW' else '❌ REJECTED'} - Matched Rule: {st.session_state.firewall.log[-1]['matched_rule']}"
    )

# --- Bulk Packet Simulation via CSV ---
st.subheader("Bulk Packet Simulation (CSV Upload)")
st.markdown("Upload a CSV file with columns: src_ip, dest_ip, protocol, port")
uploaded_file = st.file_uploader("Upload CSV", type=["csv"], key="bulk_csv")
if uploaded_file:
    try:
        df_csv = pd.read_csv(uploaded_file)
        required_cols = {"src_ip", "dest_ip", "protocol", "port"}
        if not required_cols.issubset(df_csv.columns):
            st.error(f"CSV must contain columns: {required_cols}")
        else:
            for _, row in df_csv.iterrows():
                packet = Packet(row["src_ip"], row["dest_ip"], row["protocol"], row["port"])
                st.session_state.firewall.evaluate_packet(packet)
            st.success(f"✅ Simulated {len(df_csv)} packets from CSV successfully!")
    except Exception as e:
        st.error(f"Error reading CSV: {e}")

# --- Packet Log Monitor ---
st.subheader("Packet Log")
if hasattr(st.session_state.firewall, "log") and st.session_state.firewall.log:
    df_log = pd.DataFrame(st.session_state.firewall.log)

    def highlight_rule(row):
        return [
            "background-color: #c8e6c9" if row["action"] == "ALLOW" else "background-color: #ffcdd2"
        ] * len(row)

    st.dataframe(df_log.style.apply(highlight_rule, axis=1))

    st.subheader("Accepted vs Denied Packets")
    counts = df_log["action"].value_counts().reindex(["ALLOW", "DENY"], fill_value=0)
    st.bar_chart(counts)

    st.subheader("Packet Actions Over Time")
    df_log["timestamp_dt"] = pd.to_datetime(df_log["timestamp"], format="%H:%M:%S")
    df_time = df_log.groupby(["timestamp_dt", "action"]).size().unstack(fill_value=0)
    st.line_chart(df_time)

    st.subheader("Export Packet Log")
    csv = df_log.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download Packet Log as CSV", data=csv, file_name="packet_log.csv", mime="text/csv"
    )
else:
    st.info("No packets simulated yet.")
