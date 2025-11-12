import pandas as pd
from backend.rule import Rule

class Firewall:
    def __init__(self):
        self.rules = []
        self.log = []

    def add_rule(self, action, protocol, src_ip, dest_ip, port):
        """Add a new firewall rule"""
        self.rules.append(
            Rule(action, protocol, src_ip, dest_ip, port)
        )

    def evaluate_packet(self, packet):
        """Evaluate a single packet against firewall rules"""
        pkt_proto = packet.protocol.upper()
        pkt_src = packet.src_ip.upper()
        pkt_dest = packet.dest_ip.upper()
        pkt_port = str(packet.port).upper()

        matched_rule = "NO MATCH"

        for rule in self.rules:
            if ((rule.protocol == "ANY" or rule.protocol == pkt_proto) and
                (rule.src_ip == "ANY" or rule.src_ip == pkt_src) and
                (rule.dest_ip == "ANY" or rule.dest_ip == pkt_dest) and
                (rule.port == "ANY" or rule.port == pkt_port)):

                matched_rule = f"{rule.action} {rule.protocol} {rule.src_ip}->{rule.dest_ip} port:{rule.port}"

                self.log.append({
                    "timestamp": pd.Timestamp.now().strftime("%H:%M:%S"),
                    "src_ip": packet.src_ip,
                    "dest_ip": packet.dest_ip,
                    "protocol": packet.protocol,
                    "port": packet.port,
                    "action": rule.action,
                    "matched_rule": matched_rule
                })
                return rule.action

        # Default DENY if no rules matched
        self.log.append({
            "timestamp": pd.Timestamp.now().strftime("%H:%M:%S"),
            "src_ip": packet.src_ip,
            "dest_ip": packet.dest_ip,
            "protocol": packet.protocol,
            "port": packet.port,
            "action": "DENY",
            "matched_rule": matched_rule
        })
        return "DENY"
