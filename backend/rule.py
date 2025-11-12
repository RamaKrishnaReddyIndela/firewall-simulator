class Rule:
    def __init__(self, action, protocol, src_ip, dest_ip, port):
        self.action = action.upper()       # "ALLOW" or "DENY"
        self.protocol = protocol.upper()   # "TCP", "UDP", or "ANY"
        self.src_ip = src_ip.upper()       # "ANY" or specific IP
        self.dest_ip = dest_ip.upper()     # "ANY" or specific IP
        self.port = str(port).upper()      # "ANY" or specific port

    def matches(self, packet):
        """Check if this rule matches the given packet."""
        return (
            (self.protocol == packet.protocol.upper() or self.protocol == "ANY")
            and (self.src_ip == packet.src_ip.upper() or self.src_ip == "ANY")
            and (self.dest_ip == packet.dest_ip.upper() or self.dest_ip == "ANY")
            and (self.port == str(packet.port).upper() or self.port == "ANY")
        )
