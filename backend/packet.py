class Packet:
    def __init__(self, src_ip, dest_ip, protocol, port):
        self.src_ip = src_ip
        self.dest_ip = dest_ip
        self.protocol = protocol.upper()
        self.port = str(port)
