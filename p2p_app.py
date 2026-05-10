import threading
import json
import socket
import time
import random
import hashlib
import base64
import pyDes  # Requires: pip install pyDes

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Header, Footer, Input, RichLog, Label, ListView, ListItem
from typing import Dict, List, Tuple, Optional

# --- NETWORK CONSTANTS ---
PORT: int = 12487
ASK_PERIOD: float = 1.0
KNOWN_PEER_TIMEOUT: float = 4.0

# --- DIFFIE-HELLMAN CONSTANTS ---
# Using a widely known prime and generator for the workshop demonstration
DH_P: int = 2147483647  # A large prime number for modulus
DH_G: int = 16807       # Generator

# --- STATE VARIABLES ---
known_peers: Dict[str, Tuple[str, float]] = {}
peers_lock: threading.Lock = threading.Lock()

# --- NETWORK DISCOVERY ---
def get_my_ip() -> str:
    """Gets the local IP address without relying on an active internet connection."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.connect(("255.255.255.255", 1))
        my_ip = s.getsockname()[0]
        s.close()
        if my_ip and not my_ip.startswith("127."):
            return my_ip
    except Exception:
        pass

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        my_ip = s.getsockname()[0]
        s.close()
        return my_ip
    except Exception:
        pass

    return "127.0.0.1"

# --- NETWORK SENDING FUNCTIONS ---
def send_via_tcp(ip: str, port: int, message: str, timeout: int = 2) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if timeout:
            s.settimeout(timeout)
        try:
            s.connect((ip, port))
            s.sendall(message.encode('utf-8'))
            return True
        except socket.error:
            return False
        
def broadcast_via_udp(port: int, message: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        broadcast_addr = ("255.255.255.255", port)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(message.encode('utf-8'), broadcast_addr)

# MODIFIED: Payload is now expected to be an encrypted base64 string
def send_type_message(destination_ip: str, destination_port: int, sender_name: str, sender_ip: str, payload_b64: str) -> bool:
    message_dict = {"type": "MESSAGE", "SENDER_IP": sender_ip, "SENDER_NAME": sender_name, "PAYLOAD": payload_b64}
    return send_via_tcp(destination_ip, destination_port, json.dumps(message_dict))

def send_type_ask(destination_port: int, sender_ip: str) -> None:
    message_dict = {"type": "ASK", "SENDER_IP": sender_ip}
    broadcast_via_udp(destination_port, json.dumps(message_dict))

def send_type_reply(destination_ip: str, destination_port: int, my_name: str, my_ip: str) -> None:
    message_dict = {"type": "REPLY", "RECEIVER_NAME": my_name, "RECEIVER_IP": my_ip}
    send_via_tcp(destination_ip, destination_port, json.dumps(message_dict))

# NEW: Function to send the initial key exchange packet
def send_type_init(destination_ip: str, destination_port: int, my_name: str, my_ip: str, p: int, g: int, pub_key: int, is_ack: bool = False) -> bool:
    """Sends Diffie-Hellman public parameters and key. is_ack prevents infinite loops."""
    message_dict = {
        "type": "INIT",
        "SENDER_NAME": my_name,
        "SENDER_IP": my_ip,
        "p": p,
        "g": g,
        "PUBLIC_KEY": pub_key,
        "ACK": is_ack
    }
    return send_via_tcp(destination_ip, destination_port, json.dumps(message_dict))


# --- TEXTUAL APPLICATION ---
class P2PChatApp(App):
    """A Textual app for secure P2P messaging with Diffie-Hellman & 3DES."""
    
    ENABLE_COMMAND_PALETTE = False 

    CSS = """
    Screen { background: $surface; }
    #chat-pane { width: 75%; height: 100%; border-right: solid $primary; }
    #sidebar { width: 25%; height: 100%; padding: 1; }
    #chat-log { height: 1fr; padding: 1; }
    #message-input { dock: bottom; margin: 1; }
    """

    BINDINGS = [
        ("ctrl+q", "quit", "Quit"),
    ]

    def __init__(self, my_name: str, my_ip: str) -> None:
        super().__init__()
        self.my_name: str = my_name
        self.my_ip: str = my_ip
        
        # --- ENCRYPTION STATE ---
        # Generate our secret private key once per session (1 to P-1)
        self.my_private_key: int = random.randint(1, DH_P - 1)
        # Calculate our public key: g^a mod p
        self.my_public_key: int = pow(DH_G, self.my_private_key, DH_P)
        
        # Store shared secret keys for each peer: { "PeerName": "24-char-key" }
        self.shared_keys: Dict[str, str] = {}
        
        # --- UI STATE ---
        self.active_peer: Optional[str] = None 
        self.chat_history: Dict[str, List[str]] = {} 

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal():
            with Vertical(id="chat-pane"):
                yield RichLog(id="chat-log", highlight=True, markup=True)
                yield Input(placeholder="Select a peer... Type '/reset' to renegotiate keys.", id="message-input")
            with Vertical(id="sidebar"):
                yield Label("[b]Active Peers[/b]\n(Click to Focus)\n")
                yield ListView(id="peers-list")
        yield Footer()

    def on_mount(self) -> None:
        self.chat_log = self.query_one("#chat-log", RichLog)
        self.peers_list = self.query_one("#peers-list", ListView)
        
        self.update_peers_list()
        
        self.notify(f"Logged in as {self.my_name} (IP: {self.my_ip}). Secure Chat active.", title="System", severity="information")
        
        # Start background listeners
        threading.Thread(target=self.listen_for_messages, daemon=True).start()
        threading.Thread(target=self.listen_for_asks, daemon=True).start()
        threading.Thread(target=self.periodic_discover_and_cleanup, daemon=True).start()

    # --- UI EVENT HANDLERS ---
    def on_list_view_selected(self, event: ListView.Selected) -> None:
        self.active_peer = getattr(event.item, "peer_name", None)
        self.chat_log.clear()
        
        input_widget = self.query_one(Input)
        if self.active_peer:
            input_widget.placeholder = f"Message {self.active_peer} (Type '/reset' to reset cypher)..."
            
            if self.active_peer in self.chat_history:
                for msg in self.chat_history[self.active_peer]:
                    self.chat_log.write(msg)

    async def on_input_submitted(self, message: Input.Submitted) -> None:
        raw_msg = message.value
        if not raw_msg.strip(): return
            
        self.query_one(Input).value = ""

        receiver_name = self.active_peer
        content = raw_msg

        if not receiver_name:
            self.notify("Click a peer to focus first.", title="Error", severity="error")
            return

        with peers_lock:
            peer_entry = known_peers.get(receiver_name)
            receiver_ip = peer_entry[0] if peer_entry else None

        if not receiver_ip:
            self.notify(f"User '{receiver_name}' not found.", title="Error", severity="error")
            return

        # Handle manual cypher reset command
        if content.strip() == "/reset":
            threading.Thread(
                target=send_type_init, 
                args=(receiver_ip, PORT, self.my_name, self.my_ip, DH_P, DH_G, self.my_public_key, False), 
                daemon=True
            ).start()
            self.log_system(f"Initiated manual key reset with {receiver_name}...")
            return

        # Send regular encrypted message
        t = threading.Thread(target=self._send_message_worker, args=(receiver_name, receiver_ip, content), daemon=True)
        t.start()

    # --- UI LOGGING ---
    def _store_and_print(self, tab_name: str, msg_markup: str) -> None:
        if tab_name not in self.chat_history:
            self.chat_history[tab_name] = []
        self.chat_history[tab_name].append(msg_markup)
        
        if self.active_peer == tab_name:
            self.chat_log.write(msg_markup)

    def log_system(self, text: str, is_error: bool = False) -> None:
        severity = "error" if is_error else "information"
        self.notify(text, title="System", severity=severity)
        # Also print system messages to the active chat log so user sees them
        if self.active_peer:
            color = "red" if is_error else "yellow"
            self._store_and_print(self.active_peer, f"[[{color}]System[/{color}]] {text}")

    def log_message(self, tab_name: str, display_name: str, text: str, is_me: bool = False) -> None:
        color = "cyan" if is_me else "green"
        self._store_and_print(tab_name, f"[[{color}]{display_name}[/{color}]] {text}")

    def update_peers_list(self) -> None:
        self.peers_list.clear()
        with peers_lock:
            peers_snapshot = dict(known_peers)
        for name, (ip, _last_seen) in peers_snapshot.items():
            if name != self.my_name:
                # Indicate if the connection is secured with a lock icon
                secure_icon = "🔒" if name in self.shared_keys else "👤"
                item = ListItem(Label(f"{secure_icon} {name}\n  [dim]{ip}[/dim]"))
                item.peer_name = name
                self.peers_list.append(item)

    # --- ACTIONS & BACKGROUND WORKERS ---
    def periodic_discover_and_cleanup(self) -> None:
        while True:
            send_type_ask(PORT, self.my_ip)

            now = time.time()
            removed = []
            with peers_lock:
                stale = [name for name, (ip, last_seen) in known_peers.items()
                         if now - last_seen > KNOWN_PEER_TIMEOUT]
                for name in stale:
                    del known_peers[name]
                    # Clean up keys if disconnected
                    self.shared_keys.pop(name, None)
                    removed.append(name)

            if removed:
                for name in removed:
                    self.call_from_thread(self.log_system, f"{name} timed out and was removed.")
                self.call_from_thread(self.update_peers_list)
                if self.active_peer in removed:
                    self.active_peer = None
                    self.call_from_thread(self.chat_log.clear)
                    
            time.sleep(ASK_PERIOD)

    def _send_message_worker(self, receiver_name: str, receiver_ip: str, content: str) -> None:
        if receiver_name not in self.shared_keys:
            self.call_from_thread(self.log_system, f"No secure key for {receiver_name}. Sending INIT automatically...", True)
            send_type_init(receiver_ip, PORT, self.my_name, self.my_ip, DH_P, DH_G, self.my_public_key, False)
            time.sleep(1) # Give them a moment to reply before sending message
            
            # If still no key, abort sending
            if receiver_name not in self.shared_keys:
                 self.call_from_thread(self.log_system, "Failed to establish key. Message not sent.", True)
                 return

        current_key = self.shared_keys[receiver_name]
        
        try:
            # 1. Encrypt the payload using Triple DES
            des = pyDes.triple_des(current_key.encode('utf-8'), padmode=2)
            encrypted_bytes = des.encrypt(content.encode('utf-8'))
            
            # Encode to base64 so it travels safely over JSON
            encrypted_b64 = base64.b64encode(encrypted_bytes).decode('utf-8')

            # 2. Send over network
            success = send_type_message(receiver_ip, PORT, self.my_name, self.my_ip, encrypted_b64)
            
            if success:
                self.call_from_thread(self.log_message, receiver_name, "You", content, is_me=True)
                
                # 3. Evolve Cypher: Hash(current_key + plaintext) -> new 24 char key
                new_key_hash = hashlib.sha256((current_key + content).encode('utf-8')).hexdigest()
                self.shared_keys[receiver_name] = new_key_hash[:24]
                self.call_from_thread(self.log_system, f"Cypher evolved after sending message.")
                
            else:
                self.call_from_thread(self.log_system, f"Failed to deliver to {receiver_name}.", is_error=True)
                with peers_lock:
                    known_peers.pop(receiver_name, None)
                self.call_from_thread(self.update_peers_list)
                
        except Exception as e:
             self.call_from_thread(self.log_system, f"Encryption failed: {e}", is_error=True)

    # --- LISTENING FUNCTIONS ---
    def listen_for_messages(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.my_ip, PORT))
            s.listen()
            while True:
                conn, addr = s.accept() 
                with conn: 
                    buffer = bytearray()
                    while True:
                        chunk = conn.recv(1024)
                        if not chunk: break
                        buffer.extend(chunk)
                    
                    if buffer:
                        self.handle_received_tcp(buffer.decode("utf-8"))

    def listen_for_asks(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("0.0.0.0", PORT))
            while True:
                data, addr = s.recvfrom(1024)
                self.handle_received_udp(data.decode("utf-8"))

    def handle_received_udp(self, raw_message: str) -> None:
        try:
            data = json.loads(raw_message.strip())
            if data.get("type") == "ASK":
                sender_ip = data.get("SENDER_IP")
                if sender_ip and sender_ip != self.my_ip:
                    threading.Thread(target=send_type_reply, args=(sender_ip, PORT, self.my_name, self.my_ip), daemon=True).start()
        except json.JSONDecodeError:
            pass

    def handle_received_tcp(self, raw_message: str) -> None:
        try:
            data = json.loads(raw_message.strip())
            msg_type = data.get("type")
            
            # --- HANDLE REPLY (Peer Discovery) ---
            if msg_type == "REPLY":
                peer_name = data.get("RECEIVER_NAME")
                peer_ip = data.get("RECEIVER_IP")
                if peer_name and peer_ip and peer_name != self.my_name:
                    with peers_lock:
                        is_new = peer_name not in known_peers
                        known_peers[peer_name] = (peer_ip, time.time())
                    if is_new:
                        self.call_from_thread(self.log_system, f"Discovered {peer_name}! Automatically initiating Key Exchange...")
                        # Automatically initiate secure connection upon discovery
                        threading.Thread(
                            target=send_type_init, 
                            args=(peer_ip, PORT, self.my_name, self.my_ip, DH_P, DH_G, self.my_public_key, False), 
                            daemon=True
                        ).start()
                    self.call_from_thread(self.update_peers_list)
                    
            # --- HANDLE INIT (Key Exchange) ---
            elif msg_type == "INIT":
                sender = data.get("SENDER_NAME")
                sender_ip = data.get("SENDER_IP")
                peer_pub = data.get("PUBLIC_KEY")
                p = data.get("p")
                is_ack = data.get("ACK", False)

                # Update peers list just in case we didn't know them yet
                with peers_lock:
                    known_peers[sender] = (sender_ip, time.time())
                
                # 1. Calculate Shared Secret: S = B^a mod p
                shared_secret = pow(peer_pub, self.my_private_key, p)
                
                # 2. Pad to 24 characters for 3DES
                key_string = str(shared_secret).zfill(24)[:24]
                self.shared_keys[sender] = key_string

                self.call_from_thread(self.log_system, f"Secure DH Key established with {sender}!")
                self.call_from_thread(self.update_peers_list) # Update UI to show lock icon

                # 3. If this was a fresh request (not an ACK), reply with our public key
                if not is_ack:
                    threading.Thread(
                        target=send_type_init, 
                        args=(sender_ip, PORT, self.my_name, self.my_ip, DH_P, DH_G, self.my_public_key, True), 
                        daemon=True
                    ).start()

            # --- HANDLE MESSAGE (Encrypted Data) ---
            elif msg_type == "MESSAGE":
                sender = data.get("SENDER_NAME", "Unknown")
                payload_b64 = data.get("PAYLOAD", "")

                if sender not in self.shared_keys:
                    self.call_from_thread(self.log_system, f"Received encrypted msg from {sender} but no key exists. Ignoring.", True)
                    return

                current_key = self.shared_keys[sender]
                
                try:
                    # 1. Decode base64 back to bytes
                    encrypted_bytes = base64.b64decode(payload_b64)
                    
                    # 2. Decrypt using Triple DES
                    des = pyDes.triple_des(current_key.encode('utf-8'), padmode=2)
                    decrypted_content = des.decrypt(encrypted_bytes).decode('utf-8')

                    self.call_from_thread(self.log_message, sender, sender, decrypted_content)
                    
                    # 3. Evolve Cypher using the DECRYPTED content (Both sides stay in sync)
                    new_key_hash = hashlib.sha256((current_key + decrypted_content).encode('utf-8')).hexdigest()
                    self.shared_keys[sender] = new_key_hash[:24]
                    self.call_from_thread(self.log_system, f"Cypher evolved after receiving message.")

                except Exception as e:
                    self.call_from_thread(self.log_system, f"Decryption failed for {sender}. Keys might be out of sync. Type '/reset' to renegotiate.", True)

        except json.JSONDecodeError:
            pass

if __name__ == "__main__":
    my_name: str = input("Enter your username: ").strip()
    
    my_ip: str = get_my_ip()
    app = P2PChatApp(my_name, my_ip)
    app.run()