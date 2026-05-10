# Secure P2P Network Chat

A secure, peer-to-peer chat application that discovers other users on the local network and allows direct, encrypted messaging between them. Peers are discovered via UDP broadcast, and messages are exchanged over TCP using a custom JSON protocol.

This version includes **End-to-End Encryption** featuring a **Diffie-Hellman key exchange**, **Triple DES (3DES)** message encryption, and an evolving cypher mechanism.

`p2p_app.py` — A terminal UI built with **Textual**, featuring a sidebar with discovered peers, per-peer chat history, secure connection indicators (🔒), and toast notifications.

---

## Security Features

### Diffie-Hellman Key Exchange

Upon discovering a peer, the app automatically exchanges public keys to establish a shared secret without ever transmitting the private key over the network.

### Triple DES Encryption

All messages are encrypted using `pyDes` Triple DES before leaving the machine. Eavesdroppers will only see Base64-encoded gibberish.

### Evolving Cypher

After every sent or received message, the encryption key is hashed with SHA-256 alongside the message content to create a brand-new key for the next transmission.

### Manual Reset

Users can force a key renegotiation in case of desynchronization by typing the `/reset` command.

---

## Prerequisites

- Python 3
- Required libraries:
  - `textual`
  - `pyDes`

---

## Setup

```bash
python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

---

## Usage

```bash
python3 p2p_app.py
```

1. Enter your username when prompted.
2. The app scans the local network for active peers.
3. Click a peer's name in the sidebar to open a chat.
4. A lock icon (🔒) indicates a secure key has been established.
5. Type a message in the input bar and press **Enter** to send.
6. Type `/reset` in the chat input and press **Enter** to manually renegotiate the encryption keys with the active peer.

---

## Key Bindings

| Key | Action |
|---|---|
| `Ctrl + Q` | Quit the application |

---

## Docker

You can test with multiple peers using Docker containers on an isolated network:

```bash
# Build the image
docker build -t p2p-chat .

# Create a shared network
docker network create --subnet=172.20.0.0/24 my-chat-net

# Start peers in separate terminals
docker run -it --name alice --net my-chat-net p2p-chat
docker run -it --name bob --net my-chat-net p2p-chat

# Clean up
docker rm -f alice bob
docker network rm my-chat-net
```

---

## Protocol

Peers communicate on port `12487` using JSON messages. Four message types are used in this secure version:

### ASK — UDP broadcast

Broadcast to the local network to request identification from all peers.

```json
{
  "type": "ASK",
  "SENDER_IP": "192.168.1.10"
}
```

### REPLY — TCP

Sent back to the ASK sender via TCP, carrying the responder's username and IP.

```json
{
  "type": "REPLY",
  "RECEIVER_NAME": "alice",
  "RECEIVER_IP": "192.168.1.20"
}
```

### INIT — TCP

Initiates the Diffie-Hellman key exchange. Shares public parameters `p`, `g`, and the sender's calculated public key.

```json
{
  "type": "INIT",
  "SENDER_NAME": "bob",
  "SENDER_IP": "192.168.1.10",
  "p": 2147483647,
  "g": 16807,
  "PUBLIC_KEY": 987654321,
  "ACK": false
}
```

### MESSAGE — TCP

A direct chat message sent via TCP. The `PAYLOAD` is strictly encrypted via Triple DES and encoded in Base64 format to ensure safe JSON parsing.

```json
{
  "type": "MESSAGE",
  "SENDER_IP": "192.168.1.10",
  "SENDER_NAME": "bob",
  "PAYLOAD": "U0RGOXM3ZjlzOGQ3Zj09..."
}
```

---

## Who I Tested With

I tested it with my flatmate **Haluk**(with a second computer). Additionally, network traffic was verified using **Wireshark** to ensure payload encryption.

---

## License

This project is licensed under the **MIT License**.

https://github.com/SamedKizilhan/computer-networks-workshop6