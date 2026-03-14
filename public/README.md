# PrivChat

A WhatsApp-style private chat web app with:
- account registration + password login
- live online users list
- direct one-to-one realtime chat
- browser-side end-to-end encryption (server relays ciphertext)

## Run

```bash
cd /home/deva/private-chat-app
npm install
npm start
```

Open: `http://localhost:4000`

## One-Command Online URL (Python Helper)

```bash
cd /home/deva/private-chat-app
python3 deploy_online.py
```

The script starts the app + Cloudflare Tunnel and prints a public `trycloudflare.com` URL you can share.
Keep that terminal open while people are using your chat.

## How It Works

1. User registers or logs in.
2. Browser generates an RSA key pair (or loads existing one) and publishes only public key to server.
3. Messages are encrypted in browser with AES-GCM.
4. AES key is wrapped with recipient public key (RSA-OAEP).
5. Server forwards encrypted payload via Socket.IO.
6. Recipient decrypts in browser with private key.

## Important Security Notes

- This is a strong demo architecture, but not production-grade secure messenger yet.
- Missing production features: key verification UI, forward secrecy (Double Ratchet), secure private-key backup strategy, rate limiting, device/session management, audit logging, and hardened secret management.
- Set a real `JWT_SECRET` in production.

## Production Secret Example

```bash
JWT_SECRET="replace-with-long-random-secret" npm start
```
