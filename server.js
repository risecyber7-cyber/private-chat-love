const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const bcrypt = require("bcryptjs");
const express = require("express");
const jwt = require("jsonwebtoken");
const { Server } = require("socket.io");
const http = require("http");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: true,
    credentials: true
  }
});

const PORT = Number(process.env.PORT || 4000);
const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-in-production";
const PUBLIC_DIR = path.join(__dirname, "public");

const IS_SERVERLESS = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
const DATA_DIR = IS_SERVERLESS ? path.join("/tmp", "private-chat-app") : path.join(__dirname, "data");

const USERS_FILE = path.join(DATA_DIR, "users.json");
const PRESENCE_FILE = path.join(DATA_DIR, "presence.json");
const MESSAGES_FILE = path.join(DATA_DIR, "messages.json");

const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;
const MIN_PASSWORD_LENGTH = 8;
const PRESENCE_TTL_MS = 60_000;
const MAX_MESSAGES_PER_USER = 500;

const socketsByUserId = new Map();
const socketToUserId = new Map();

function ensureDataFiles() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, "[]\n", "utf8");
  }
  if (!fs.existsSync(PRESENCE_FILE)) {
    fs.writeFileSync(PRESENCE_FILE, "{}\n", "utf8");
  }
  if (!fs.existsSync(MESSAGES_FILE)) {
    fs.writeFileSync(MESSAGES_FILE, "{}\n", "utf8");
  }
}

function readJson(filePath, fallbackValue) {
  ensureDataFiles();
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw);
    return parsed;
  } catch (_error) {
    return fallbackValue;
  }
}

function writeJson(filePath, payload) {
  ensureDataFiles();
  const tmpPath = `${filePath}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + "\n", "utf8");
  fs.renameSync(tmpPath, filePath);
}

function readUsers() {
  const users = readJson(USERS_FILE, []);
  return Array.isArray(users) ? users : [];
}

function writeUsers(users) {
  writeJson(USERS_FILE, users);
}

function readPresenceMap() {
  const presence = readJson(PRESENCE_FILE, {});
  return presence && typeof presence === "object" ? presence : {};
}

function writePresenceMap(presenceMap) {
  writeJson(PRESENCE_FILE, presenceMap);
}

function cleanedPresenceMap() {
  const now = Date.now();
  const raw = readPresenceMap();
  const cleaned = {};

  for (const [userId, lastSeen] of Object.entries(raw)) {
    const value = Number(lastSeen);
    if (Number.isFinite(value) && now - value <= PRESENCE_TTL_MS) {
      cleaned[userId] = value;
    }
  }

  return cleaned;
}

function touchPresence(userId) {
  const presence = cleanedPresenceMap();
  presence[userId] = Date.now();
  writePresenceMap(presence);
}

function readMessageStore() {
  const store = readJson(MESSAGES_FILE, {});
  return store && typeof store === "object" ? store : {};
}

function writeMessageStore(store) {
  writeJson(MESSAGES_FILE, store);
}

function queueMessageForUser(userId, packet) {
  const store = readMessageStore();
  const current = Array.isArray(store[userId]) ? store[userId] : [];
  current.push(packet);
  store[userId] = current.slice(-MAX_MESSAGES_PER_USER);
  writeMessageStore(store);
}

function getMessagesForUser(userId, sinceIso) {
  const store = readMessageStore();
  const messages = Array.isArray(store[userId]) ? store[userId] : [];

  if (!sinceIso) {
    return messages;
  }

  const sinceTime = Date.parse(sinceIso);
  if (Number.isNaN(sinceTime)) {
    return messages;
  }

  return messages.filter((item) => {
    const sentAt = Date.parse(item.sentAt || "");
    return !Number.isNaN(sentAt) && sentAt > sinceTime;
  });
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    publicKey: user.publicKey || null
  };
}

function issueToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      username: user.username
    },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function getUserById(userId) {
  return readUsers().find((user) => user.id === userId) || null;
}

function getUserByUsername(username) {
  return (
    readUsers().find((user) => user.username.toLowerCase() === username.toLowerCase()) || null
  );
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;

  if (!token) {
    res.status(401).json({ error: "Missing token." });
    return;
  }

  try {
    const claims = jwt.verify(token, JWT_SECRET);
    req.userId = claims.sub;
    next();
  } catch (_error) {
    res.status(401).json({ error: "Invalid token." });
  }
}

function onlineUsersPayload() {
  const users = readUsers();
  const presenceUsers = Object.keys(cleanedPresenceMap());
  const socketUsers = [...socketsByUserId.keys()];
  const activeIds = new Set([...presenceUsers, ...socketUsers]);

  return [...activeIds]
    .map((userId) => users.find((user) => user.id === userId))
    .filter(Boolean)
    .map((user) => publicUser(user))
    .sort((a, b) => a.username.localeCompare(b.username));
}

function broadcastOnlineUsers() {
  io.emit("online-users", onlineUsersPayload());
}

function addSocketForUser(userId, socketId) {
  const set = socketsByUserId.get(userId) || new Set();
  set.add(socketId);
  socketsByUserId.set(userId, set);
  socketToUserId.set(socketId, userId);
}

function removeSocket(socketId) {
  const userId = socketToUserId.get(socketId);
  if (!userId) {
    return;
  }

  const set = socketsByUserId.get(userId);
  if (set) {
    set.delete(socketId);
    if (set.size === 0) {
      socketsByUserId.delete(userId);
    }
  }

  socketToUserId.delete(socketId);
}

function isEncryptedPayloadValid(encrypted) {
  if (!encrypted || typeof encrypted !== "object") {
    return false;
  }

  return (
    typeof encrypted.ciphertext === "string" &&
    typeof encrypted.iv === "string" &&
    typeof encrypted.wrappedKey === "string"
  );
}

function deliverEncryptedMessage(fromUser, toUserId, encrypted) {
  const targetUser = getUserById(toUserId);
  if (!targetUser) {
    return {
      ok: false,
      error: "User not found."
    };
  }

  const packet = {
    id: crypto.randomUUID(),
    fromUserId: fromUser.id,
    fromUsername: fromUser.username,
    toUserId: targetUser.id,
    encrypted,
    sentAt: new Date().toISOString()
  };

  queueMessageForUser(targetUser.id, packet);

  const targetSockets = socketsByUserId.get(targetUser.id);
  if (targetSockets && targetSockets.size > 0) {
    for (const socketId of targetSockets) {
      io.to(socketId).emit("direct-message", packet);
    }
  }

  return {
    ok: true,
    delivered: Boolean(targetSockets && targetSockets.size > 0),
    packet
  };
}

app.use(express.json({ limit: "1mb" }));
app.use(express.static(PUBLIC_DIR));

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, serverless: IS_SERVERLESS });
});

app.post("/api/register", async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    if (!USERNAME_RE.test(username)) {
      res
        .status(400)
        .json({ error: "Username must be 3-24 chars and use letters, numbers, underscore only." });
      return;
    }

    if (password.length < MIN_PASSWORD_LENGTH) {
      res.status(400).json({ error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters.` });
      return;
    }

    const users = readUsers();
    const exists = users.some((u) => u.username.toLowerCase() === username.toLowerCase());
    if (exists) {
      res.status(409).json({ error: "Username already taken." });
      return;
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const newUser = {
      id: crypto.randomUUID(),
      username,
      passwordHash,
      publicKey: null,
      createdAt: new Date().toISOString()
    };

    users.push(newUser);
    writeUsers(users);

    const token = issueToken(newUser);
    res.status(201).json({
      token,
      user: publicUser(newUser)
    });
  } catch (_error) {
    res.status(500).json({ error: "Register failed on server. Check deployment storage/runtime." });
  }
});

app.post("/api/login", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");

  const user = getUserByUsername(username);
  if (!user) {
    res.status(401).json({ error: "Invalid username or password." });
    return;
  }

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) {
    res.status(401).json({ error: "Invalid username or password." });
    return;
  }

  const token = issueToken(user);
  res.json({
    token,
    user: publicUser(user)
  });
});

app.get("/api/me", authMiddleware, (req, res) => {
  const user = getUserById(req.userId);
  if (!user) {
    res.status(404).json({ error: "User not found." });
    return;
  }

  touchPresence(req.userId);
  res.json({ user: publicUser(user) });
});

app.post("/api/me/public-key", authMiddleware, (req, res) => {
  const publicKey = String(req.body.publicKey || "").trim();
  if (!publicKey) {
    res.status(400).json({ error: "Missing public key." });
    return;
  }

  const users = readUsers();
  const userIndex = users.findIndex((u) => u.id === req.userId);
  if (userIndex === -1) {
    res.status(404).json({ error: "User not found." });
    return;
  }

  users[userIndex].publicKey = publicKey;
  users[userIndex].updatedAt = new Date().toISOString();
  writeUsers(users);

  touchPresence(req.userId);
  broadcastOnlineUsers();
  res.json({ user: publicUser(users[userIndex]) });
});

app.post("/api/presence", authMiddleware, (req, res) => {
  touchPresence(req.userId);
  res.json({ ok: true });
});

app.get("/api/online-users", authMiddleware, (req, res) => {
  touchPresence(req.userId);
  res.json({ users: onlineUsersPayload() });
});

app.get("/api/messages", authMiddleware, (req, res) => {
  const since = String(req.query.since || "");
  touchPresence(req.userId);
  res.json({ messages: getMessagesForUser(req.userId, since) });
});

app.post("/api/messages", authMiddleware, (req, res) => {
  const toUserId = String(req.body.toUserId || "").trim();
  const encrypted = req.body.encrypted;

  if (!toUserId || !isEncryptedPayloadValid(encrypted)) {
    res.status(400).json({ error: "Invalid payload." });
    return;
  }

  const fromUser = getUserById(req.userId);
  if (!fromUser) {
    res.status(404).json({ error: "User not found." });
    return;
  }

  touchPresence(req.userId);
  const result = deliverEncryptedMessage(fromUser, toUserId, encrypted);
  if (!result.ok) {
    res.status(404).json({ error: result.error });
    return;
  }

  res.json({
    ok: true,
    delivered: result.delivered,
    sentAt: result.packet.sentAt
  });
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  if (!token) {
    next(new Error("Missing token."));
    return;
  }

  try {
    const claims = jwt.verify(token, JWT_SECRET);
    socket.userId = claims.sub;
    next();
  } catch (_error) {
    next(new Error("Invalid token."));
  }
});

io.on("connection", (socket) => {
  const userId = socket.userId;
  const user = getUserById(userId);
  if (!user) {
    socket.disconnect(true);
    return;
  }

  addSocketForUser(userId, socket.id);
  touchPresence(userId);
  broadcastOnlineUsers();

  socket.on("direct-message", (event, ack) => {
    const toUserId = event && event.toUserId ? String(event.toUserId) : "";
    const encrypted = event && event.encrypted ? event.encrypted : null;

    if (!toUserId || !isEncryptedPayloadValid(encrypted)) {
      if (typeof ack === "function") {
        ack({ ok: false, error: "Invalid payload." });
      }
      return;
    }

    touchPresence(userId);
    const result = deliverEncryptedMessage(user, toUserId, encrypted);

    if (typeof ack === "function") {
      if (!result.ok) {
        ack({ ok: false, error: result.error });
      } else {
        ack({
          ok: true,
          delivered: result.delivered,
          sentAt: result.packet.sentAt
        });
      }
    }
  });

  socket.on("disconnect", () => {
    removeSocket(socket.id);
    broadcastOnlineUsers();
  });
});

function start() {
  ensureDataFiles();
  server.listen(PORT, () => {
    console.log(`Private chat server running at http://localhost:${PORT}`);
  });
}

if (require.main === module) {
  start();
}

module.exports = app;
module.exports.start = start;
