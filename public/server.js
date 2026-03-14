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
const io = new Server(server);

const PORT = Number(process.env.PORT || 4000);
const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-in-production";

const DATA_DIR = path.join(__dirname, "data");
const USERS_FILE = path.join(DATA_DIR, "users.json");
const PUBLIC_DIR = path.join(__dirname, "public");

const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;
const MIN_PASSWORD_LENGTH = 8;

const socketsByUserId = new Map();
const socketToUserId = new Map();

function ensureDataFile() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, "[]\n", "utf8");
  }
}

function readUsers() {
  ensureDataFile();
  const raw = fs.readFileSync(USERS_FILE, "utf8");
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (_error) {
    return [];
  }
}

function writeUsers(users) {
  const tmpPath = `${USERS_FILE}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(users, null, 2) + "\n", "utf8");
  fs.renameSync(tmpPath, USERS_FILE);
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
  const activeIds = [...socketsByUserId.keys()];
  return activeIds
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

app.use(express.json({ limit: "1mb" }));
app.use(express.static(PUBLIC_DIR));

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/register", async (req, res) => {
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

  broadcastOnlineUsers();
  res.json({ user: publicUser(users[userIndex]) });
});

app.get("/api/online-users", authMiddleware, (_req, res) => {
  res.json({ users: onlineUsersPayload() });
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
  broadcastOnlineUsers();

  socket.on("direct-message", (event, ack) => {
    const targetUserId = event && event.toUserId ? String(event.toUserId) : "";
    const encrypted = event && event.encrypted ? event.encrypted : null;

    if (!targetUserId || !encrypted) {
      if (typeof ack === "function") {
        ack({ ok: false, error: "Invalid payload." });
      }
      return;
    }

    const targetSockets = socketsByUserId.get(targetUserId);
    const targetUser = getUserById(targetUserId);
    if (!targetUser) {
      if (typeof ack === "function") {
        ack({ ok: false, error: "User not found." });
      }
      return;
    }

    const packet = {
      fromUserId: user.id,
      fromUsername: user.username,
      toUserId: targetUser.id,
      encrypted,
      sentAt: new Date().toISOString()
    };

    if (targetSockets && targetSockets.size > 0) {
      for (const socketId of targetSockets) {
        io.to(socketId).emit("direct-message", packet);
      }
    }

    if (typeof ack === "function") {
      ack({
        ok: true,
        delivered: Boolean(targetSockets && targetSockets.size > 0),
        sentAt: packet.sentAt
      });
    }
  });

  socket.on("disconnect", () => {
    removeSocket(socket.id);
    broadcastOnlineUsers();
  });
});

server.listen(PORT, () => {
  ensureDataFile();
  console.log(`Private chat server running at http://localhost:${PORT}`);
});
