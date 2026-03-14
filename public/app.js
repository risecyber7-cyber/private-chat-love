const state = {
  mode: "login",
  token: localStorage.getItem("chat_token") || "",
  me: null,
  onlineUsers: [],
  activeUserId: null,
  socket: null,
  keyPair: null,
  chats: new Map(),
  realtimeMode: "unknown",
  pollTimer: null,
  pollInFlight: false,
  lastMessageSince: "",
  seenMessageIds: new Set()
};

const el = {
  authScreen: document.getElementById("auth-screen"),
  chatScreen: document.getElementById("chat-screen"),
  tabLogin: document.getElementById("tab-login"),
  tabRegister: document.getElementById("tab-register"),
  authForm: document.getElementById("auth-form"),
  authSubmit: document.getElementById("auth-submit"),
  authStatus: document.getElementById("auth-status"),
  username: document.getElementById("username"),
  password: document.getElementById("password"),
  meName: document.getElementById("me-name"),
  logoutBtn: document.getElementById("logout-btn"),
  contacts: document.getElementById("contacts"),
  onlineCount: document.getElementById("online-count"),
  chatWith: document.getElementById("chat-with"),
  messages: document.getElementById("messages"),
  messageForm: document.getElementById("message-form"),
  messageInput: document.getElementById("message-input")
};

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toBase64(bytes) {
  let binary = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i += 1) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

function fromBase64(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function setAuthStatus(message, isError = false) {
  el.authStatus.textContent = message;
  el.authStatus.classList.toggle("error", isError);
}

function safeTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return "--:--";
  }
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function getActiveContact() {
  return state.onlineUsers.find((u) => u.id === state.activeUserId) || null;
}

function setChatMessages(userId, messages) {
  state.chats.set(userId, messages);
}

function getChatMessages(userId) {
  return state.chats.get(userId) || [];
}

function addMessage(userId, message) {
  const current = getChatMessages(userId);
  current.push(message);
  setChatMessages(userId, current.slice(-400));
}

function switchMode(mode) {
  state.mode = mode;
  const login = mode === "login";
  el.tabLogin.classList.toggle("active", login);
  el.tabRegister.classList.toggle("active", !login);
  el.authSubmit.textContent = login ? "Login" : "Create Account";
  setAuthStatus("Ready.");
}

function setScreens(isAuthed) {
  el.authScreen.classList.toggle("hidden", isAuthed);
  el.chatScreen.classList.toggle("hidden", !isAuthed);
}

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (state.token) {
    headers.Authorization = `Bearer ${state.token}`;
  }

  const response = await fetch(path, {
    ...options,
    headers
  });

  const rawText = await response.text();
  let data = {};
  if (rawText) {
    try {
      data = JSON.parse(rawText);
    } catch (_error) {
      data = { raw: rawText };
    }
  }

  if (!response.ok) {
    const message =
      data.error ||
      (typeof data.raw === "string" && data.raw.slice(0, 140)) ||
      `Request failed (${response.status})`;
    throw new Error(message);
  }

  return data;
}

async function generateOrLoadKeys(username) {
  const publicStoreKey = `chat_pub_${username}`;
  const privateStoreKey = `chat_priv_${username}`;
  const savedPublic = localStorage.getItem(publicStoreKey);
  const savedPrivate = localStorage.getItem(privateStoreKey);

  if (savedPublic && savedPrivate) {
    const publicKey = await crypto.subtle.importKey(
      "spki",
      fromBase64(savedPublic),
      { name: "RSA-OAEP", hash: "SHA-256" },
      true,
      ["encrypt"]
    );
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      fromBase64(savedPrivate),
      { name: "RSA-OAEP", hash: "SHA-256" },
      true,
      ["decrypt"]
    );
    return { publicKey, privateKey, publicKeyB64: savedPublic };
  }

  const pair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256"
    },
    true,
    ["encrypt", "decrypt"]
  );

  const exportedPublic = await crypto.subtle.exportKey("spki", pair.publicKey);
  const exportedPrivate = await crypto.subtle.exportKey("pkcs8", pair.privateKey);

  const publicKeyB64 = toBase64(exportedPublic);
  localStorage.setItem(publicStoreKey, publicKeyB64);
  localStorage.setItem(privateStoreKey, toBase64(exportedPrivate));

  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyB64
  };
}

async function encryptForRecipient(plainText, recipientPublicKeyB64) {
  const recipientPublicKey = await crypto.subtle.importKey(
    "spki",
    fromBase64(recipientPublicKeyB64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"]
  );

  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    textEncoder.encode(plainText)
  );
  const rawAesKey = await crypto.subtle.exportKey("raw", aesKey);
  const wrappedKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, rawAesKey);

  return {
    ciphertext: toBase64(ciphertext),
    iv: toBase64(iv.buffer),
    wrappedKey: toBase64(wrappedKey),
    algo: "RSA-OAEP+AES-GCM"
  };
}

async function decryptIncoming(encrypted) {
  const unwrappedKeyRaw = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    state.keyPair.privateKey,
    fromBase64(encrypted.wrappedKey)
  );

  const aesKey = await crypto.subtle.importKey("raw", unwrappedKeyRaw, { name: "AES-GCM" }, false, [
    "decrypt"
  ]);
  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(fromBase64(encrypted.iv)) },
    aesKey,
    fromBase64(encrypted.ciphertext)
  );
  return textDecoder.decode(plainBuffer);
}

async function handleIncomingPacket(packet) {
  const packetId = packet && packet.id ? String(packet.id) : "";
  if (packetId) {
    if (state.seenMessageIds.has(packetId)) {
      return;
    }
    state.seenMessageIds.add(packetId);
  }

  const sentAt = packet && packet.sentAt ? packet.sentAt : new Date().toISOString();
  if (!state.lastMessageSince || new Date(sentAt) > new Date(state.lastMessageSince)) {
    state.lastMessageSince = sentAt;
  }

  try {
    const plain = await decryptIncoming(packet.encrypted);
    addMessage(packet.fromUserId, {
      mine: false,
      text: plain,
      sentAt
    });
  } catch (_error) {
    addMessage(packet.fromUserId, {
      mine: false,
      text: "[Could not decrypt this message]",
      sentAt
    });
  }

  if (!state.activeUserId) {
    state.activeUserId = packet.fromUserId;
  }

  renderContacts();
  renderMessages();
}

function renderContacts() {
  el.contacts.textContent = "";
  const contacts = state.onlineUsers.filter((u) => u.id !== state.me.id);
  el.onlineCount.textContent = String(contacts.length);

  if (contacts.length === 0) {
    const empty = document.createElement("p");
    empty.className = "status";
    empty.textContent = "No one online right now.";
    empty.style.padding = "10px 16px";
    el.contacts.appendChild(empty);
    return;
  }

  contacts.forEach((contact) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "contact";
    if (contact.id === state.activeUserId) {
      button.classList.add("active");
    }

    const name = document.createElement("div");
    name.className = "name";
    name.textContent = contact.username;

    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = contact.publicKey ? "Encrypted ready" : "No public key";

    button.appendChild(name);
    button.appendChild(meta);
    button.addEventListener("click", () => {
      state.activeUserId = contact.id;
      renderContacts();
      renderMessages();
    });

    el.contacts.appendChild(button);
  });
}

function renderMessages() {
  el.messages.textContent = "";
  const active = getActiveContact();
  if (!active) {
    el.chatWith.textContent = "Select someone online";
    const note = document.createElement("div");
    note.className = "system-note";
    note.textContent = "Choose a contact to start encrypted chat.";
    el.messages.appendChild(note);
    return;
  }

  el.chatWith.textContent = active.username;
  const list = getChatMessages(active.id);

  if (list.length === 0) {
    const note = document.createElement("div");
    note.className = "system-note";
    note.textContent = "No messages yet.";
    el.messages.appendChild(note);
  }

  list.forEach((message) => {
    const bubble = document.createElement("div");
    bubble.className = `msg ${message.mine ? "mine" : "theirs"}`;

    const text = document.createElement("div");
    text.className = "txt";
    text.textContent = message.text;

    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = safeTime(message.sentAt);

    bubble.appendChild(text);
    bubble.appendChild(meta);
    el.messages.appendChild(bubble);
  });

  el.messages.scrollTop = el.messages.scrollHeight;
}

function disconnectSocket() {
  if (state.socket) {
    state.socket.disconnect();
    state.socket = null;
  }
}

function stopPollingMode() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

async function pollSync() {
  if (!state.me || !state.token || state.pollInFlight) {
    return;
  }

  state.pollInFlight = true;
  try {
    await api("/api/presence", { method: "POST" });

    const [onlinePayload, messagePayload] = await Promise.all([
      api("/api/online-users"),
      api(`/api/messages?since=${encodeURIComponent(state.lastMessageSince)}`)
    ]);

    state.onlineUsers = Array.isArray(onlinePayload.users) ? onlinePayload.users : [];
    renderContacts();
    renderMessages();

    const packets = Array.isArray(messagePayload.messages) ? messagePayload.messages : [];
    for (const packet of packets) {
      await handleIncomingPacket(packet);
    }
  } catch (error) {
    console.error("poll error", error);
  } finally {
    state.pollInFlight = false;
  }
}

function startPollingMode() {
  disconnectSocket();
  state.realtimeMode = "polling";
  stopPollingMode();
  pollSync();
  state.pollTimer = setInterval(pollSync, 2500);
}

function logout() {
  disconnectSocket();
  stopPollingMode();
  state.token = "";
  state.me = null;
  state.activeUserId = null;
  state.onlineUsers = [];
  state.lastMessageSince = "";
  state.seenMessageIds.clear();
  localStorage.removeItem("chat_token");
  setScreens(false);
  switchMode("login");
}

async function postPublicKey() {
  await api("/api/me/public-key", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      publicKey: state.keyPair.publicKeyB64
    })
  });
}

function setupSocket() {
  if (typeof window.io !== "function") {
    startPollingMode();
    return;
  }

  const socket = window.io({
    auth: {
      token: state.token
    },
    transports: ["websocket", "polling"]
  });

  socket.on("connect", () => {
    state.realtimeMode = "socket";
    stopPollingMode();
  });

  socket.on("connect_error", () => {
    // On platforms where WebSocket is unavailable (for example serverless-only deployment),
    // keep the app usable with HTTP polling.
    startPollingMode();
  });

  socket.on("online-users", (users) => {
    state.onlineUsers = Array.isArray(users) ? users : [];
    if (
      state.activeUserId &&
      !state.onlineUsers.some((u) => u.id === state.activeUserId && u.id !== state.me.id)
    ) {
      state.activeUserId = null;
    }
    renderContacts();
    renderMessages();
  });

  socket.on("direct-message", async (packet) => {
    await handleIncomingPacket(packet);
  });

  state.socket = socket;
}

async function bootAuthenticatedSession() {
  const meResponse = await api("/api/me");
  state.me = meResponse.user;
  el.meName.textContent = state.me.username;

  state.keyPair = await generateOrLoadKeys(state.me.username);
  await postPublicKey();

  setScreens(true);
  renderContacts();
  renderMessages();
  setupSocket();

  if (state.realtimeMode !== "socket") {
    startPollingMode();
  }
}

async function submitAuth(event) {
  event.preventDefault();
  const username = el.username.value.trim();
  const password = el.password.value;
  if (!username || !password) {
    setAuthStatus("Username and password are required.", true);
    return;
  }

  setAuthStatus(state.mode === "login" ? "Signing in..." : "Creating account...");
  const path = state.mode === "login" ? "/api/login" : "/api/register";

  try {
    const result = await api(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password })
    });

    state.token = result.token;
    localStorage.setItem("chat_token", state.token);
    el.password.value = "";
    await bootAuthenticatedSession();
  } catch (error) {
    setAuthStatus(error.message, true);
  }
}

function emitSocketMessage(toUserId, encrypted) {
  return new Promise((resolve, reject) => {
    if (!state.socket || !state.socket.connected) {
      reject(new Error("Socket unavailable"));
      return;
    }

    state.socket.emit(
      "direct-message",
      {
        toUserId,
        encrypted
      },
      (ack) => {
        if (!ack || !ack.ok) {
          reject(new Error((ack && ack.error) || "Message send failed."));
          return;
        }
        resolve(ack);
      }
    );
  });
}

async function sendMessage(event) {
  event.preventDefault();
  const input = el.messageInput.value.trim();
  if (!input) {
    return;
  }

  const contact = getActiveContact();
  if (!contact) {
    alert("Select an online user first.");
    return;
  }

  if (!contact.publicKey) {
    alert("This user is online but has not published an encryption key yet.");
    return;
  }

  try {
    const encrypted = await encryptForRecipient(input, contact.publicKey);
    let ack;

    if (state.socket && state.socket.connected) {
      ack = await emitSocketMessage(contact.id, encrypted);
    } else {
      ack = await api("/api/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          toUserId: contact.id,
          encrypted
        })
      });
    }

    addMessage(contact.id, {
      mine: true,
      text: input,
      sentAt: ack.sentAt || new Date().toISOString()
    });
    renderMessages();
    el.messageInput.value = "";
  } catch (error) {
    alert(error.message || "Encryption or send failed.");
  }
}

el.tabLogin.addEventListener("click", () => switchMode("login"));
el.tabRegister.addEventListener("click", () => switchMode("register"));
el.authForm.addEventListener("submit", submitAuth);
el.logoutBtn.addEventListener("click", logout);
el.messageForm.addEventListener("submit", sendMessage);

if (state.token) {
  bootAuthenticatedSession().catch((error) => {
    console.error(error);
    logout();
  });
} else {
  setScreens(false);
}
