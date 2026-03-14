const state = {
  mode: "login",
  token: localStorage.getItem("chat_token") || "",
  me: null,
  onlineUsers: [],
  activeUserId: null,
  socket: null,
  keyPair: null,
  chats: new Map()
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
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || "Request failed.");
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

function logout() {
  disconnectSocket();
  state.token = "";
  state.me = null;
  state.activeUserId = null;
  state.onlineUsers = [];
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
  const socket = io({
    auth: {
      token: state.token
    }
  });

  socket.on("connect_error", () => {
    alert("Socket connection failed. Try login again.");
    logout();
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
    const active = state.onlineUsers.find((u) => u.id === packet.fromUserId);
    try {
      const plain = await decryptIncoming(packet.encrypted);
      addMessage(packet.fromUserId, {
        mine: false,
        text: plain,
        sentAt: packet.sentAt
      });
      if (!state.activeUserId) {
        state.activeUserId = packet.fromUserId;
      }
      renderContacts();
      renderMessages();
    } catch (_error) {
      addMessage(packet.fromUserId, {
        mine: false,
        text: "[Could not decrypt this message]",
        sentAt: packet.sentAt
      });
      if (!state.activeUserId) {
        state.activeUserId = packet.fromUserId;
      }
      renderContacts();
      renderMessages();
    }

    if (!active) {
      renderContacts();
    }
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
    state.socket.emit(
      "direct-message",
      {
        toUserId: contact.id,
        encrypted
      },
      (ack) => {
        if (!ack || !ack.ok) {
          alert((ack && ack.error) || "Message send failed.");
          return;
        }
        addMessage(contact.id, {
          mine: true,
          text: input,
          sentAt: ack.sentAt || new Date().toISOString()
        });
        renderMessages();
      }
    );

    el.messageInput.value = "";
  } catch (_error) {
    alert("Encryption failed.");
  }
}

el.tabLogin.addEventListener("click", () => switchMode("login"));
el.tabRegister.addEventListener("click", () => switchMode("register"));
el.authForm.addEventListener("submit", submitAuth);
el.logoutBtn.addEventListener("click", logout);
el.messageForm.addEventListener("submit", sendMessage);

if (state.token) {
  bootAuthenticatedSession().catch(() => {
    logout();
  });
} else {
  setScreens(false);
}
