(() => {
  "use strict";
  const config = window.YT_APP_CONFIG || {};
  const oauthBase = String(config.oauthBackendUrl || "").replace(/\/+$/, "");
  const agentBase = String(config.agentBackendUrl || "").replace(/\/+$/, "");
  const loginPanel = document.getElementById("loginPanel");
  const channelPanel = document.getElementById("channelPanel");
  const connectBtn = document.getElementById("connectBtn");
  const connectLabel = document.getElementById("connectLabel");
  const disconnectBtn = document.getElementById("disconnectBtn");
  const refreshBtn = document.getElementById("refreshBtn");
  const notice = document.getElementById("notice");
  const accountAvatar = document.getElementById("accountAvatar");
  const accountName = document.getElementById("accountName");
  const accountEmail = document.getElementById("accountEmail");
  const channelsGrid = document.getElementById("channelsGrid");
  const lastUpdated = document.getElementById("lastUpdated");
  const storageKey = "youtube_agent_session";
  let sessionToken = sessionStorage.getItem(storageKey) || "";
  let busy = false;

  function showNotice(message, type) {
    notice.textContent = message;
    notice.className = "notice" + (type ? " " + type : "");
    notice.hidden = false;
  }
  function clearNotice() {
    notice.textContent = "";
    notice.className = "notice";
    notice.hidden = true;
  }
  function setBusy(value) {
    busy = value;
    connectBtn.disabled = value;
    refreshBtn.disabled = value;
    connectBtn.setAttribute("aria-busy", value ? "true" : "false");
    connectLabel.textContent = value ? "Connecting..." : "Continue with Google";
  }
  function setBackendStatus(kind, online, label) {
    document.getElementById(kind + "StatusDot").className = "mini-dot " + (online ? "online" : "offline");
    document.getElementById(kind + "StatusText").textContent = label || (online ? "Online" : "Unavailable");
  }
  async function checkBackend(url, kind) {
    if (!url) {
      setBackendStatus(kind, false, "Not configured");
      return;
    }
    try {
      const response = await fetch(url + "/healthz", {cache: "no-store"});
      const body = await response.json().catch(() => ({}));
      const ready = response.ok && body.ok !== false && (kind !== "oauth" || (body.database_ready === true && body.oauth_ready === true));
      const state = !response.ok ? "Unavailable" : kind === "oauth" && body.database_ready !== true ? "Database config" : kind === "oauth" && body.oauth_ready !== true ? "OAuth config" : ready ? "Ready" : "Unavailable";
      setBackendStatus(kind, ready, state);
    } catch (_) {
      setBackendStatus(kind, false, "Waking / offline");
    }
  }
  async function requestJson(path, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {});
    if (sessionToken) headers.Authorization = "Bearer " + sessionToken;
    if (opts.body) headers["Content-Type"] = "application/json";
    const response = await fetch(oauthBase + path, Object.assign({}, opts, {headers}));
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(body.detail || body.error || ("Request failed with HTTP " + response.status));
      error.status = response.status;
      throw error;
    }
    return body;
  }
  function formatNumber(value) {
    if (value === undefined || value === null || value === "") return "—";
    const number = Number(value);
    return Number.isFinite(number) ? new Intl.NumberFormat("en-IN").format(number) : "—";
  }
  function node(tag, className, value) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (value !== undefined) el.textContent = value;
    return el;
  }
  function createChannelCard(channel) {
    const snippet = channel.snippet || {};
    const stats = channel.statistics || {};
    const thumbs = snippet.thumbnails || {};
    const thumb = thumbs.high || thumbs.medium || thumbs.default || {};
    const card = node("article", "channel-card");
    const avatar = node("img", "channel-avatar");
    avatar.alt = "";
    avatar.loading = "lazy";
    if (thumb.url && thumb.url.indexOf("https://") === 0) avatar.src = thumb.url;
    const details = node("div", "channel-details");
    details.appendChild(node("h2", "channel-title", snippet.title || "YouTube channel"));
    details.appendChild(node("div", "channel-handle", snippet.customUrl || "Connected channel"));
    const statsRow = node("div", "channel-stats");
    [
      ["Subscribers", stats.hiddenSubscriberCount ? "Hidden" : formatNumber(stats.subscriberCount)],
      ["Videos", formatNumber(stats.videoCount)],
      ["Views", formatNumber(stats.viewCount)]
    ].forEach(([label, value]) => {
      const stat = node("div", "stat");
      stat.append(node("strong", "", value), node("span", "", label));
      statsRow.appendChild(stat);
    });
    const link = node("a", "channel-link", "Open channel ↗");
    link.href = "https://www.youtube.com/channel/" + encodeURIComponent(channel.id);
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    details.append(statsRow, link);
    card.append(avatar, details);
    return card;
  }
  function renderData(data) {
    const profile = data.profile || {};
    const channels = Array.isArray(data.channels) ? data.channels : [];
    if (!channels.length) throw new Error("No YouTube channel was returned for this Google account.");
    accountName.textContent = profile.name || "Google account connected";
    accountEmail.textContent = profile.email || "Read-only YouTube access granted";
    if (profile.picture && profile.picture.indexOf("https://") === 0) {
      accountAvatar.src = profile.picture;
      accountAvatar.hidden = false;
    } else {
      accountAvatar.hidden = true;
    }
    channelsGrid.replaceChildren();
    channels.forEach((channel) => channelsGrid.appendChild(createChannelCard(channel)));
    loginPanel.hidden = true;
    channelPanel.hidden = false;
    lastUpdated.textContent = "Updated " + new Date().toLocaleTimeString();
    showNotice(channels.length + (channels.length === 1 ? " channel connected successfully." : " channels connected successfully."), "success");
  }
  async function exchangeCode(code) {
    setBusy(true);
    clearNotice();
    try {
      const response = await fetch(oauthBase + "/oauth/youtube/exchange", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({code: code})
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || "The Google login could not be completed.");
      sessionToken = data.session_token || "";
      if (!sessionToken) throw new Error("The OAuth backend did not return an app session.");
      sessionStorage.setItem(storageKey, sessionToken);
      history.replaceState({}, document.title, window.location.pathname);
      renderData(data);
    } catch (error) {
      sessionToken = "";
      sessionStorage.removeItem(storageKey);
      history.replaceState({}, document.title, window.location.pathname);
      loginPanel.hidden = false;
      channelPanel.hidden = true;
      showNotice(error.message || "Unable to finish Google login.", "error");
    } finally {
      setBusy(false);
    }
  }
  async function loadChannel() {
    if (!sessionToken) return;
    setBusy(true);
    clearNotice();
    try {
      renderData(await requestJson("/api/youtube/channel", {method: "GET"}));
    } catch (error) {
      if (error.status === 401) {
        sessionToken = "";
        sessionStorage.removeItem(storageKey);
        loginPanel.hidden = false;
        channelPanel.hidden = true;
      }
      showNotice(error.message || "Unable to load your YouTube channel.", "error");
    } finally {
      setBusy(false);
    }
  }
  function connect() {
    if (busy) return;
    if (!oauthBase) return showNotice("The Render OAuth backend URL is not configured.", "error");
    clearNotice();
    setBusy(true);
    window.location.assign(oauthBase + "/oauth/youtube/login");
  }
  async function disconnect() {
    try {
      if (sessionToken) await requestJson("/oauth/youtube/logout", {method: "POST"});
    } catch (_) {}
    sessionToken = "";
    sessionStorage.removeItem(storageKey);
    channelsGrid.replaceChildren();
    accountName.textContent = "Google account";
    accountEmail.textContent = "";
    accountAvatar.removeAttribute("src");
    accountAvatar.hidden = true;
    channelPanel.hidden = true;
    loginPanel.hidden = false;
    showNotice("Disconnected from YouTube Agent.", "success");
  }
  async function refreshChannel() {
    if (!sessionToken) return loadChannel();
    setBusy(true);
    clearNotice();
    try {
      renderData(await requestJson("/api/youtube/refresh", {method: "POST"}));
    } catch (error) {
      showNotice(error.message || "Unable to refresh channel details.", "error");
    } finally {
      setBusy(false);
    }
  }
  connectBtn.addEventListener("click", connect);
  disconnectBtn.addEventListener("click", disconnect);
  refreshBtn.addEventListener("click", refreshChannel);
  const params = new URLSearchParams(window.location.search);
  const oauthCode = params.get("oauth_code");
  const oauthError = params.get("oauth_error");
  if (oauthCode) exchangeCode(oauthCode);
  else if (oauthError) {
    history.replaceState({}, document.title, window.location.pathname);
    showNotice(oauthError, "error");
  } else if (sessionToken) loadChannel();
  checkBackend(oauthBase, "oauth");
  checkBackend(agentBase, "agent");
})();
