(() => {
  "use strict";

  const config = window.YT_APP_CONFIG || {};
  const clientId = String(config.googleClientId || "").trim();

  const loginPanel = document.getElementById("loginPanel");
  const channelPanel = document.getElementById("channelPanel");
  const connectBtn = document.getElementById("connectBtn");
  const disconnectBtn = document.getElementById("disconnectBtn");
  const refreshBtn = document.getElementById("refreshBtn");
  const notice = document.getElementById("notice");
  const accountAvatar = document.getElementById("accountAvatar");
  const accountName = document.getElementById("accountName");
  const accountEmail = document.getElementById("accountEmail");
  const channelsGrid = document.getElementById("channelsGrid");
  const lastUpdated = document.getElementById("lastUpdated");

  const YOUTUBE_SCOPE = "https://www.googleapis.com/auth/youtube.readonly";
  const USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo";
  const CHANNELS_URL = "https://www.googleapis.com/youtube/v3/channels?part=snippet%2Cstatistics&mine=true";

  let accessToken = "";
  let tokenClient = null;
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
    connectBtn.querySelector("span:nth-child(2)").textContent = value ? "Connecting..." : "Continue with Google";
  }

  function formatNumber(value) {
    if (value === undefined || value === null || value === "") return "—";
    const number = Number(value);
    return Number.isFinite(number) ? new Intl.NumberFormat("en-IN").format(number) : "—";
  }

  function makeElement(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  async function getJson(url) {
    const response = await fetch(url, {
      method: "GET",
      headers: { Authorization: "Bearer " + accessToken }
    });

    let body = {};
    try { body = await response.json(); } catch (_) {}

    if (!response.ok) {
      const detail = body && body.error && body.error.message
        ? body.error.message
        : "Google API request failed with HTTP " + response.status + ".";
      const error = new Error(detail);
      error.status = response.status;
      error.apiCode = body && body.error && body.error.errors && body.error.errors[0]
        ? body.error.errors[0].reason
        : "";
      throw error;
    }
    return body;
  }

  function createChannelCard(channel) {
    const snippet = channel.snippet || {};
    const stats = channel.statistics || {};
    const thumbnails = snippet.thumbnails || {};
    const thumb = thumbnails.high || thumbnails.medium || thumbnails.default || {};

    const card = makeElement("article", "channel-card");
    const avatar = makeElement("img", "channel-avatar");
    avatar.alt = "";
    avatar.loading = "lazy";
    if (thumb.url && thumb.url.startsWith("https://")) avatar.src = thumb.url;

    const details = makeElement("div", "channel-details");
    const title = makeElement("h2", "channel-title", snippet.title || "YouTube channel");
    const handleText = snippet.customUrl ? String(snippet.customUrl) : "Your connected channel";
    const handle = makeElement("div", "channel-handle", handleText);
    const statsRow = makeElement("div", "channel-stats");

    const values = [
      ["Subscribers", stats.hiddenSubscriberCount ? "Hidden" : formatNumber(stats.subscriberCount)],
      ["Videos", formatNumber(stats.videoCount)],
      ["Views", formatNumber(stats.viewCount)]
    ];

    values.forEach(([label, value]) => {
      const stat = makeElement("div", "stat");
      stat.appendChild(makeElement("strong", "", value));
      stat.appendChild(makeElement("span", "", label));
      statsRow.appendChild(stat);
    });

    const link = makeElement("a", "channel-link", "Open channel ↗");
    link.href = "https://www.youtube.com/channel/" + encodeURIComponent(channel.id);
    link.target = "_blank";
    link.rel = "noopener noreferrer";

    details.append(title, handle, statsRow, link);
    card.append(avatar, details);
    return card;
  }

  async function loadChannels() {
    setBusy(true);
    clearNotice();

    try {
      const profile = await getJson(USERINFO_URL).catch(() => null);
      const channelData = await getJson(CHANNELS_URL);
      const channels = Array.isArray(channelData.items) ? channelData.items : [];

      if (!channels.length) {
        throw new Error("Google sign-in succeeded, but this Google account has no YouTube channel available to this app. Choose the Google account that owns your channel.");
      }

      accountName.textContent = profile && profile.name ? profile.name : "Google account connected";
      accountEmail.textContent = profile && profile.email ? profile.email : "Read-only YouTube access granted";

      if (profile && profile.picture && profile.picture.startsWith("https://")) {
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
    } catch (error) {
      if (error.status === 401) {
        accessToken = "";
        loginPanel.hidden = false;
        channelPanel.hidden = true;
        showNotice("Your Google access token expired. Connect again to continue.", "error");
      } else if (error.status === 403) {
        const reason = error.apiCode === "accessNotConfigured"
          ? "YouTube Data API v3 is not enabled in the Google Cloud project used by this OAuth client."
          : "Google denied the YouTube channel request. Check that youtube.readonly access was granted and that the signed-in account owns a channel.";
        showNotice(reason, "error");
      } else {
        showNotice(error.message || "Unable to load your YouTube channel.", "error");
      }
    } finally {
      setBusy(false);
    }
  }

  function connect() {
    if (!clientId) {
      showNotice("Google OAuth client ID is missing. Add the GOOGLE_OAUTH_CLIENT_ID GitHub repository secret or variable, then push to the frontend branch to redeploy.", "error");
      return;
    }

    if (!window.google || !window.google.accounts || !window.google.accounts.oauth2) {
      showNotice("Google sign-in is still loading. Refresh this page and try again.", "error");
      return;
    }

    clearNotice();
    setBusy(true);

    try {
      tokenClient = window.google.accounts.oauth2.initTokenClient({
        client_id: clientId,
        scope: "openid email profile " + YOUTUBE_SCOPE,
        callback: async (response) => {
          if (response && response.error) {
            setBusy(false);
            showNotice("Google authorization was not completed: " + response.error, "error");
            return;
          }
          if (!response || !response.access_token) {
            setBusy(false);
            showNotice("Google did not return an access token. Please try again.", "error");
            return;
          }
          accessToken = response.access_token;
          await loadChannels();
        },
        error_callback: (error) => {
          setBusy(false);
          const message = error && error.type === "popup_closed"
            ? "The Google sign-in window was closed before permission was granted."
            : "The Google sign-in popup could not be opened. Allow popups for this website and try again.";
          showNotice(message, "error");
        }
      });

      tokenClient.requestAccessToken({ prompt: "select_account consent" });
    } catch (error) {
      setBusy(false);
      showNotice(error.message || "Unable to start Google sign-in.", "error");
    }
  }

  function disconnect() {
    const oldToken = accessToken;
    accessToken = "";
    tokenClient = null;
    channelsGrid.replaceChildren();
    accountName.textContent = "Google account";
    accountEmail.textContent = "";
    accountAvatar.removeAttribute("src");
    accountAvatar.hidden = true;
    channelPanel.hidden = true;
    loginPanel.hidden = false;
    clearNotice();

    if (oldToken && window.google && window.google.accounts && window.google.accounts.oauth2) {
      window.google.accounts.oauth2.revoke(oldToken, () => {
        showNotice("Disconnected. Google access for this session has been revoked.", "success");
      });
    } else {
      showNotice("Disconnected from this page.", "success");
    }
  }

  connectBtn.addEventListener("click", connect);
  disconnectBtn.addEventListener("click", disconnect);
  refreshBtn.addEventListener("click", () => {
    if (!accessToken) {
      showNotice("Connect your Google account again to refresh channel details.", "error");
      return;
    }
    loadChannels();
  });
})();
