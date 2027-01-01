/* =====================================================================
   FRAUDSHIELDMY - PHASE 3A FLOATING AI ASSISTANT WIDGET
   Safe DOM rendering via textContent (no raw HTML injection for AI text).
   Multilingual (EN / BM / ZH), role-aware suggestions, clear & copy.
===================================================================== */

(function () {
    const STORAGE_KEY_PREFIX = "fs_ai_chat_v1_";

    function getEls() {
        return {
            fab: document.getElementById("aiChatFab"),
            drawer: document.getElementById("aiChatDrawer"),
            closeBtn: document.getElementById("aiChatCloseBtn"),
            clearBtn: document.getElementById("aiChatClearBtn"),
            langSelect: document.getElementById("aiChatLang"),
            modeBadge: document.getElementById("aiChatModeBadge"),
            messages: document.getElementById("aiChatMessages"),
            suggestions: document.getElementById("aiChatSuggestions"),
            form: document.getElementById("aiChatForm"),
            input: document.getElementById("aiChatInput"),
            sendBtn: document.getElementById("aiChatSendBtn"),
        };
    }

    let history = [];
    let sending = false;
    let roleKey = "USER";

    function storageKey() {
        return `${STORAGE_KEY_PREFIX}${roleKey}`;
    }

    function loadHistory() {
        try {
            const raw = sessionStorage.getItem(storageKey());
            const parsed = raw ? JSON.parse(raw) : [];
            history = Array.isArray(parsed) ? parsed.slice(-16) : [];
        } catch (_) {
            history = [];
        }
    }

    function saveHistory() {
        try {
            sessionStorage.setItem(storageKey(), JSON.stringify(history.slice(-16)));
        } catch (_) {}
    }

    function clearEl(node) {
        while (node && node.firstChild) node.removeChild(node.firstChild);
    }

    function appendMessageBubble(role, text, metaText) {
        const { messages } = getEls();
        if (!messages) return;

        const bubble = document.createElement("div");
        bubble.className = `ai-msg ${role === "user" ? "user" : "assistant"}`;

        const body = document.createElement("div");
        body.textContent = text;
        bubble.appendChild(body);

        if (role === "assistant") {
            const meta = document.createElement("div");
            meta.className = "ai-msg-meta";
            const label = document.createElement("span");
            label.textContent = metaText || "FraudShieldMY AI";
            meta.appendChild(label);

            const copyBtn = document.createElement("button");
            copyBtn.type = "button";
            copyBtn.className = "ai-copy-btn";
            copyBtn.textContent = "Copy";
            copyBtn.addEventListener("click", async () => {
                try {
                    await navigator.clipboard.writeText(text);
                    copyBtn.textContent = "Copied";
                    setTimeout(() => { copyBtn.textContent = "Copy"; }, 1400);
                } catch (_) {
                    FS.toast("Unable to copy text.", "error");
                }
            });
            meta.appendChild(copyBtn);
            bubble.appendChild(meta);
        }

        messages.appendChild(bubble);
        messages.scrollTop = messages.scrollHeight;
    }

    function renderWelcome(lang) {
        const welcome = {
            en: "Hello! I am the FraudShieldMY AI Assistant. Ask me to check a suspicious SMS/WhatsApp/email, learn how to stay safe, or summarise your authorised module information.",
            ms: "Hai! Saya Pembantu AI FraudShieldMY. Tanya saya untuk menyemak SMS/WhatsApp/e-mel mencurigakan, panduan keselamatan, atau ringkasan maklumat modul anda.",
            zh: "您好！我是 FraudShieldMY AI 助手。您可以让我分析可疑短信/WhatsApp/邮件、了解防骗知识，或查看权限范围内的模块汇总。",
        };
        appendMessageBubble("assistant", welcome[lang] || welcome.en, "FraudShieldMY AI");
    }

    function renderAllMessages() {
        const { messages, langSelect } = getEls();
        if (!messages) return;
        clearEl(messages);
        if (!history.length) {
            renderWelcome(langSelect ? langSelect.value : "en");
            return;
        }
        history.forEach((m) => appendMessageBubble(m.role, m.content, m.meta));
    }

    function renderSuggestions(items) {
        const { suggestions, input } = getEls();
        if (!suggestions) return;
        clearEl(suggestions);
        (items || []).forEach((q) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "ai-chip";
            btn.textContent = q;
            btn.title = q;
            btn.addEventListener("click", () => {
                if (input) {
                    input.value = q;
                    input.focus();
                }
                sendChatMessage(q);
            });
            suggestions.appendChild(btn);
        });
    }

    function updateModeBadge(statusData) {
        const { modeBadge } = getEls();
        if (!modeBadge || !statusData) return;
        const mode = statusData.provider_mode;
        const isLive = mode === "live_gemini";
        const isOllama = mode === "local_ollama";
        modeBadge.className = `ai-mode-badge ${(isLive || isOllama) ? "" : "fallback"}`;
        if (isOllama) {
            modeBadge.textContent = `Local AI (${statusData.model || "Ollama"})`;
            modeBadge.title = `Local generative model running via Ollama (${statusData.model || "local"}) — zero external API calls.`;
        } else if (isLive) {
            modeBadge.textContent = "Gemini Live";
            modeBadge.title = `Model: ${statusData.model || "gemini"}`;
        } else {
            modeBadge.textContent = "Local Rule Engine";
            modeBadge.title = "Deterministic FraudShieldMY rule engine — zero external API calls.";
        }
    }

    async function fetchStatus() {
        const { langSelect } = getEls();
        const lang = langSelect ? langSelect.value : "en";
        try {
            const res = await fetch(`/api/ai/status?language=${encodeURIComponent(lang)}`, {
                credentials: "same-origin",
            });
            if (!res.ok) return;
            const data = await res.json();
            if (data.role) roleKey = data.role;
            updateModeBadge(data);
            renderSuggestions(data.suggested_questions || []);
        } catch (_) {}
    }

    async function sendChatMessage(rawText) {
        const { messages, input, sendBtn, langSelect } = getEls();
        const text = (rawText || "").trim();
        if (!text || sending || !messages) return;

        const lang = langSelect ? langSelect.value : "en";
        sending = true;
        if (sendBtn) sendBtn.disabled = true;

        appendMessageBubble("user", text);
        history.push({ role: "user", content: text });
        saveHistory();
        if (input) input.value = "";

        const loadingEl = document.createElement("div");
        loadingEl.className = "ai-msg assistant";
        loadingEl.textContent = "Analysing...";
        messages.appendChild(loadingEl);
        messages.scrollTop = messages.scrollHeight;

        try {
            const res = await FS.apiFetch("/api/ai/chat", {
                method: "POST",
                body: {
                    message: text,
                    language: lang,
                    history: history.slice(-8, -1).map((h) => ({ role: h.role, content: h.content })),
                },
            });
            loadingEl.remove();
            const label =
                res.provider_mode === "live_gemini"
                    ? "Gemini AI · Advisory"
                    : res.provider_mode === "local_ollama"
                        ? "Local Generative AI · Advisory"
                        : "Rule Engine · Advisory";
            appendMessageBubble("assistant", res.text || "No response generated.", label);
            history.push({ role: "assistant", content: res.text || "", meta: label });
            saveHistory();
            updateModeBadge(res);
            if (Array.isArray(res.suggested_questions)) {
                renderSuggestions(res.suggested_questions);
            }
        } catch (err) {
            loadingEl.remove();
            appendMessageBubble("assistant", err.message || "AI Assistant is temporarily unavailable.", "Error");
        } finally {
            sending = false;
            if (sendBtn) sendBtn.disabled = false;
        }
    }

    function openDrawer(open) {
        const { drawer, fab, input } = getEls();
        if (!drawer || !fab) return;
        const willOpen = typeof open === "boolean" ? open : !drawer.classList.contains("open");
        drawer.classList.toggle("open", willOpen);
        fab.setAttribute("aria-expanded", String(willOpen));
        if (willOpen) {
            fetchStatus();
            if (input) setTimeout(() => input.focus(), 40);
        }
    }

    function init() {
        const { fab, closeBtn, clearBtn, langSelect, form, input, drawer } = getEls();
        if (!fab || !drawer || fab.dataset.aiInit === "true") return;
        fab.dataset.aiInit = "true";

        const appRoot = document.querySelector(".app-container");
        if (appRoot && appRoot.dataset.userRole) {
            roleKey = appRoot.dataset.userRole;
        }

        loadHistory();
        renderAllMessages();

        fab.addEventListener("click", () => openDrawer());
        if (closeBtn) closeBtn.addEventListener("click", () => openDrawer(false));

        if (clearBtn) {
            clearBtn.addEventListener("click", () => {
                history = [];
                saveHistory();
                renderAllMessages();
                FS.toast("Conversation cleared.", "success");
            });
        }

        if (langSelect) {
            langSelect.addEventListener("change", () => {
                fetchStatus();
                if (!history.length) renderAllMessages();
            });
        }

        if (form) {
            form.addEventListener("submit", (e) => {
                e.preventDefault();
                sendChatMessage(input ? input.value : "");
            });
        }

        if (input) {
            input.addEventListener("keydown", (e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    sendChatMessage(input.value);
                }
            });
        }

        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape" && drawer.classList.contains("open")) {
                openDrawer(false);
            }
        });

        // Clear chat session storage when logging out
        document.querySelectorAll('form[action="/logout"]').forEach((lf) => {
            lf.addEventListener("submit", () => {
                try {
                    sessionStorage.removeItem(storageKey());
                } catch (_) {}
            });
        });
    }

    window.FSAIChat = { open: () => openDrawer(true), close: () => openDrawer(false) };
    document.addEventListener("DOMContentLoaded", init);
})();
