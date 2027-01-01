/* =====================================================================
   FRAUDSHIELDMY - GLOBAL NOTIFICATION BELL & DROPDOWN (Stage 6D)
   - Visibility-aware 60s polling of /api/notifications/unread-count
   - In-flight request guard (never overlaps requests)
   - Safe DOM rendering via textContent (no raw HTML injection for API data)
   - Role-agnostic: backend enforces USER / INVESTIGATOR / ADMIN RBAC
===================================================================== */

(function () {
    const POLL_INTERVAL_MS = 60000;
    const DROPDOWN_PAGE_SIZE = 7;

    let pollTimer = null;
    let pollInFlight = false;
    let dropdownLoading = false;
    let lastUnreadCount = 0;

    function getElements() {
        return {
            btn: document.getElementById("notifBellBtn"),
            badge: document.getElementById("topbarNotifBadge"),
            panel: document.getElementById("notifDropdownPanel"),
            list: document.getElementById("topbarNotifList"),
            markAllBtn: document.getElementById("notifDropdownMarkAllBtn"),
        };
    }

    function updateBadge(count) {
        const { btn, badge } = getElements();
        const safeCount = Math.max(0, Number(count) || 0);
        lastUnreadCount = safeCount;

        if (badge) {
            if (safeCount > 0) {
                badge.textContent = safeCount > 99 ? "99+" : String(safeCount);
                badge.hidden = false;
            } else {
                badge.textContent = "0";
                badge.hidden = true;
            }
        }
        if (btn) {
            btn.setAttribute(
                "aria-label",
                safeCount > 0 ? `Notifications, ${safeCount} unread` : "Notifications, no unread"
            );
        }
    }

    function clearEl(el) {
        while (el && el.firstChild) {
            el.removeChild(el.firstChild);
        }
    }

    function renderPanelMessage(container, text, isError = false) {
        clearEl(container);
        const wrap = document.createElement("div");
        wrap.className = isError ? "error-state" : "empty-state";
        wrap.style.padding = "22px 16px";
        if (isError) wrap.setAttribute("role", "alert");

        const p = document.createElement("p");
        p.style.fontSize = "13px";
        p.textContent = text;
        wrap.appendChild(p);
        container.appendChild(wrap);
    }

    function renderDropdownLoading(container) {
        clearEl(container);
        const wrap = document.createElement("div");
        wrap.className = "loading-state";
        wrap.style.padding = "20px 16px";
        const spinner = document.createElement("div");
        spinner.className = "spinner";
        spinner.setAttribute("aria-hidden", "true");
        wrap.appendChild(spinner);
        wrap.appendChild(document.createTextNode("Loading notifications..."));
        container.appendChild(wrap);
    }

    function buildDropdownRow(item) {
        const row = document.createElement("div");
        const prioClass = String(item.priority || "Normal").toLowerCase();
        const isUnread = !item.is_read;
        row.className = `notif-dropdown-row ${isUnread ? "unread" : "read"} priority-${prioClass}`;
        row.dataset.notifId = String(item.notif_id);

        const dot = document.createElement("span");
        dot.className = `notif-unread-dot ${isUnread ? "" : "read"}`;
        dot.setAttribute("aria-hidden", "true");
        row.appendChild(dot);

        const safeUrl = FS.isSafeInternalUrl(item.target_url)
            ? item.target_url
            : "/notifications";
        const link = document.createElement("a");
        link.className = "notif-item-link";
        link.href = safeUrl;

        const titleRow = document.createElement("div");
        titleRow.className = "notif-item-title-row";

        const titleEl = document.createElement("span");
        titleEl.className = "notif-item-title";
        titleEl.textContent = item.title || item.notif_type || "Notification";
        titleRow.appendChild(titleEl);
        titleRow.appendChild(FS.createPriorityBadge(item.priority || "Normal"));
        link.appendChild(titleRow);

        const desc = document.createElement("div");
        desc.className = "notif-item-desc";
        desc.textContent = item.message || "";
        link.appendChild(desc);

        const meta = document.createElement("div");
        meta.className = "notif-item-meta";
        const timeSpan = document.createElement("span");
        timeSpan.textContent = FS.formatRelativeTime(item.created_at);
        if (item.created_at) {
            timeSpan.title = FS.formatDateTime(item.created_at);
        }
        meta.appendChild(timeSpan);
        if (item.source_module) {
            const srcSpan = document.createElement("span");
            srcSpan.textContent = item.source_module;
            meta.appendChild(srcSpan);
        }
        link.appendChild(meta);
        row.appendChild(link);

        if (isUnread) {
            const readBtn = document.createElement("button");
            readBtn.type = "button";
            readBtn.className = "notif-mini-btn";
            readBtn.textContent = "Read";
            readBtn.setAttribute("aria-label", `Mark notification "${item.title || item.notif_type || item.notif_id}" as read`);
            readBtn.addEventListener("click", async (e) => {
                e.preventDefault();
                e.stopPropagation();
                readBtn.disabled = true;
                try {
                    await fetchMarkRead(item.notif_id);
                    row.classList.remove("unread");
                    row.classList.add("read");
                    dot.classList.add("read");
                    readBtn.remove();
                    updateBadge(Math.max(0, lastUnreadCount - 1));
                    document.dispatchEvent(new CustomEvent("fs:notifications-changed"));
                } catch (_) {
                    readBtn.disabled = false;
                    FS.toast("Unable to mark notification as read.", "error");
                }
            });
            row.appendChild(readBtn);
        }

        return row;
    }

    async function fetchMarkRead(notifId) {
        const res = await fetch(`/api/notifications/${encodeURIComponent(notifId)}/read`, {
            method: "POST",
            credentials: "same-origin",
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
        }
        return res.json();
    }

    async function fetchUnreadCount() {
        if (pollInFlight || document.hidden) return;
        pollInFlight = true;
        try {
            const res = await fetch("/api/notifications/unread-count", {
                credentials: "same-origin",
            });
            if (!res.ok) return;
            const data = await res.json();
            updateBadge(data.unread_count);
        } catch (_) {
            // Non-blocking: never break navigation on polling error
        } finally {
            pollInFlight = false;
        }
    }

    async function loadDropdown() {
        const { list } = getElements();
        if (!list || dropdownLoading) return;
        dropdownLoading = true;
        renderDropdownLoading(list);
        try {
            const res = await fetch(
                `/api/notifications?page=1&page_size=${DROPDOWN_PAGE_SIZE}`,
                { credentials: "same-origin" }
            );
            if (!res.ok) {
                renderPanelMessage(
                    list,
                    "Unable to load notifications right now. Please try again later.",
                    true
                );
                return;
            }
            const data = await res.json();
            const items = Array.isArray(data.notifications) ? data.notifications : [];
            clearEl(list);
            if (!items.length) {
                renderPanelMessage(list, "You are all caught up. No notifications yet.");
                return;
            }
            items.forEach((item) => list.appendChild(buildDropdownRow(item)));
        } catch (_) {
            renderPanelMessage(
                list,
                "Connection error while loading notifications.",
                true
            );
        } finally {
            dropdownLoading = false;
        }
    }

    function startPolling() {
        if (pollTimer !== null || document.hidden) return;
        pollTimer = window.setInterval(fetchUnreadCount, POLL_INTERVAL_MS);
    }

    function stopPolling() {
        if (pollTimer !== null) {
            window.clearInterval(pollTimer);
            pollTimer = null;
        }
    }

    function init() {
        const { btn, panel, markAllBtn } = getElements();
        if (!btn || !panel) return;
        if (btn.dataset.notifInitialized === "true") return;
        btn.dataset.notifInitialized = "true";

        // Initial unread count + visibility-aware 60s polling
        fetchUnreadCount();
        startPolling();

        document.addEventListener("visibilitychange", () => {
            if (document.hidden) {
                stopPolling();
            } else {
                fetchUnreadCount();
                startPolling();
            }
        });

        // Fetch fresh dropdown preview whenever opened
        btn.addEventListener("click", () => {
            if (panel.classList.contains("open")) {
                loadDropdown();
                fetchUnreadCount();
            }
        });

        // Mark all as read directly from dropdown header
        if (markAllBtn) {
            markAllBtn.addEventListener("click", async (e) => {
                e.preventDefault();
                e.stopPropagation();
                markAllBtn.disabled = true;
                try {
                    const res = await fetch("/api/notifications/read-all", {
                        method: "POST",
                        credentials: "same-origin",
                    });
                    if (!res.ok) throw new Error(`HTTP ${res.status}`);
                    updateBadge(0);
                    await loadDropdown();
                    document.dispatchEvent(new CustomEvent("fs:notifications-changed"));
                    FS.toast("All notifications marked as read.", "success");
                } catch (_) {
                    FS.toast("Could not mark notifications as read.", "error");
                } finally {
                    markAllBtn.disabled = false;
                }
            });
        }

        // Sync badge when updated from /notifications centre page
        document.addEventListener("fs:notifications-changed", () => {
            fetchUnreadCount();
        });
    }

    window.FSNotifications = {
        refreshUnreadCount: fetchUnreadCount,
        updateBadge,
    };

    document.addEventListener("DOMContentLoaded", init);
})();
