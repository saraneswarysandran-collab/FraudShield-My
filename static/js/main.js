/* ==========================================
   FRAUDSHIELDMY - SHARED FRONTEND UTILITIES
   Phase 2A: Accessible modals, Escape close,
   toasts, pagination, sorting, mobile drawer,
   dropdowns, loading states, and error UI.
========================================== */

window.FS = (function () {
    let lastFocusedEl = null;

    function escapeHtml(value) {
        if (value === null || value === undefined) return "";
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function formatDate(value) {
        if (!value) return "—";
        const parsed = new Date(value);
        if (Number.isNaN(parsed.getTime())) return escapeHtml(value);
        return new Intl.DateTimeFormat("en-MY", {
            dateStyle: "medium",
            timeZone: "Asia/Kuala_Lumpur",
        }).format(parsed);
    }

    function formatDateTime(value) {
        if (!value) return "—";
        const parsed = new Date(value);
        if (Number.isNaN(parsed.getTime())) return escapeHtml(value);
        return new Intl.DateTimeFormat("en-MY", {
            dateStyle: "medium",
            timeStyle: "short",
            timeZone: "Asia/Kuala_Lumpur",
        }).format(parsed);
    }

    function formatRelativeTime(value) {
        if (!value) return "—";
        const parsed = new Date(value);
        if (Number.isNaN(parsed.getTime())) return String(value);
        const diffSec = Math.floor((Date.now() - parsed.getTime()) / 1000);
        if (diffSec < 45) return "Just now";
        const diffMin = Math.floor(diffSec / 60);
        if (diffMin < 60) return `${diffMin}m ago`;
        const diffHr = Math.floor(diffMin / 60);
        if (diffHr < 24) return `${diffHr}h ago`;
        const diffDay = Math.floor(diffHr / 24);
        if (diffDay < 7) return `${diffDay}d ago`;
        return new Intl.DateTimeFormat("en-MY", {
            dateStyle: "medium",
            timeZone: "Asia/Kuala_Lumpur",
        }).format(parsed);
    }

    function isSafeInternalUrl(url) {
        if (!url || typeof url !== "string") return false;
        const cleaned = url.trim();
        if (!cleaned.startsWith("/") || cleaned.startsWith("//")) return false;
        if (cleaned.includes("\\") || /[\r\n\0]/.test(cleaned)) return false;
        const pathOnly = cleaned.split("?")[0].split("#")[0];
        if (pathOnly.includes(":")) return false;
        return true;
    }

    function createPriorityBadge(priority) {
        const raw = String(priority || "Normal").trim();
        const key = raw.toLowerCase();
        const span = document.createElement("span");
        let cls = "pill-blue";
        if (key === "critical" || key === "high") cls = "pill-red";
        else if (key === "low") cls = "pill-green";
        else if (key === "normal") cls = "pill-slate";
        span.className = `pill ${cls}`;
        span.textContent = raw;
        return span;
    }

    function getToastContainer() {
        let container = document.getElementById("toastContainer");
        if (!container) {
            container = document.createElement("div");
            container.id = "toastContainer";
            container.className = "toast-container";
            container.setAttribute("aria-live", "polite");
            container.setAttribute("aria-atomic", "false");
            document.body.appendChild(container);
        }
        return container;
    }

    function toast(message, type = "info", duration = 4500) {
        const container = getToastContainer();
        const el = document.createElement("div");
        el.className = `toast ${type}`;
        el.setAttribute("role", type === "error" ? "alert" : "status");

        const textSpan = document.createElement("span");
        textSpan.textContent = message;

        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "toast-close";
        closeBtn.setAttribute("aria-label", "Dismiss notification");
        closeBtn.innerHTML = "&times;";
        closeBtn.addEventListener("click", () => dismissToast(el));

        el.appendChild(textSpan);
        el.appendChild(closeBtn);
        container.appendChild(el);

        if (duration > 0) {
            setTimeout(() => dismissToast(el), duration);
        }
    }

    function dismissToast(el) {
        if (!el || !el.parentNode) return;
        el.style.opacity = "0";
        el.style.transition = "opacity 0.2s ease";
        setTimeout(() => el.remove(), 220);
    }

    function setButtonLoading(btn, isLoading, loadingText = "Processing...") {
        if (!btn) return;
        if (isLoading) {
            if (!btn.dataset.originalHtml) {
                btn.dataset.originalHtml = btn.innerHTML;
            }
            btn.disabled = true;
            btn.setAttribute("aria-busy", "true");
            btn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${escapeHtml(loadingText)}</span>`;
        } else {
            btn.disabled = false;
            btn.removeAttribute("aria-busy");
            if (btn.dataset.originalHtml) {
                btn.innerHTML = btn.dataset.originalHtml;
                delete btn.dataset.originalHtml;
                refreshIcons();
            }
        }
    }

    async function apiFetch(url, options = {}) {
        const opts = { credentials: "same-origin", ...options };
        const isFormData = opts.body instanceof FormData;
        if (!isFormData && opts.body && typeof opts.body === "object") {
            opts.headers = {
                "Content-Type": "application/json",
                ...(opts.headers || {}),
            };
            opts.body = JSON.stringify(opts.body);
        }

        const response = await fetch(url, opts);
        let data = null;
        const contentType = response.headers.get("content-type") || "";
        if (contentType.includes("application/json")) {
            data = await response.json();
        } else {
            data = await response.text();
        }

        if (!response.ok) {
            if (response.status === 401) {
                toast("Your session has expired. Redirecting to login...", "warning");
                setTimeout(() => {
                    window.location.href = "/login";
                }, 900);
            }
            let detail = null;
            if (data && typeof data === "object") {
                if (Array.isArray(data.detail)) {
                    detail = data.detail.map((d) => d.msg || String(d)).join(" ");
                } else if (typeof data.detail === "string") {
                    detail = data.detail;
                } else if (typeof data.message === "string") {
                    detail = data.message;
                }
            }
            if (!detail) {
                detail = `Request failed (HTTP ${response.status})`;
            }
            const err = new Error(detail);
            err.status = response.status;
            err.data = data;
            throw err;
        }
        return data;
    }

    function openModal(id) {
        const el = document.getElementById(id);
        if (!el) return;
        lastFocusedEl = document.activeElement;
        el.classList.add("open");
        el.setAttribute("role", "dialog");
        el.setAttribute("aria-modal", "true");
        const focusTarget = el.querySelector(
            "input:not([type='hidden']):not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled])"
        );
        if (focusTarget) {
            setTimeout(() => focusTarget.focus(), 20);
        }
    }

    function closeModal(id) {
        const el = document.getElementById(id);
        if (!el) return;
        el.classList.remove("open");
        if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
            lastFocusedEl.focus();
            lastFocusedEl = null;
        }
    }

    function closeTopModal() {
        const openModals = Array.from(document.querySelectorAll(".modal-backdrop.open"));
        if (openModals.length === 0) return false;
        const top = openModals[openModals.length - 1];
        top.classList.remove("open");
        if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
            lastFocusedEl.focus();
            lastFocusedEl = null;
        }
        return true;
    }

    let confirmCallback = null;
    function confirmAction({
        title = "Confirm Action",
        message = "Are you sure?",
        confirmText = "Confirm",
        danger = true,
        onConfirm,
    }) {
        let modal = document.getElementById("fsConfirmModal");
        if (!modal) {
            modal = document.createElement("div");
            modal.id = "fsConfirmModal";
            modal.className = "modal-backdrop";
            modal.setAttribute("role", "dialog");
            modal.setAttribute("aria-modal", "true");
            modal.setAttribute("aria-labelledby", "fsConfirmTitle");
            modal.innerHTML = `
                <div class="modal-dialog modal-sm">
                    <div class="modal-header">
                        <h3 id="fsConfirmTitle">Confirm</h3>
                        <button type="button" class="modal-close" aria-label="Close dialog" data-close-confirm>&times;</button>
                    </div>
                    <div class="modal-body">
                        <p id="fsConfirmMessage" style="font-size:14px;color:#334155;line-height:1.6;"></p>
                    </div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-secondary" data-close-confirm>Cancel</button>
                        <button type="button" class="btn btn-danger" id="fsConfirmBtn">Confirm</button>
                    </div>
                </div>
            `;
            document.body.appendChild(modal);
            modal.querySelectorAll("[data-close-confirm]").forEach((btn) => {
                btn.addEventListener("click", () => closeModal("fsConfirmModal"));
            });
            modal.addEventListener("click", (e) => {
                if (e.target === modal) closeModal("fsConfirmModal");
            });
            modal.querySelector("#fsConfirmBtn").addEventListener("click", async () => {
                const cb = confirmCallback;
                confirmCallback = null;
                closeModal("fsConfirmModal");
                if (cb) await cb();
            });
        }
        modal.querySelector("#fsConfirmTitle").textContent = title;
        modal.querySelector("#fsConfirmMessage").textContent = message;
        const btn = modal.querySelector("#fsConfirmBtn");
        btn.textContent = confirmText;
        btn.className = `btn ${danger ? "btn-danger" : "btn-primary"}`;
        confirmCallback = onConfirm;
        openModal("fsConfirmModal");
    }

    function statusPill(status) {
        const s = String(status || "—").toUpperCase();
        const label = s.replace(/_/g, " ");
        let cls = "pill-slate";
        if (["ACTIVE", "VERIFIED", "CLEARED", "RESOLVED", "COMPLETED", "CLOSED", "SAFE", "READ", "LOW"].includes(s)) cls = "pill-green";
        else if (["PENDING", "OPEN", "IN_REVIEW", "UNDER_REVIEW", "IN_PROGRESS", "IN PROGRESS", "MEDIUM", "UNREAD"].includes(s)) cls = "pill-amber";
        else if (["SUSPENDED", "REJECTED", "BLOCKED", "HIGH", "CRITICAL", "FLAGGED", "FRAUD", "SCAM"].includes(s)) cls = "pill-red";
        else if (["INACTIVE", "FALSE_POSITIVE", "NO REPORTS"].includes(s)) cls = "pill-slate";
        else if (["ESCALATED", "ADMIN", "INVESTIGATING"].includes(s)) cls = "pill-violet";
        else if (["INVESTIGATOR", "NEW"].includes(s)) cls = "pill-teal";
        else if (["USER"].includes(s)) cls = "pill-blue";
        return `<span class="pill ${cls}">${escapeHtml(label)}</span>`;
    }

    function paginate(items, page = 1, pageSize = 10) {
        const list = Array.isArray(items) ? items : [];
        const total = list.length;
        const totalPages = Math.max(1, Math.ceil(total / pageSize));
        const safePage = Math.max(1, Math.min(Number(page) || 1, totalPages));
        const start = (safePage - 1) * pageSize;
        const end = Math.min(start + pageSize, total);
        return {
            items: list.slice(start, end),
            page: safePage,
            pageSize,
            total,
            totalPages,
            start: total === 0 ? 0 : start + 1,
            end,
        };
    }

    function renderPagination(containerOrId, { page, pageSize, total, onPageChange }) {
        const container =
            typeof containerOrId === "string"
                ? document.getElementById(containerOrId)
                : containerOrId;
        if (!container) return;

        const totalPages = Math.max(1, Math.ceil(total / pageSize));
        const safePage = Math.max(1, Math.min(Number(page) || 1, totalPages));
        if (total === 0) {
            container.innerHTML = "";
            return;
        }
        const start = (safePage - 1) * pageSize + 1;
        const end = Math.min(safePage * pageSize, total);

        const pages = [];
        for (let i = 1; i <= totalPages; i++) {
            if (i === 1 || i === totalPages || Math.abs(i - safePage) <= 1) {
                pages.push(i);
            } else if (pages[pages.length - 1] !== "...") {
                pages.push("...");
            }
        }

        const buttonsHtml = pages
            .map((p) => {
                if (p === "...") return `<span class="page-ellipsis" aria-hidden="true">&hellip;</span>`;
                const active = p === safePage ? "active" : "";
                const ariaCurrent = p === safePage ? 'aria-current="page"' : "";
                return `<button type="button" class="page-btn ${active}" data-page="${p}" ${ariaCurrent}>${p}</button>`;
            })
            .join("");

        container.innerHTML = `
            <nav class="pagination" aria-label="Table pagination">
                <span class="pagination-info">Showing ${start}&ndash;${end} of ${total} record${total === 1 ? "" : "s"}</span>
                <div class="pagination-controls">
                    <button type="button" class="page-btn" data-page="${safePage - 1}" ${safePage <= 1 ? "disabled" : ""} aria-label="Previous page">&lsaquo; Prev</button>
                    ${buttonsHtml}
                    <button type="button" class="page-btn" data-page="${safePage + 1}" ${safePage >= totalPages ? "disabled" : ""} aria-label="Next page">Next &rsaquo;</button>
                </div>
            </nav>
        `;

        container.querySelectorAll("[data-page]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const target = parseInt(btn.getAttribute("data-page"), 10);
                if (!Number.isNaN(target) && target >= 1 && target <= totalPages && target !== safePage) {
                    if (typeof onPageChange === "function") onPageChange(target);
                }
            });
        });
    }

    function sortRows(rows, key, dir = "asc") {
        const multiplier = dir === "desc" ? -1 : 1;
        return [...(rows || [])].sort((a, b) => {
            const va = a?.[key];
            const vb = b?.[key];
            if (va === null || va === undefined) return 1;
            if (vb === null || vb === undefined) return -1;
            if (typeof va === "number" && typeof vb === "number") {
                return (va - vb) * multiplier;
            }
            return String(va).localeCompare(String(vb), undefined, { numeric: true, sensitivity: "base" }) * multiplier;
        });
    }

    function renderEmptyState({ title = "No records found", message = "Try adjusting your search or filter criteria.", actionHtml = "" } = {}) {
        return `
            <div class="empty-state">
                <i data-lucide="inbox" style="width:28px;height:28px;color:#94A3B8;"></i>
                <h4>${escapeHtml(title)}</h4>
                <p>${escapeHtml(message)}</p>
                ${actionHtml ? `<div style="margin-top:12px;">${actionHtml}</div>` : ""}
            </div>
        `;
    }

    function renderErrorState({ title = "Unable to load data", message = "Please check your connection and try again." } = {}) {
        return `
            <div class="error-state" role="alert">
                <i data-lucide="alert-circle" style="width:24px;height:24px;color:#DC2626;"></i>
                <h4>${escapeHtml(title)}</h4>
                <p>${escapeHtml(message)}</p>
            </div>
        `;
    }

    function toggleSidebar(force) {
        const sidebar = document.querySelector(".sidebar");
        const overlay = document.getElementById("sidebarOverlay");
        const menuBtn = document.getElementById("mobileMenuBtn");
        if (!sidebar) return;
        const willOpen = typeof force === "boolean" ? force : !sidebar.classList.contains("drawer-open");
        sidebar.classList.toggle("drawer-open", willOpen);
        if (overlay) overlay.classList.toggle("open", willOpen);
        if (menuBtn) menuBtn.setAttribute("aria-expanded", String(willOpen));
        document.body.style.overflow = willOpen ? "hidden" : "";
    }

    function closeSidebar() {
        toggleSidebar(false);
    }

    function closeAllDropdowns() {
        document.querySelectorAll(".dropdown-panel.open").forEach((panel) => {
            panel.classList.remove("open");
            const trigger = panel.closest(".dropdown-wrap")?.querySelector("[data-dropdown-toggle]");
            if (trigger) trigger.setAttribute("aria-expanded", "false");
        });
    }

    function refreshIcons() {
        if (window.lucide) {
            lucide.createIcons();
        }
    }

    async function checkReportId(inputId, outputId) {
        const input = document.getElementById(inputId);
        const out = document.getElementById(outputId);
        if (!input || !out) return;
        const val = parseInt(input.value, 10);
        if (!val || val < 1) {
            out.className = "report-check-msg err";
            out.textContent = "Enter a valid positive Report ID.";
            out.hidden = false;
            return;
        }
        out.className = "report-check-msg warn";
        out.textContent = "Checking MySQL FRAUD_REPORT...";
        out.hidden = false;
        try {
            const res = await apiFetch(`/api/reports/check/${val}`);
            if (res.available && res.valid) {
                out.className = "report-check-msg ok";
            } else if (res.available && res.valid === false) {
                out.className = "report-check-msg err";
            } else {
                out.className = "report-check-msg warn";
            }
            out.textContent = res.message;
        } catch (err) {
            out.className = "report-check-msg err";
            out.textContent = err.message;
        }
    }

    function initChrome() {
        refreshIcons();

        const clock = document.getElementById("liveClock");
        if (clock) {
            const update = () => {
                clock.textContent = new Intl.DateTimeFormat("en-MY", {
                    dateStyle: "medium",
                    timeStyle: "short",
                    timeZone: "Asia/Kuala_Lumpur",
                }).format(new Date());
            };
            update();
            setInterval(update, 30000);
        }

        document.querySelectorAll("[data-close-modal]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const target = btn.getAttribute("data-close-modal");
                if (target) closeModal(target);
            });
        });

        document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
            backdrop.addEventListener("click", (e) => {
                if (e.target === backdrop) {
                    backdrop.classList.remove("open");
                    if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
                        lastFocusedEl.focus();
                        lastFocusedEl = null;
                    }
                }
            });
        });

        // Mobile drawer triggers
        const mobileMenuBtn = document.getElementById("mobileMenuBtn");
        if (mobileMenuBtn) {
            mobileMenuBtn.addEventListener("click", () => toggleSidebar());
        }
        const sidebarCloseBtn = document.getElementById("sidebarCloseBtn");
        if (sidebarCloseBtn) {
            sidebarCloseBtn.addEventListener("click", () => closeSidebar());
        }
        const sidebarOverlay = document.getElementById("sidebarOverlay");
        if (sidebarOverlay) {
            sidebarOverlay.addEventListener("click", () => closeSidebar());
        }

        // Dropdown toggles
        document.querySelectorAll("[data-dropdown-toggle]").forEach((trigger) => {
            trigger.addEventListener("click", (e) => {
                e.stopPropagation();
                const wrap = trigger.closest(".dropdown-wrap");
                const panel = wrap?.querySelector(".dropdown-panel");
                if (!panel) return;
                const willOpen = !panel.classList.contains("open");
                closeAllDropdowns();
                panel.classList.toggle("open", willOpen);
                trigger.setAttribute("aria-expanded", String(willOpen));
            });
        });

        document.addEventListener("click", (e) => {
            if (!e.target.closest(".dropdown-wrap")) {
                closeAllDropdowns();
            }
        });

        // Global Escape-key handling for modals, dropdowns, and mobile sidebar
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                if (!closeTopModal()) {
                    closeAllDropdowns();
                    closeSidebar();
                }
            }
        });

        // Reset disabled submit buttons if returning via browser bfcache
        window.addEventListener("pageshow", () => {
            document.querySelectorAll("button[aria-busy='true']").forEach((btn) => {
                setButtonLoading(btn, false);
            });
        });
    }

    document.addEventListener("DOMContentLoaded", initChrome);

    return {
        escapeHtml,
        formatDate,
        formatDateTime,
        formatRelativeTime,
        isSafeInternalUrl,
        createPriorityBadge,
        toast,
        setButtonLoading,
        apiFetch,
        openModal,
        closeModal,
        confirmAction,
        statusPill,
        paginate,
        renderPagination,
        sortRows,
        renderEmptyState,
        renderErrorState,
        toggleSidebar,
        closeSidebar,
        closeAllDropdowns,
        refreshIcons,
        checkReportId,
    };
})();
