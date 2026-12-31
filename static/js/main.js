/* ==========================================
   FRAUDSHIELDMY - SHARED FRONTEND UTILITIES
========================================== */

window.FS = (function () {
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

    function getToastContainer() {
        let container = document.getElementById("toastContainer");
        if (!container) {
            container = document.createElement("div");
            container.id = "toastContainer";
            container.className = "toast-container";
            document.body.appendChild(container);
        }
        return container;
    }

    function toast(message, type = "info") {
        const container = getToastContainer();
        const el = document.createElement("div");
        el.className = `toast ${type}`;
        el.textContent = message;
        container.appendChild(el);
        setTimeout(() => {
            el.style.opacity = "0";
            el.style.transition = "opacity 0.25s";
            setTimeout(() => el.remove(), 260);
        }, 4000);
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
            const detail =
                (data && typeof data === "object" && (data.detail || data.message)) ||
                (Array.isArray(data?.detail)
                    ? data.detail.map((d) => d.msg).join(" ")
                    : null) ||
                `Request failed (HTTP ${response.status})`;
            const err = new Error(
                typeof detail === "string" ? detail : JSON.stringify(detail)
            );
            err.status = response.status;
            err.data = data;
            throw err;
        }
        return data;
    }

    function openModal(id) {
        const el = document.getElementById(id);
        if (el) el.classList.add("open");
    }

    function closeModal(id) {
        const el = document.getElementById(id);
        if (el) el.classList.remove("open");
    }

    let confirmCallback = null;
    function confirmAction({ title = "Confirm Action", message = "Are you sure?", confirmText = "Confirm", danger = true, onConfirm }) {
        let modal = document.getElementById("fsConfirmModal");
        if (!modal) {
            modal = document.createElement("div");
            modal.id = "fsConfirmModal";
            modal.className = "modal-backdrop";
            modal.innerHTML = `
                <div class="modal-dialog modal-sm">
                    <div class="modal-header">
                        <h3 id="fsConfirmTitle">Confirm</h3>
                        <button type="button" class="modal-close" data-close-confirm>&times;</button>
                    </div>
                    <div class="modal-body">
                        <p id="fsConfirmMessage" style="font-size:13px;color:#334155;line-height:1.6;"></p>
                    </div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-secondary" data-close-confirm>Cancel</button>
                        <button type="button" class="btn btn-danger" id="fsConfirmBtn">Confirm</button>
                    </div>
                </div>
            `;
            document.body.appendChild(modal);
            modal.querySelectorAll("[data-close-confirm]").forEach((btn) => {
                btn.addEventListener("click", () => modal.classList.remove("open"));
            });
            modal.addEventListener("click", (e) => {
                if (e.target === modal) modal.classList.remove("open");
            });
            modal.querySelector("#fsConfirmBtn").addEventListener("click", async () => {
                const cb = confirmCallback;
                confirmCallback = null;
                modal.classList.remove("open");
                if (cb) await cb();
            });
        }
        modal.querySelector("#fsConfirmTitle").textContent = title;
        modal.querySelector("#fsConfirmMessage").textContent = message;
        const btn = modal.querySelector("#fsConfirmBtn");
        btn.textContent = confirmText;
        btn.className = `btn ${danger ? "btn-danger" : "btn-primary"}`;
        confirmCallback = onConfirm;
        modal.classList.add("open");
    }

    function statusPill(status) {
        const s = String(status || "—").toUpperCase();
        const label = s.replace(/_/g, " ");
        let cls = "pill-slate";
        if (["ACTIVE", "VERIFIED", "CLEARED", "RESOLVED", "LOW"].includes(s)) cls = "pill-green";
        else if (["PENDING", "IN_REVIEW", "UNDER_REVIEW", "MEDIUM"].includes(s)) cls = "pill-amber";
        else if (["SUSPENDED", "REJECTED", "BLOCKED", "HIGH", "CRITICAL", "FLAGGED"].includes(s)) cls = "pill-red";
        else if (["INACTIVE", "FALSE_POSITIVE"].includes(s)) cls = "pill-slate";
        else if (["ESCALATED", "ADMIN"].includes(s)) cls = "pill-violet";
        else if (["INVESTIGATOR"].includes(s)) cls = "pill-teal";
        else if (["USER"].includes(s)) cls = "pill-blue";
        return `<span class="pill ${cls}">${escapeHtml(label)}</span>`;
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
                if (e.target === backdrop) backdrop.classList.remove("open");
            });
        });
    }

    document.addEventListener("DOMContentLoaded", initChrome);

    return {
        escapeHtml,
        formatDate,
        formatDateTime,
        toast,
        apiFetch,
        openModal,
        closeModal,
        confirmAction,
        statusPill,
        refreshIcons,
        checkReportId,
    };
})();
