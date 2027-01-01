window.FSValidate = {
    isValidEmail(value) {
        return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());
    },
    isValidUsername(value) {
        return /^[A-Za-z0-9_.-]{3,50}$/.test(String(value || "").trim());
    },
    isStrongPassword(value) {
        const s = String(value || "");
        return s.length >= 8 && /[A-Za-z]/.test(s) && /\d/.test(s);
    },
    isPositiveInt(value) {
        const n = Number(value);
        return Number.isInteger(n) && n >= 1;
    },
    isValidPhoneMY(value) {
        const cleaned = String(value || "").replace(/[\s\-()]/g, "");
        return /^(\+?60|0)[1-9]\d{7,9}$/.test(cleaned);
    },
    isValidDateRange(start, end) {
        if (!start || !end) return false;
        const s = new Date(start);
        const e = new Date(end);
        return !Number.isNaN(s.getTime()) && !Number.isNaN(e.getTime()) && e > s;
    },
    validateFile(file, allowedExts = [], maxBytes = 10 * 1024 * 1024) {
        if (!file) return { valid: false, message: "Please select a file." };
        const ext = (file.name.split(".").pop() || "").toLowerCase();
        if (allowedExts.length > 0 && !allowedExts.includes(`.${ext}`) && !allowedExts.includes(ext)) {
            return { valid: false, message: `Unsupported file type (.${ext}). Allowed: ${allowedExts.join(", ")}` };
        }
        if (file.size > maxBytes) {
            const mb = (maxBytes / (1024 * 1024)).toFixed(0);
            return { valid: false, message: `File exceeds the maximum allowed size of ${mb} MB.` };
        }
        return { valid: true, message: "" };
    },
    passwordStrength(value) {
        const s = String(value || "");
        if (!s) return { score: 0, percent: 0, color: "#E2E8F0", label: "Use at least 8 characters with letters and numbers." };
        let score = 0;
        if (s.length >= 8) score++;
        if (s.length >= 12) score++;
        if (/[A-Za-z]/.test(s) && /\d/.test(s)) score++;
        if (/[^A-Za-z0-9]/.test(s)) score++;
        const levels = [
            { percent: 25, color: "#DC2626", label: "Weak — add length, letters, and numbers." },
            { percent: 45, color: "#EA580C", label: "Fair — include uppercase, lowercase, and numbers." },
            { percent: 70, color: "#D97706", label: "Good — adding a symbol makes it stronger." },
            { percent: 100, color: "#16A34A", label: "Strong password." },
        ];
        const idx = Math.max(0, Math.min(score - 1, levels.length - 1));
        return { score, ...levels[idx] };
    },
    setFieldError(inputEl, message) {
        if (!inputEl) return;
        inputEl.classList.add("is-invalid");
        inputEl.setAttribute("aria-invalid", "true");
        let errEl = inputEl.parentElement?.querySelector(".field-error[data-field-error]");
        if (!errEl) {
            errEl = document.createElement("span");
            errEl.className = "field-error";
            errEl.setAttribute("data-field-error", "true");
            errEl.setAttribute("role", "alert");
            inputEl.parentElement?.appendChild(errEl);
        }
        errEl.textContent = message;
    },
    clearFieldError(inputEl) {
        if (!inputEl) return;
        inputEl.classList.remove("is-invalid");
        inputEl.removeAttribute("aria-invalid");
        const errEl = inputEl.parentElement?.querySelector(".field-error[data-field-error]");
        if (errEl) errEl.remove();
    },
};
