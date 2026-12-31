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
};
