document.addEventListener("DOMContentLoaded", () => {
    function showInlineError(form, message) {
        let alertBox = form.parentElement?.querySelector(".alert.alert-error[data-client-error]");
        if (!alertBox) {
            alertBox = document.createElement("div");
            alertBox.className = "alert alert-error";
            alertBox.setAttribute("role", "alert");
            alertBox.setAttribute("data-client-error", "true");
            form.parentElement?.insertBefore(alertBox, form);
        }
        alertBox.textContent = message;
        alertBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    function clearInlineError(form) {
        const alertBox = form.parentElement?.querySelector(".alert.alert-error[data-client-error]");
        if (alertBox) alertBox.remove();
    }

    // Accessible password show/hide toggles
    document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
        btn.setAttribute("aria-pressed", "false");
        btn.setAttribute("aria-label", "Show password");
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-toggle-password");
            const input = document.getElementById(targetId);
            if (!input) return;
            const showing = input.type === "text";
            input.type = showing ? "password" : "text";
            btn.textContent = showing ? "SHOW" : "HIDE";
            btn.setAttribute("aria-pressed", String(!showing));
            btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
        });
    });

    // Optional live password strength indicator
    document.querySelectorAll("[data-password-strength]").forEach((input) => {
        const meterId = input.getAttribute("data-password-strength");
        const fill = document.getElementById(`${meterId}Fill`);
        const label = document.getElementById(`${meterId}Label`);
        if (!fill || !label || !window.FSValidate?.passwordStrength) return;
        input.addEventListener("input", () => {
            const result = window.FSValidate.passwordStrength(input.value);
            fill.style.width = `${result.percent}%`;
            fill.style.background = result.color;
            label.textContent = result.label;
        });
    });

    // Registration & reset-password client validation + duplicate-submit protection
    document.querySelectorAll("form[data-validate-register], form[data-validate-reset]").forEach((form) => {
        form.addEventListener("submit", (e) => {
            clearInlineError(form);
            const pw = form.querySelector("#password")?.value || "";
            const cpw = form.querySelector("#confirm_password")?.value || "";
            if (pw.length < 8 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) {
                e.preventDefault();
                showInlineError(form, "Password must be at least 8 characters and include both letters and numbers.");
                form.querySelector("#password")?.focus();
                return;
            }
            if (pw !== cpw) {
                e.preventDefault();
                showInlineError(form, "Password and Confirm Password do not match.");
                form.querySelector("#confirm_password")?.focus();
                return;
            }
            const btn = form.querySelector("button[type='submit']");
            if (btn) {
                btn.disabled = true;
                btn.setAttribute("aria-busy", "true");
                btn.dataset.origText = btn.textContent;
                btn.textContent = form.hasAttribute("data-validate-reset")
                    ? "Updating password..."
                    : "Creating account...";
            }
        });
    });

    // Prevent accidental double submit on login and forgot-password forms
    document.querySelectorAll("form[action$='/login'], form[action$='/forgot-password']").forEach((form) => {
        form.addEventListener("submit", () => {
            const btn = form.querySelector("button[type='submit']");
            if (btn) {
                btn.disabled = true;
                btn.setAttribute("aria-busy", "true");
                btn.dataset.origText = btn.textContent;
                btn.textContent = form.action.endsWith("/forgot-password")
                    ? "Sending reset link..."
                    : "Signing in...";
            }
        });
    });

    // Re-enable submit buttons if user navigates back using bfcache
    window.addEventListener("pageshow", () => {
        document.querySelectorAll("button[aria-busy='true']").forEach((btn) => {
            btn.disabled = false;
            btn.removeAttribute("aria-busy");
            if (btn.dataset.origText) {
                btn.textContent = btn.dataset.origText;
                delete btn.dataset.origText;
            }
        });
    });
});
