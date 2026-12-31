document.addEventListener("DOMContentLoaded", () => {
    // Password show/hide toggles
    document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-toggle-password");
            const input = document.getElementById(targetId);
            if (!input) return;
            const showing = input.type === "text";
            input.type = showing ? "password" : "text";
            btn.textContent = showing ? "SHOW" : "HIDE";
        });
    });

    // Basic confirm-password check & duplicate-submit protection on registration forms
    const form = document.querySelector("form[data-validate-register]");
    if (form) {
        form.addEventListener("submit", (e) => {
            const pw = form.querySelector("#password")?.value || "";
            const cpw = form.querySelector("#confirm_password")?.value || "";
            if (pw.length < 8 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) {
                e.preventDefault();
                alert("Password must be at least 8 characters and include both letters and numbers.");
                return;
            }
            if (pw !== cpw) {
                e.preventDefault();
                alert("Password and Confirm Password do not match.");
                return;
            }
            const btn = form.querySelector("button[type='submit']");
            if (btn) {
                btn.disabled = true;
                btn.textContent = "Creating account...";
            }
        });
    }

    // Prevent accidental double submit on login forms
    document.querySelectorAll("form[action$='/login']").forEach((loginForm) => {
        loginForm.addEventListener("submit", () => {
            const btn = loginForm.querySelector("button[type='submit']");
            if (btn) {
                btn.disabled = true;
                btn.textContent = "Signing in...";
            }
        });
    });
});
