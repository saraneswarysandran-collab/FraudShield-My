// FraudShieldMY - Shared JavaScript

document.addEventListener("DOMContentLoaded", function () {

    // Activate Lucide icons
    if (typeof lucide !== "undefined") {
        lucide.createIcons();
    }

    // Highlight the current sidebar link
    const currentPath = window.location.pathname;

    document.querySelectorAll(".nav-item").forEach(function (link) {
        if (link.getAttribute("href") === currentPath) {
            link.classList.add("active");
        }
    });

    // Display confirmation before resetting forms
    document.querySelectorAll("form").forEach(function (form) {
        form.addEventListener("reset", function (event) {
            if (!confirm("Are you sure you want to clear this form?")) {
                event.preventDefault();
            }
        });
    });

    console.log("FraudShieldMY Module 2 JavaScript loaded.");
});