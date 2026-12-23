document.addEventListener("DOMContentLoaded", function () {

    // Activate Lucide icons
    if (window.lucide) {
        window.lucide.createIcons();
    }

    // Highlight the current sidebar page
    const currentPath = window.location.pathname;

    const navItems = document.querySelectorAll(".nav-item");

    navItems.forEach(function (item) {
        const itemPath = new URL(item.href).pathname;

        if (itemPath === currentPath) {
            item.classList.add("active");
        } else {
            item.classList.remove("active");
        }
    });

    // Confirm before resolving an alert
    const resolveForms = document.querySelectorAll(
        'form[action*="/resolve"]'
    );

    resolveForms.forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const confirmed = window.confirm(
                "Are you sure you want to resolve this alert?"
            );

            if (!confirmed) {
                event.preventDefault();
            }
        });
    });

});