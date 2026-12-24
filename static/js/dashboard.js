document.addEventListener("DOMContentLoaded", () => {

    // Initialise Lucide icons
    if (window.lucide) {
        lucide.createIcons();
    }

    // Sidebar navigation
    const navItems = document.querySelectorAll(".nav-item");

    navItems.forEach((item) => {
        item.addEventListener("click", (event) => {
            const destination = item.getAttribute("href");

            if (item.classList.contains("logout")) {
                event.preventDefault();
                alert("Please log in to access the system.");
                return;
            }

            if (!destination || destination === "#") {
                event.preventDefault();

                const pageName = item.querySelector("span")?.textContent.trim();

                if (pageName) {
                    alert(`${pageName} module is coming soon!`);
                }

                return;
            }

            navItems.forEach(nav => nav.classList.remove("active"));
            item.classList.add("active");
        });
    });


    // Live Malaysia date and time
    function updateClock() {
        const clock = document.getElementById("liveClock");

        if (clock) {
            clock.textContent = new Intl.DateTimeFormat("en-MY", {
                dateStyle: "medium",
                timeStyle: "short",
                timeZone: "Asia/Kuala_Lumpur"
            }).format(new Date());
        }
    }

    updateClock();
    setInterval(updateClock, 1000);


    // Search and filter recent scam reports
    const reportSearch = document.getElementById("reportSearch");
    const statusFilter = document.getElementById("statusFilter");

    const reportRows = document.querySelectorAll(
        ".reports-panel tbody tr"
    );

    function filterReports() {

        const searchText = reportSearch.value.toLowerCase().trim();
        const selectedStatus = statusFilter.value.toLowerCase();

        reportRows.forEach((row) => {

            const rowText = row.textContent.toLowerCase();

            const rowStatus = row
                .querySelector(".badge")
                ?.textContent.trim().toLowerCase() || "";

            const matchesSearch = rowText.includes(searchText);

            const matchesStatus =
                !selectedStatus || rowStatus === selectedStatus;

            row.style.display =
                matchesSearch && matchesStatus ? "" : "none";
        });
    }

    reportSearch?.addEventListener("input", filterReports);
    statusFilter?.addEventListener("change", filterReports);

});
