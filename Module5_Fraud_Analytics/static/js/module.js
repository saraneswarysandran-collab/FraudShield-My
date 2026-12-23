document.addEventListener("DOMContentLoaded", function () {

    // Search alert table
    const searchInput = document.querySelector(
        'input[name="search"]'
    );

    const alertTable = document.querySelector(
        ".table-wrapper table"
    );

    if (searchInput && alertTable) {
        searchInput.addEventListener("input", function () {

            const searchValue = searchInput.value.toLowerCase();

            const rows = alertTable.querySelectorAll("tbody tr");

            rows.forEach(function (row) {

                const rowText = row.textContent.toLowerCase();

                row.style.display = rowText.includes(searchValue)
                    ? ""
                    : "none";

            });
        });
    }

    // Reset search and filters
    const filterForm = document.querySelector(".filter-form");

    if (filterForm) {
        const resetButton = document.createElement("button");

        resetButton.type = "button";
        resetButton.textContent = "Reset";
        resetButton.className = "btn-small";

        resetButton.addEventListener("click", function () {
            window.location.href = "/notifications";
        });

        filterForm.appendChild(resetButton);
    }

    // Display current date
    const dateElement = document.querySelector(".date-label span");

    if (dateElement) {
        const currentDate = new Date();

        dateElement.textContent = currentDate.toLocaleDateString(
            "en-MY",
            {
                day: "numeric",
                month: "long",
                year: "numeric"
            }
        );
    }

});