/* =====================================
   FRAUDSHIELDMY - MODULE 3
   CASE & INVESTIGATION MANAGEMENT
===================================== */


/* =====================================
   1. INITIALISE LUCIDE ICONS
===================================== */

document.addEventListener("DOMContentLoaded", function () {

    if (typeof lucide !== "undefined") {
        lucide.createIcons();
    }


    /* =====================================
       2. CASE SEARCH AND STATUS FILTER
    ===================================== */

    const caseSearch = document.getElementById("caseSearch");
    const caseStatusFilter = document.getElementById("caseStatusFilter");
    const casesTable = document.getElementById("casesTable");

    if (caseSearch && caseStatusFilter && casesTable) {

        function filterCases() {

            const searchValue = caseSearch.value.toLowerCase();
            const statusValue = caseStatusFilter.value.toLowerCase();

            const rows = casesTable.querySelectorAll("tbody tr");

            rows.forEach(function (row) {

                const rowText = row.innerText.toLowerCase();

                const matchesSearch = rowText.includes(searchValue);
                const matchesStatus =
                    statusValue === "" || rowText.includes(statusValue);

                row.style.display =
                    matchesSearch && matchesStatus ? "" : "none";

            });
        }

        caseSearch.addEventListener("input", filterCases);
        caseStatusFilter.addEventListener("change", filterCases);
    }


    /* =====================================
       3. INVESTIGATION ACTIVITY SEARCH
    ===================================== */

    const activitySearch = document.getElementById("activitySearch");
    const activityStatusFilter =
        document.getElementById("activityStatusFilter");

    const activitiesTable =
        document.getElementById("activitiesTable");

    if (activitySearch && activityStatusFilter && activitiesTable) {

        function filterActivities() {

            const searchValue = activitySearch.value.toLowerCase();
            const statusValue = activityStatusFilter.value.toLowerCase();

            const rows = activitiesTable.querySelectorAll("tbody tr");

            rows.forEach(function (row) {

                const rowText = row.innerText.toLowerCase();

                const matchesSearch = rowText.includes(searchValue);
                const matchesStatus =
                    statusValue === "" || rowText.includes(statusValue);

                row.style.display =
                    matchesSearch && matchesStatus ? "" : "none";

            });
        }

        activitySearch.addEventListener("input", filterActivities);
        activityStatusFilter.addEventListener("change", filterActivities);
    }

});