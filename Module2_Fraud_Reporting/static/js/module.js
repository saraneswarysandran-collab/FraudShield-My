// FraudShieldMY - Fraud Reporting Module JavaScript

document.addEventListener("DOMContentLoaded", function () {

    // Search and filter fraud reports
    const searchInput = document.querySelector("#reportSearch");
    const statusFilter = document.querySelector("#statusFilter");
    const reportRows = document.querySelectorAll("#reportsTable tbody tr");

    function filterReports() {
        const searchText = searchInput
            ? searchInput.value.toLowerCase().trim()
            : "";

        const selectedStatus = statusFilter
            ? statusFilter.value.toLowerCase()
            : "";

        reportRows.forEach(function (row) {
            const rowText = row.textContent.toLowerCase();
            const statusCell = row.querySelector(".status-badge");
            const rowStatus = statusCell
                ? statusCell.textContent.toLowerCase().trim()
                : "";

            const matchesSearch = rowText.includes(searchText);
            const matchesStatus =
                !selectedStatus || rowStatus.includes(selectedStatus);

            row.style.display =
                matchesSearch && matchesStatus ? "" : "none";
        });
    }

    if (searchInput) {
        searchInput.addEventListener("input", filterReports);
    }

    if (statusFilter) {
        statusFilter.addEventListener("change", filterReports);
    }

    // Validate report submission form
    const reportForm = document.querySelector("#reportForm");

    if (reportForm) {
        reportForm.addEventListener("submit", function (event) {
            const description = reportForm.querySelector(
                '[name="description"]'
            );

            if (description && description.value.trim().length < 10) {
                event.preventDefault();
                alert("Please provide a description of at least 10 characters.");
                description.focus();
            }
        });
    }

    // Show selected evidence filename
    const evidenceInput = document.querySelector('[name="evidence"]');

    if (evidenceInput) {
        evidenceInput.addEventListener("change", function () {
            if (this.files.length > 0) {
                alert("Selected file: " + this.files[0].name);
            }
        });
    }

    console.log("FraudShieldMY Module 2 features loaded.");
});