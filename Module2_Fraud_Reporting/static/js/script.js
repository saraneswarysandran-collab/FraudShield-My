
const API_URL = "";

// =====================================
// FRAUD CATEGORY MANAGEMENT
// =====================================

// GET - Display all fraud categories
async function loadFraudTypes() {
    try {
        const response = await fetch(`${API_URL}/fraud-types/`);
        const data = await response.json();

        const table = document.getElementById("fraudTypeList");
        const dropdown = document.getElementById("fraud_type_id");

        table.innerHTML = "";
        dropdown.innerHTML = '<option value="">Select Category</option>';

        data.fraud_types.forEach(type => {
            table.innerHTML += `
                <tr>
                    <td>${type.fraud_type_id}</td>
                    <td>${type.type_name}</td>
                    <td>${type.description || ""}</td>
                    <td>
                        <button onclick="editFraudType(${type.fraud_type_id}, '${type.type_name}', '${(type.description || "").replace(/'/g, "\\'")}')">Edit</button>
                        <button onclick="deleteFraudType(${type.fraud_type_id})">Delete</button>
                    </td>
                </tr>
            `;

            dropdown.innerHTML += `
                <option value="${type.fraud_type_id}">
                    ${type.type_name}
                </option>
            `;
        });

    } catch (error) {
        alert("Failed to load fraud categories.");
        console.error(error);
    }
}

// CREATE - Add fraud category
document.getElementById("fraudTypeForm").addEventListener("submit", async function(event) {
    event.preventDefault();

    const data = {
        type_name: document.getElementById("type_name").value,
        description: document.getElementById("type_description").value
    };

    const response = await fetch(`${API_URL}/fraud-types/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data)
    });

    if (response.ok) {
        alert("Fraud category added successfully!");
        this.reset();
        loadFraudTypes();
    } else {
        alert("Failed to add fraud category.");
    }
});

// UPDATE - Edit fraud category
async function editFraudType(id, name, description) {
    const newName = prompt("Enter new category name:", name);

    if (newName === null || newName.trim() === "") return;

    const newDescription = prompt("Enter new description:", description);

    if (newDescription === null) return;

    const response = await fetch(`${API_URL}/fraud-types/${id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            type_name: newName,
            description: newDescription
        })
    });

    if (response.ok) {
        alert("Category updated successfully!");
        loadFraudTypes();
    } else {
        alert("Failed to update category.");
    }
}

// DELETE - Delete fraud category
async function deleteFraudType(id) {
    if (!confirm("Are you sure you want to delete this category?")) return;

    const response = await fetch(`${API_URL}/fraud-types/${id}`, {
        method: "DELETE"
    });

    if (response.ok) {
        alert("Category deleted successfully!");
        loadFraudTypes();
    } else {
        alert("Failed to delete category.");
    }
}

// =====================================
// FRAUD INCIDENT REPORTING
// =====================================

// GET - Display all fraud reports
async function loadFraudReports() {
    try {
        const response = await fetch(`${API_URL}/fraud-reports/`);
        const data = await response.json();

        const table = document.getElementById("fraudReportList");
        table.innerHTML = "";

        data.fraud_reports.forEach(report => {
            table.innerHTML += `
                <tr>
                    <td>${report.report_id}</td>
                    <td>${report.user_id}</td>
                    <td>${report.fraud_type_id}</td>
                    <td>${report.report_title}</td>
                    <td>${report.incident_date || ""}</td>
                    <td>${report.loss_amount}</td>
                    <td>${report.report_status}</td>
                    <td>
                        <button onclick="editFraudReport(${report.report_id})">Edit</button>
                        <button onclick="deleteFraudReport(${report.report_id})">Delete</button>
                    </td>
                </tr>
            `;
        });

    } catch (error) {
        alert("Failed to load fraud reports.");
        console.error(error);
    }
}

// CREATE - Submit fraud report
document.getElementById("fraudReportForm").addEventListener("submit", async function(event) {
    event.preventDefault();

    const data = {
        user_id: Number(document.getElementById("user_id").value),
        fraud_type_id: Number(document.getElementById("fraud_type_id").value),
        report_title: document.getElementById("report_title").value,
        incident_description: document.getElementById("incident_description").value,
        incident_date: document.getElementById("incident_date").value || null,
        loss_amount: Number(document.getElementById("loss_amount").value || 0),
        staff_id: null,
        report_status: "Pending"
    };

    const response = await fetch(`${API_URL}/fraud-reports/`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data)
    });

    if (response.ok) {
        alert("Fraud report submitted successfully!");
        this.reset();
        loadFraudReports();
    } else {
        alert("Failed to submit fraud report.");
    }
});

// UPDATE - Edit fraud report
async function editFraudReport(id) {
    const response = await fetch(`${API_URL}/fraud-reports/${id}`);
    const report = await response.json();

    const newStatus = prompt("Enter new report status:", report.report_status);

    if (newStatus === null || newStatus.trim() === "") return;

    const updateData = {
        user_id: report.user_id,
        fraud_type_id: report.fraud_type_id,
        staff_id: report.staff_id,
        report_title: report.report_title,
        incident_description: report.incident_description,
        incident_date: report.incident_date,
        loss_amount: report.loss_amount,
        report_status: newStatus
    };

    const updateResponse = await fetch(`${API_URL}/fraud-reports/${id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(updateData)
    });

    if (updateResponse.ok) {
        alert("Fraud report updated successfully!");
        loadFraudReports();
    } else {
        alert("Failed to update fraud report.");
    }
}

// DELETE - Delete fraud report
async function deleteFraudReport(id) {
    if (!confirm("Are you sure you want to delete this report?")) return;

    const response = await fetch(`${API_URL}/fraud-reports/${id}`, {
        method: "DELETE"
    });

    if (response.ok) {
        alert("Fraud report deleted successfully!");
        loadFraudReports();
    } else {
        alert("Failed to delete fraud report.");
    }
}

// LOAD DATA WHEN PAGE OPENS
loadFraudTypes();
loadFraudReports();
