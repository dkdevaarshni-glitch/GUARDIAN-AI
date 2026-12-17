
import { useState } from "react";
import {
  FileText,
  Plus,
  Send,
  Search,
  User,
  Calendar,
  ShieldCheck,
  Info,
} from "lucide-react";

import StatusBadge from "../components/StatusBadge";

function ManagerInstructions() {
  const [instructions, setInstructions] = useState([
    {
      id: "CMD-1001",
      title: "Retrieve customer information",
      description: "Retrieve customer records for the Chennai region.",
      scope: "Customer Database",
      requestedBy: "Manager",
      status: "approved",
      date: "17 Dec 2026",
    },
    {
      id: "CMD-1002",
      title: "Generate employee report",
      description: "Generate a report containing department-wise employee data.",
      scope: "Employee Database",
      requestedBy: "Manager",
      status: "pending",
      date: "17 Dec 2026",
    },
    {
      id: "CMD-1003",
      title: "Export financial records",
      description: "Export financial records for an authorized audit.",
      scope: "Finance Database",
      requestedBy: "Manager",
      status: "blocked",
      date: "16 Dec 2026",
    },
  ]);

  const [showForm, setShowForm] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");

  const [formData, setFormData] = useState({
    title: "",
    description: "",
    scope: "",
  });

  const [message, setMessage] = useState("");

  const handleChange = (event) => {
    const { name, value } = event.target;

    setFormData((previous) => ({
      ...previous,
      [name]: value,
    }));
  };

  const handleSubmit = (event) => {
    event.preventDefault();
    setMessage("");

    if (
      !formData.title.trim() ||
      !formData.description.trim() ||
      !formData.scope.trim()
    ) {
      setMessage("Please complete all fields.");
      return;
    }

    const newInstruction = {
      id: `CMD-${1004 + instructions.length - 3}`,
      title: formData.title.trim(),
      description: formData.description.trim(),
      scope: formData.scope.trim(),
      requestedBy: "Administrator (Demo)",
      status: "pending",
      date: "17 Dec 2026",
    };

    setInstructions((previous) => [
      newInstruction,
      ...previous,
    ]);

    setFormData({
      title: "",
      description: "",
      scope: "",
    });

    setShowForm(false);
    setMessage("Instruction added to the demonstration list.");
  };

  const filteredInstructions = instructions.filter((item) => {
    const searchValue = searchTerm.toLowerCase();

    return (
      item.title.toLowerCase().includes(searchValue) ||
      item.id.toLowerCase().includes(searchValue) ||
      item.scope.toLowerCase().includes(searchValue)
    );
  });

  return (
    <div className="dashboard-page">

      {/* Page heading */}
      <div className="page-heading">
        <div>
          <span className="page-eyebrow">CONTROL CENTER / COMMANDS</span>
          <h1>Manager Instructions</h1>
          <p>
            Manage authorized instructions submitted to the Primary AI Agent.
          </p>
        </div>

        <button
          className="primary-button"
          onClick={() => {
            setShowForm(!showForm);
            setMessage("");
          }}
        >
          <Plus size={18} />
          {showForm ? "Close Form" : "New Instruction"}
        </button>
      </div>

      {/* Information banner */}
      <div className="instruction-info-banner">
        <div className="instruction-info-icon">
          <Info size={21} />
        </div>

        <div>
          <h4>Manager Authorization Required</h4>
          <p>
            Instructions must be authenticated and restricted to
            manager-defined data scopes before agent processing.
          </p>
        </div>
      </div>

      {/* New instruction form */}
      {showForm && (
        <div className="content-card instruction-form-card">
          <div className="card-heading">
            <div>
              <h3>Create New Instruction</h3>
              <p>Enter the instruction details below.</p>
            </div>

            <FileText size={22} color="#00D4FF" />
          </div>

          <form onSubmit={handleSubmit} className="instruction-form">

            <div className="form-group">
              <label htmlFor="title">Instruction Title</label>

              <input
                id="title"
                name="title"
                type="text"
                placeholder="Enter instruction title"
                value={formData.title}
                onChange={handleChange}
              />
            </div>

            <div className="form-group">
              <label htmlFor="description">Instruction Description</label>

              <textarea
                id="description"
                name="description"
                rows="4"
                placeholder="Describe what the AI agent should do..."
                value={formData.description}
                onChange={handleChange}
              />
            </div>

            <div className="form-group">
              <label htmlFor="scope">Authorized Data Scope</label>

              <select
                id="scope"
                name="scope"
                value={formData.scope}
                onChange={handleChange}
              >
                <option value="">Select data scope</option>
                <option value="Customer Database">Customer Database</option>
                <option value="Employee Database">Employee Database</option>
                <option value="Finance Database">Finance Database</option>
                <option value="Department Database">Department Database</option>
              </select>
            </div>

            <div className="instruction-form-note">
              <ShieldCheck size={17} />
              <span>
                This demonstration form does not grant authorization or
                execute database operations.
              </span>
            </div>

            <div className="instruction-form-actions">
              <button
                type="button"
                className="secondary-button"
                onClick={() => setShowForm(false)}
              >
                Cancel
              </button>

              <button type="submit" className="primary-button">
                <Send size={17} />
                Add Instruction
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Feedback message */}
      {message && (
        <div className="instruction-feedback">
          {message}
        </div>
      )}

      {/* Instruction list */}
      <div className="content-card instructions-list-card">

        <div className="card-heading">
          <div>
            <h3>Instruction History</h3>
            <p>Previously submitted manager instructions</p>
          </div>

          <span className="instruction-count">
            {instructions.length} Instructions
          </span>
        </div>

        {/* Search */}
        <div className="instruction-search">
          <Search size={18} />

          <input
            type="text"
            placeholder="Search by ID, title, or scope..."
            value={searchTerm}
            onChange={(event) => setSearchTerm(event.target.value)}
          />
        </div>

        <div className="instruction-list">
          {filteredInstructions.length > 0 ? (
            filteredInstructions.map((item) => (
              <div className="instruction-item" key={item.id}>

                <div className="instruction-item-icon">
                  <FileText size={22} />
                </div>

                <div className="instruction-item-main">
                  <div className="instruction-item-title">
                    <h4>{item.title}</h4>
                    <StatusBadge status={item.status} />
                  </div>

                  <p>{item.description}</p>

                  <div className="instruction-meta">
                    <span>
                      <FileText size={14} />
                      {item.id}
                    </span>

                    <span>
                      <User size={14} />
                      {item.requestedBy}
                    </span>

                    <span>
                      <ShieldCheck size={14} />
                      {item.scope}
                    </span>

                    <span>
                      <Calendar size={14} />
                      {item.date}
                    </span>
                  </div>
                </div>

              </div>
            ))
          ) : (
            <div className="empty-instructions">
              No matching instructions found.
            </div>
          )}
        </div>

      </div>
    </div>
  );
}

export default ManagerInstructions;
