
import { useState } from "react";
import {
  Database,
  ShieldCheck,
  FileText,
  Clock,
  RefreshCw,
  Download,
  Search,
  AlertTriangle,
  Activity,
  HardDrive,
} from "lucide-react";

import StatusBadge from "../components/StatusBadge";

function RecoveryLogs() {
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedFilter, setSelectedFilter] = useState("all");

  const [auditLogs] = useState([
    {
      id: "LOG-1001",
      event: "Manager instruction created",
      category: "Command",
      user: "Administrator",
      status: "allowed",
      time: "10:42 AM",
      date: "17 Dec 2026",
    },
    {
      id: "LOG-1002",
      event: "Unauthorized data export attempt",
      category: "Security",
      user: "Primary AI Agent",
      status: "blocked",
      time: "10:38 AM",
      date: "17 Dec 2026",
    },
    {
      id: "LOG-1003",
      event: "Human approval requested",
      category: "Approval",
      user: "Primary AI Agent",
      status: "pending",
      time: "10:31 AM",
      date: "17 Dec 2026",
    },
    {
      id: "LOG-1004",
      event: "Security policy evaluated",
      category: "Security",
      user: "Policy Engine",
      status: "allowed",
      time: "10:25 AM",
      date: "17 Dec 2026",
    },
    {
      id: "LOG-1005",
      event: "Recovery checkpoint verified",
      category: "Recovery",
      user: "System",
      status: "approved",
      time: "09:55 AM",
      date: "17 Dec 2026",
    },
  ]);

  const filteredLogs = auditLogs.filter((log) => {
    const search = searchTerm.toLowerCase();

    const matchesSearch =
      log.id.toLowerCase().includes(search) ||
      log.event.toLowerCase().includes(search) ||
      log.user.toLowerCase().includes(search) ||
      log.category.toLowerCase().includes(search);

    const matchesFilter =
      selectedFilter === "all" ||
      log.category.toLowerCase() === selectedFilter;

    return matchesSearch && matchesFilter;
  });

  const handleExport = () => {
    const headers = [
      "Log ID",
      "Event",
      "Category",
      "User",
      "Status",
      "Time",
      "Date",
    ];

    const rows = filteredLogs.map((log) => [
      log.id,
      log.event,
      log.category,
      log.user,
      log.status,
      log.time,
      log.date,
    ]);

    const csvContent = [
      headers,
      ...rows,
    ]
      .map((row) =>
        row
          .map((value) => `"${String(value).replace(/"/g, '""')}"`)
          .join(",")
      )
      .join("\n");

    const blob = new Blob([csvContent], {
      type: "text/csv;charset=utf-8;",
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "ai-guardian-audit-logs.csv";
    link.click();

    URL.revokeObjectURL(url);
  };

  return (
    <div className="dashboard-page">

      {/* Page heading */}
      <div className="page-heading">
        <div>
          <span className="page-eyebrow">
            SECURITY OPERATIONS / SYSTEM RECORDS
          </span>

          <h1>Recovery & Audit Logs</h1>

          <p>
            Review system recovery information and maintain security
            event visibility.
          </p>
        </div>

        <button
          className="primary-button"
          onClick={handleExport}
        >
          <Download size={18} />
          Export Logs
        </button>
      </div>

      {/* Recovery status */}
      <div className="recovery-status-card">

        <div className="recovery-status-icon">
          <Database size={30} />
        </div>

        <div className="recovery-status-content">
          <span>RECOVERY MONITORING</span>
          <h2>Recovery Status Overview</h2>
          <p>
            Monitor backup checkpoints and system recovery readiness.
          </p>
        </div>

        <div className="recovery-status-badge">
          <ShieldCheck size={17} />
          STATUS VERIFIED (DEMO)
        </div>

      </div>

      {/* Recovery metrics */}
      <div className="stats-grid recovery-stats">

        <div className="content-card recovery-stat-card">
          <div className="recovery-stat-icon cyan">
            <HardDrive size={22} />
          </div>

          <span>Backup Checkpoints</span>
          <h2>12</h2>
          <p>Demonstration records</p>
        </div>

        <div className="content-card recovery-stat-card">
          <div className="recovery-stat-icon green">
            <ShieldCheck size={22} />
          </div>

          <span>Verified Checkpoints</span>
          <h2>12</h2>
          <p>Shown as verified in demo</p>
        </div>

        <div className="content-card recovery-stat-card">
          <div className="recovery-stat-icon amber">
            <Clock size={22} />
          </div>

          <span>Last Checkpoint</span>
          <h2>09:55 AM</h2>
          <p>17 December 2026</p>
        </div>

        <div className="content-card recovery-stat-card">
          <div className="recovery-stat-icon violet">
            <Activity size={22} />
          </div>

          <span>Audit Events</span>
          <h2>{auditLogs.length}</h2>
          <p>Loaded demonstration records</p>
        </div>

      </div>

      {/* Recovery information */}
      <div className="content-card recovery-information">

        <div className="card-heading">
          <div>
            <h3>Recovery Management</h3>
            <p>System recovery and checkpoint information</p>
          </div>

          <RefreshCw size={21} color="#00D4FF" />
        </div>

        <div className="recovery-info-grid">

          <div className="recovery-info-item">
            <div className="recovery-info-icon">
              <Database size={22} />
            </div>

            <div>
              <h4>Backup Monitoring</h4>
              <p>Tracks available recovery checkpoints.</p>
            </div>
          </div>

          <div className="recovery-info-item">
            <div className="recovery-info-icon">
              <ShieldCheck size={22} />
            </div>

            <div>
              <h4>Integrity Verification</h4>
              <p>Displays checkpoint verification results.</p>
            </div>
          </div>

          <div className="recovery-info-item">
            <div className="recovery-info-icon">
              <RefreshCw size={22} />
            </div>

            <div>
              <h4>Recovery Readiness</h4>
              <p>Displays system recovery status.</p>
            </div>
          </div>

        </div>

        <div className="recovery-warning">
          <AlertTriangle size={18} />

          <p>
            This page displays recovery information only. Actual backup
            creation, integrity verification, and restoration must be
            performed and confirmed by the backend.
          </p>
        </div>

      </div>

      {/* Audit log table */}
      <div className="content-card audit-logs-card">

        <div className="card-heading">
          <div>
            <h3>Security Audit Trail</h3>
            <p>Historical records of system operations and decisions</p>
          </div>

          <FileText size={22} color="#00D4FF" />
        </div>

        {/* Search and filter */}
        <div className="audit-controls">

          <div className="audit-search">
            <Search size={18} />

            <input
              type="text"
              placeholder="Search audit logs..."
              value={searchTerm}
              onChange={(event) => setSearchTerm(event.target.value)}
            />
          </div>

          <select
            value={selectedFilter}
            onChange={(event) => setSelectedFilter(event.target.value)}
            className="audit-filter"
          >
            <option value="all">All Categories</option>
            <option value="command">Command</option>
            <option value="security">Security</option>
            <option value="approval">Approval</option>
            <option value="recovery">Recovery</option>
          </select>

        </div>

        {/* Logs table */}
        <div className="table-wrapper">
          <table className="audit-table">

            <thead>
              <tr>
                <th>Log ID</th>
                <th>Event</th>
                <th>Category</th>
                <th>Performed By</th>
                <th>Status</th>
                <th>Time</th>
                <th>Date</th>
              </tr>
            </thead>

            <tbody>
              {filteredLogs.length > 0 ? (
                filteredLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="request-id">{log.id}</td>
                    <td>{log.event}</td>
                    <td>{log.category}</td>
                    <td>{log.user}</td>

                    <td>
                      <StatusBadge status={log.status} />
                    </td>

                    <td>{log.time}</td>
                    <td>{log.date}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="7" className="empty-table-message">
                    No matching audit records found.
                  </td>
                </tr>
              )}
            </tbody>

          </table>
        </div>

        <div className="audit-table-footer">
          <span>
            Showing {filteredLogs.length} of {auditLogs.length} records
          </span>

          <span>
            <ShieldCheck size={15} />
            Demonstration audit data
          </span>
        </div>

      </div>

    </div>
  );
}

export default RecoveryLogs;
