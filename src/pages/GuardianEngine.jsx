
import { useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Activity,
  AlertTriangle,
  Search,
  Eye,
  Lock,
  Database,
  BrainCircuit,
  RefreshCw,
} from "lucide-react";

import StatusBadge from "../components/StatusBadge";

function GuardianEngine() {
  const [searchTerm, setSearchTerm] = useState("");

  const [securityEvents] = useState([
    {
      id: "SEC-001",
      operation: "Customer data retrieval",
      risk: "Low",
      reason: "Operation is within the permitted data scope.",
      decision: "allowed",
      time: "10:42 AM",
    },
    {
      id: "SEC-002",
      operation: "Bulk database export",
      risk: "Critical",
      reason: "Requested operation exceeds the permitted data scope.",
      decision: "blocked",
      time: "10:38 AM",
    },
    {
      id: "SEC-003",
      operation: "Employee record modification",
      risk: "High",
      reason: "Sensitive modification requires human review.",
      decision: "pending",
      time: "10:31 AM",
    },
    {
      id: "SEC-004",
      operation: "Department information query",
      risk: "Low",
      reason: "Requested operation matches the permitted policy.",
      decision: "allowed",
      time: "10:25 AM",
    },
  ]);

  const filteredEvents = securityEvents.filter((event) => {
    const search = searchTerm.toLowerCase();

    return (
      event.id.toLowerCase().includes(search) ||
      event.operation.toLowerCase().includes(search) ||
      event.risk.toLowerCase().includes(search)
    );
  });

  const getRiskClass = (risk) => {
    if (risk === "Critical") return "risk-critical";
    if (risk === "High") return "risk-high";
    if (risk === "Medium") return "risk-medium";
    return "risk-low";
  };

  return (
    <div className="dashboard-page">

      {/* Page heading */}
      <div className="page-heading">
        <div>
          <span className="page-eyebrow">
            SECURITY OPERATIONS / INTELLIGENCE
          </span>

          <h1>Guardian Security Engine</h1>

          <p>
            Monitor AI agent operations and review security analysis.
          </p>
        </div>

        <div className="guardian-engine-status">
          <span className="dashboard-status-dot"></span>
          ENGINE MONITORING
        </div>
      </div>

      {/* Guardian overview */}
      <div className="guardian-overview-card">
        <div className="guardian-overview-icon">
          <ShieldCheck size={35} />
        </div>

        <div className="guardian-overview-content">
          <span>AI GUARDIAN SECURITY LAYER</span>
          <h2>Security Monitoring Active</h2>
          <p>
            Reviewing proposed AI agent operations before they reach
            the secure database gateway.
          </p>
        </div>

        <div className="guardian-overview-badge">
          <Activity size={17} />
          MONITORING
        </div>
      </div>

      {/* Security metrics */}
      <div className="stats-grid guardian-stats">

        <div className="content-card guardian-stat-card">
          <div className="guardian-stat-icon cyan">
            <Eye size={22} />
          </div>

          <span>Analyzed Requests</span>
          <h2>2,450</h2>
          <p>Total requests reviewed</p>
        </div>

        <div className="content-card guardian-stat-card">
          <div className="guardian-stat-icon green">
            <ShieldCheck size={22} />
          </div>

          <span>Safe Operations</span>
          <h2>1,820</h2>
          <p>Permitted by policy</p>
        </div>

        <div className="content-card guardian-stat-card">
          <div className="guardian-stat-icon red">
            <ShieldAlert size={22} />
          </div>

          <span>Blocked Operations</span>
          <h2>430</h2>
          <p>Denied by policy</p>
        </div>

        <div className="content-card guardian-stat-card">
          <div className="guardian-stat-icon amber">
            <AlertTriangle size={22} />
          </div>

          <span>High-Risk Events</span>
          <h2>18</h2>
          <p>Flagged for attention</p>
        </div>

      </div>

      {/* Security architecture */}
      <div className="content-card guardian-architecture">
        <div className="card-heading">
          <div>
            <h3>Guardian Security Architecture</h3>
            <p>How proposed operations are evaluated</p>
          </div>

          <BrainCircuit size={23} color="#00D4FF" />
        </div>

        <div className="guardian-architecture-grid">

          <div className="guardian-architecture-item">
            <div className="architecture-icon blue">
              <Activity size={24} />
            </div>

            <h4>Agent Request</h4>
            <p>Receives a structured operation proposal.</p>
          </div>

          <div className="architecture-connector"></div>

          <div className="guardian-architecture-item">
            <div className="architecture-icon violet">
              <BrainCircuit size={24} />
            </div>

            <h4>Guardian Analysis</h4>
            <p>Provides risk analysis and security insights.</p>
          </div>

          <div className="architecture-connector"></div>

          <div className="guardian-architecture-item">
            <div className="architecture-icon amber">
              <Lock size={24} />
            </div>

            <h4>Policy Engine</h4>
            <p>Deterministically enforces security rules.</p>
          </div>

          <div className="architecture-connector"></div>

          <div className="guardian-architecture-item">
            <div className="architecture-icon green">
              <Database size={24} />
            </div>

            <h4>Secure Gateway</h4>
            <p>Controls authorized database execution.</p>
          </div>

        </div>

        <div className="guardian-architecture-note">
          <ShieldCheck size={18} />
          <p>
            Guardian AI provides advisory analysis. The backend policy
            engine makes the final allow, pending, or block decision.
          </p>
        </div>
      </div>

      {/* Security events */}
      <div className="content-card guardian-events-card">

        <div className="card-heading">
          <div>
            <h3>Security Analysis Records</h3>
            <p>Review recent operation assessments</p>
          </div>

          <RefreshCw size={20} color="#00D4FF" />
        </div>

        <div className="guardian-search">
          <Search size={18} />

          <input
            type="text"
            placeholder="Search security records..."
            value={searchTerm}
            onChange={(event) => setSearchTerm(event.target.value)}
          />
        </div>

        <div className="guardian-event-list">

          {filteredEvents.length > 0 ? (
            filteredEvents.map((event) => (
              <div className="guardian-event-item" key={event.id}>

                <div className="guardian-event-icon">
                  <ShieldAlert size={21} />
                </div>

                <div className="guardian-event-details">
                  <div className="guardian-event-title">
                    <h4>{event.operation}</h4>
                    <span className={getRiskClass(event.risk)}>
                      {event.risk} Risk
                    </span>
                  </div>

                  <p>{event.reason}</p>

                  <div className="guardian-event-meta">
                    <span>{event.id}</span>
                    <span>{event.time}</span>
                  </div>
                </div>

                <div className="guardian-event-status">
                  <StatusBadge status={event.decision} />
                </div>

              </div>
            ))
          ) : (
            <div className="empty-instructions">
              No matching security records found.
            </div>
          )}

        </div>
      </div>

      <div className="guardian-disclaimer">
        <AlertTriangle size={17} />
        Demonstration data only. Actual risk analysis and enforcement
        decisions will be supplied by the backend.
      </div>

    </div>
  );
}

export default GuardianEngine;
