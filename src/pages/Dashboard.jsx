
import {
  Activity,
  ShieldCheck,
  ShieldAlert,
  Clock,
  ArrowUpRight,
  Eye,
  AlertTriangle,
  FileCheck,
} from "lucide-react";

import StatCard from "../components/StatCard";
import StatusBadge from "../components/StatusBadge";
import SecurityPipeline from "../components/SecurityPipeline";

function Dashboard() {
  // Temporary demonstration data.
  // Later, this information will come from backend APIs.

  const statistics = [
    {
      title: "Total Requests",
      value: "2,450",
      icon: Activity,
      color: "#00D4FF",
      change: "+12.5%",
      description: "Requests processed",
    },
    {
      title: "Allowed Requests",
      value: "1,820",
      icon: ShieldCheck,
      color: "#22C55E",
      change: "+8.2%",
      description: "Policy-approved operations",
    },
    {
      title: "Blocked Requests",
      value: "430",
      icon: ShieldAlert,
      color: "#EF4444",
      change: "+5.4%",
      changeType: "down",
      description: "Restricted operations",
    },
    {
      title: "Pending Approvals",
      value: "24",
      icon: Clock,
      color: "#F59E0B",
      description: "Awaiting administrator review",
    },
  ];

  const recentActivities = [
    {
      id: "REQ-1024",
      operation: "Customer data retrieval",
      agent: "Primary AI Agent",
      risk: "Low",
      status: "allowed",
      time: "10:42 AM",
    },
    {
      id: "REQ-1025",
      operation: "Bulk database export",
      agent: "Primary AI Agent",
      risk: "Critical",
      status: "blocked",
      time: "10:38 AM",
    },
    {
      id: "REQ-1026",
      operation: "Employee record update",
      agent: "Primary AI Agent",
      risk: "Medium",
      status: "pending",
      time: "10:31 AM",
    },
    {
      id: "REQ-1027",
      operation: "Department information query",
      agent: "Primary AI Agent",
      risk: "Low",
      status: "allowed",
      time: "10:25 AM",
    },
  ];

  const getRiskClass = (risk) => {
    if (risk === "Critical") return "risk-critical";
    if (risk === "Medium") return "risk-medium";
    return "risk-low";
  };

  return (
    <div className="dashboard-page">

      {/* Page heading */}
      <div className="page-heading dashboard-heading">
        <div>
          <span className="page-eyebrow">OVERVIEW / SECURITY OPERATIONS</span>
          <h1>Security Dashboard</h1>
          <p>
            Monitor AI agent activities and organizational security in real time.
          </p>
        </div>

        <div className="dashboard-system-status">
          <span className="dashboard-status-dot"></span>
          SYSTEM OPERATIONAL
        </div>
      </div>

      {/* Statistics */}
      <div className="stats-grid">
        {statistics.map((item) => (
          <StatCard
            key={item.title}
            title={item.title}
            value={item.value}
            icon={item.icon}
            color={item.color}
            change={item.change}
            changeType={item.changeType}
            description={item.description}
          />
        ))}
      </div>

      {/* Security pipeline */}
      <div className="dashboard-section">
        <SecurityPipeline decision="pending" />
      </div>

      {/* Monitoring section */}
      <div className="dashboard-monitor-grid">

        {/* AI Agent monitoring */}
        <div className="content-card agent-monitor-card">
          <div className="card-heading">
            <div>
              <h3>AI Agent Monitoring</h3>
              <p>Current agent security status</p>
            </div>

            <Activity size={21} color="#00D4FF" />
          </div>

          <div className="agent-monitor-content">
            <div className="agent-icon">
              <Activity size={30} />
            </div>

            <div className="agent-details">
              <h4>Primary AI Agent</h4>
              <span>Agent ID: AGENT-001</span>
            </div>

            <StatusBadge status="monitoring" />
          </div>

          <div className="agent-metrics">
            <div>
              <span>Requests handled</span>
              <strong>2,450</strong>
            </div>

            <div>
              <span>Threats detected</span>
              <strong className="text-danger">18</strong>
            </div>

            <div>
              <span>Security status</span>
              <strong className="text-success">Protected</strong>
            </div>
          </div>
        </div>

        {/* Threat center */}
        <div className="content-card threat-center-card">
          <div className="card-heading">
            <div>
              <h3>Threat Center</h3>
              <p>Security events overview</p>
            </div>

            <AlertTriangle size={21} color="#F59E0B" />
          </div>

          <div className="threat-summary">
            <div className="threat-icon">
              <ShieldAlert size={25} />
            </div>

            <div>
              <h2>18</h2>
              <span>Threats detected</span>
            </div>
          </div>

          <div className="threat-breakdown">
            <div>
              <span className="threat-dot critical"></span>
              <span>Critical</span>
              <strong>3</strong>
            </div>

            <div>
              <span className="threat-dot medium"></span>
              <span>Medium</span>
              <strong>7</strong>
            </div>

            <div>
              <span className="threat-dot low"></span>
              <span>Low</span>
              <strong>8</strong>
            </div>
          </div>
        </div>
      </div>

      {/* Recent activities */}
      <div className="content-card recent-activity-card">
        <div className="card-heading">
          <div>
            <h3>Recent Agent Activities</h3>
            <p>Latest operations submitted by the primary AI agent</p>
          </div>

          <div className="activity-heading-icon">
            <FileCheck size={20} />
          </div>
        </div>

        <div className="table-wrapper">
          <table className="activity-table">
            <thead>
              <tr>
                <th>Request ID</th>
                <th>Operation</th>
                <th>Agent</th>
                <th>Risk Level</th>
                <th>Status</th>
                <th>Time</th>
              </tr>
            </thead>

            <tbody>
              {recentActivities.map((activity) => (
                <tr key={activity.id}>
                  <td className="request-id">{activity.id}</td>
                  <td>{activity.operation}</td>
                  <td>{activity.agent}</td>

                  <td>
                    <span className={getRiskClass(activity.risk)}>
                      {activity.risk}
                    </span>
                  </td>

                  <td>
                    <StatusBadge status={activity.status} />
                  </td>

                  <td className="activity-time">{activity.time}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="activity-footer">
          <span>Showing latest 4 activities</span>
          <Eye size={16} />
        </div>
      </div>

    </div>
  );
}

export default Dashboard;
