
import { useState } from "react";
import {
  ClipboardCheck,
  ShieldAlert,
  Clock,
  CheckCircle,
  XCircle,
  Eye,
  AlertTriangle,
  Fingerprint,
  ShieldCheck,
} from "lucide-react";

import StatusBadge from "../components/StatusBadge";

function Approvals() {
  const [requests, setRequests] = useState([
    {
      id: "APR-1001",
      operation: "Employee record modification",
      agent: "Primary AI Agent",
      risk: "High",
      reason: "Sensitive employee information modification.",
      hash: "a82f91c7...d42e",
      expiry: "5 minutes",
      status: "pending",
    },
    {
      id: "APR-1002",
      operation: "Financial report generation",
      agent: "Primary AI Agent",
      risk: "Medium",
      reason: "Access to restricted financial information.",
      hash: "b91e72d4...f18a",
      expiry: "5 minutes",
      status: "pending",
    },
    {
      id: "APR-1003",
      operation: "Bulk customer data retrieval",
      agent: "Primary AI Agent",
      risk: "Critical",
      reason: "Large-volume sensitive data access.",
      hash: "c63a82e1...a91b",
      expiry: "Expired",
      status: "pending",
    },
  ]);

  const [selectedRequest, setSelectedRequest] = useState(null);
  const [feedback, setFeedback] = useState("");

  const pendingRequests = requests.filter(
    (request) => request.status === "pending"
  );

  const approvedRequests = requests.filter(
    (request) => request.status === "approved"
  );

  const rejectedRequests = requests.filter(
    (request) => request.status === "rejected"
  );

  const handleDecision = (id, decision) => {
    setRequests((previous) =>
      previous.map((request) =>
        request.id === id
          ? { ...request, status: decision }
          : request
      )
    );

    setSelectedRequest(null);

    setFeedback(
      `Request ${id} marked as ${decision.toUpperCase()} in this demonstration.`
    );
  };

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
            CONTROL CENTER / AUTHORIZATION
          </span>

          <h1>Human Approval Center</h1>

          <p>
            Review sensitive AI agent operations before execution.
          </p>
        </div>

        <div className="approval-security-label">
          <ShieldAlert size={18} />
          HUMAN OVERSIGHT ENABLED
        </div>
      </div>

      {/* Approval statistics */}
      <div className="stats-grid">

        <div className="content-card approval-stat-card">
          <div className="approval-stat-icon amber">
            <Clock size={23} />
          </div>

          <span>Pending Requests</span>
          <h2>{pendingRequests.length}</h2>
          <p>Awaiting review</p>
        </div>

        <div className="content-card approval-stat-card">
          <div className="approval-stat-icon green">
            <CheckCircle size={23} />
          </div>

          <span>Approved Requests</span>
          <h2>{approvedRequests.length}</h2>
          <p>Marked approved in demo</p>
        </div>

        <div className="content-card approval-stat-card">
          <div className="approval-stat-icon red">
            <XCircle size={23} />
          </div>

          <span>Rejected Requests</span>
          <h2>{rejectedRequests.length}</h2>
          <p>Marked rejected in demo</p>
        </div>

        <div className="content-card approval-stat-card">
          <div className="approval-stat-icon cyan">
            <ClipboardCheck size={23} />
          </div>

          <span>Total Requests</span>
          <h2>{requests.length}</h2>
          <p>All approval records</p>
        </div>

      </div>

      {/* Security notice */}
      <div className="approval-notice">
        <div className="approval-notice-icon">
          <AlertTriangle size={22} />
        </div>

        <div>
          <h4>Secure Approval Protocol</h4>
          <p>
            Approval must be bound to the exact operation hash, expire
            after the permitted time, and be consumed only once by the
            backend before execution.
          </p>
        </div>
      </div>

      {/* Feedback */}
      {feedback && (
        <div className="approval-feedback">
          {feedback}
          <button onClick={() => setFeedback("")}>
            Dismiss
          </button>
        </div>
      )}

      {/* Pending requests */}
      <div className="content-card approval-requests-card">

        <div className="card-heading">
          <div>
            <h3>Approval Requests</h3>
            <p>Operations requiring administrator review</p>
          </div>

          <span className="approval-count">
            {pendingRequests.length} Pending
          </span>
        </div>

        <div className="approval-request-list">

          {requests.length > 0 ? (
            requests.map((request) => (
              <div className="approval-request-item" key={request.id}>

                <div className="approval-request-icon">
                  <ClipboardCheck size={23} />
                </div>

                <div className="approval-request-main">

                  <div className="approval-request-heading">
                    <h4>{request.operation}</h4>
                    <StatusBadge status={request.status} />
                  </div>

                  <p>{request.reason}</p>

                  <div className="approval-request-meta">
                    <span>{request.id}</span>
                    <span>{request.agent}</span>

                    <span className={getRiskClass(request.risk)}>
                      {request.risk} Risk
                    </span>
                  </div>

                </div>

                <div className="approval-request-actions">
                  <button
                    className="approval-view-button"
                    onClick={() => setSelectedRequest(request)}
                  >
                    <Eye size={16} />
                    Review
                  </button>
                </div>

              </div>
            ))
          ) : (
            <div className="empty-instructions">
              No approval requests available.
            </div>
          )}

        </div>
      </div>

      {/* Request review panel */}
      {selectedRequest && (
        <div className="approval-modal-overlay">

          <div className="approval-modal">

            <div className="approval-modal-header">
              <div>
                <span className="page-eyebrow">REQUEST REVIEW</span>
                <h3>Operation Details</h3>
              </div>

              <button
                className="approval-modal-close"
                onClick={() => setSelectedRequest(null)}
              >
                ×
              </button>
            </div>

            <div className="approval-detail-row">
              <span>Request ID</span>
              <strong>{selectedRequest.id}</strong>
            </div>

            <div className="approval-detail-row">
              <span>Operation</span>
              <strong>{selectedRequest.operation}</strong>
            </div>

            <div className="approval-detail-row">
              <span>Risk Level</span>
              <strong className={getRiskClass(selectedRequest.risk)}>
                {selectedRequest.risk}
              </strong>
            </div>

            <div className="approval-detail-row">
              <span>Reason</span>
              <strong>{selectedRequest.reason}</strong>
            </div>

            <div className="approval-hash-box">
              <div>
                <Fingerprint size={20} />
                <span>Operation Hash</span>
              </div>

              <code>{selectedRequest.hash}</code>
            </div>

            <div className="approval-expiry-box">
              <Clock size={18} />
              <span>
                Approval validity: {selectedRequest.expiry}
              </span>
            </div>

            {selectedRequest.status === "pending" ? (
              <>
                <div className="approval-modal-warning">
                  <AlertTriangle size={17} />
                  Demo only: these buttons change the local display.
                  They do not authorize or execute an operation.
                </div>

                <div className="approval-modal-actions">
                  <button
                    className="approval-reject-button"
                    onClick={() =>
                      handleDecision(selectedRequest.id, "rejected")
                    }
                  >
                    <XCircle size={17} />
                    Reject
                  </button>

                  <button
                    className="approval-approve-button"
                    onClick={() =>
                      handleDecision(selectedRequest.id, "approved")
                    }
                  >
                    <CheckCircle size={17} />
                    Approve
                  </button>
                </div>
              </>
            ) : (
              <div className="approval-modal-warning">
                This request has already been reviewed.
              </div>
            )}

          </div>
        </div>
      )}

      {/* Security footer */}
      <div className="approval-footer-note">
        <ShieldCheck size={17} />
        Actual authorization, hash verification, expiry checks, and
        single-use enforcement must happen on the backend.
      </div>

    </div>
  );
}

export default Approvals;
