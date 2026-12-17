
import {
  CheckCircle,
  XCircle,
  Clock,
  ShieldAlert,
  AlertTriangle,
  Activity,
} from "lucide-react";

function StatusBadge({ status }) {

  const statusConfig = {
    allowed: {
      label: "ALLOWED",
      className: "status-allowed",
      icon: CheckCircle,
    },

    approved: {
      label: "APPROVED",
      className: "status-allowed",
      icon: CheckCircle,
    },

    blocked: {
      label: "BLOCKED",
      className: "status-blocked",
      icon: XCircle,
    },

    rejected: {
      label: "REJECTED",
      className: "status-blocked",
      icon: XCircle,
    },

    pending: {
      label: "PENDING",
      className: "status-pending",
      icon: Clock,
    },

    under_review: {
      label: "UNDER REVIEW",
      className: "status-info",
      icon: ShieldAlert,
    },

    warning: {
      label: "WARNING",
      className: "status-pending",
      icon: AlertTriangle,
    },

    monitoring: {
      label: "MONITORING",
      className: "status-info",
      icon: Activity,
    },
  };

  const normalizedStatus = String(status || "")
    .toLowerCase()
    .trim()
    .replace(/\s+/g, "_");

  const config = statusConfig[normalizedStatus] || {
    label: normalizedStatus
      ? normalizedStatus.replace(/_/g, " ").toUpperCase()
      : "UNKNOWN",
    className: "status-info",
    icon: Activity,
  };

  const Icon = config.icon;

  return (
    <span className={`status-badge ${config.className}`}>

      <Icon size={13} />

      {config.label}

    </span>
  );
}

export default StatusBadge;
