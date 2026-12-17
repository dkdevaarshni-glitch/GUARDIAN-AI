
import { ArrowUpRight, ArrowDownRight } from "lucide-react";

function StatCard({
  title,
  value,
  icon: Icon,
  color = "#00D4FF",
  change,
  changeType = "up",
  description,
}) {
  return (
    <div className="stat-card">

      {/* Card Header */}
      <div className="stat-card-header">

        <div className="stat-label">
          {title}
        </div>

        <div
          className="stat-icon-wrapper"
          style={{
            color: color,
            backgroundColor: `${color}18`,
          }}
        >
          {Icon && <Icon size={22} />}
        </div>

      </div>

      {/* Main Value */}
      <div className="stat-value">
        {value}
      </div>

      {/* Card Footer */}
      <div className="stat-card-footer">

        {change && (
          <span
            className={`stat-change ${changeType}`}
          >
            {changeType === "down" ? (
              <ArrowDownRight size={15} />
            ) : (
              <ArrowUpRight size={15} />
            )}

            {change}
          </span>
        )}

        {description && (
          <span className="stat-description">
            {description}
          </span>
        )}

      </div>

    </div>
  );
}

export default StatCard;
