
import {
  FileText,
  Bot,
  ShieldCheck,
  GitBranch,
  Database,
  CheckCircle,
  Clock,
  XCircle,
  ArrowRight,
} from "lucide-react";

function SecurityPipeline({ decision = "pending" }) {
  const stages = [
    {
      title: "Manager Instruction",
      description: "Authenticated command",
      icon: FileText,
    },
    {
      title: "Primary AI Agent",
      description: "Proposes an operation",
      icon: Bot,
    },
    {
      title: "Guardian Engine",
      description: "Security analysis",
      icon: ShieldCheck,
    },
    {
      title: "Policy Decision",
      description: "Enforcement outcome",
      icon: GitBranch,
    },
    {
      title: "Secure DB Gateway",
      description: "Controlled execution",
      icon: Database,
    },
  ];

  const normalizedDecision = decision.toLowerCase();

  const decisionConfig = {
    allowed: {
      label: "ALLOWED",
      icon: CheckCircle,
      className: "pipeline-allowed",
      description: "Operation permitted by policy",
    },
    pending: {
      label: "PENDING",
      icon: Clock,
      className: "pipeline-pending",
      description: "Waiting for human approval",
    },
    blocked: {
      label: "BLOCKED",
      icon: XCircle,
      className: "pipeline-blocked",
      description: "Operation denied by policy",
    },
  };

  const result = decisionConfig[normalizedDecision] || decisionConfig.pending;
  const ResultIcon = result.icon;

  return (
    <section className="pipeline-card">
      <div className="pipeline-header">
        <div>
          <h3>AI Security Pipeline</h3>
          <p>Instruction processing and security enforcement flow</p>
        </div>

        <span className="pipeline-live">
          <span className="pipeline-live-dot"></span>
          MONITORING
        </span>
      </div>

      <div className="pipeline-stages">
        {stages.map((stage, index) => {
          const Icon = stage.icon;

          return (
            <div className="pipeline-stage-group" key={stage.title}>
              <div className="pipeline-stage">
                <div className="pipeline-stage-icon">
                  <Icon size={23} />
                </div>

                <h4>{stage.title}</h4>
                <p>{stage.description}</p>
              </div>

              {index !== stages.length - 1 && (
                <ArrowRight
                  className="pipeline-arrow"
                  size={19}
                />
              )}
            </div>
          );
        })}
      </div>

      <div className={`pipeline-decision ${result.className}`}>
        <div className="pipeline-decision-icon">
          <ResultIcon size={21} />
        </div>

        <div>
          <span>POLICY OUTCOME</span>
          <h4>{result.label}</h4>
          <p>{result.description}</p>
        </div>
      </div>

      <p className="pipeline-note">
        Visualization only. Actual security decisions and database execution
        are controlled by the backend policy engine and secure gateway.
      </p>
    </section>
  );
}

export default SecurityPipeline;
