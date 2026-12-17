
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ShieldCheck,
  Mail,
  Lock,
  Eye,
  EyeOff,
  ArrowRight,
  Shield,
} from "lucide-react";

function Login() {
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");

  const handleLogin = (event) => {
    event.preventDefault();

    setError("");

    if (!email.trim() || !password.trim()) {
      setError("Please enter both email and password.");
      return;
    }

    // Temporary frontend demonstration.
    // Real authentication will be connected to the backend.
    navigate("/dashboard");
  };

  return (
    <div className="login-page">
      <div className="login-background-glow"></div>

      <div className="login-container">
        {/* Left branding section */}
        <div className="login-brand-section">
          <div className="login-brand">
            <div className="login-brand-icon">
              <ShieldCheck size={35} />
            </div>

            <div>
              <h1>AI GUARDIAN</h1>
              <span>SECURITY & GOVERNANCE</span>
            </div>
          </div>

          <div className="login-brand-content">
            <span className="login-overline">
              INTELLIGENT SECURITY PLATFORM
            </span>

            <h2>
              Protecting AI.
              <br />
              Securing <span>Intelligence.</span>
            </h2>

            <p>
              Monitor AI agent activities, detect suspicious operations,
              and maintain complete control over your organization's data.
            </p>
          </div>

          <div className="login-security-info">
            <Shield size={18} />
            <span>AI AGENT SECURITY MONITORING</span>
          </div>
        </div>

        {/* Right login form section */}
        <div className="login-form-section">
          <div className="login-form-header">
            <div className="login-mobile-logo">
              <ShieldCheck size={28} />
            </div>

            <span className="login-welcome">WELCOME BACK</span>
            <h2>Administrator Login</h2>

            <p>
              Sign in to access your security control center.
            </p>
          </div>

          <form onSubmit={handleLogin} className="login-form">
            <div className="form-group">
              <label htmlFor="email">Email Address</label>

              <div className="login-input-wrapper">
                <Mail size={19} />

                <input
                  id="email"
                  type="email"
                  placeholder="admin@company.com"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                />
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="password">Password</label>

              <div className="login-input-wrapper">
                <Lock size={19} />

                <input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  placeholder="Enter your password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />

                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={
                    showPassword ? "Hide password" : "Show password"
                  }
                >
                  {showPassword ? (
                    <EyeOff size={19} />
                  ) : (
                    <Eye size={19} />
                  )}
                </button>
              </div>
            </div>

            {error && (
              <div className="login-error">
                {error}
              </div>
            )}

            <button type="submit" className="login-submit-button">
              <span>Access Security Dashboard</span>
              <ArrowRight size={19} />
            </button>
          </form>

          <div className="login-footer">
            <ShieldCheck size={16} />
            <span>AI Guardian Security & Governance System</span>
          </div>
        </div>
      </div>

      <div className="login-copyright">
        © 2026 AI Guardian. All rights reserved.
      </div>
    </div>
  );
}

export default Login;
