
import { NavLink, useNavigate } from "react-router-dom";

import {
  LayoutDashboard,
  FileText,
  ShieldCheck,
  ClipboardCheck,
  Database,
  LogOut,
  Shield,
  Activity,
  ChevronRight,
} from "lucide-react";

function Sidebar() {
  const navigate = useNavigate();

  // Sidebar navigation items
  const menuItems = [
    {
      title: "Dashboard",
      path: "/dashboard",
      icon: LayoutDashboard,
    },
    {
      title: "Manager Instructions",
      path: "/manager-instructions",
      icon: FileText,
    },
    {
      title: "Guardian Engine",
      path: "/guardian-engine",
      icon: ShieldCheck,
    },
    {
      title: "Human Approval",
      path: "/approvals",
      icon: ClipboardCheck,
    },
    {
      title: "Recovery & Logs",
      path: "/recovery-logs",
      icon: Database,
    },
  ];

  const handleLogout = () => {
    navigate("/login");
  };

  return (
    <aside className="sidebar">

      {/* Logo Section */}
      <div className="sidebar-logo">

        <div className="logo-icon">
          <Shield size={25} />
        </div>

        <div className="logo-text">
          <h2>AI GUARDIAN</h2>
          <span>SECURITY & GOVERNANCE</span>
        </div>

      </div>

      {/* System Status */}
      <div className="sidebar-status">

        <div className="status-indicator">
          <span className="status-dot"></span>
          SYSTEM MONITORING
        </div>

        <Activity size={15} color="#22C55E" />

      </div>

      {/* Navigation Heading */}
      <div className="sidebar-heading">
        MAIN MENU
      </div>

      {/* Navigation Links */}
      <nav className="sidebar-nav">

        {menuItems.map((item) => {
          const Icon = item.icon;

          return (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                isActive
                  ? "sidebar-link active"
                  : "sidebar-link"
              }
            >

              <Icon size={19} />

              <span>{item.title}</span>

              <ChevronRight
                size={15}
                className="sidebar-arrow"
              />

            </NavLink>
          );
        })}

      </nav>

      {/* Bottom Section */}
      <div className="sidebar-bottom">

        <div className="sidebar-security-card">

          <ShieldCheck size={22} color="#00D4FF" />

          <div>
            <h4>Guardian Active</h4>
            <p>Security monitoring enabled</p>
          </div>

        </div>

        <button
          className="sidebar-logout"
          onClick={handleLogout}
        >

          <LogOut size={18} />

          <span>Logout</span>

        </button>

        <div className="sidebar-footer">
          AI GUARDIAN v1.0.0
        </div>

      </div>

    </aside>
  );
}

export default Sidebar;
