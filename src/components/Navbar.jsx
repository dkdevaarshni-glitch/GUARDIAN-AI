
import { useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";

import {
  Search,
  Bell,
  ChevronDown,
  ShieldCheck,
  X,
  AlertTriangle,
  ClipboardCheck,
  ShieldAlert,
  CheckCheck,
} from "lucide-react";

function Navbar() {
  const location = useLocation();
  const navigate = useNavigate();

  const [searchTerm, setSearchTerm] = useState("");
  const [showNotifications, setShowNotifications] = useState(false);
  const [showProfile, setShowProfile] = useState(false);

  const [notifications, setNotifications] = useState([
    {
      id: 1,
      title: "Approval Required",
      message: "An employee record modification is awaiting review.",
      type: "approval",
      time: "2 minutes ago",
      read: false,
      path: "/approvals",
    },
    {
      id: 2,
      title: "Suspicious Activity Blocked",
      message: "A bulk database export was blocked by the policy engine.",
      type: "security",
      time: "10 minutes ago",
      read: false,
      path: "/guardian-engine",
    },
    {
      id: 3,
      title: "Security Monitoring Active",
      message: "Primary AI Agent monitoring is currently enabled.",
      type: "info",
      time: "15 minutes ago",
      read: false,
      path: "/dashboard",
    },
  ]);

  const pageTitles = {
    "/dashboard": "Security Dashboard",
    "/manager-instructions": "Manager Instructions",
    "/guardian-engine": "Guardian Security Engine",
    "/approvals": "Human Approval Center",
    "/recovery-logs": "Recovery & Audit Logs",
  };

  const currentTitle =
    pageTitles[location.pathname] || "AI Guardian";

  const unreadCount = notifications.filter(
    (notification) => !notification.read
  ).length;

  const searchPages = [
    {
      title: "Dashboard",
      keywords: ["dashboard", "overview", "statistics"],
      path: "/dashboard",
    },
    {
      title: "Manager Instructions",
      keywords: ["manager", "instructions", "commands"],
      path: "/manager-instructions",
    },
    {
      title: "Guardian Security Engine",
      keywords: ["guardian", "security", "engine", "threats"],
      path: "/guardian-engine",
    },
    {
      title: "Human Approval",
      keywords: ["approval", "approve", "pending", "review"],
      path: "/approvals",
    },
    {
      title: "Recovery & Audit Logs",
      keywords: ["recovery", "logs", "audit", "backup"],
      path: "/recovery-logs",
    },
  ];

  const searchResults = searchTerm.trim()
    ? searchPages.filter((page) => {
        const query = searchTerm.toLowerCase();

        return (
          page.title.toLowerCase().includes(query) ||
          page.keywords.some((keyword) =>
            keyword.includes(query)
          )
        );
      })
    : [];

  const handleSearch = (event) => {
    event.preventDefault();

    if (searchResults.length > 0) {
      navigate(searchResults[0].path);
      setSearchTerm("");
    }
  };

  const openNotification = (notification) => {
    setNotifications((previous) =>
      previous.map((item) =>
        item.id === notification.id
          ? { ...item, read: true }
          : item
      )
    );

    setShowNotifications(false);
    navigate(notification.path);
  };

  const markAllRead = () => {
    setNotifications((previous) =>
      previous.map((item) => ({
        ...item,
        read: true,
      }))
    );
  };

  const getNotificationIcon = (type) => {
    if (type === "approval") return ClipboardCheck;
    if (type === "security") return ShieldAlert;
    return AlertTriangle;
  };

  return (
    <header className="navbar">

      <div className="navbar-left">
        <div className="navbar-page-info">
          <span className="navbar-breadcrumb">
            AI GUARDIAN / CONTROL CENTER
          </span>

          <h2>{currentTitle}</h2>
        </div>
      </div>

      <div className="navbar-right">

        {/* Search */}
        <div className="navbar-search-container">
          <form
            className="navbar-search"
            onSubmit={handleSearch}
          >
            <Search size={17} />

            <input
              type="text"
              placeholder="Search pages..."
              aria-label="Search pages"
              value={searchTerm}
              onChange={(event) =>
                setSearchTerm(event.target.value)
              }
            />

            {searchTerm && (
              <button
                type="button"
                className="navbar-clear-search"
                onClick={() => setSearchTerm("")}
                aria-label="Clear search"
              >
                <X size={15} />
              </button>
            )}

            <span className="search-shortcut">/</span>
          </form>

          {searchTerm && (
            <div className="navbar-search-results">
              {searchResults.length > 0 ? (
                searchResults.map((page) => (
                  <button
                    key={page.path}
                    type="button"
                    onClick={() => {
                      navigate(page.path);
                      setSearchTerm("");
                    }}
                  >
                    <Search size={15} />
                    <span>{page.title}</span>
                  </button>
                ))
              ) : (
                <p>No matching pages found.</p>
              )}
            </div>
          )}
        </div>

        {/* Notifications */}
        <div className="navbar-notification-container">
          <button
            className="navbar-notification"
            type="button"
            onClick={() =>
              setShowNotifications(!showNotifications)
            }
            aria-label="Open notifications"
            aria-expanded={showNotifications}
          >
            <Bell size={20} />

            {unreadCount > 0 && (
              <span className="notification-dot">
                {unreadCount}
              </span>
            )}
          </button>

          {showNotifications && (
            <div className="notification-panel">

              <div className="notification-panel-header">
                <div>
                  <h3>Notifications</h3>
                  <span>{unreadCount} unread</span>
                </div>

                <button
                  type="button"
                  onClick={markAllRead}
                  title="Mark all as read"
                >
                  <CheckCheck size={17} />
                </button>
              </div>

              <div className="notification-list">
                {notifications.length > 0 ? (
                  notifications.map((notification) => {
                    const Icon = getNotificationIcon(
                      notification.type
                    );

                    return (
                      <button
                        className={`notification-item ${
                          notification.read ? "read" : "unread"
                        }`}
                        key={notification.id}
                        type="button"
                        onClick={() =>
                          openNotification(notification)
                        }
                      >
                        <div className={`notification-icon ${notification.type}`}>
                          <Icon size={19} />
                        </div>

                        <div className="notification-content">
                          <h4>{notification.title}</h4>
                          <p>{notification.message}</p>
                          <span>{notification.time}</span>
                        </div>

                        {!notification.read && (
                          <span className="notification-unread-dot"></span>
                        )}
                      </button>
                    );
                  })
                ) : (
                  <p className="notification-empty">
                    No notifications available.
                  </p>
                )}
              </div>

              <div className="notification-panel-footer">
                Demo notifications · Backend integration pending
              </div>

            </div>
          )}
        </div>

        <div className="navbar-divider"></div>

        {/* Administrator profile */}
        <div className="navbar-profile-container">

          <button
            type="button"
            className="navbar-profile"
            onClick={() => setShowProfile(!showProfile)}
            aria-expanded={showProfile}
          >
            <div className="profile-avatar">
              <ShieldCheck size={21} />
            </div>

            <div className="profile-details">
              <h4>Administrator</h4>
              <span>Security Admin</span>
            </div>

            <ChevronDown size={16} />
          </button>

          {showProfile && (
            <div className="navbar-profile-menu">
              <div>
                <ShieldCheck size={18} />
                <span>Administrator Account</span>
              </div>

              <button
                type="button"
                onClick={() => {
                  setShowProfile(false);
                  navigate("/dashboard");
                }}
              >
                Go to Dashboard
              </button>

              <button
                type="button"
                onClick={() => {
                  setShowProfile(false);
                  navigate("/login");
                }}
              >
                Logout
              </button>
            </div>
          )}

        </div>

      </div>
    </header>
  );
}

export default Navbar;
