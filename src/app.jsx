
import { Routes, Route, Navigate } from "react-router-dom";

// Import all application pages
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import ManagerInstructions from "./pages/ManagerInstructions";
import GuardianEngine from "./pages/GuardianEngine";
import Approvals from "./pages/Approvals";
import RecoveryLogs from "./pages/RecoveryLogs";

// Import dashboard layout
import DashboardLayout from "./layouts/DashboardLayout";

function App() {
  return (
    <Routes>

      {/* Login Page */}
      <Route path="/login" element={<Login />} />

      {/* Pages inside the dashboard layout */}
      <Route element={<DashboardLayout />}>

        <Route
          path="/dashboard"
          element={<Dashboard />}
        />

        <Route
          path="/manager-instructions"
          element={<ManagerInstructions />}
        />

        <Route
          path="/guardian-engine"
          element={<GuardianEngine />}
        />

        <Route
          path="/approvals"
          element={<Approvals />}
        />

        <Route
          path="/recovery-logs"
          element={<RecoveryLogs />}
        />

      </Route>

      {/* Default page */}
      <Route
        path="/"
        element={<Navigate to="/login" replace />}
      />

      {/* Invalid URL */}
      <Route
        path="*"
        element={<Navigate to="/login" replace />}
      />

    </Routes>
  );
}

export default App;
