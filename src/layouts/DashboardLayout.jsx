
import { Outlet } from "react-router-dom";

import Sidebar from "../components/Sidebar";
import Navbar from "../components/Navbar";

function DashboardLayout() {
  return (
    <div className="app-container">
      {/* Left navigation sidebar */}
      <Sidebar />

      {/* Main dashboard section */}
      <div className="main-content">
        {/* Top navigation bar */}
        <Navbar />

        {/* The selected page appears here */}
        <main className="page-container">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export default DashboardLayout;
