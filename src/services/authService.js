
import api from "./api";

// Login administrator
const login = async (email, password) => {
  try {
    const response = await api.post("/auth/login", {
      email,
      password,
    });

    const token = response.data.token;

    if (!token) {
      throw new Error("Authentication token was not received.");
    }

    // Store the authentication token for the current browser session.
    sessionStorage.setItem("authToken", token);

    return response.data;
  } catch (error) {
    console.error("Login failed:", error);
    throw error;
  }
};

// Logout administrator
const logout = () => {
  sessionStorage.removeItem("authToken");
};

// Check authentication status
const isAuthenticated = () => {
  return Boolean(sessionStorage.getItem("authToken"));
};

// Get current administrator profile
const getCurrentUser = async () => {
  try {
    const response = await api.get("/auth/me");
    return response.data;
  } catch (error) {
    console.error("Unable to fetch administrator details:", error);
    throw error;
  }
};

// Export authentication functions
const authService = {
  login,
  logout,
  isAuthenticated,
  getCurrentUser,
};

export default authService;
