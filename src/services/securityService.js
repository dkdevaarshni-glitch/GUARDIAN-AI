
import api from "./api";

// ==========================================
// 1. DASHBOARD SERVICES
// ==========================================

// Fetch dashboard statistics
const getDashboardStats = async () => {
  const response = await api.get("/dashboard/stats");
  return response.data;
};

// Fetch recent agent activities
const getRecentActivities = async () => {
  const response = await api.get("/dashboard/activities");
  return response.data;
};


// ==========================================
// 2. MANAGER INSTRUCTION SERVICES
// ==========================================

// Fetch all manager instructions
const getManagerInstructions = async () => {
  const response = await api.get("/manager-instructions");
  return response.data;
};

// Submit a new manager instruction
const createManagerInstruction = async (instructionData) => {
  const response = await api.post(
    "/manager-instructions",
    instructionData
  );

  return response.data;
};

// Fetch a specific instruction
const getManagerInstructionById = async (instructionId) => {
  const response = await api.get(
    `/manager-instructions/${instructionId}`
  );

  return response.data;
};


// ==========================================
// 3. GUARDIAN SECURITY ENGINE SERVICES
// ==========================================

// Fetch security analysis records
const getSecurityEvents = async () => {
  const response = await api.get("/guardian/events");
  return response.data;
};

// Fetch details of a specific security event
const getSecurityEventById = async (eventId) => {
  const response = await api.get(
    `/guardian/events/${eventId}`
  );

  return response.data;
};

// Submit a proposed operation for security review
const submitAgentRequest = async (requestData) => {
  const response = await api.post(
    "/agent/requests",
    requestData
  );

  return response.data;
};


// ==========================================
// 4. HUMAN APPROVAL SERVICES
// ==========================================

// Fetch pending approval requests
const getPendingApprovals = async () => {
  const response = await api.get("/approvals/pending");
  return response.data;
};

// Fetch all approval records
const getAllApprovals = async () => {
  const response = await api.get("/approvals");
  return response.data;
};

// Submit an approval decision
const submitApprovalDecision = async (approvalData) => {
  const response = await api.post(
    "/approvals/decision",
    approvalData
  );

  return response.data;
};


// ==========================================
// 5. AUDIT LOG SERVICES
// ==========================================

// Fetch audit logs
const getAuditLogs = async (filters = {}) => {
  const response = await api.get("/audit-logs", {
    params: filters,
  });

  return response.data;
};


// ==========================================
// 6. RECOVERY SERVICES
// ==========================================

// Fetch recovery status
const getRecoveryStatus = async () => {
  const response = await api.get("/recovery/status");
  return response.data;
};

// Fetch recovery checkpoints
const getRecoveryCheckpoints = async () => {
  const response = await api.get("/recovery/checkpoints");
  return response.data;
};


// ==========================================
// EXPORT ALL SECURITY SERVICES
// ==========================================

const securityService = {
  // Dashboard
  getDashboardStats,
  getRecentActivities,

  // Manager instructions
  getManagerInstructions,
  createManagerInstruction,
  getManagerInstructionById,

  // Guardian engine
  getSecurityEvents,
  getSecurityEventById,
  submitAgentRequest,

  // Human approvals
  getPendingApprovals,
  getAllApprovals,
  submitApprovalDecision,

  // Audit logs
  getAuditLogs,

  // Recovery
  getRecoveryStatus,
  getRecoveryCheckpoints,
};

export default securityService;
