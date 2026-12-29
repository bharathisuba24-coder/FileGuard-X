import React, { useState, useEffect, useCallback, useMemo } from "react";

import {
  LayoutDashboard,
  Monitor,
  FolderCheck,
  ShieldAlert,
  Activity,
  Settings,
  RefreshCw,
  Wifi,
  WifiOff,
  ShieldCheck,
  FileText,
  Server,
  Menu,
  X,
  ChevronRight,
  AlertTriangle,
  Database,
  Cpu,
  Search,
  CheckCircle,
  ShieldX,
  Plus,
  Fingerprint,
  Clock,
  Lock,
} from "lucide-react";

import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";

const API_URL = "https://fileguard-x.onrender.com";
const navigation = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "endpoints", label: "Endpoints", icon: Monitor },
  { id: "integrity", label: "File Integrity", icon: FolderCheck },
  { id: "events", label: "Security Events", icon: ShieldAlert },
  { id: "activity", label: "Activity", icon: Activity },
  { id: "settings", label: "Settings", icon: Settings },
];

const initialDashboard = {
  connected_endpoints: 0,
  total_endpoints: 0,
  protected_files: 0,
  security_events: 0,
};

function getArray(data, key) {
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data[key])) return data[key];
  return [];
}

function formatDate(value) {
  if (!value) return "Not available";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "Not available"
    : date.toLocaleString();
}

function getFileName(path) {
  return path ? path.split(/[\\/]/).pop() : "Unknown file";
}

function isValidEvent(event) {
  if (!event || typeof event !== "object") return false;

  const type = String(event.event_type || "").trim();
  const timestamp = new Date(event.timestamp).getTime();

  return (
    type !== "" &&
    type.toLowerCase() !== "string" &&
    String(event.file_path || "").toLowerCase() !== "string" &&
    Number.isFinite(timestamp)
  );
}

function getSeverity(event) {
  const type = String(event.event_type || "").toUpperCase();

  if (
    type.includes("TAMPER") ||
    type.includes("DELETE") ||
    type.includes("MODIFY") ||
    type.includes("MISSING")
  ) return "HIGH";

  if (
    type.includes("CREATE") ||
    type.includes("MOVE") ||
    type.includes("RESET") ||
    type.includes("RESTORED")
  ) return "MEDIUM";

  return "LOW";
}

export default function App() {
  const [page, setPage] = useState("overview");

  const [dashboard, setDashboard] = useState(initialDashboard);
  const [events, setEvents] = useState([]);
  const [files, setFiles] = useState([]);
  const [endpoints, setEndpoints] = useState([]);

  const [connected, setConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [filePath, setFilePath] = useState("");
  const [busy, setBusy] = useState(false);

  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("success");

  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");

  const [mobileOpen, setMobileOpen] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);

  const showMessage = (text, type = "success") => {
    setMessage(text);
    setMessageType(type);

    window.setTimeout(() => {
      setMessage("");
    }, 4000);
  };

  // Common API request function
  const request = async (path, options = {}) => {
    const response = await fetch(`${API_URL}${path}`, {
      ...options,
      headers: {
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(options.headers || {}),
      },
    });

    const responseText = await response.text();

    let data = {};

    try {
      data = responseText ? JSON.parse(responseText) : {};
    } catch {
      data = { message: responseText };
    }

    if (!response.ok) {
      let errorMessage = data.message || `HTTP Error ${response.status}`;

      if (Array.isArray(data.detail)) {
        errorMessage = data.detail
          .map((item) => item.msg || "Validation error")
          .join(", ");
      } else if (typeof data.detail === "string") {
        errorMessage = data.detail;
      }

      throw new Error(errorMessage);
    }

    return data;
  };

  // Load all backend information
  const refreshData = useCallback(async (silent = false) => {
    if (!silent) setRefreshing(true);

    try {
      const [
        dashboardData,
        eventsData,
        filesData,
        endpointsData,
      ] = await Promise.all([
        request("/api/dashboard"),
        request("/api/events"),
        request("/api/protected-files"),
        request("/api/endpoints"),
      ]);

      setDashboard({
        ...initialDashboard,
        ...(dashboardData || {}),
      });

      const validEvents = getArray(eventsData, "events")
        .filter(isValidEvent);

      setEvents(validEvents);

      setFiles(getArray(filesData, "files"));

      setEndpoints(getArray(endpointsData, "endpoints"));

      setConnected(true);
      setUpdatedAt(new Date());

    } catch (error) {
      console.error("Backend connection error:", error);

      setConnected(false);

      if (!silent) {
        showMessage(
          "Backend connection failed. Check whether FastAPI is running.",
          "error"
        );
      }

    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  // Initial load and automatic refresh
  useEffect(() => {
    refreshData();

    const interval = window.setInterval(() => {
      refreshData(true);
    }, 10000);

    return () => window.clearInterval(interval);
  }, [refreshData]);

  // Register protected file
  const registerFile = async (event) => {
    event.preventDefault();

    const path = filePath.trim();

    if (!path) {
      showMessage("Please enter a file path.", "error");
      return;
    }

    setBusy(true);

    try {
      const result = await request(
        `/api/protected-files/register?file_path=${encodeURIComponent(path)}`,
        {
          method: "POST",
        }
      );

      showMessage(
        result.message || "File registered successfully."
      );

      setFilePath("");

      await refreshData(true);

    } catch (error) {
      showMessage(error.message, "error");

    } finally {
      setBusy(false);
    }
  };

  // Verify protected file using its database ID
  const verifyFile = async (file) => {
    if (!file || !file.id) {
      showMessage("File ID is missing.", "error");
      return;
    }

    setBusy(true);

    try {
      const result = await request(
        `/api/protected-files/verify?file_id=${encodeURIComponent(file.id)}`,
        {
          method: "POST",
        }
      );

      await refreshData(true);

      if (result.status === "TAMPERED") {
        showMessage(
          `WARNING: ${getFileName(file.file_path)} has been modified!`,
          "error"
        );
      } else if (result.status === "MISSING") {
        showMessage(
          `WARNING: ${getFileName(file.file_path)} is missing!`,
          "error"
        );
      } else {
        showMessage(
          result.message || "File integrity verified successfully."
        );
      }

    } catch (error) {
      showMessage(error.message, "error");
      await refreshData(true);

    } finally {
      setBusy(false);
    }
  };

const downloadSecurityReport = () => {
  const escapeHtml = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (char) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    })[char]);

  const reportDate = new Date().toLocaleString();

  const protectedCount = files.filter(
    (file) => file.status === "PROTECTED"
  ).length;

  const tamperedCount = files.filter(
    (file) => file.status === "TAMPERED"
  ).length;

  const onlineCount = endpoints.filter(
    (endpoint) => endpoint.status === "ONLINE"
  ).length;

  const fileRows = files.map((file) => `
    <tr>
      <td>${escapeHtml(file.file_name || file.filename || file.file_path)}</td>
      <td>${escapeHtml(file.status)}</td>
      <td>${escapeHtml(file.sha256 || file.file_hash || "N/A")}</td>
    </tr>
  `).join("");

  const endpointRows = endpoints.map((endpoint) => `
    <tr>
      <td>${escapeHtml(endpoint.device_name || endpoint.name || "Unknown")}</td>
      <td>${escapeHtml(endpoint.os || "N/A")}</td>
      <td>${escapeHtml(endpoint.status || "N/A")}</td>
    </tr>
  `).join("");

  const eventRows = events.map((event) => `
    <tr>
      <td>${escapeHtml(event.event_type || event.type || "Event")}</td>
      <td>${escapeHtml(event.severity || "N/A")}</td>
      <td>${escapeHtml(event.description || event.message || "N/A")}</td>
      <td>${escapeHtml(event.timestamp || event.created_at || "N/A")}</td>
    </tr>
  `).join("");

  const html = `
  <!DOCTYPE html>
  <html>
  <head>
    <meta charset="UTF-8">
    <title>FileGuard X Security Report</title>
    <style>
      body {
        font-family: Arial, sans-serif;
        padding: 30px;
        color: #172033;
      }
      h1 { color: #087eaa; }
      h2 {
        margin-top: 30px;
        border-bottom: 2px solid #087eaa;
        padding-bottom: 8px;
      }
      .cards {
        display: flex;
        flex-wrap: wrap;
        gap: 15px;
      }
      .card {
        border: 1px solid #d5dee8;
        padding: 18px;
        border-radius: 8px;
        min-width: 140px;
      }
      .number {
        font-size: 25px;
        font-weight: bold;
        color: #087eaa;
      }
      table {
        width: 100%;
        border-collapse: collapse;
        margin-top: 15px;
      }
      th, td {
        border: 1px solid #d5dee8;
        padding: 10px;
        text-align: left;
        overflow-wrap: anywhere;
      }
      th { background: #eaf4f8; }
      button {
        background: #087eaa;
        color: white;
        padding: 12px 20px;
        border: none;
        border-radius: 6px;
        cursor: pointer;
      }
      @media print {
        button { display: none; }
        body { padding: 0; }
      }
    </style>
  </head>
  <body>
    <h1>FILEGUARD X</h1>
    <h3>Endpoint Security – Security Assessment Report</h3>
    <p>Generated: ${escapeHtml(reportDate)}</p>

    <button onclick="window.print()">Print / Save as PDF</button>

    <h2>Security Summary</h2>
    <div class="cards">
      <div class="card">
        <div>Total Protected Files</div>
        <div class="number">${files.length}</div>
      </div>
      <div class="card">
        <div>Clean Files</div>
        <div class="number">${protectedCount}</div>
      </div>
      <div class="card">
        <div>Tampered Files</div>
        <div class="number">${tamperedCount}</div>
      </div>
      <div class="card">
        <div>Online Endpoints</div>
        <div class="number">${onlineCount}</div>
      </div>
      <div class="card">
        <div>Security Events</div>
        <div class="number">${events.length}</div>
      </div>
    </div>

    <h2>Protected File Inventory</h2>
    <table>
      <tr><th>File</th><th>Status</th><th>SHA-256</th></tr>
      ${fileRows || "<tr><td colspan='3'>No files registered</td></tr>"}
    </table>

    <h2>Endpoint Inventory</h2>
    <table>
      <tr><th>Device</th><th>Operating System</th><th>Status</th></tr>
      ${endpointRows || "<tr><td colspan='3'>No endpoints registered</td></tr>"}
    </table>

    <h2>Security Event History</h2>
    <table>
      <tr>
        <th>Event</th>
        <th>Severity</th>
        <th>Description</th>
        <th>Timestamp</th>
      </tr>
      ${eventRows || "<tr><td colspan='4'>No events recorded</td></tr>"}
    </table>

    <p>Generated by FileGuard X Endpoint Security Monitoring System.</p>
  </body>
  </html>`;

  const blob = new Blob([html], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = `FileGuardX_Security_Report_${new Date()
    .toISOString().slice(0, 10)}.html`;

  document.body.appendChild(link);
  link.click();
  link.remove();

  setTimeout(() => URL.revokeObjectURL(url), 1000);

  showMessage("Security report generated successfully.");
};

  // Endpoint calculations
  const onlineEndpoints = endpoints.filter(
    (endpoint) => endpoint.status === "ONLINE"
  ).length;

  const offlineEndpoints = endpoints.length - onlineEndpoints;

  // File integrity calculations
  const protectedCount = files.filter(
    (file) => file.status === "PROTECTED"
  ).length;

  const alertCount = files.filter(
    (file) =>
      ["TAMPERED", "MISSING"].includes(
        String(file.status || "").toUpperCase()
      )
  ).length;

  // Event filtering
  const filteredEvents = useMemo(() => {
    return events.filter((event) => {
      const severity = getSeverity(event);

      const matchesSeverity =
        severityFilter === "ALL" ||
        severityFilter === severity;

      const content = [
        event.event_type,
        event.file_path,
        event.timestamp,
      ].join(" ").toLowerCase();

      return (
        matchesSeverity &&
        content.includes(search.toLowerCase())
      );
    });
  }, [events, search, severityFilter]);

  // Chart data
  const chartData = useMemo(() => {
    const grouped = {};

    events.forEach((event) => {
      const timestamp = new Date(event.timestamp);

      if (Number.isNaN(timestamp.getTime())) return;

      const date = timestamp.toLocaleDateString();

      grouped[date] = (grouped[date] || 0) + 1;
    });

    const result = Object.entries(grouped)
      .map(([date, count]) => ({ date, count }))
      .slice(-7);

    return result.length
      ? result
      : [{ date: "Today", count: 0 }];
  }, [events]);

  const currentPage = navigation.find(
    (item) => item.id === page
  );

  // Reusable statistic card
  const StatCard = ({
    title,
    value,
    description,
    icon: Icon,
    color,
  }) => (
    <div className="stat-card">
      <div className="stat-top">
        <span>{title}</span>

        <div className={`stat-icon ${color}`}>
          <Icon size={20} />
        </div>
      </div>

      <div className="stat-number">{value ?? 0}</div>

      <div className="stat-description">
        {description}
      </div>
    </div>
  );

  // Reusable section heading
  const SectionHeader = ({ title, description }) => (
    <div className="section-header">
      <div>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>

      <button
        className="secondary-button"
        onClick={() => refreshData()}
        disabled={refreshing}
      >
        <RefreshCw
          size={16}
          className={refreshing ? "spin" : ""}
        />
        Refresh
      </button>
    </div>
  );

  // Reusable event table
  const EventTable = ({ data }) => (
    <div className="table-container">
      {data.length === 0 ? (
        <div className="empty-state">
          <ShieldCheck size={35} />
          <h3>No security events</h3>
          <p>Detected events will appear here.</p>
        </div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Event</th>
              <th>File / Location</th>
              <th>Severity</th>
              <th>Timestamp</th>
            </tr>
          </thead>

          <tbody>
            {data.map((event, index) => {
              const severity = getSeverity(event);

              return (
                <tr key={event.id || index}>
                  <td>
                    <div className="event-name">
                      <ShieldAlert size={16} />
                      {event.event_type || "Unknown"}
                    </div>
                  </td>

                  <td className="path-cell">
                    {event.file_path || "N/A"}
                  </td>

                  <td>
                    <span className={`status-badge ${severity.toLowerCase()}`}>
                      {severity}
                    </span>
                  </td>

                  <td>{formatDate(event.timestamp)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );

  // OVERVIEW PAGE
  const renderOverview = () => (
    <>
      <SectionHeader
        title="Security Overview"
        description="Monitor your endpoints, file integrity and security activity."
      />

<div style={{
  display: "flex",
  justifyContent: "flex-end",
  marginBottom: 18
}}>
  <button
    className="primary-button"
    onClick={downloadSecurityReport}
    disabled={!connected}
  >
    <FileText size={16} />
    Generate Security Report
  </button>
</div>


      <div className="stats-grid">
        <StatCard
          title="Connected Endpoints"
          value={onlineEndpoints}
          description={`${offlineEndpoints} offline devices`}
          icon={Monitor}
          color="blue"
        />

        <StatCard
          title="Protected Files"
          value={protectedCount}
          description="Files with matching saved baselines"
          icon={FolderCheck}
          color="green"
        />

        <StatCard
          title="Security Events"
          value={events.length}
          description="Recorded security activity"
          icon={ShieldAlert}
          color="orange"
        />

        <StatCard
          title="Integrity Alerts"
          value={alertCount}
          description="Tampered or missing files"
          icon={AlertTriangle}
          color="red"
        />
      </div>

      <div className="overview-grid">
        <div className="panel">
          <div className="panel-heading">
            <div>
              <h3>Security Activity</h3>
              <p>Recorded events over time</p>
            </div>

            <Activity size={19} />
          </div>

          <div className="chart-area">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <defs>
                  <linearGradient
                    id="eventGradient"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop
                      offset="5%"
                      stopColor="#38bdf8"
                      stopOpacity={0.3}
                    />
                    <stop
                      offset="95%"
                      stopColor="#38bdf8"
                      stopOpacity={0}
                    />
                  </linearGradient>
                </defs>

                <CartesianGrid
                  stroke="#243449"
                  strokeDasharray="4 4"
                />

                <XAxis
                  dataKey="date"
                  stroke="#8b9bb0"
                  fontSize={11}
                />

                <YAxis
                  stroke="#8b9bb0"
                  fontSize={11}
                  allowDecimals={false}
                />

                <Tooltip
                  contentStyle={{
                    background: "#101d2e",
                    border: "1px solid #263b55",
                    borderRadius: 8,
                    color: "#ffffff",
                  }}
                />

                <Area
                  type="monotone"
                  dataKey="count"
                  stroke="#38bdf8"
                  strokeWidth={2}
                  fill="url(#eventGradient)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel">
          <div className="panel-heading">
            <div>
              <h3>System Status</h3>
              <p>Backend connection status</p>
            </div>

            <Server size={19} />
          </div>

          <div className="system-row">
            <Database size={19} />

            <div>
              <strong>Backend API</strong>
              <p>FastAPI service</p>
            </div>

            <span className={`status-badge ${connected ? "online" : "offline"}`}>
              {connected ? "CONNECTED" : "OFFLINE"}
            </span>
          </div>

          <div className="system-row">
            <Monitor size={19} />

            <div>
              <strong>Endpoint Agent</strong>
              <p>Device heartbeat</p>
            </div>

            <span className={`status-badge ${onlineEndpoints ? "online" : "offline"}`}>
              {onlineEndpoints} ONLINE
            </span>
          </div>

          <div className="system-row">
            <FolderCheck size={19} />

            <div>
              <strong>File Monitoring</strong>
              <p>Protected file records</p>
            </div>

            <span className="status-badge protected">
              {files.length} FILES
            </span>
          </div>

          <div className="last-updated">
            <Clock size={14} />
            Last updated:{" "}
            {updatedAt
              ? updatedAt.toLocaleTimeString()
              : "Waiting"}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Recent Security Events</h3>
            <p>Latest recorded activity</p>
          </div>

          <button
            className="text-button"
            onClick={() => setPage("events")}
          >
            View all <ChevronRight size={15} />
          </button>
        </div>

        <EventTable data={events.slice(0, 5)} />
      </div>
    </>
  );

  // ENDPOINTS PAGE
  const renderEndpoints = () => (
    <>
      <SectionHeader
        title="Connected Endpoints"
        description="View registered devices and monitor their heartbeat status."
      />

      <div className="stats-grid three">
        <StatCard
          title="Total Endpoints"
          value={endpoints.length}
          description="Registered devices"
          icon={Monitor}
          color="blue"
        />

        <StatCard
          title="Online"
          value={onlineEndpoints}
          description="Recently active devices"
          icon={Wifi}
          color="green"
        />

        <StatCard
          title="Offline"
          value={offlineEndpoints}
          description="No recent heartbeat"
          icon={WifiOff}
          color="red"
        />
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Endpoint Inventory</h3>
            <p>Registered devices and their current status</p>
          </div>

          <Monitor size={19} />
        </div>

        {endpoints.length === 0 ? (
          <div className="empty-state">
            <Monitor size={35} />
            <h3>No endpoints registered</h3>
            <p>Register an endpoint through the backend API.</p>
          </div>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Device Name</th>
                  <th>Device ID</th>
                  <th>Operating System</th>
                  <th>IP Address</th>
                  <th>Last Seen</th>
                  <th>Status</th>
                </tr>
              </thead>

              <tbody>
                {endpoints.map((endpoint, index) => (
                  <tr key={endpoint.id || endpoint.device_id || index}>
                    <td>{endpoint.device_name || "Unknown"}</td>

                    <td className="path-cell">
                      {endpoint.device_id || "N/A"}
                    </td>

                    <td>{endpoint.operating_system || "N/A"}</td>

                    <td>{endpoint.ip_address || "N/A"}</td>

                    <td>{formatDate(endpoint.last_seen)}</td>

                    <td>
                      <span className={`status-badge ${
                        endpoint.status === "ONLINE"
                          ? "online"
                          : "offline"
                      }`}>
                        {endpoint.status || "UNKNOWN"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );

  // FILE INTEGRITY PAGE
  const renderIntegrity = () => (
    <>
      <SectionHeader
        title="File Integrity"
        description="Register files, verify SHA-256 hashes and detect tampering."
      />

      <div className="stats-grid three">
        <StatCard
          title="Registered Files"
          value={files.length}
          description="Saved baseline records"
          icon={FileText}
          color="blue"
        />

        <StatCard
          title="Protected Files"
          value={protectedCount}
          description="Matching original hashes"
          icon={ShieldCheck}
          color="green"
        />

        <StatCard
          title="Integrity Alerts"
          value={alertCount}
          description="Tampered or missing files"
          icon={ShieldX}
          color="red"
        />
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Register Protected File</h3>
            <p>Add a file to SHA-256 integrity monitoring.</p>
          </div>

          <Plus size={19} />
        </div>

        <form className="register-form" onSubmit={registerFile}>
          <div className="input-group">
            <label htmlFor="filePath">File Path</label>

            <input
              id="filePath"
              value={filePath}
              onChange={(event) => setFilePath(event.target.value)}
              placeholder="C:\FileGuardX\backend\protected_files\sample.txt"
            />
          </div>

          <button
            className="primary-button"
            type="submit"
            disabled={busy || !connected}
          >
            <Plus size={16} />
            {busy ? "Processing..." : "Register File"}
          </button>
        </form>

        <p className="helper-text">
          <Lock size={13} />
          The backend saves the original SHA-256 hash as the baseline.
        </p>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Protected Files</h3>
            <p>Registered files and integrity verification</p>
          </div>

          <Fingerprint size={20} />
        </div>

        {files.length === 0 ? (
          <div className="empty-state">
            <FolderCheck size={35} />
            <h3>No protected files</h3>
            <p>Register a file above to start monitoring.</p>
          </div>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>File Name</th>
                  <th>File Path</th>
                  <th>SHA-256 Baseline</th>
                  <th>Status</th>
                  <th>Last Verified</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {files.map((file, index) => (
                  <tr key={file.id || file.file_path || index}>
                    <td>{getFileName(file.file_path)}</td>

                    <td className="path-cell">
                      {file.file_path}
                    </td>

                    <td className="hash-cell">
                      {file.original_hash || "N/A"}
                    </td>

                    <td>
                      <span className={`status-badge ${
                        String(file.status || "").toLowerCase()
                      }`}>
                        {file.status || "UNKNOWN"}
                      </span>
                    </td>

                    <td>{formatDate(file.last_verified)}</td>

                    <td>
                      <button
                        className="verify-button"
                        disabled={busy || !file.id}
                        onClick={() => verifyFile(file)}
                      >
                        <ShieldCheck size={15} />
                        Verify
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );

  // SECURITY EVENTS PAGE
  const renderEvents = () => (
    <>
      <SectionHeader
        title="Security Events"
        description="Review file changes and detected security events."
      />

      <div className="stats-grid three">
        <StatCard
          title="Total Events"
          value={events.length}
          description="Valid recorded events"
          icon={Activity}
          color="blue"
        />

        <StatCard
          title="High Severity"
          value={events.filter(
            (event) => getSeverity(event) === "HIGH"
          ).length}
          description="Important security events"
          icon={AlertTriangle}
          color="red"
        />

        <StatCard
          title="Medium Severity"
          value={events.filter(
            (event) => getSeverity(event) === "MEDIUM"
          ).length}
          description="Events requiring review"
          icon={ShieldAlert}
          color="orange"
        />
      </div>

      <div className="panel">
        <div className="filter-row">
          <div className="search-box">
            <Search size={17} />

            <input
              placeholder="Search events or file paths..."
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>

          <select
            value={severityFilter}
            onChange={(event) => setSeverityFilter(event.target.value)}
          >
            <option value="ALL">All Severity</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>

        <EventTable data={filteredEvents} />
      </div>
    </>
  );

  // ALERT MANAGEMENT PAGE
  const renderAlerts = () => {
    const alerts = events.filter(
      (event) => getSeverity(event) === "HIGH" ||
                 getSeverity(event) === "MEDIUM"
    );

    return (
      <>
        <SectionHeader
          title="Alert Management"
          description="Monitor and review detected security alerts."
        />

        <div className="stats-grid three">
          <StatCard
            title="Total Alerts"
            value={alerts.length}
            description="Alerts requiring review"
            icon={ShieldAlert}
            color="blue"
          />

          <StatCard
            title="High Priority"
            value={alerts.filter(
              (event) => getSeverity(event) === "HIGH"
            ).length}
            description="Critical security alerts"
            icon={AlertTriangle}
            color="red"
          />

          <StatCard
            title="Medium Priority"
            value={alerts.filter(
              (event) => getSeverity(event) === "MEDIUM"
            ).length}
            description="Alerts to review"
            icon={Activity}
            color="orange"
          />
        </div>

        <div className="panel">
          <div className="panel-heading">
            <div>
              <h3>Security Alerts</h3>
              <p>High and medium severity events</p>
            </div>
            <ShieldAlert size={20} />
          </div>

          {alerts.length === 0 ? (
            <div className="empty-state">
              <ShieldCheck size={35} />
              <h3>No active alerts</h3>
              <p>No high or medium severity events found.</p>
            </div>
          ) : (
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Severity</th>
                    <th>File / Resource</th>
                    <th>Detected At</th>
                  </tr>
                </thead>

                <tbody>
                  {alerts.map((event, index) => {
                    const severity = getSeverity(event);

                    return (
                      <tr key={event.id || index}>
                        <td>
                          <strong>
                            {event.event_type || "Security Event"}
                          </strong>
                        </td>

                        <td>
                          <span className={`status-badge ${
                            severity === "HIGH" ? "danger" : "warning"
                          }`}>
                            {severity}
                          </span>
                        </td>

                        <td>
                          {event.file_path || "System event"}
                        </td>

                        <td>
                          {formatDate(event.timestamp)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </>
    );
  };

  // ACTIVITY PAGE
  const renderActivity = () => (
    <>
      <SectionHeader
        title="Activity"
        description="Review the latest activities recorded by FileGuard X."
      />

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Activity Timeline</h3>
            <p>Latest recorded system events</p>
          </div>

          <Clock size={19} />
        </div>

        {events.length === 0 ? (
          <div className="empty-state">
            <Activity size={35} />
            <h3>No activity recorded</h3>
            <p>System events will appear here when received.</p>
          </div>
        ) : (
          <div className="timeline">
            {events.map((event, index) => (
              <div className="timeline-item" key={event.id || index}>
                <div className="timeline-dot">
                  <Activity size={14} />
                </div>

                <div className="timeline-content">
                  <strong>{event.event_type || "System Event"}</strong>

                  <p>
                    {event.file_path || "No file path available"}
                  </p>

                  <span>{formatDate(event.timestamp)}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );

  // SETTINGS PAGE
  const renderSettings = () => (
    <>
      <SectionHeader
        title="Settings"
        description="View FileGuard X system configuration."
      />

      <div className="settings-grid">
        <div className="panel setting-card">
          <Server size={23} />

          <h3>Backend Configuration</h3>
          <p>FastAPI server connection</p>

          <div className="setting-detail">
            <span>API URL</span>
            <code>{API_URL}</code>
          </div>

          <div className="setting-detail">
            <span>Connection</span>
            <strong>
              {connected ? "CONNECTED" : "DISCONNECTED"}
            </strong>
          </div>
        </div>

        <div className="panel setting-card">
          <Database size={23} />

          <h3>Database</h3>
          <p>Local SQLite storage</p>

          <div className="setting-detail">
            <span>Database Type</span>
            <strong>SQLite</strong>
          </div>

          <div className="setting-detail">
            <span>Database File</span>
            <strong>fileguardx.db</strong>
          </div>
        </div>

        <div className="panel setting-card">
          <Fingerprint size={23} />

          <h3>Integrity Protection</h3>
          <p>File hash verification</p>

          <div className="setting-detail">
            <span>Hash Algorithm</span>
            <strong>SHA-256</strong>
          </div>

          <div className="setting-detail">
            <span>Protected Files</span>
            <strong>{files.length}</strong>
          </div>
        </div>

        <div className="panel setting-card">
          <Cpu size={23} />

          <h3>Endpoint Monitoring</h3>
          <p>Endpoint heartbeat service</p>

          <div className="setting-detail">
            <span>Heartbeat Interval</span>
            <strong>20 seconds</strong>
          </div>

          <div className="setting-detail">
            <span>Online Devices</span>
            <strong>{onlineEndpoints}</strong>
          </div>
        </div>
      </div>

      <div className="panel">
        <h3>About FileGuard X</h3>

        <p className="about-text">
          FileGuard X is an endpoint file integrity and security monitoring
          prototype. It uses SHA-256 hashing, endpoint heartbeat monitoring,
          automatic file change detection, a FastAPI backend and a React
          dashboard.
        </p>

        <span className="version-label">
          FILEGUARD X · VERSION 1.3.0
        </span>
      </div>
    </>
  );

  // PAGE ROUTING
  const renderPage = () => {
    switch (page) {
      case "overview":
        return renderOverview();

      case "endpoints":
        return renderEndpoints();

      case "integrity":
        return renderIntegrity();

      case "events":
        return renderEvents();

      case "activity":
        return renderActivity();

      case "settings":
        return renderSettings();

      default:
        return renderOverview();
    }
  };

  return (
    <div className="app-shell">

      {mobileOpen && (
        <div
          className="mobile-overlay"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside className={`sidebar ${mobileOpen ? "sidebar-open" : ""}`}>

        <div className="brand">
          <div className="brand-logo">
            <ShieldCheck size={25} />
          </div>

          <div>
            <h1>FileGuard X</h1>
            <span>ENDPOINT SECURITY</span>
          </div>

          <button
            className="mobile-close"
            onClick={() => setMobileOpen(false)}
          >
            <X size={20} />
          </button>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav className="navigation">
          {navigation.map((item) => {
            const Icon = item.icon;

            return (
              <button
                key={item.id}
                className={`nav-item ${page === item.id ? "active" : ""}`}
                onClick={() => {
                  setPage(item.id);
                  setMobileOpen(false);
                }}
              >
                <Icon size={19} />

                <span>{item.label}</span>

                {page === item.id && (
                  <ChevronRight size={16} />
                )}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="protection-card">
            <ShieldCheck size={20} />

            <div>
              <strong>Security Protected</strong>
              <span>Monitoring service</span>
            </div>

            <span className={`live-dot ${connected ? "" : "inactive"}`} />
          </div>

          <div className="profile">
            <div className="profile-avatar">FG</div>

            <div className="profile-info">
              <strong>Administrator</strong>
              <span>Security Admin</span>
            </div>

            <Settings size={17} />
          </div>
        </div>
      </aside>

      <main className="main-area">

        <header className="topbar">
          <div className="topbar-left">
            <button
              className="menu-button"
              onClick={() => setMobileOpen(true)}
            >
              <Menu size={21} />
            </button>

            <div className="breadcrumb">
              <span>Workspace</span>
              <ChevronRight size={14} />
              <strong>{currentPage?.label || "Overview"}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <div className={`connection-indicator ${connected ? "connected" : ""}`}>
              <span className="connection-dot" />

              {connected
                ? "API Connected"
                : "API Disconnected"}
            </div>

            <div className="top-avatar">FG</div>
          </div>
        </header>

        <div className="page-content">

          <div className="page-eyebrow">
            <span>FG</span>
            <span>SECURITY CONTROL CENTER</span>
          </div>

          {message && (
            <div className={`toast ${messageType}`}>
              {messageType === "success"
                ? <CheckCircle size={17} />
                : <AlertTriangle size={17} />}

              <span>{message}</span>

              <button onClick={() => setMessage("")}>
                <X size={16} />
              </button>
            </div>
          )}

          {loading ? (
            <div className="loading-state">
              <RefreshCw className="spin" size={28} />
              <p>Connecting to FileGuard X backend...</p>
            </div>
          ) : (
            renderPage()
          )}

          <footer className="footer">
            <span>FileGuard X © 2026</span>
            <span>Endpoint File Integrity & Threat Monitoring</span>
          </footer>

        </div>
      </main>

      <style>{styles}</style>
    </div>
  );
}

const styles = `
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: #08111f;
  color: #e5edf7;
  font-family: Inter, sans-serif;
}

button, input, select {
  font-family: inherit;
}

button {
  cursor: pointer;
}

.app-shell {
  min-height: 100vh;
  display: flex;
  background: #08111f;
}

.sidebar {
  width: 255px;
  min-width: 255px;
  background: #0b1728;
  border-right: 1px solid #1d2b40;
  display: flex;
  flex-direction: column;
  min-height: 100vh;
  position: fixed;
  inset: 0 auto 0 0;
  z-index: 20;
}

.brand {
  height: 90px;
  display: flex;
  align-items: center;
  padding: 0 22px;
  gap: 12px;
  border-bottom: 1px solid #1d2b40;
}

.brand-logo {
  width: 42px;
  height: 42px;
  border-radius: 12px;
  display: grid;
  place-items: center;
  color: #62d7ef;
  background: #102e43;
  border: 1px solid #1c536c;
}

.brand h1 {
  font-size: 19px;
  margin: 0 0 5px;
  font-weight: 800;
}

.brand span {
  font-size: 9px;
  letter-spacing: 1.7px;
  color: #7890a9;
  font-weight: 700;
}

.mobile-close {
  display: none;
  margin-left: auto;
  background: transparent;
  border: 0;
  color: #a7b8cb;
}

.nav-label {
  padding: 27px 23px 12px;
  color: #667d98;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.5px;
}

.navigation {
  display: flex;
  flex-direction: column;
  padding: 0 12px;
  gap: 5px;
}

.nav-item {
  border: 0;
  background: transparent;
  color: #91a4bb;
  height: 46px;
  padding: 0 13px;
  border-radius: 8px;
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: 13px;
  text-align: left;
}

.nav-item:hover {
  background: #14263b;
  color: #e7f4ff;
}

.nav-item.active {
  color: #66d7ef;
  background: #112d42;
  border: 1px solid #19445d;
}

.nav-item svg:last-child {
  margin-left: auto;
}

.sidebar-bottom {
  margin-top: auto;
  padding: 15px;
}

.protection-card {
  padding: 13px 11px;
  background: #10283a;
  border: 1px solid #1c465b;
  border-radius: 9px;
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 17px;
  color: #4adea1;
}

.protection-card strong,
.protection-card span {
  display: block;
}

.protection-card strong {
  color: #e5edf7;
  font-size: 11px;
}

.protection-card div:nth-child(2) span {
  color: #7995a9;
  font-size: 10px;
  margin-top: 4px;
}

.live-dot {
  width: 7px;
  height: 7px;
  background: #4ade80;
  border-radius: 50%;
  margin-left: auto;
}

.live-dot.inactive {
  background: #f87171;
}

.profile {
  border-top: 1px solid #1d2b40;
  padding-top: 16px;
  display: flex;
  align-items: center;
  gap: 10px;
  color: #71879f;
}

.profile-avatar,
.top-avatar {
  width: 35px;
  height: 35px;
  display: grid;
  place-items: center;
  border-radius: 10px;
  background: #17364c;
  color: #75d8ec;
  font-size: 12px;
  font-weight: 800;
}

.profile-info {
  flex: 1;
}

.profile-info strong,
.profile-info span {
  display: block;
}

.profile-info strong {
  color: #dce8f4;
  font-size: 11px;
}

.profile-info span {
  color: #70869f;
  font-size: 10px;
  margin-top: 4px;
}

.main-area {
  margin-left: 255px;
  width: calc(100% - 255px);
  min-width: 0;
}

.topbar {
  height: 70px;
  border-bottom: 1px solid #1d2b40;
  background: #0b1728;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 34px;
}

.topbar-left,
.topbar-right,
.breadcrumb {
  display: flex;
  align-items: center;
}

.breadcrumb {
  gap: 10px;
  color: #71869f;
  font-size: 12px;
}

.breadcrumb strong {
  color: #e5edf7;
}

.topbar-right {
  gap: 20px;
}

.connection-indicator {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  color: #f87171;
}

.connection-indicator.connected {
  color: #4adea1;
}

.connection-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #f87171;
}

.connected .connection-dot {
  background: #4ade80;
}

.top-avatar {
  width: 33px;
  height: 33px;
}

.page-content {
  max-width: 1600px;
  margin: auto;
  padding: 29px 34px;
}

.page-eyebrow {
  display: flex;
  align-items: center;
  gap: 10px;
  color: #63849d;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.8px;
  margin-bottom: 13px;
}

.page-eyebrow span:first-child {
  background: #12334a;
  color: #62d7ef;
  border-radius: 5px;
  padding: 5px 7px;
}

.section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 15px;
  margin-bottom: 23px;
}

.section-header h2 {
  font-size: 25px;
  margin: 0 0 8px;
  letter-spacing: -.7px;
}

.section-header p {
  margin: 0;
  color: #8094ac;
  font-size: 12px;
  line-height: 1.6;
}

.secondary-button,
.primary-button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  border-radius: 7px;
  padding: 10px 14px;
  font-size: 11px;
  font-weight: 600;
}

.secondary-button {
  color: #b9cce0;
  background: #122238;
  border: 1px solid #2b405a;
}

.primary-button {
  color: #06131f;
  background: #62d7ef;
  border: 1px solid #62d7ef;
}

button:disabled {
  opacity: .5;
  cursor: not-allowed;
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 15px;
  margin-bottom: 20px;
}

.stats-grid.three {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.stat-card,
.panel {
  min-width: 0;
  background: #0e1c2e;
  border: 1px solid #1e3047;
  border-radius: 10px;
  padding: 19px;
}

.stat-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  color: #91a4ba;
  font-size: 11px;
}

.stat-icon {
  width: 37px;
  height: 37px;
  display: grid;
  place-items: center;
  border-radius: 9px;
}

.stat-icon.blue {
  color: #60c8f1;
  background: #102e48;
}

.stat-icon.green {
  color: #4adea1;
  background: #10372f;
}

.stat-icon.orange {
  color: #fbbf68;
  background: #3b2c1a;
}

.stat-icon.red {
  color: #fb8585;
  background: #3d222c;
}

.stat-number {
  font-size: 30px;
  font-weight: 800;
  margin-top: 14px;
}

.stat-description {
  font-size: 10px;
  color: #71869f;
  margin-top: 6px;
}

.overview-grid {
  display: grid;
  grid-template-columns: 1.6fr 1fr;
  gap: 17px;
  margin-bottom: 19px;
}

.panel {
  margin-bottom: 18px;
}

.panel-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 18px;
  color: #7e9ab3;
}

.panel-heading h3 {
  color: #e5edf7;
  font-size: 13px;
  margin: 0 0 6px;
}

.panel-heading p {
  color: #7b91a9;
  font-size: 10px;
  margin: 0;
}

.chart-area {
  height: 235px;
  width: 100%;
}

.system-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 13px 0;
  border-bottom: 1px solid #1c2d42;
  color: #65cde8;
}

.system-row div {
  flex: 1;
}

.system-row strong {
  font-size: 11px;
  color: #e5edf7;
}

.system-row p {
  color: #7c91a9;
  font-size: 10px;
  margin: 5px 0 0;
}

.status-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 5px;
  padding: 5px 7px;
  font-size: 9px;
  font-weight: 700;
  white-space: nowrap;
  background: #24344a;
  color: #b7c7d8;
}

.status-badge.online,
.status-badge.protected {
  color: #4adea1;
  background: #12362f;
}

.status-badge.offline,
.status-badge.tampered,
.status-badge.missing,
.status-badge.high {
  color: #fb8585;
  background: #3b222d;
}

.status-badge.medium {
  color: #fbbf68;
  background: #3b301e;
}

.status-badge.low {
  color: #7dd3fc;
  background: #153047;
}

.last-updated {
  display: flex;
  align-items: center;
  gap: 7px;
  color: #738aa2;
  font-size: 10px;
  margin-top: 16px;
}

.text-button {
  display: flex;
  align-items: center;
  gap: 4px;
  color: #64d3ed;
  background: transparent;
  border: 0;
  font-size: 10px;
  font-weight: 600;
}

.table-container {
  width: 100%;
  overflow-x: auto;
}

table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  min-width: 650px;
}

th {
  color: #71869f;
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: .6px;
  background: #101f32;
  padding: 12px;
}

td {
  padding: 13px 12px;
  border-bottom: 1px solid #1c2d42;
  color: #afc0d1;
  font-size: 10px;
  vertical-align: middle;
}

tbody tr:hover {
  background: #12243a;
}

.event-name {
  display: flex;
  align-items: center;
  gap: 9px;
  color: #d5e4f2;
}

.path-cell {
  max-width: 260px;
  overflow-wrap: anywhere;
  color: #8fa7bd;
}

.hash-cell {
  max-width: 150px;
  overflow-wrap: anywhere;
  color: #70d7e8;
  font-family: monospace;
  font-size: 9px;
}

.register-form {
  display: flex;
  align-items: end;
  gap: 12px;
}

.input-group {
  flex: 1;
}

.input-group label {
  display: block;
  color: #a4b7ca;
  font-size: 10px;
  margin-bottom: 8px;
  font-weight: 600;
}

.input-group input {
  width: 100%;
  height: 39px;
  padding: 0 12px;
  color: #e5edf7;
  background: #091625;
  border: 1px solid #2a4058;
  border-radius: 7px;
  outline: none;
  font-size: 11px;
}

.input-group input:focus,
.search-box:focus-within,
select:focus {
  border-color: #4cbbd9;
}

.input-group input::placeholder,
.search-box input::placeholder {
  color: #60748a;
}

.helper-text {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 12px 0 0;
  color: #738aa2;
  font-size: 10px;
}

.verify-button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 7px 10px;
  color: #65d5a5;
  background: #12342e;
  border: 1px solid #245b4a;
  border-radius: 6px;
  font-size: 10px;
  font-weight: 600;
}

.empty-state {
  min-height: 180px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  color: #65829a;
  padding: 20px;
}

.empty-state h3 {
  color: #c8d7e6;
  font-size: 13px;
  margin: 13px 0 6px;
}

.empty-state p {
  color: #71869f;
  font-size: 10px;
  margin: 0;
  line-height: 1.6;
}

.filter-row {
  display: flex;
  gap: 12px;
  justify-content: space-between;
  margin-bottom: 17px;
}

.search-box {
  display: flex;
  align-items: center;
  gap: 9px;
  flex: 1;
  max-width: 420px;
  height: 38px;
  padding: 0 11px;
  background: #091625;
  border: 1px solid #2a4058;
  border-radius: 7px;
  color: #728da6;
}

.search-box input {
  flex: 1;
  min-width: 0;
  color: #e5edf7;
  background: transparent;
  border: 0;
  outline: none;
  font-size: 11px;
}

.filter-row select {
  min-width: 130px;
  padding: 0 10px;
  color: #b8c9da;
  background: #091625;
  border: 1px solid #2a4058;
  border-radius: 7px;
  outline: none;
  font-size: 10px;
}

.timeline-item {
  display: flex;
  gap: 14px;
  position: relative;
  padding-bottom: 25px;
}

.timeline-dot {
  flex-shrink: 0;
  width: 27px;
  height: 27px;
  border-radius: 50%;
  background: #14334a;
  color: #65d5ed;
  display: grid;
  place-items: center;
}

.timeline-content strong {
  font-size: 11px;
  color: #d9e6f2;
}

.timeline-content p {
  color: #91a6bc;
  font-size: 10px;
  margin: 5px 0;
  overflow-wrap: anywhere;
}

.timeline-content span {
  color: #71869f;
  font-size: 9px;
}

.settings-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 15px;
}

.setting-card {
  margin: 0;
  color: #69d3ed;
}

.setting-card h3 {
  color: #e5edf7;
  font-size: 13px;
  margin: 13px 0 6px;
}

.setting-card > p {
  color: #7d92a9;
  font-size: 10px;
  margin: 0 0 17px;
}

.setting-detail {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  border-top: 1px solid #203147;
  padding: 11px 0;
  color: #8298af;
  font-size: 10px;
}

.setting-detail strong {
  color: #d1deeb;
  font-size: 10px;
}

.setting-detail code {
  color: #70d7e8;
  background: #0b1728;
  border: 1px solid #22364d;
  border-radius: 6px;
  padding: 7px;
  font-size: 9px;
  overflow-wrap: anywhere;
  text-align: right;
}

.about-text {
  color: #8ca1b7;
  font-size: 11px;
  line-height: 1.8;
}

.version-label {
  color: #62d7ef;
  font-size: 9px;
  font-weight: 700;
  letter-spacing: 1px;
}

.toast {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 8px;
  margin-bottom: 18px;
  font-size: 11px;
}

.toast.success {
  background: #12362e;
  border: 1px solid #25634d;
  color: #66e0ad;
}

.toast.error {
  background: #3a2028;
  border: 1px solid #743844;
  color: #ff9292;
}

.toast button {
  margin-left: auto;
  border: 0;
  background: transparent;
  color: inherit;
}

.loading-state {
  min-height: 400px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  color: #66d7ef;
  gap: 12px;
}

.loading-state p {
  color: #8da2b8;
  font-size: 12px;
}

.spin {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}

.footer {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  border-top: 1px solid #1c2d42;
  padding-top: 18px;
  margin-top: 28px;
  color: #627990;
  font-size: 9px;
}

.mobile-overlay {
  display: none;
}

.menu-button {
  display: none;
  background: transparent;
  color: #d5e2ef;
  border: 0;
}

@media (max-width: 1100px) {
  .stats-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .overview-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 760px) {
  .sidebar {
    transform: translateX(-100%);
    transition: transform .25s ease;
  }

  .sidebar.sidebar-open {
    transform: translateX(0);
  }

  .mobile-overlay {
    display: block;
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, .6);
    z-index: 19;
  }

  .mobile-close,
  .menu-button {
    display: grid;
    place-items: center;
  }

  .main-area {
    margin-left: 0;
    width: 100%;
  }

  .topbar {
    padding: 0 15px;
  }

  .topbar-left {
    gap: 12px;
  }

  .topbar-right {
    gap: 10px;
  }

  .page-content {
    padding: 23px 15px;
  }

  .stats-grid,
  .stats-grid.three {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .stat-card {
    padding: 13px;
  }

  .stat-number {
    font-size: 25px;
  }

  .register-form {
    flex-direction: column;
    align-items: stretch;
  }

  .settings-grid {
    grid-template-columns: 1fr;
  }

  .footer {
    flex-direction: column;
  }
}

@media (max-width: 420px) {
  .connection-indicator {
    font-size: 0;
  }

  .stats-grid,
  .stats-grid.three {
    grid-template-columns: 1fr 1fr;
  }

  .filter-row {
    flex-direction: column;
  }

  .search-box {
    max-width: none;
  }

  .filter-row select {
    height: 38px;
  }

  .section-header {
    flex-direction: column;
    align-items: flex-start;
  }
}
`;