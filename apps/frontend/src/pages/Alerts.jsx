import React, { useEffect, useState, useCallback } from "react";
import { getAlerts } from "../api/admin";
import { RefreshCw } from "lucide-react";
import styles from "./alerts/styles.module.css";
import { SEV_ORDER } from "./alerts/shared";
import AlertSeverityCards from "./alerts/AlertSeverityCards";
import AlertFilterBar from "./alerts/AlertFilterBar";
import AlertList from "./alerts/AlertList";

export default function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState(null);
  const [expanded, setExpanded] = useState(null);
  const [filter, setFilter] = useState("ALL");
  const [search, setSearch] = useState("");

  const load = useCallback(() => {
    setLoading(true); setFetchError(null);
    getAlerts(200)
      .then((r) => {
        const data = Array.isArray(r.data) ? r.data : [];
        data.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
        setAlerts(data);
      })
      .catch((err) => { setFetchError(typeof err.response?.data?.detail === "string" ? err.response.data.detail : "Failed to load alerts"); })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const filtered = alerts.filter((a) => {
    if (filter !== "ALL" && a.severity !== filter) return false;
    if (search && !JSON.stringify(a).toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  const counts = alerts.reduce((acc, a) => { acc[a.severity] = (acc[a.severity] || 0) + 1; return acc; }, {});

  return (
    <div className={styles.page}>
      <div className={styles.headerRow}>
        <div>
          <div className={styles.labelRow}>
            <span className={styles.vaultLabel}>Threat Intelligence</span>
            <div className={styles.vaultDot} />
          </div>
          <h1 className={styles.h1}>Security <span className={styles.h1Accent}>Alerts</span></h1>
          <p className={styles.subtitle}>
            {alerts.length} total signals · {counts.CRITICAL || 0} critical threats requiring immediate action
          </p>
        </div>
        <button onClick={load} className={styles.refreshBtn}><RefreshCw size={16} /> Refresh Feed</button>
      </div>

      <AlertSeverityCards counts={counts} filter={filter} onFilterChange={setFilter} />

      <AlertFilterBar search={search} filter={filter} onSearchChange={setSearch} onFilterChange={setFilter} />

      <AlertList alerts={filtered} loading={loading} fetchError={fetchError}
        expanded={expanded} onToggleExpand={setExpanded} onRetry={load} />
    </div>
  );
}
