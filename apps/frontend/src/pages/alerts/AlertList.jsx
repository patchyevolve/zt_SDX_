import React from "react";
import { ChevronDown, ChevronRight, AlertTriangle, Shield, Loader, XCircle } from "lucide-react";
import styles from "./styles.module.css";
import { SEV_COLOR, Badge } from "./shared";

function AlertItem({ a, isOpen, onToggle }) {
  return (
    <div className={styles.alertRow} style={{ borderBottom: "1px solid #1e293b" }}>
      <div className={styles.alertClickArea} onClick={onToggle}>
        <div style={{
          width: 40, height: 40, borderRadius: 12, flexShrink: 0,
          background: SEV_COLOR[a.severity] + "15", display: "flex", alignItems: "center", justifyContent: "center"
        }}>
          <AlertTriangle size={18} color={SEV_COLOR[a.severity]} />
        </div>
        <div className={styles.alertBody}>
          <div className={styles.alertTitleRow}>
            <span className={styles.alertTitle}>{a.type || "ALERT"}</span>
            <Badge label={a.severity} color={SEV_COLOR[a.severity]} />
            {(a.score_delta || 0) >= 80 && <span className={styles.riskBadge}>HIGH RISK</span>}
          </div>
          <div className={styles.alertDesc}>{a.details || a.description || a.message}</div>
          <div className={styles.alertMeta}>
            {a.actor && <span className={styles.metaItem}><Shield size={12} /> {a.actor?.slice(0, 16)}</span>}
            {a.created_at && <span>{new Date(a.created_at).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}</span>}
          </div>
        </div>
        <div className={styles.chevronBox}>
          {isOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </div>
      </div>
      {isOpen && (
        <div className={styles.expandedWrap}>
          <div className={styles.expandedInner}>
            <div className={styles.detailGrid}>
              {[
                { label: "Alert ID", value: a.id },
                { label: "Severity", value: a.severity, color: SEV_COLOR[a.severity] },
                { label: "Type", value: a.type },
                { label: "Score Delta", value: a.score_delta },
                { label: "Actor", value: a.actor },
                { label: "Details", value: a.details },
              ].map((d) => (
                <div key={d.label}>
                  <div className={styles.detailLabel}>{d.label}</div>
                  <div className={styles.detailValue} style={{ color: d.color || "#e2e8f0" }}>{d.value || "N/A"}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function AlertList({ alerts, loading, fetchError, expanded, onToggleExpand, onRetry }) {
  if (fetchError) {
    return (
      <div className={styles.loadingWrap}>
        <XCircle size={40} color="#fca5a5" className={styles.errorIcon} />
        <div className={styles.errorText}>Failed to load threat intelligence data.</div>
        <button onClick={onRetry} className={styles.retryBtn}>Retry Connection</button>
      </div>
    );
  }
  if (loading) {
    return (
      <div className={styles.loadingWrap}>
        <Loader size={40} className={styles.loadingIcon} />
        <div className={styles.loadingText}>Loading threat intelligence data...</div>
      </div>
    );
  }
  if (alerts.length === 0) {
    return (
      <div className={styles.emptyWrap}>
        <Shield size={40} className={styles.emptyIcon} />
        <div className={styles.emptyText}>No alerts match your current filters.</div>
      </div>
    );
  }

  return (
    <div className={styles.listWrap}>
      {alerts.map((a, i) => (
        <AlertItem key={a.id || i} a={a} isOpen={expanded === (a.id || i)} onToggle={() => onToggleExpand(expanded === (a.id || i) ? null : (a.id || i))} />
      ))}
    </div>
  );
}
