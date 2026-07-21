import React from "react";
import { Shield } from "lucide-react";
import styles from "./styles.module.css";
import { ACTION_TYPES } from "./shared";

export default function AuditFilterBar({ search, filterAction, onSearchChange, onActionChange }) {
  return (
    <div className={styles.filterBar}>
      <div style={{ position: "relative", flex: 1, minWidth: 300 }}>
        <Shield size={16} color="#475569" className={styles.searchIcon} />
        <input value={search} onChange={(e) => onSearchChange(e.target.value)} placeholder="Search by actor ID, resource ID, or source IP..." className={styles.searchInput} />
      </div>
      <div className={styles.filterGroup}>
        <span className={styles.filterLabel}>Type</span>
        <select value={filterAction} onChange={(e) => onActionChange(e.target.value)} className={styles.select}>
          {ACTION_TYPES.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
      </div>
    </div>
  );
}
