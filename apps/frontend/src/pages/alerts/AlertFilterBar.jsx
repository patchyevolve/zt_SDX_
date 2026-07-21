import React from "react";
import { Search } from "lucide-react";
import styles from "./styles.module.css";
import { SEV_COLOR } from "./shared";

const SEVS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];

export default function AlertFilterBar({ search, filter, onSearchChange, onFilterChange }) {
  return (
    <div className={styles.filterBar}>
      <div style={{ position: "relative", flex: 1, minWidth: 250 }}>
        <Search size={16} color="#475569" className={styles.searchIcon} />
        <input value={search} onChange={(e) => onSearchChange(e.target.value)} placeholder="Search alert descriptions or messages..." className={styles.searchInput} />
      </div>
      <div className={styles.filterPillGroup}>
        {SEVS.map((s) => (
          <button key={s} onClick={() => onFilterChange(s)}
            style={{
              padding: "6px 14px", border: "none", cursor: "pointer", fontSize: 12, fontWeight: 700, borderRadius: 8,
              background: filter === s ? (s === "ALL" ? "#1e293b" : SEV_COLOR[s] + "20") : "transparent",
              color: filter === s ? (s === "ALL" ? "#f8fafc" : SEV_COLOR[s]) : "#64748b",
              transition: "all 0.15s"
            }}>
            {s === "ALL" ? "ALL" : s}
          </button>
        ))}
      </div>
    </div>
  );
}
