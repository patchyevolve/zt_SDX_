import React from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import styles from "./styles.module.css";

export default function AuditPagination({ page, totalPages, total, onPrev, onNext }) {
  return (
    <div className={styles.paginationBar}>
      <div className={styles.paginationInfo}>
        Page <span style={{ color: "#e2e8f0", fontWeight: 700 }}>{page + 1}</span> of {totalPages} <span style={{ margin: "0 8px", color: "#1e293b" }}>|</span> {total} verifiable records
      </div>
      <div className={styles.btnRow}>
        <button onClick={onPrev} disabled={page === 0}
          className={page === 0 ? styles.paginationBtnDisabled : styles.paginationBtn}>
          <ChevronLeft size={16} /> Previous
        </button>
        <button onClick={onNext} disabled={page >= totalPages - 1}
          className={page >= totalPages - 1 ? styles.paginationBtnDisabled : styles.paginationBtn}>
          Next <ChevronRight size={16} />
        </button>
      </div>
    </div>
  );
}
