import React, { useEffect, useState, useCallback } from "react";
import { getAuditEvents, verifyAuditChain } from "../api/admin";
import { RefreshCw } from "lucide-react";
import styles from "./audit/styles.module.css";
import { PAGE_SIZE } from "./audit/shared";
import AuditChainBanner from "./audit/AuditChainBanner";
import AuditFilterBar from "./audit/AuditFilterBar";
import AuditTable from "./audit/AuditTable";
import AuditPagination from "./audit/AuditPagination";

export default function Audit() {
  const [events, setEvents] = useState([]);
  const [chain, setChain] = useState(null);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const [filterAction, setFilterAction] = useState("ALL");
  const [search, setSearch] = useState("");
  const [expanded, setExpanded] = useState(null);

  const loadPage = useCallback((p, action, q) => {
    const offset = p * PAGE_SIZE;
    const loadingTimer = setTimeout(() => setLoading(true), 250);
    getAuditEvents(PAGE_SIZE, offset, action === "ALL" ? "" : action, q)
      .then((evR) => {
        clearTimeout(loadingTimer);
        const body = evR.data || evR;
        setEvents(Array.isArray(body.data) ? body.data : []);
        if (body.total != null) setTotal(body.total);
      })
      .catch(() => { clearTimeout(loadingTimer); })
      .finally(() => setLoading(false));
    if (p === 0) {
      verifyAuditChain().then((chR) => { setChain(chR.data); }).catch(() => {});
    }
  }, []);

  useEffect(() => { loadPage(page, filterAction, search); }, [page, filterAction, search, loadPage]);

  const reload = () => { setPage(0); loadPage(0, filterAction, search); };

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className={styles.page}>
      <div className={styles.headerRow}>
        <div>
          <div className={styles.labelRow}>
            <span className={styles.vaultLabel}>Governance & Compliance</span>
            <div className={styles.vaultDot}></div>
          </div>
          <h1 className={styles.h1}>
            Immutable <span className={styles.h1Accent}>Audit Chain</span>
          </h1>
          <p className={styles.subtitle}>
            {total} cryptographically linked events ensuring non-pudiation and forensic integrity.
          </p>
        </div>
        <button onClick={reload} className={styles.refreshBtn}>
          <RefreshCw size={16} /> Re-verify Chain
        </button>
      </div>

      <AuditChainBanner chain={chain} />

      <AuditFilterBar search={search} filterAction={filterAction}
        onSearchChange={(v) => { setSearch(v); setPage(0); }}
        onActionChange={(v) => { setFilterAction(v); setPage(0); }} />

      <AuditTable events={events} loading={loading} expanded={expanded} onToggleExpand={setExpanded}>
        {!loading && events.length > 0 && (
          <AuditPagination page={page} totalPages={totalPages} total={total}
            onPrev={() => setPage((p) => Math.max(0, p - 1))}
            onNext={() => setPage((p) => Math.min(totalPages - 1, p + 1))} />
        )}
      </AuditTable>
    </div>
  );
}
