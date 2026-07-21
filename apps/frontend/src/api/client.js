import axios from "axios";

const BASE = import.meta.env.VITE_API_URL || "/api";

const api = axios.create({ baseURL: BASE });

let refreshPromise = null;

const pendingGets = new Map();
const originalGet = api.get;
api.get = (url, config = {}) => {
  const key = url + JSON.stringify(config.params || {});
  const pending = pendingGets.get(key);
  if (pending) return pending;
  const promise = originalGet.call(api, url, config).finally(() => pendingGets.delete(key));
  pendingGets.set(key, promise);
  return promise;
};

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("access_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (r) => r,
  async (err) => {
    if (err.response?.status === 401 && !err.config._retry) {
      err.config._retry = true;
      try {
        if (!refreshPromise) {
          refreshPromise = axios.post(`${BASE}/refresh`)
            .then(() => true)
            .catch(() => {
              axios.post(`${BASE}/logout`).catch(() => {});
              window.dispatchEvent(new CustomEvent("auth:expired"));
              return false;
            })
            .finally(() => { refreshPromise = null; });
        }
        const ok = await refreshPromise;
        if (!ok) return Promise.reject(err);
        // Retry — browser sends new access_token via HttpOnly cookie automatically
        return api(err.config);
      } catch {
        return Promise.reject(err);
      }
    }
    return Promise.reject(err);
  }
);

api.interceptors.response.use(
  (r) => r,
  (err) => {
    const url = err.config?.url || "unknown";
    const method = (err.config?.method || "unknown").toUpperCase();
    const status = err.response?.status || "NETWORK_ERROR";
    const detail = err.response?.data?.detail || err.message;
    console.error(`[API] ${method} ${url} → ${status}:`, detail);
    return Promise.reject(err);
  }
);

export default api;
