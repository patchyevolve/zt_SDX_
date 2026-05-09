import api from "./client";

// POST /upload?sensitivity=INTERNAL — multipart
export const uploadFile = (file, sensitivity = "INTERNAL") => {
  const form = new FormData();
  form.append("file", file);
  return api.post(`/upload?sensitivity=${sensitivity}`, form, {
    headers: { "Content-Type": "multipart/form-data" },
  });
};

// GET /files → {files: [...]}
export const listFiles = () => api.get("/files");

// GET /files/{id}
export const getFile = (id) => api.get(`/files/${id}`);

// GET /files/{id}/download → binary blob
export const downloadFile = (id) =>
  api.get(`/files/${id}/download`, { responseType: "blob" });

// DELETE /files/{id}
export const deleteFile = (id) => api.delete(`/files/${id}`);

// POST /shares → {share_id, share_token, recipient, expiry, max_downloads, watermark}
export const createShare = (file_id, recipient_email, expiry_hours = 24, max_downloads = 1, watermark = true) =>
  api.post("/shares", { file_id, recipient_email, expiry_hours, max_downloads, watermark });
