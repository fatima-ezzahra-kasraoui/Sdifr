import axios from "axios";

export const API_BASE_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8765";

export const api = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  timeout: 15000,
});

export async function login(apiKey) {
  const { data } = await api.post("/api/auth/login", { api_key: apiKey });
  return data;
}

export async function logout() {
  const { data } = await api.post("/api/auth/logout");
  return data;
}

export async function getSession() {
  const { data } = await api.get("/api/session");
  return data;
}

export async function getHealth() {
  const { data } = await api.get("/api/health");
  return data;
}

export async function connectFirewall(payload) {
  const { data } = await api.post("/api/connect", payload);
  return data;
}

export async function disconnectFirewall() {
  const { data } = await api.post("/api/disconnect");
  return data;
}

export async function fetchData() {
  const { data } = await api.get("/api/data");
  return data;
}

export async function addTwinRule(payload) {
  const { data } = await api.post("/api/twin/add-rule", payload);
  return data;
}

export async function decideTwinChange(changeId, decision, reason = "") {
  const { data } = await api.post("/api/twin/decide", { change_id: changeId, decision, reason });
  return data;
}

export async function resetTwin() {
  const { data } = await api.post("/api/twin/reset");
  return data;
}

export async function fetchModelMetrics() {
  const { data } = await api.get("/api/metrics/model");
  return data;
}
