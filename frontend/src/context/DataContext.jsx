import React, { createContext, useContext, useEffect, useRef, useState, useCallback } from "react";
import { API_BASE_URL } from "../api/client";
import { fetchData } from "../api/client";
import { useAuth } from "./AuthContext";

const DataContext = createContext(null);

export function LiveDataProvider({ children }) {
  const { authenticated } = useAuth();
  const [data, setData] = useState(null);
  const [connectionMode, setConnectionMode] = useState("idle"); // idle | sse | polling | error
  const [lastUpdated, setLastUpdated] = useState(null);
  const eventSourceRef = useRef(null);
  const pollingRef = useRef(null);

  const stopAll = useCallback(() => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    if (pollingRef.current) {
      clearInterval(pollingRef.current);
      pollingRef.current = null;
    }
  }, []);

  const startPolling = useCallback(() => {
    stopAll();
    setConnectionMode("polling");
    const tick = async () => {
      try {
        const d = await fetchData();
        setData(d);
        setLastUpdated(new Date());
      } catch (e) {
        setConnectionMode("error");
      }
    };
    tick();
    pollingRef.current = setInterval(tick, 8000);
  }, [stopAll]);

  const startStream = useCallback(() => {
    stopAll();
    try {
      const es = new EventSource(`${API_BASE_URL}/api/stream`, { withCredentials: true });
      eventSourceRef.current = es;

      es.onopen = () => setConnectionMode("sse");
      es.onmessage = (event) => {
        try {
          const parsed = JSON.parse(event.data);
          setData(parsed);
          setLastUpdated(new Date());
          setConnectionMode("sse");
        } catch (e) {
          /* ignore malformed frame */
        }
      };
      es.onerror = () => {
        // Le navigateur retente nativement l'EventSource ; en secours
        // immédiat, on bascule sur du polling classique pour ne jamais
        // laisser l'écran figé pendant la reconnexion.
        startPolling();
      };
    } catch (e) {
      startPolling();
    }
  }, [stopAll, startPolling]);

  useEffect(() => {
    if (!authenticated) return undefined;
    startStream();
    return () => stopAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authenticated]);

  const refreshNow = useCallback(async () => {
    try {
      const d = await fetchData();
      setData(d);
      setLastUpdated(new Date());
    } catch (e) {
      /* silent */
    }
  }, []);

  return (
    <DataContext.Provider value={{ data, connectionMode, lastUpdated, refreshNow }}>
      {children}
    </DataContext.Provider>
  );
}

export function useLiveData() {
  return useContext(DataContext);
}
