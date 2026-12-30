import { useEffect, useState } from "react";
import App from "@/App";
import { Login } from "@/components/login";

function hasToken(): boolean {
  return typeof window !== "undefined" && Boolean(localStorage.getItem("access_token"));
}

export function AuthGate() {
  const [authed, setAuthed] = useState(hasToken);

  useEffect(() => {
    const onUnauthorized = () => setAuthed(false);
    window.addEventListener("auth:unauthorized", onUnauthorized);
    return () => window.removeEventListener("auth:unauthorized", onUnauthorized);
  }, []);

  if (!authed) {
    return <Login onSuccess={() => setAuthed(true)} />;
  }

  return <App />;
}
