import { useCallback, useEffect, useRef, useState } from "react";
import AuthModal from "./AuthModal";
import Contact from "./Contact";
import Home from "./Home";
import Method from "./Method";
import Result from "./Result";
import Workspace from "./Workspace";
import type { User } from "./api";
import { fetchMe, logout } from "./api";
import { Nav, Toast, parseRoute } from "./ui";
import type { AuthMode, Route } from "./ui";

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const [auth, setAuth] = useState<AuthMode | null>(null);
  const [toast, setToast] = useState<{ message: string; kind: "info" | "success" | "error" }>({
    message: "",
    kind: "info",
  });
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => {
    const onHash = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // Ask the server who we are first: this also gives a new browser its guest id
  // before anything is uploaded.
  useEffect(() => {
    fetchMe()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setReady(true));
  }, []);

  // Every page change starts at the top, also when the link sits at the bottom of a page.
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [route.name, route.name === "result" ? route.id : ""]);

  useEffect(() => {
    document.body.style.background = route.name === "home" ? "#000" : "#F5F5F7";
  }, [route.name]);

  const notify = useCallback((message: string, kind: "info" | "success" | "error" = "info") => {
    setToast({ message, kind });
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setToast((t) => ({ ...t, message: "" })), 4200);
  }, []);

  async function doLogout() {
    try {
      await logout();
    } finally {
      setUser(null);
      notify("已登出。", "info");
    }
  }

  return (
    <>
      <Nav dark={route.name === "home"} route={route} user={user} onAuth={setAuth} onLogout={doLogout} />
      {route.name === "home" && <Home />}
      {route.name === "analyze" && ready && (
        <Workspace key={user?.id ?? "guest"} notify={notify} user={user} onAuth={setAuth} />
      )}
      {route.name === "contact" && <Contact user={user} />}
      {route.name === "method" && <Method />}
      {route.name === "result" && <Result key={`${route.id}-${user?.id ?? "guest"}`} id={route.id} />}
      {auth && (
        <AuthModal
          mode={auth}
          onMode={setAuth}
          onClose={() => setAuth(null)}
          onDone={(u, mode) => {
            setUser(u);
            setAuth(null);
            notify(mode === "login" ? `歡迎回來，${u.name}。` : `帳號建立完成，${u.name}。`, "success");
          }}
        />
      )}
      <Toast message={toast.message} kind={toast.kind} />
    </>
  );
}
