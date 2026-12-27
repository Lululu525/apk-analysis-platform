import { useCallback, useEffect, useRef, useState } from "react";
import Home from "./Home";
import Result from "./Result";
import Workspace from "./Workspace";
import { Nav, Toast, parseRoute } from "./ui";
import type { Route } from "./ui";

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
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

  useEffect(() => {
    document.body.style.background = route.name === "home" ? "#000" : "#F5F5F7";
  }, [route.name]);

  const notify = useCallback((message: string, kind: "info" | "success" | "error" = "info") => {
    setToast({ message, kind });
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setToast((t) => ({ ...t, message: "" })), 4200);
  }, []);

  return (
    <>
      <Nav dark={route.name === "home"} route={route} />
      {route.name === "home" && <Home />}
      {route.name === "analyze" && <Workspace notify={notify} />}
      {route.name === "result" && <Result id={route.id} />}
      <Toast message={toast.message} kind={toast.kind} />
    </>
  );
}
