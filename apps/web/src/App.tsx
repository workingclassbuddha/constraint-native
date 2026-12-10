import { AgentPage } from "./pages/AgentPage";
import { Layout } from "./components/Layout";
import { LandingPage } from "./pages/LandingPage";
import { ManifestoPage } from "./pages/ManifestoPage";
import { SandboxPage } from "./pages/SandboxPage";

function currentRoute() {
  const path = window.location.pathname.replace(/\/$/, "") || "/";
  if (path === "/agent") return "agent";
  if (path === "/manifesto") return "manifesto";
  if (path === "/sandbox") return "sandbox";
  return "landing";
}

export function App() {
  const route = currentRoute();

  return (
    <Layout route={route}>
      {route === "agent" ? <AgentPage /> : null}
      {route === "manifesto" ? <ManifestoPage /> : null}
      {route === "sandbox" ? <SandboxPage /> : null}
      {route === "landing" ? <LandingPage /> : null}
    </Layout>
  );
}
