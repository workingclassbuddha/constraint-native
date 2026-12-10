import type { ReactNode } from "react";

interface LayoutProps {
  route: string;
  children: ReactNode;
}

const links = [
  { href: "/", label: "Signal" },
  { href: "/agent", label: "Agent" },
  { href: "/manifesto", label: "Manifesto" },
  { href: "/sandbox", label: "Sandbox" },
];

export function Layout({ route, children }: LayoutProps) {
  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="/">
          <span className="brand-mark">CNA</span>
          <span>
            <strong>Constraint-Native Agents</strong>
            <small>viability before reward</small>
          </span>
        </a>
        <nav>
          {links.map((link) => (
            <a
              key={link.href}
              className={
                (route === "landing" && link.href === "/") || route === link.label.toLowerCase()
                  ? "active"
                  : ""
              }
              href={link.href}
            >
              {link.label}
            </a>
          ))}
        </nav>
      </header>
      <main>{children}</main>
    </div>
  );
}
