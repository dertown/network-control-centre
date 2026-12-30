// App is the shell around every page: sign-in and first-run setup, the side menu, the top
// bar (theme switch, live indicator), the sealed-vault banner and hash-based routing
// (#/topology, #/vms...). Pages get the live tick from useLive and refetch when it changes.
import { Component, ErrorInfo, lazy, ReactNode, Suspense, useCallback, useEffect, useState } from "react";
import { api, ApiError, setCSRF, User, VaultStatus } from "./api";
import { Dashboard } from "./pages/Dashboard";
import { Login, Setup } from "./pages/Auth";
import { useLive } from "./live";
import { Icon, IconName } from "./icons";
import { Skeleton } from "./ui";

// Every page but the Dashboard (the landing page) is loaded on first visit, so the first
// load doesn't pay for Cytoscape (Topology) and the other pages' code up front.
// (`any` because each page takes different props; App passes the right ones below.)
const named = <K extends string>(load: () => Promise<Record<K, React.ComponentType<any>>>, name: K) =>
  lazy(() => load().then((m) => ({ default: m[name] }), reloadForNewBuild));

/**
 * A tab left open across an upgrade still runs the old build, whose page files the server no
 * longer has. Reload once to pick up the new build; if the page still fails within a minute,
 * the error is real, so let PageBoundary show it.
 */
function reloadForNewBuild(err: unknown): never {
  const key = "ncc-reloaded-for-build";
  let last = 0;
  try { last = Number(sessionStorage.getItem(key)) || 0; } catch { /* storage blocked */ }
  if (Date.now() - last > 60_000) {
    try { sessionStorage.setItem(key, String(Date.now())); } catch { /* storage blocked */ }
    location.reload();
  }
  throw err;
}
const Topology = named(() => import("./pages/Topology"), "Topology");
const Devices = named(() => import("./pages/Devices"), "Devices");
const VLANs = named(() => import("./pages/VLANs"), "VLANs");
const WiFi = named(() => import("./pages/WiFi"), "WiFi");
const VirtualMachines = named(() => import("./pages/VirtualMachines"), "VirtualMachines");
const Storage = named(() => import("./pages/Storage"), "Storage");
const IoT = named(() => import("./pages/IoT"), "IoT");
const DNS = named(() => import("./pages/DNS"), "DNS");
const DHCP = named(() => import("./pages/DHCP"), "DHCP");
const Hosts = named(() => import("./pages/Hosts"), "Hosts");
const Traffic = named(() => import("./pages/Traffic"), "Traffic");
const Firewall = named(() => import("./pages/Firewall"), "Firewall");
const Vault = named(() => import("./pages/Vault"), "Vault");
const CertAuthority = named(() => import("./pages/CertAuthority"), "CertAuthority");
const CertDeploy = named(() => import("./pages/CertDeploy"), "CertDeploy");
const Settings = named(() => import("./pages/Settings"), "Settings");
const Audit = named(() => import("./pages/Audit"), "Audit");
const Identity = named(() => import("./pages/Identity"), "Identity");
const SIEM = named(() => import("./pages/SIEM"), "SIEM");
const Assistant = named(() => import("./pages/Assistant"), "Assistant");
const About = named(() => import("./pages/About"), "About");

// The side menu, in order. Each entry is a section; a section with several tabs shows a tab bar
// above its page. Every tab keeps its own route (#/vault, #/ca, #/deploy...), so links and
// bookmarks from before pages were grouped keep working. admin tabs (and sections whose tabs
// are all admin-only) are hidden from other roles; the API enforces it too.
interface Tab { id: string; label: string; admin?: boolean }
interface Section { id: string; label: string; icon: IconName; group: string; tabs: Tab[] }
const one = (id: string, label: string, icon: IconName, group: string): Section => ({ id, label, icon, group, tabs: [{ id, label }] });
const sections: Section[] = [
  one("dashboard", "Dashboard", "dashboard", "Monitor"),
  one("topology", "Topology", "topology", "Monitor"),
  { id: "devices", label: "Devices", icon: "devices", group: "Monitor", tabs: [
    { id: "devices", label: "Network devices" }, { id: "hosts", label: "IP scanner" }] },
  { id: "traffic", label: "Traffic & Firewall", icon: "traffic", group: "Monitor", tabs: [
    { id: "traffic", label: "Traffic" }, { id: "firewall", label: "Firewall" }] },
  one("vms", "Virtual Machines", "vm", "Monitor"),
  one("storage", "Storage", "nas", "Monitor"),
  one("vlans", "VLANs", "vlan", "Configure"),
  one("wifi", "Wi-Fi", "wifi", "Configure"),
  one("iot", "IoT Devices", "plug", "Configure"),
  one("assistant", "AI Assistant", "sparkle", "Configure"),
  { id: "dns", label: "DNS & DHCP", icon: "dns", group: "Services", tabs: [
    { id: "dns", label: "DNS" }, { id: "dhcp", label: "DHCP" }] },
  { id: "certs", label: "Certificates", icon: "vault", group: "Services", tabs: [
    { id: "vault", label: "Vault & certificates" }, { id: "ca", label: "Certificate Authority" }, { id: "deploy", label: "Deployment" }] },
  one("identity", "Identity", "users", "Services"),
  one("settings", "Settings", "settings", "Administration"),
  { id: "audit", label: "Audit & SIEM", icon: "audit", group: "Administration", tabs: [
    { id: "audit", label: "Audit log", admin: true }, { id: "siem", label: "SIEM forwarding", admin: true }] },
  one("about", "About", "info", "Administration"),
];

/** sectionOf finds the section a route (tab id) belongs to. */
const sectionOf = (page: string) => sections.find((s) => s.tabs.some((t) => t.id === page))!;

type Theme = "system" | "light" | "dark";

function loadTheme(): Theme {
  try {
    const t = localStorage.getItem("ncc-theme");
    if (t === "light" || t === "dark") return t;
  } catch { /* storage blocked */ }
  return "system";
}

function applyTheme(t: Theme) {
  if (t === "system") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
  try { localStorage.setItem("ncc-theme", t); } catch { /* storage blocked */ }
  // let canvas-drawn views (topology) pick up the new colours
  window.dispatchEvent(new Event("ncc-theme"));
}

type PageId = string;

function currentPage(): PageId {
  const h = window.location.hash.replace("#/", "").split("?")[0];
  return sections.some((s) => s.tabs.some((t) => t.id === h)) ? h : "dashboard";
}

export default function App() {
  const [state, setState] = useState<"loading" | "setup" | "login" | "ready">("loading");
  const [user, setUser] = useState<User | null>(null);
  const [vault, setVault] = useState<VaultStatus | null>(null);
  const [page, setPage] = useState<PageId>(currentPage());
  const tick = useLive(state === "ready");
  // the tab last open in each section, so the side menu returns to it
  const [lastTab, setLastTab] = useState<Record<string, string>>({});
  useEffect(() => setLastTab((m) => ({ ...m, [sectionOf(page).id]: page })), [page]);
  // on a phone the side menu is folded away behind a button in the top bar
  const [navOpen, setNavOpen] = useState(false);
  useEffect(() => setNavOpen(false), [page]);
  const [theme, setTheme] = useState<Theme>(loadTheme);
  useEffect(() => applyTheme(theme), [theme]);

  const boot = useCallback(async () => {
    try {
      const me = await api<{ user: User; csrf: string }>("GET", "/api/me");
      setCSRF(me.csrf);
      setUser(me.user);
      setState("ready");
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        const s = await api<{ needs_admin: boolean }>("GET", "/api/setup");
        setState(s.needs_admin ? "setup" : "login");
      } else throw e;
    }
  }, []);

  useEffect(() => {
    boot();
    const onHash = () => setPage(currentPage());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [boot]);

  useEffect(() => {
    if (state === "ready") api<VaultStatus>("GET", "/api/vault/status").then(setVault).catch(() => {});
  }, [state, tick]);

  if (state === "loading") return <div className="center muted">Loading…</div>;
  if (state === "setup") return <Setup onDone={() => setState("login")} />;
  if (state === "login" || !user) return <Login onDone={boot} />;

  const logout = async () => {
    await api("POST", "/api/logout");
    setUser(null);
    setState("login");
  };

  const isAdmin = user.role === "admin";
  const tabsFor = (s: Section) => s.tabs.filter((t) => !t.admin || isAdmin);
  const visible = sections.filter((s) => tabsFor(s).length > 0);
  const groups = [...new Set(visible.map((s) => s.group))];
  const section = sectionOf(page);
  const tabs = tabsFor(section);
  const tab = section.tabs.find((t) => t.id === page)!;

  return (
    <div className="shell">
      <a className="skip-link" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById("main")?.focus(); }}>Skip to content</a>
      <nav className={`side${navOpen ? " open" : ""}`} id="side-menu" aria-label="Main">
        <div className="brand">
          <span className="brand-mark"><Icon name="topology" size={19} /></span>
          <span><div className="brand-name">NCC</div><div className="brand-sub">Network Control Centre</div></span>
        </div>
        {groups.map((g) => (
          <div key={g}>
            <div className="nav-group">{g}</div>
            {visible.filter((s) => s.group === g).map((s) => (
              <a key={s.id} href={`#/${tabsFor(s).find((t) => t.id === lastTab[s.id])?.id ?? tabsFor(s)[0].id}`} className={section === s ? "active" : ""} aria-current={section === s ? "page" : undefined}>
                <Icon name={s.icon} size={17} />{s.label}
              </a>
            ))}
          </div>
        ))}
        <div className="grow" />
        <div className="me">
          <span className="avatar" aria-hidden>{user.username.slice(0, 2)}</span>
          <div>
            <div className="me-name">{user.username}</div>
            <div className="muted small">{user.role}{user.mfa ? " · MFA on" : ""}</div>
          </div>
          <button className="iconbtn" onClick={logout} title="Log out" aria-label="Log out"><Icon name="logout" size={17} /></button>
        </div>
      </nav>
      <div className="content">
        <header className="topbar">
          <button className="iconbtn menu-btn" onClick={() => setNavOpen(!navOpen)} aria-expanded={navOpen} aria-controls="side-menu" aria-label={navOpen ? "Close menu" : "Open menu"}>
            <Icon name={navOpen ? "close" : "menu"} size={20} />
          </button>
          <div className="crumbs">
            <Icon name={section.icon} size={15} />
            <span className="crumb-path">{section.group} /{tabs.length > 1 && ` ${section.label} /`}</span>
            <b>{tabs.length > 1 ? tab.label : section.label}</b>
          </div>
          <div className="grow" />
          <span className="live" title="Updates arrive live from the server"><span className="live-dot" />Live</span>
          <div className="theme-switch" role="group" aria-label="Colour theme">
            {([["light", "sun"], ["system", "monitor"], ["dark", "moon"]] as const).map(([t, ic]) => (
              <button key={t} className={theme === t ? "on" : ""} onClick={() => setTheme(t)} title={`${t[0].toUpperCase()}${t.slice(1)} theme`} aria-pressed={theme === t}>
                <Icon name={ic} size={14} />
              </button>
            ))}
          </div>
        </header>
        <main id="main" tabIndex={-1}>
          {vault && (vault.sealed || !vault.initialized) && (
            <SealedBanner status={vault} isAdmin={isAdmin} onUnsealed={setVault} />
          )}
          {tabs.length > 1 && (
            <nav className="seg section-tabs" aria-label={section.label}>
              {tabs.map((t) => (
                <a key={t.id} href={`#/${t.id}`} className={t.id === page ? "on" : ""} aria-current={t.id === page ? "page" : undefined}>{t.label}</a>
              ))}
            </nav>
          )}
          <PageBoundary key={page}><Suspense fallback={<Skeleton />}>
          {page === "dashboard" && <Dashboard tick={tick} user={user} />}
          {page === "topology" && <Topology tick={tick} user={user} />}
          {page === "devices" && <Devices tick={tick} />}
          {page === "hosts" && <Hosts tick={tick} user={user} />}
          {page === "dhcp" && <DHCP tick={tick} user={user} />}
          {page === "vms" && <VirtualMachines tick={tick} user={user} />}
          {page === "storage" && <Storage tick={tick} user={user} />}
          {page === "traffic" && <Traffic tick={tick} />}
          {page === "firewall" && <Firewall tick={tick} user={user} />}
          {page === "vlans" && <VLANs tick={tick} user={user} />}
          {page === "wifi" && <WiFi tick={tick} user={user} />}
          {page === "iot" && <IoT tick={tick} user={user} />}
          {page === "assistant" && <Assistant tick={tick} user={user} />}
          {page === "dns" && <DNS user={user} tick={tick} />}
          {page === "vault" && <Vault user={user} vault={vault} onVault={setVault} />}
          {page === "ca" && <CertAuthority user={user} tick={tick} />}
          {page === "deploy" && <CertDeploy user={user} tick={tick} />}
          {page === "settings" && <Settings user={user} tick={tick} />}
          {page === "audit" && <Audit />}
          {page === "identity" && <Identity tick={tick} user={user} />}
          {page === "siem" && <SIEM tick={tick} user={user} />}
          {page === "about" && <About />}
          </Suspense></PageBoundary>
        </main>
      </div>
    </div>
  );
}

function SealedBanner({ status, isAdmin, onUnsealed }: { status: VaultStatus; isAdmin: boolean; onUnsealed: (v: VaultStatus) => void }) {
  const [pass, setPass] = useState("");
  const [err, setErr] = useState("");
  if (status.backend !== "local") {
    return <div className="banner warn">HashiCorp Vault is unavailable: {status.detail || "sealed"}. Device polling and DNS changes are paused.</div>;
  }
  const unseal = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    try {
      onUnsealed(await api<VaultStatus>("POST", "/api/vault/unseal", { passphrase: pass }));
      setPass("");
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <div className="banner warn">
      <Icon name="vault" size={16} /> <strong>The vault is sealed.</strong> Device polling and DNS changes need credentials from it.
      {isAdmin ? (
        <form className="inline" onSubmit={unseal}>
          <input type="password" placeholder="Vault passphrase" aria-label="Vault passphrase" value={pass} onChange={(e) => setPass(e.target.value)} autoComplete="off" />
          <button>Unseal</button>
          {err && <span role="alert" className="error">{err}</span>}
        </form>
      ) : (
        <span> Ask an admin to unseal it.</span>
      )}
    </div>
  );
}

// PageBoundary keeps a crash in one page from blanking the whole app: it shows what went
// wrong and keeps the menu working.
class PageBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidCatch(error: Error, info: ErrorInfo) { console.error("page crashed", error, info.componentStack); }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="banner bad" role="alert">
        <Icon name="alert" size={16} /><strong>This page hit an error.</strong>
        <span>{this.state.error.message}</span>
        <button onClick={() => this.setState({ error: null })}>Try again</button>
      </div>
    );
  }
}
