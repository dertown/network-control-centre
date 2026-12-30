// Identity page (admins): every directory or identity provider NCC is connected to (Active
// Directory, Microsoft Entra ID, FreeIPA, OpenLDAP, JumpCloud, Okta, Keycloak, Google Workspace),
// whether its connection works, how many users and groups it holds, and a searchable list of the
// users and groups of the one picked. NCC only reads. Connections are added with the Add
// connection wizard (Identity & Directory group) and edited in Settings.
import { useEffect, useState } from "react";
import { api, IdentitySource, User } from "../api";
import { ago } from "../format";
import { Icon } from "../icons";
import { PageHeader, PageLoading, Tile } from "../ui";
import { ConnectionPicker, RefreshButton, useConnectionAdder, useSourceData } from "../connections";

const addGroup = "identity";
type Data = { sources: IdentitySource[] };

export function Identity({ tick, user }: { tick: number; user: User }) {
  const { data, err, busy, refetch, refresh } = useSourceData<Data>("/api/identity", tick, (d) => d.sources);
  const adder = useConnectionAdder(addGroup, user, refetch);
  const [open, setOpen] = useState<number | null>(null);

  if (!data) return <PageLoading title="Identity" err={err} />;
  const { sources } = data;

  if (sources.length === 0) {
    return (
      <>
        <h1>Identity</h1>
        <p className="muted lede">Connect NCC to your directory to see who exists, who is disabled and which groups there are.</p>
        <section className="card">
          <div className="empty" style={{ alignItems: "flex-start", textAlign: "left", padding: 0 }}>
            <span className="tile-icon"><Icon name="users" size={17} /></span>
            <p style={{ margin: "4px 0 10px" }}>
              No directory connected yet. NCC can read Microsoft Active Directory, FreeIPA, OpenLDAP and JumpCloud over LDAPS, Microsoft Entra ID through
              Microsoft Graph, and Okta, Keycloak and Google Workspace through their APIs. It only reads, with a read-only account whose password or
              secret is kept in the vault.
            </p>
          </div>
          {user.role === "admin"
            ? <><h2>Pick your directory</h2><ConnectionPicker group={addGroup} onDone={refetch} cards /></>
            : <p className="muted small">Ask an admin to connect a directory.</p>}
        </section>
      </>
    );
  }

  const live = sources.filter((s) => s.enabled);
  const users = live.reduce((n, s) => n + s.users, 0);
  const disabled = live.reduce((n, s) => n + s.disabled, 0);
  const groups = live.reduce((n, s) => n + s.groups, 0);
  const failing = live.filter((s) => s.last_error);

  return (
    <>
      <PageHeader title="Identity">
        {adder.button}
        <RefreshButton user={user} busy={busy} onClick={refresh} />
      </PageHeader>
      {adder.panel}
      <p className="muted lede">NCC checks each connection every poll and reads its users and groups every ten minutes. It never changes the directory.</p>
      {err && <div role="alert" className="error block">{err}</div>}
      <div className="tiles">
        <Tile label="Directories" value={live.length} sub={`${sources.length - live.length} disabled`} icon="users" iconTone="c1" />
        <Tile label="Users" value={users.toLocaleString()} sub={`${disabled.toLocaleString()} disabled`} icon="client" iconTone="c2" />
        <Tile label="Groups" value={groups.toLocaleString()} icon="folder" iconTone="c3" />
        <Tile label="Problems" value={failing.length} sub={failing.length ? failing.map((s) => s.name).join(", ") : "none"} icon="alert"
          tone={failing.length ? "bad" : "good"} />
      </div>
      <section className="card flush">
        <table>
          <thead><tr><th>Directory</th><th>Connection</th><th>Users</th><th>Groups</th><th /></tr></thead>
          <tbody>
            {sources.map((s) => (
              <tr key={s.id}>
                <td>
                  <strong>{s.name}</strong> <span className="muted small">{s.vendor}</span>
                  <div className="mono small muted">{s.address}</div>
                </td>
                <td>
                  {!s.enabled ? <span className="pill">disabled</span> : s.last_error ? <span className="pill bad">failing</span>
                    : !s.last_poll ? <span className="pill">not checked</span> : <span className="pill good">ok</span>}
                  {s.last_poll && <span className="muted small"> {ago(s.last_poll)}</span>}
                  {s.last_error ? <div role="alert" className="error small">{s.last_error}</div> : s.info && <div className="small muted">{s.info}</div>}
                  {s.signin && <div className="small"><span className="pill good">NCC sign-in on</span>{s.redirect_uri && <> <span className="muted">Redirect address to register with the provider:</span> <span className="mono">{s.redirect_uri}</span></>}</div>}
                </td>
                <td>{s.read_at ? <>{s.users.toLocaleString()}{s.disabled > 0 && <span className="muted small"> · {s.disabled} disabled</span>}</> : <span className="muted small">not read yet</span>}</td>
                <td>{s.read_at ? s.groups.toLocaleString() : ""}</td>
                <td className="actions">
                  {s.read_at && <button className="link" onClick={() => setOpen(open === s.id ? null : s.id)}>{open === s.id ? "Hide" : "Show Users & Groups"}</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      {open !== null && <Directory id={open} tick={tick} />}
      <p className="small"><a href="#/settings">Edit or remove directory connections in Settings →</a></p>
    </>
  );
}

function Directory({ id, tick }: { id: number; tick: number }) {
  const [src, setSrc] = useState<IdentitySource | null>(null);
  const [q, setQ] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => {
    api<{ sources: IdentitySource[] }>("GET", `/api/identity?id=${id}`)
      .then((d) => { setSrc(d.sources.find((s) => s.id === id) ?? null); setErr(""); })
      .catch((e) => setErr((e as Error).message));
  }, [id, tick]);
  if (err) return <div role="alert" className="error block">{err}</div>;
  if (!src) return <p className="muted">Loading…</p>;
  const needle = q.trim().toLowerCase();
  const hit = (...v: (string | undefined)[]) => !needle || v.some((x) => x?.toLowerCase().includes(needle));
  const users = (src.user_list ?? []).filter((u) => hit(u.name, u.display_name, u.email));
  const groups = (src.group_list ?? []).filter((g) => hit(g.name, g.description));
  const cap = 200;
  return (
    <>
      <div className="toolbar">
        <input type="search" placeholder={`Search ${src.name}`} value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search users and groups" />
        {src.truncated && <span className="muted small">The directory is larger than NCC keeps; the lists are cut.</span>}
      </div>
      <section className="card flush">
        <table>
          <caption className="small muted" style={{ textAlign: "left", padding: "8px 12px" }}>Users ({users.length.toLocaleString()}{users.length > cap ? `, first ${cap} shown` : ""})</caption>
          <thead><tr><th>Sign-in name</th><th>Name</th><th>Email</th><th>Status</th></tr></thead>
          <tbody>
            {users.slice(0, cap).map((u) => (
              <tr key={u.id}>
                <td className="mono">{u.name}</td><td>{u.display_name}</td><td>{u.email}</td>
                <td>{u.enabled ? <span className="pill good">enabled</span> : <span className="pill warn">{u.status ? u.status.toLowerCase() : "disabled"}</span>}</td>
              </tr>
            ))}
            {users.length === 0 && <tr><td colSpan={4} className="muted">No users match.</td></tr>}
          </tbody>
        </table>
      </section>
      <section className="card flush">
        <table>
          <caption className="small muted" style={{ textAlign: "left", padding: "8px 12px" }}>Groups ({groups.length.toLocaleString()}{groups.length > cap ? `, first ${cap} shown` : ""})</caption>
          <thead><tr><th>Group</th><th>Description</th><th>Members</th></tr></thead>
          <tbody>
            {groups.slice(0, cap).map((g) => (
              <tr key={g.id}><td>{g.name}</td><td className="muted">{g.description}</td><td>{g.members >= 0 ? g.members.toLocaleString() : "—"}</td></tr>
            ))}
            {groups.length === 0 && <tr><td colSpan={3} className="muted">No groups match.</td></tr>}
          </tbody>
        </table>
      </section>
    </>
  );
}
