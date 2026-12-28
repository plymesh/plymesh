// The web page of plymesh-control. Everything from others only becomes text.
import { Title, isChinese, known, say, speak, t } from "./shared/parts.js";
import { html, render, useEffect, useRef, useState } from "./shared/preact.js";

const PAUSE = 3000;
// More than these need a field to find one.
const FEW = 12;
const PAGES = ["home", "members", "add", "subnets", "relays", "events", "settings"];
// These are not about a network.
const GENERAL = ["home", "events", "settings"];
const HELP = "https://github.com/plymesh/plymesh/blob/main/docs/app/client.md";
const HOUR = 3600;
const DAY = 24 * HOUR;

/** Other pages of this computer can have the same storage, and some browsers have none. */
const NAME = `plymesh-control ${location.pathname}`;
const storage = (kind) => ({
  get: (key) => { try { return window[kind].getItem(`${NAME} ${key}`); } catch { return null; } },
  set: (key, value) => {
    try {
      if (value === null) window[kind].removeItem(`${NAME} ${key}`);
      else window[kind].setItem(`${NAME} ${key}`, value);
    } catch { /* Then it is forgotten when the page is closed. */ }
  },
});
const forNow = storage("sessionStorage");
const forLater = storage("localStorage");
let token = forNow.get("token") ?? forLater.get("token");

const keepToken = (value, isRemembered) => {
  token = value;
  forNow.set("token", isRemembered ? null : value);
  forLater.set("token", isRemembered ? value : null);
};

/** The program has not answered, or not what it should. */
const failure = () => ({ code: "no_program", args: {}, text: "plymesh-control does not answer" });

/** Returns the answer. Throws a message if there is a problem. */
const ask = async (path, body) => {
  let status;
  let answer;
  try {
    const headers = { "Content-Type": "application/json" };
    if (token) headers.Authorization = `Bearer ${token}`;
    // Relative, because the page may be in a directory of another server.
    const response = await fetch(`api/${path}`, {
      method: "POST", headers, body: JSON.stringify(body), credentials: "same-origin",
    });
    status = response.status;
    answer = await response.json();
  } catch {
    throw failure();
  }
  if (answer.error) throw answer.error;
  if (status !== 200) throw failure();
  return answer;
};
const command = (name, args) => ask("command", { command: name, ...args });

/** Without HTTPS, browsers only have the old way. */
const copy = async (text) => {
  if (window.isSecureContext && navigator.clipboard) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch { /* The other way may work. */ }
  }
  const field = document.createElement("textarea");
  field.value = text;
  field.readOnly = true;
  field.className = "copied";
  const before = document.activeElement;
  document.body.append(field);
  field.select();
  field.setSelectionRange(0, text.length);
  const isDone = document.execCommand("copy");
  field.remove();
  before?.focus?.();
  return isDone;
};

const number = (key, count, args) => t(`${key}.${count === 1 ? "one" : "many"}`, { count, ...args });

/** Such as `2 days`. */
const span = (seconds) => {
  if (seconds < HOUR) return number("minutes", Math.ceil(seconds / 60));
  if (seconds < 2 * DAY) return number("hours", Math.round(seconds / HOUR));
  return number("days", Math.round(seconds / DAY));
};

const way = (route) => {
  if (!route) return t("offline");
  const name = route.kind === "other" ? route.through : t(`way.${route.kind}`);
  return t("way.ms", { way: name, ms: route.ms });
};

const byName = (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true });
/** Enough to compare it with what the other computer shows. */
const short = (node) => `${node.slice(0, 16)}…`;

/** Asks once more before something happens. */
function Sure({ label, title, question, yes, app, isLink, onYes }) {
  const [isAsking, setAsking] = useState(false);
  const no = useRef();
  useEffect(() => { if (isAsking) no.current.focus(); }, [isAsking]);
  if (!isAsking) {
    return html`<button class=${isLink ? "link" : ""} aria-label=${title}
      onClick=${() => setAsking(true)}>${label}</button>`;
  }
  return html`<div class="stack" role="alert">
    <p>${question}</p>
    <div class="actions">
      <button class="bad" disabled=${app.isBusy} onClick=${onYes}>${yes ?? label}</button>
      <button ref=${no} onClick=${() => setAsking(false)}>${t("cancel")}</button>
    </div>
  </div>`;
}

function CopyButton({ text, label, title, app, isMain }) {
  return html`<button class=${isMain ? "main" : ""} aria-label=${title} onClick=${async () => {
    app.tell(await copy(text) ? t("copied") : t("copied.not"));
  }}>${label ?? t("copy")}</button>`;
}

function Field({ id, label, about, value, onInput, ...rest }) {
  return html`<div>
    <label for=${id}>${label}</label>
    <input type="text" id=${id} value=${value} autocomplete="off" autocapitalize="off"
      autocorrect="off" spellcheck=${false} aria-describedby=${about && `${id}-about`}
      onInput=${(e) => onInput(e.target.value)} ...${rest} />
    ${about && html`<p id=${`${id}-about`} class="quiet">${about}</p>`}
  </div>`;
}

// Overview

function NewNetwork({ app, isFirst }) {
  const [isOpen, setOpen] = useState(isFirst);
  const [name, setName] = useState("");
  const [range, setRange] = useState("");
  if (!isOpen) {
    return html`<p><button onClick=${() => setOpen(true)}>${t("network.another")}</button></p>`;
  }
  const go = async (e) => {
    e.preventDefault();
    const wanted = name.trim();
    const args = { name: wanted, range: range.trim() || null };
    const made = await app.run("create_network", args);
    if (made) app.go(isFirst ? "relays" : "home", made.text);
  };
  return html`<form class="card" onSubmit=${go}>
    <div class="stack">
      <h2>${t(isFirst ? "network.first" : "network.another")}</h2>
      ${isFirst && html`<p class="quiet">${t("network.first.about")}</p>`}
    </div>
    <div class="stack wide">
      <${Field} id="name" label=${t("network.name")} about=${t("network.name.about")}
        value=${name} onInput=${setName} maxlength="63" />
      <${Field} id="range" label=${t("network.range")} about=${t("network.range.about")}
        value=${range} onInput=${setRange} placeholder=${t("network.range.auto")} />
      <div class="actions">
        <button class="main" type="submit" disabled=${!name.trim() || app.isBusy}>
          ${t("network.create")}</button>
        ${!isFirst && html`<button type="button" onClick=${() => setOpen(false)}>
          ${t("cancel")}</button>`}
      </div>
    </div>
  </form>`;
}

function DeleteNetwork({ n, app }) {
  const [isOpen, setOpen] = useState(false);
  const [name, setName] = useState("");
  if (!isOpen) {
    return html`<div><button class="link" onClick=${() => setOpen(true)}>
      ${t("network.delete")}</button></div>`;
  }
  const go = async (e) => {
    e.preventDefault();
    if (name !== n.name) return;
    if (await app.run("delete_network", { network: n.id, force: true })) app.go("home");
  };
  return html`<form class="stack" onSubmit=${go}>
    <p>${t("network.delete.sure")}</p>
    <${Field} id=${`delete-${n.id}`} label=${t("network.delete.name", { name: n.name })}
      value=${name} onInput=${setName} />
    <div class="actions">
      <button class="bad" type="submit" disabled=${name !== n.name || app.isBusy}>
        ${t("network.delete")}</button>
      <button type="button" onClick=${() => setOpen(false)}>${t("cancel")}</button>
    </div>
  </form>`;
}

/** What the user should do something about. */
const todo = (n) => {
  const all = [];
  if (n.waiting.length) all.push(["members", number("todo.waiting", n.waiting.length)]);
  const requests = n.routes.filter((r) => !r.is_approved).length;
  if (requests) all.push(["subnets", number("todo.subnets", requests)]);
  const broken = n.relays.filter((r) => r.error).length;
  if (broken) all.push(["relays", number("todo.relays", broken), true]);
  if (!n.relays.length) all.push(["relays", t("todo.no_relay")]);
  return all;
};

function Home({ view, app }) {
  return html`<${Title}>${t("home")}<//>
    ${view.services.filter((s) => s.error).map((s) => html`<div class="warning" key=${s.name}>
      <p>${t("service.fails", { name: s.name })}</p>
      <p class="others">${s.error}</p></div>`)}
    ${view.networks.map((n) => {
      const online = n.members.filter((m) => m.route).length;
      return html`<section class="card" key=${n.id}>
        <div class="row">
          <div class="grow">
            <h2 class="name">${n.name}</h2>
            <div class="quiet number">${n.range}</div>
          </div>
          <span class="number">${t("online", { online, all: n.members.length })}</span>
        </div>
        ${todo(n).map(([page, text, isBad]) => html`<div class="row" key=${page + text}>
          <span class=${`grow ${isBad ? "state bad" : ""}`}>${text}</span>
          <button onClick=${() => app.go(page, n.id)}>${t("see")}</button></div>`)}
        <div class="actions">
          <button class="main" onClick=${() => app.go("add", n.id)}>${t("add")}</button>
          <button onClick=${() => app.go("members", n.id)}>${t("members")}</button>
        </div>
        <${DeleteNetwork} n=${n} app=${app} />
      </section>`;
    })}
    <${NewNetwork} app=${app} isFirst=${!view.networks.length} key=${view.networks.length} />`;
}

// Members

function Waiting({ n, app }) {
  if (!n.waiting.length) return null;
  const decide = (w, is_approved) => app.run("approve",
    { network: n.id, computer: w.node, is_approved });
  return html`<section class="card">
    <div class="stack"><h2>${t("waiting")}</h2><p class="quiet">${t("waiting.about")}</p></div>
    <ul role="list" class="list">
      ${n.waiting.map((w) => html`<li class="row wrap" key=${w.node}>
        <div class="grow">
          <div class="name">${w.name}</div>
          <code>${short(w.node)}</code>
          <div class="quiet">${t("waiting.since", { span: span(w.age) })}</div>
        </div>
        <div class="actions">
          <button class="main" disabled=${app.isBusy} onClick=${() => decide(w, true)}
            aria-label=${t("approve.what", w)}>${t("approve")}</button>
          <button disabled=${app.isBusy} onClick=${() => decide(w, false)}
            aria-label=${t("refuse.what", w)}>${t("refuse")}</button>
        </div>
      </li>`)}
    </ul>
  </section>`;
}

function Rename({ n, m, app, onDone }) {
  const [name, setName] = useState(m.name);
  const field = useRef();
  useEffect(() => { field.current.select(); }, []);
  const go = async (e) => {
    e.preventDefault();
    const args = { network: n.id, member: m.node, name: name.trim() };
    if (await app.run("rename_member", args)) onDone();
  };
  return html`<form class="stack" onSubmit=${go}>
    <input type="text" ref=${field} value=${name} aria-label=${t("rename.name")} maxlength="63"
      autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck=${false}
      onInput=${(e) => setName(e.target.value)} />
    <p class="quiet">${t("network.name.about")}</p>
    <div class="actions">
      <button class="main" type="submit" disabled=${app.isBusy || !name.trim()}>${t("save")}</button>
      <button type="button" onClick=${onDone}>${t("cancel")}</button>
    </div>
  </form>`;
}

function Member({ n, m, app }) {
  const [isOpen, setOpen] = useState(false);
  const [isRenaming, setRenaming] = useState(false);
  const full = `${m.name}.${n.name}.internal`;
  return html`<li>
    <div class="row">
      <span class=${`dot ${m.route ? "on" : ""}`} role="img"
        aria-label=${t(m.route ? "is_online" : "offline")}></span>
      <div class="grow">
        <div class="name">${m.name}</div>
        <div class="quiet number">${m.addresses[0]}</div>
        ${m.user && html`<div class="quiet name">${t("user", { user: m.user })}</div>`}
      </div>
      <span class="quiet number">${way(m.route)}</span>
      <button aria-expanded=${isOpen} aria-label=${t("more.what", m)}
        onClick=${() => { setOpen(!isOpen); setRenaming(false); }}>${t("more")}</button>
    </div>
    ${isOpen && html`<div class="stack">
      <div class="quiet">${full}</div>
      ${m.addresses.slice(1).map((a) => html`<div class="quiet number" key=${a}>${a}</div>`)}
      <div class="quiet">${m.node}</div>
      ${isRenaming ? html`<${Rename} n=${n} m=${m} app=${app} onDone=${() => setRenaming(false)} />`
      : html`<div class="actions">
        <${CopyButton} text=${full} label=${t("copy.name")} app=${app} />
        <button onClick=${() => setRenaming(true)}>${t("rename")}</button>
        <${Sure} label=${t("remove")} question=${t("member.remove.sure", m)} app=${app}
          onYes=${() => app.run("remove_member", { network: n.id, member: m.node })} />
      </div>`}
    </div>`}
  </li>`;
}

function Members({ n, app }) {
  const [wanted, setWanted] = useState("");
  const part = wanted.trim().toLowerCase();
  const has = (m) => [m.name, m.user ?? "", ...m.addresses]
    .some((x) => x.toLowerCase().includes(part));
  const shown = n.members.filter(has)
    .sort((a, b) => Boolean(b.route) - Boolean(a.route) || byName(a, b));
  return html`<${Title}>${t("members")}<//>
    <${Waiting} n=${n} app=${app} />
    <section class="card">
      ${n.members.length > FEW && html`<div><input type="search" value=${wanted}
        aria-label=${t("find")} placeholder=${t("find")}
        onInput=${(e) => setWanted(e.target.value)} /></div>`}
      ${n.members.length ? html`<ul role="list" class="list">
        ${shown.map((m) => html`<${Member} key=${m.node} n=${n} m=${m} app=${app} />`)}
      </ul>` : html`<p>${t("members.none")}</p>`}
      ${n.members.length > 0 && !shown.length && html`<p class="quiet">${t("find.none")}</p>`}
    </section>
    <p><button onClick=${() => app.go("add", n.id)}>${t("add")}</button></p>`;
}

// Adding computers

const LIFETIMES = [HOUR, DAY, 7 * DAY, 30 * DAY, 0];
const KINDS = {
  once: { lifetime: DAY, is_once: true, needs_approval: false },
  approval: { lifetime: 7 * DAY, is_once: false, needs_approval: true },
  fixed: { lifetime: 0, is_once: false, needs_approval: false },
};

function Code({ n, made, app, onDone }) {
  const joined = n.members.filter((m) => !made.before.includes(m.node));
  const line = `plymesh-client network join ${made.code}`;
  return html`<section class="card">
    ${joined.map((m) => html`<p class="note" role="status" key=${m.node}>
      ${t("add.joined", m)}</p>`)}
    <div class="stack">
      <label for="code">${t("add.code")}</label>
      <textarea id="code" rows="4" readonly value=${made.code}
        onFocus=${(e) => e.target.select()}></textarea>
      <div class="actions">
        <${CopyButton} text=${made.code} label=${t("add.copy")} app=${app} isMain=${true} />
        <${CopyButton} text=${line} label=${t("add.copy.command")} app=${app} />
      </div>
      <p class="quiet">${t("add.code.about")}</p>
    </div>
    <div class="stack">
      <h2>${t("add.steps")}</h2>
      <ol>
        <li>${t("add.steps.install")} <a href=${HELP} target="_blank" rel="noreferrer noopener">
          ${t("add.steps.how")}</a></li>
        <li>${t("add.steps.paste")}</li>
        <li>${t("add.steps.command")}<pre>plymesh-client network join plymesh1…</pre></li>
        ${made.needs_approval && html`<li>${t("add.steps.approve")}</li>`}
      </ol>
    </div>
    <div><button onClick=${onDone}>${t("add.another")}</button></div>
  </section>`;
}

const describe = (k) => {
  const all = [];
  if (k.is_once) all.push(t(k.is_used_up ? "key.used" : "key.once"));
  else all.push(number("key.uses", k.uses));
  all.push(k.time_left === null ? t("key.forever") : t("key.ends", { span: span(k.time_left) }));
  if (k.needs_approval) all.push(t("key.approval"));
  if (k.service) all.push(t("key.service", { service: k.service }));
  return all.join(t("comma"));
};

function Keys({ n, app }) {
  if (!n.keys.length) return null;
  return html`<section class="card">
    <div class="stack"><h2>${t("keys")}</h2><p class="quiet">${t("keys.about")}</p></div>
    <ul role="list" class="list">
      ${n.keys.map((k) => html`<li class="row wrap" key=${k.id}>
        <div class="grow"><code>${k.id}</code><div class="quiet">${describe(k)}</div></div>
        <${Sure} label=${t("remove")} title=${t("remove.what", { name: k.id })} app=${app}
          question=${t("key.remove.sure")}
          onYes=${() => app.run("remove_key", { network: n.id, id: k.id })} />
      </li>`)}
    </ul>
  </section>`;
}

function Add({ n, view, app }) {
  const [kind, setKind] = useState("once");
  const [lifetime, setLifetime] = useState(DAY);
  const [made, setMade] = useState(null);
  const services = view.services.map((s) => s.name);
  const service = kind.startsWith("service ") ? kind.slice(8) : null;
  const choose = (new_kind) => {
    setKind(new_kind);
    setLifetime(KINDS[new_kind]?.lifetime ?? 0);
  };
  const go = async (e) => {
    e.preventDefault();
    const { is_once, needs_approval } = KINDS[kind] ?? { is_once: false, needs_approval: false };
    const before = n.members.map((m) => m.node);
    const wanted = { lifetime: lifetime || null, is_once, needs_approval, service };
    const reply = await app.run("create_key", { network: n.id, kind: wanted });
    if (reply) setMade({ code: reply.text, before, needs_approval });
  };
  const choice = (value, title, about) => html`<label class="choice" key=${value}>
    <input type="radio" name="kind" checked=${kind === value} onChange=${() => choose(value)} />
    <span><strong>${title}</strong><span class="quiet">${about}</span></span></label>`;
  return html`<${Title}>${t("add")}<//>
    ${!n.relays.length && html`<div class="warning row">
      <p class="grow">${t("add.no_relay")}</p>
      <button onClick=${() => app.go("relays", n.id)}>${t("relay.add")}</button></div>`}
    ${made ? html`<${Code} n=${n} made=${made} app=${app} onDone=${() => setMade(null)} />`
    : html`<form class="card" onSubmit=${go}>
      <div class="stack wide" role="radiogroup" aria-labelledby="who">
        <h2 id="who">${t("add.who")}</h2>
        ${choice("once", t("add.once"), t("add.once.about"))}
        ${choice("approval", t("add.approval"), t("add.approval.about"))}
        ${services.map((name) => choice(`service ${name}`, t("add.service", { name }),
          t("add.service.about")))}
        ${choice("fixed", t("add.fixed"), t("add.fixed.about"))}
      </div>
      <div class="stack">
        <label for="lifetime">${t("add.lifetime")}</label>
        <select id="lifetime" value=${lifetime} onChange=${(e) => setLifetime(Number(e.target.value))}>
          ${LIFETIMES.map((l) => html`<option key=${l} value=${l}>
            ${l ? span(l) : t("add.lifetime.forever")}</option>`)}
        </select>
        ${kind === "fixed" && !lifetime && html`<p class="warning">${t("add.fixed.warning")}</p>`}
      </div>
      <div><button class="main" type="submit" disabled=${app.isBusy}>${t("add.create")}</button></div>
    </form>`}
    <${Keys} n=${n} app=${app} />`;
}

// Subnets

function Subnets({ n, app }) {
  const set = (r, stop) => app.run("approve_subnet",
    { network: n.id, member: r.member, subnet: r.subnet, stop });
  return html`<${Title}>${t("subnets")}<//>
    <section class="card">
      <p class="quiet">${t("subnets.about")}</p>
      ${n.routes.length ? html`<ul role="list" class="list">
        ${n.routes.map((r) => html`<li class="row wrap" key=${`${r.subnet} ${r.member}`}>
          <div class="grow">
            <div class="number">${r.subnet}</div>
            <div class="quiet name">${t("subnets.behind", r)}</div>
          </div>
          <span class="quiet">${t(r.is_approved ? "subnets.approved" : "subnets.asks")}</span>
          ${r.is_approved ? html`<${Sure} label=${t("subnets.stop")} app=${app}
            title=${t("subnets.stop.what", r)} question=${t("subnets.stop.sure")}
            onYes=${() => set(r, true)} />`
          : html`<button class="main" disabled=${app.isBusy} onClick=${() => set(r, false)}
            aria-label=${t("approve.what", { name: r.subnet })}>${t("approve")}</button>`}
        </li>`)}
      </ul>` : html`<div><p>${t("subnets.none")}</p>
        <pre>plymesh-client network route advertise 192.168.1.0/24</pre></div>`}
    </section>`;
}

// Relays

/** Only the host, because nobody knows the ID by heart. */
const host = (address) => address.slice(address.indexOf("@") + 1);

function Relay({ n, r, app }) {
  // Why it is no good idea to remove it now.
  const [problem, setProblem] = useState(null);
  const remove = async (force) => {
    try {
      await app.attempt("remove_relay", { network: n.id, relay: r.address, force });
    } catch (e) {
      const isRisk = ["only_relay", "stranded_members"].includes(e.code);
      if (isRisk) setProblem(e);
      else app.complain(e);
    }
  };
  return html`<li>
    <div class="row wrap">
      <div class="grow">
        <div>${host(r.address)}</div>
        <div class=${`quiet ${r.error ? "bad" : ""}`}>
          ${r.error ? say(r.error) : t("relay.works")}${t("comma")}${t(r.has_token
            ? "relay.token" : "relay.network")}</div>
      </div>
      ${!problem && html`<${Sure} label=${t("remove")} app=${app}
        title=${t("remove.what", { name: host(r.address) })}
        question=${t("relay.remove.sure")} onYes=${() => remove(false)} />`}
    </div>
    ${problem && html`<div class="stack" role="alert">
      <p class="warning others">${say(problem)}</p>
      <div class="actions">
        <button class="bad" disabled=${app.isBusy} onClick=${() => remove(true)}>
          ${t("relay.remove.anyway")}</button>
        <button onClick=${() => setProblem(null)}>${t("cancel")}</button>
      </div>
    </div>`}
  </li>`;
}

function Relays({ n, app }) {
  const [address, setAddress] = useState("");
  const [secret, setSecret] = useState("");
  const add = async (e) => {
    e.preventDefault();
    const args = { network: n.id, address: address.trim(), token: secret.trim() || null };
    if (await app.run("add_relay", args)) {
      setAddress("");
      setSecret("");
    }
  };
  return html`<${Title}>${t("relays")}<//>
    <section class="card">
      <p class="quiet">${t("relays.about")}</p>
      ${n.relays.length ? html`<ul role="list" class="list">
        ${n.relays.map((r) => html`<${Relay} key=${r.address} n=${n} r=${r} app=${app} />`)}
      </ul>` : html`<p>${t("relays.none")}</p>`}
    </section>
    <form class="card" onSubmit=${add}>
      <h2>${t("relay.add")}</h2>
      <div class="stack wide">
        <${Field} id="address" label=${t("relay.address")} about=${t("relay.address.about")}
          value=${address} onInput=${setAddress} placeholder="pm1…@relay.example.com:443" />
        <${Field} id="secret" label=${t("relay.secret")} about=${t("relay.secret.about")}
          value=${secret} onInput=${setSecret} />
        <button class="main" type="submit" disabled=${!address.trim() || app.isBusy}>
          ${t("relay.add")}</button>
      </div>
    </form>`;
}

// Events

const MORE = 100;

function Events() {
  const [count, setCount] = useState(MORE);
  const [all, setAll] = useState(null);
  const [problem, setProblem] = useState(null);
  useEffect(() => {
    let isOver = false;
    command("events", { count }).then(
      (reply) => isOver || setAll(reply.events),
      (e) => isOver || setProblem(e),
    );
    return () => { isOver = true; };
  }, [count]);
  const date = new Intl.DateTimeFormat(isChinese() ? "zh-CN" : undefined,
    { dateStyle: "short", timeStyle: "short" });
  const what = (e) => {
    const key = `event.${e.action}`;
    const args = { object: e.object ?? "", detail: e.detail ?? "" };
    const text = t(e.detail && known(`${key}.detail`) ? `${key}.detail` : key, args);
    return e.network ? t("event.in", { network: e.network, text }) : text;
  };
  const who = (e) => [t(`source.${e.source}`), e.who].filter(Boolean).join(" ");
  return html`<${Title}>${t("events")}<//>
    ${problem && html`<p class="warning" role="alert">${say(problem)}</p>`}
    ${all && html`<section class="card">
      ${all.length ? html`<ul role="list" class="events">
        ${all.map((e, i) => html`<li key=${all.length - i}>
          <span class="quiet number">${date.format(new Date(e.time * 1000))}</span>
          <span class="quiet">${who(e)}</span>
          <div>${what(e)}</div></li>`)}
      </ul>` : html`<p>${t("events.none")}</p>`}
      ${all.length === count && count < 1000 && html`<div>
        <button onClick=${() => setCount(Math.min(1000, count * 3))}>${t("events.more")}</button>
      </div>`}
    </section>`}`;
}

// Settings

const MIN_LENGTH = 12;

function ChangePassword({ app }) {
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const isShort = [...password].length < MIN_LENGTH;
  const go = async (e) => {
    e.preventDefault();
    if (isShort || password !== again) return;
    if (await app.run("set_password", { password, current })) app.leave(t("password.changed"));
  };
  const field = (id, value, onInput, kind, about) => html`<${Field} id=${id} type="password"
    label=${t(`password.${id}`)} value=${value} onInput=${onInput} autocomplete=${kind}
    about=${about} />`;
  return html`<form class="card" onSubmit=${go}>
    <div class="stack"><h2>${t("password.change")}</h2>
      <p class="quiet">${t("password.change.about")}</p></div>
    <div class="stack wide">
      ${field("current", current, setCurrent, "current-password")}
      ${field("new", password, setPassword, "new-password", t("password.min", { min: MIN_LENGTH }))}
      ${field("again", again, setAgain, "new-password")}
      ${again && password !== again && html`<p class="warning">${t("password.differ")}</p>`}
      <button class="main" type="submit"
        disabled=${app.isBusy || !current || isShort || password !== again}>
        ${t("password.change")}</button>
    </div>
  </form>`;
}

function Settings({ view, app }) {
  const [web, setWeb] = useState(null);
  useEffect(() => { command("web_status").then((r) => setWeb(r.web), () => {}); }, []);
  const end = async () => {
    if (await app.run("end_logins")) app.leave(t("logins.ended"));
  };
  return html`<${Title}>${t("settings")}<//>
    <section class="card">
      <div class="row">
        <label class="grow" for="language">${t("language")}</label>
        <div><select id="language" value=${forLater.get("language") ?? ""}
          onChange=${(e) => app.speak(e.target.value)}>
          <option value="">${t("language.browser")}</option>
          <option value="zh">中文</option>
          <option value="en">English</option>
        </select></div>
      </div>
      <div class="row wrap">
        <p class="grow">${web ? number("logins", web.logins) : t("logins.some")}</p>
        <div class="actions">
          <button onClick=${app.logOut}>${t("log_out")}</button>
          <${Sure} label=${t("logins.end")} question=${t("logins.end.sure")} app=${app}
            onYes=${end} />
        </div>
      </div>
    </section>
    <${ChangePassword} app=${app} />
    <section class="card"><div class="stack">
      <h2>${t("about")}</h2>
      <p>${t("about.version", view)}</p>
      <p class="quiet">${t("about.node", view)}</p>
      <p class="quiet">${t("about.not_here")}</p>
    </div></section>`;
}

// Everything around

function LogIn({ about, onDone }) {
  const [password, setPassword] = useState("");
  const [isRemembered, setRemembered] = useState(false);
  const [isBusy, setBusy] = useState(false);
  const [problem, setProblem] = useState(null);
  const field = useRef();
  useEffect(() => { field.current.focus(); }, []);
  const go = async (e) => {
    e.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      const { token: made } = await ask("login", { password, remember: isRemembered });
      keepToken(made, isRemembered);
      onDone();
    } catch (error) {
      setProblem(error);
      setBusy(false);
      field.current?.select();
    }
  };
  return html`<main class="login">
    <${Title} hasFocus=${false}>Plymesh<//>
    ${about && html`<p class="note" role="status">${about}</p>`}
    <form class="card" onSubmit=${go}><div class="stack wide">
      <div>
        <label for="password">${t("password")}</label>
        <input type="password" id="password" name="password" ref=${field} value=${password}
          autocomplete="current-password" onInput=${(e) => setPassword(e.target.value)} />
      </div>
      <label class="choice"><input type="checkbox" checked=${isRemembered}
        onChange=${(e) => setRemembered(e.target.checked)} />
        <span>${t("log_in.remember")}<span class="quiet block">${t("log_in.remember.about")}</span></span></label>
      ${problem && html`<p class="warning" role="alert">${say(problem)}</p>`}
      <button class="main" type="submit" disabled=${!password || isBusy}>
        ${t(isBusy ? "log_in.busy" : "log_in")}</button>
      <p class="quiet">${t("log_in.forgotten")}
        <code class="block">plymesh-control web password</code></p>
    </div></form>
  </main>`;
}

/** The address has the page and the network, so that going back works. */
const place = () => {
  const [, page, network] = location.hash.split("/");
  return { page: PAGES.includes(page) ? page : "home", network: network ?? null };
};

function Main({ onLeave, setLanguage }) {
  const [view, setView] = useState(null);
  const [{ page, network }, setPlace] = useState(place);
  const [isBusy, setBusy] = useState(false);
  const [notes, setNotes] = useState([]);
  const [isSilent, setSilent] = useState(false);
  const [toast, setToast] = useState("");

  const onMove = () => { setPlace(place()); setNotes([]); };
  /** Without HTTPS, Safari loads the page again if it follows a link to `#...` by itself. */
  const move = (to) => {
    if (to === location.hash) return;
    history.pushState(null, "", to);
    onMove();
  };

  /** Whether the program does not know this browser any more. */
  const isOver = (e) => {
    if (e.code !== "not_logged_in") return false;
    keepToken(null, false);
    onLeave(t("log_in.again"));
    return true;
  };
  const look = async () => {
    try {
      setView(await command("status"));
      setSilent(false);
    } catch (e) {
      if (!isOver(e)) setSilent(true);
    }
  };
  useEffect(() => {
    let timer;
    let isEnded = false;
    const next = async () => {
      clearTimeout(timer);
      // Nobody looks at it, so the login can end.
      if (!document.hidden) await look();
      if (!isEnded) timer = setTimeout(next, PAUSE);
    };
    const onShow = () => { if (!document.hidden) next(); };
    next();
    document.addEventListener("visibilitychange", onShow);
    return () => {
      isEnded = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onShow);
    };
  }, []);
  useEffect(() => {
    window.addEventListener("popstate", onMove);
    return () => window.removeEventListener("popstate", onMove);
  }, []);
  useEffect(() => { document.title = `${t(page)} - Plymesh`; });
  useEffect(() => {
    if (!toast) return undefined;
    const timer = setTimeout(() => setToast(""), 3000);
    return () => clearTimeout(timer);
  }, [toast]);

  const attempt = async (name, args) => {
    setBusy(true);
    setNotes([]);
    try {
      const reply = await command(name, args);
      setNotes(reply.notes);
      return reply;
    } finally {
      // After a new password, nobody is logged in.
      if (!["set_password", "end_logins"].includes(name)) await look();
      setBusy(false);
    }
  };
  const complain = (e) => { if (!isOver(e)) setNotes([{ ...e, isBad: true }]); };
  const n = view?.networks.find((x) => x.id === network) ?? view?.networks[0];
  const app = {
    isBusy,
    attempt,
    complain,
    tell: setToast,
    go: (to, id) => move(`#/${to}/${id ?? n?.id ?? ""}`),
    /** Nothing if it did not work. */
    run: async (name, args) => {
      try {
        return await attempt(name, args);
      } catch (e) {
        complain(e);
        return null;
      }
    },
    speak: setLanguage,
    leave: (text) => { keepToken(null, false); onLeave(text); },
    logOut: async () => {
      await ask("logout", {}).catch(() => {});
      app.leave(null);
    },
  };

  const silent = isSilent && html`<div class="warning" role="alert">${t("silent")}</div>`;
  if (!view) return html`<main>${silent || html`<p class="quiet">${t("loading")}</p>`}</main>`;
  const pages = view.networks.length ? PAGES : GENERAL;
  const shown = pages.includes(page) ? page : "home";
  const count = {
    members: n?.waiting.length,
    subnets: n?.routes.filter((r) => !r.is_approved).length,
  };
  const content = () => {
    const key = `${shown} ${n?.id}`;
    switch (shown) {
      case "members": return html`<${Members} key=${key} n=${n} app=${app} />`;
      case "add": return html`<${Add} key=${key} n=${n} view=${view} app=${app} />`;
      case "subnets": return html`<${Subnets} key=${key} n=${n} app=${app} />`;
      case "relays": return html`<${Relays} key=${key} n=${n} app=${app} />`;
      case "events": return html`<${Events} key="events" />`;
      case "settings": return html`<${Settings} key="settings" view=${view} app=${app} />`;
      default: return html`<${Home} key="home" view=${view} app=${app} />`;
    }
  };
  return html`<main>
    <header class="top">
      <strong>Plymesh</strong>
      ${view.networks.length > 1 && !GENERAL.includes(shown) && html`<select value=${n.id}
        aria-label=${t("network")} onChange=${(e) => app.go(shown, e.target.value)}>
        ${view.networks.map((x) => html`<option key=${x.id} value=${x.id}>${x.name}</option>`)}
      </select>`}
      <nav aria-label=${t("pages")}>${pages.map((p) => html`<a key=${p}
        href=${`#/${p}/${n?.id ?? ""}`} aria-current=${p === shown ? "page" : undefined}
        onClick=${(e) => {
          // The user may want it in another tab.
          if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          move(e.currentTarget.getAttribute("href"));
        }}>${t(p)}
        ${count[p] > 0 && html`<span class="count">${count[p]}</span>`}</a>`)}
      </nav>
    </header>
    ${silent}
    ${notes.map((note) => html`<div class=${`${note.isBad ? "warning" : "note"} row`}
      role="alert" key=${note.text}>
      <p class="grow others">${say(note)}</p>
      <button onClick=${() => setNotes([])}>${t("close")}</button></div>`)}
    ${content()}
    <div class="toast" role="status">${toast}</div>
  </main>`;
}

function App({ choose }) {
  const [isIn, setIn] = useState(Boolean(token));
  const [about, setAbout] = useState(null);
  // The texts have changed.
  const [round, setRound] = useState(0);
  const setLanguage = (language) => {
    forLater.set("language", language || null);
    choose();
    setRound(round + 1);
  };
  if (!isIn) return html`<${LogIn} about=${about} onDone=${() => setIn(true)} />`;
  const leave = (text) => {
    setAbout(text);
    setIn(false);
  };
  return html`<${Main} onLeave=${leave} setLanguage=${setLanguage} />`;
}

const start = async () => {
  const load = async (name) => [name, await (await fetch(`texts/${name}.json`)).json()];
  const all = Object.fromEntries(await Promise.all(["en", "zh"].map(load)));
  const choose = () => {
    const wanted = forLater.get("language") ?? navigator.language;
    const language = wanted.toLowerCase().startsWith("zh") ? "zh" : "en";
    speak(language, all[language]);
  };
  choose();
  render(html`<${App} choose=${choose} />`, document.body);
};

start().catch(() => { document.body.textContent = "The page is not complete, load it again."; });
