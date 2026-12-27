// What the window shows. Everything from others only becomes text.
import { html, render, useEffect, useRef, useState } from "./vendor/preact.js";

const invoke = window.__TAURI__.core.invoke;
const PAUSE = 2000;
// More than these need a field to find one.
const FEW = 12;
const SOON = 30;

let chosen;

/** Values can contain brackets, too, so it only looks once. */
const fill = (text, args) => text.replace(/\{(\w+)\}/g, (_, name) => args?.[name] ?? "?");
const t = (key, args) => fill(chosen.texts.texts[key] ?? key, args);
/** The text in English, if there is no other. */
const say = ({ code, args, text }) => {
  const known = chosen.texts.texts[`message.${code}`];
  return known === undefined ? text : fill(known, args);
};
const isChinese = () => chosen.texts.language === "zh";
const because = (cause) => (cause && isChinese() ? `：${say(cause)}` : "");

/** Errors of the program itself are only texts. */
const asMessage = (e) => (e?.text ? e : { code: "other", text: String(e?.message ?? e) });

function Title({ children, onBack, hasFocus = true }) {
  const title = useRef();
  // So that a screen reader tells where the user is now.
  useEffect(() => { if (hasFocus) title.current.focus(); }, []);
  return html`<div class="head">
    ${onBack && html`<button onClick=${onBack}>${t("back")}</button>`}
    <h1 ref=${title} tabindex="-1">${children}</h1>
  </div>`;
}

function Switch({ id, label, isOn, isBusy, onChange }) {
  return html`<input type="checkbox" role="switch" id=${id} aria-label=${label} checked=${isOn}
    disabled=${isBusy} onChange=${(e) => {
      const wanted = e.target.checked;
      // It only changes when that has happened.
      e.target.checked = isOn;
      onChange(wanted);
    }} />`;
}

const way = (m) => {
  if (!m.route) return t(m.is_on_demand ? "way.on_demand" : "way.offline");
  const { kind, ms } = m.route;
  const name = kind === "other" ? "" : t(`way.${kind}`);
  return `${name} ${t("way.ms", { ms })}`.trim();
};

function Member({ n, m, app }) {
  return html`<li class="row">
    <span class=${m.route || (m.is_own && !n.is_paused) ? "dot on" : "dot"}></span>
    <div class="grow">
      <div class="name" title=${m.name}>${m.name}</div>
      <div class="quiet number text">${m.addresses[0]}</div>
    </div>
    <span class="quiet number">${m.is_own ? t("network.own") : way(m)}</span>
    <button aria-label=${t("copy.what", { name: m.name })}
      onClick=${() => app.copy(n.id, m.node)}>${t("copy")}</button>
  </li>`;
}

const rank = (m) => (m.route ? 0 : m.is_on_demand ? 1 : 2);

function Members({ n, app }) {
  const [wanted, setWanted] = useState("");
  const others = n.members.filter((m) => !m.is_own);
  if (!others.length) return html`<p class="quiet">${t("network.alone")}</p>`;
  const part = wanted.trim().toLowerCase();
  const isShown = (m) => [m.name, ...m.addresses].some((x) => x.toLowerCase().includes(part));
  const shown = others.filter(isShown)
    .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name, undefined, { numeric: true }));
  const online = others.filter((m) => m.route).length;
  return html`<div class="stack">
    <div class="row">
      <h3 class="grow">${t("network.members")}</h3>
      <span class="quiet number">${t("network.count", { online, all: others.length })}</span>
    </div>
    ${others.length > FEW && html`<input type="search" value=${wanted}
      aria-label=${t("network.find")} placeholder=${t("network.find")}
      onInput=${(e) => setWanted(e.target.value)} />`}
    <ul role="list" class="members">
      ${shown.map((m) => html`<${Member} key=${m.node} n=${n} m=${m} app=${app} />`)}
    </ul>
    ${!shown.length && html`<p class="quiet">${t("network.nobody")}</p>`}
  </div>`;
}

function Subnets({ n, app }) {
  const routes = n.routes.filter((r) => !r.is_own && (r.is_approved || r.is_used));
  if (!routes.length) return null;
  const state = (r) => {
    if (!r.is_approved) return t("network.ended");
    if (r.is_here) return t("network.here");
    return t("network.through", { member: r.member });
  };
  return html`<div class="stack">
    <h3>${t("network.subnets")}</h3>
    <ul role="list" class="stack">
      ${routes.map((r) => html`<li class="row" key=${`${r.subnet} ${r.member}`}>
        <div class="grow">
          <div class="number text">${r.subnet}</div>
          <div class="quiet name">${state(r)}</div>
          ${r.is_used && r.error && html`<div class="quiet">${say(r.error)}</div>`}
        </div>
        <${Switch} isOn=${r.is_used} isBusy=${app.isBusy}
          label=${t("network.use", { subnet: r.subnet, member: r.member })}
          onChange=${(on) => app.run("use_subnet",
            { network: n.id, subnet: r.subnet, member: r.member, stop: !on })} />
      </li>`)}
    </ul>
  </div>`;
}

function Incoming({ n, app }) {
  const id = `incoming-${n.id}`;
  const about = () => {
    if (n.denies_incoming) return t("network.incoming.off");
    if (!n.open) return null;
    return n.open.length ? t("network.open", { ports: n.open.join(", ") }) : t("network.open.none");
  };
  return html`<div class="row">
    <div class="grow">
      <label for=${id}>${t("network.incoming")}</label>
      <div class="quiet">${about()}</div>
    </div>
    <${Switch} id=${id} isOn=${!n.denies_incoming} isBusy=${app.isBusy}
      onChange=${(on) => app.run("allow_incoming", { network: n.id, isAllowed: on })} />
  </div>`;
}

function Leave({ n, app }) {
  const [isAsking, setAsking] = useState(false);
  if (n.is_removed) {
    return html`<div><button disabled=${app.isBusy}
      onClick=${() => app.run("leave", { network: n.id })}>${t("network.forget")}</button></div>`;
  }
  if (!isAsking) {
    return html`<div><button class="link" onClick=${() => setAsking(true)}>
      ${t("network.leave")}</button></div>`;
  }
  return html`<div class="stack" role="alert">
    <p>${t("network.leave.sure", { network: n.name })}</p>
    <div class="actions">
      <button class="bad" disabled=${app.isBusy}
        onClick=${() => app.run("leave", { network: n.id })}>${t("network.leave.yes")}</button>
      <button onClick=${() => setAsking(false)}>${t("cancel")}</button>
    </div>
  </div>`;
}

const problems = (n) => {
  if (n.is_removed) return [t("network.removed")];
  if (n.is_paused) return [];
  const all = [];
  const add = (key, error) => error && all.push(t(key, { reason: say(error) }));
  add("network.no_interface", n.interface_error);
  // At the start, this is no problem yet.
  if (n.control_error?.code !== "not_tried_yet") add("network.no_control", n.control_error);
  add("network.no_names", n.names_error);
  if (n.days_left < SOON) all.push(t("network.ends_soon", { days: n.days_left }));
  return all;
};

function Network({ n, app }) {
  const own = n.members.find((m) => m.is_own);
  let state = "works";
  if (n.is_removed) state = "removed";
  else if (n.is_paused) state = "paused";
  else if (n.interface_error) state = "problem";
  else if (!n.control && !n.members.some((m) => m.route)) state = "alone";
  const look = { works: "", alone: "resting", paused: "resting" }[state] ?? "bad";
  const isActive = !n.is_removed && !n.is_paused;
  return html`<section class="card">
    <div class="row">
      <h2 class="name" title=${n.name}>${n.name}</h2>
      <span class=${`state grow ${look}`}>${t(`state.${state}`)}</span>
      ${!n.is_removed && html`<button disabled=${app.isBusy}
        onClick=${() => app.run("pause", { network: n.id, stop: n.is_paused })}>
        ${t(n.is_paused ? "resume" : "pause")}</button>`}
    </div>
    ${problems(n).map((text) => html`<p class="warning others text" key=${text}>${text}</p>`)}
    ${n.is_paused && !n.is_removed && html`<p class="quiet">${t("network.paused")}</p>`}
    ${isActive && !n.interface && !n.interface_error
      && html`<p class="quiet">${t("network.command_only")}</p>`}
    ${own && !n.is_removed && html`<ul role="list">
      <${Member} n=${n} m=${own} app=${app} /></ul>`}
    ${isActive && html`<${Members} n=${n} app=${app} />`}
    ${isActive && html`<${Subnets} n=${n} app=${app} />`}
    ${isActive && html`<${Incoming} n=${n} app=${app} />`}
    <${Leave} n=${n} app=${app} />
  </section>`;
}

function Service({ view, app }) {
  const [isStarting, setStarting] = useState(false);
  const [hasFailed, setFailed] = useState(false);
  const { code } = view.problem;
  const kind = ["not_running", "not_permitted"].includes(code) ? code : "other";
  const start = async () => {
    setStarting(true);
    setFailed(!await app.run("start_service"));
    setStarting(false);
  };
  const button = () => {
    if (kind === "other") return null;
    if (!view.is_installed) return html`<p>${t("service.missing")}</p>`;
    return html`<p>${t(`service.about.${kind}`)}</p>
      <button class="main" disabled=${isStarting} onClick=${start}>
        ${t(isStarting ? "service.starting" : kind === "not_running" ? "service.start" : "service.allow")}
      </button>
      ${hasFailed && html`<p class="quiet text">${t("service.by_hand")}</p>`}`;
  };
  return html`<${Title}>${t(`service.title.${kind}`)}<//>
    <section class="card"><div class="stack">
      ${kind === "other" && html`<p class="text">${say(view.problem)}</p>`}
      ${button()}
    </div></section>`;
}

function Waiting({ step, app }) {
  if (step.step === "asking") {
    return html`<div class="row"><span class="spinner"></span>
      <p class="grow" role="status">${t("join.asking")}</p>
      <button onClick=${app.cancelJoin}>${t("cancel")}</button></div>`;
  }
  return html`<div class="stack">
    <div class="row"><span class="spinner"></span><h2 role="status">${t("join.waiting")}</h2></div>
    ${step.about.code === "other" && html`<p class="quiet">${t("join.says")}</p>`}
    <p class="others text">${say(step.about)}</p>
    ${step.is_unsafe && html`<p class="warning">${t("join.unsafe")}</p>`}
    <div class="actions">
      ${step.host && html`<button class="main"
        onClick=${() => app.run("open_page", { page: "login" })}>
        ${t("join.open", { host: step.host })}</button>`}
      <button onClick=${app.cancelJoin}>${t("cancel")}</button>
    </div>
    <p class="quiet">${t("join.waiting.about")}</p>
  </div>`;
}

function Join({ view, app, onBack }) {
  const [code, setCode] = useState("");
  const [computer, setComputer] = useState(chosen.computer);
  const [credential, setCredential] = useState("");
  const [hasCredential, setHasCredential] = useState(false);
  const [isOpen, setOpen] = useState(true);
  const step = view.joining;
  const isWaiting = step.step === "asking" || step.step === "waiting";
  const field = useRef();
  useEffect(() => { if (!isWaiting) field.current.focus(); }, [isWaiting]);
  const go = (e) => {
    e.preventDefault();
    if (!code.trim()) return;
    app.run("join", { code, computer, credential, denyIncoming: !isOpen });
  };
  const onKey = (e) => {
    // Not if it only ends the input of a word.
    if (e.key === "Enter" && !e.isComposing) go(e);
  };
  const back = onBack && (() => {
    if (step.step === "failed") app.cancelJoin();
    onBack();
  });
  return html`<${Title} onBack=${back} hasFocus=${isWaiting}>${t("join.title")}<//>
    ${step.step === "failed" && html`<div class="warning" role="alert">
      <strong>${t("join.failed")}</strong>
      <p class="others text">${say(step.problem)}</p>
    </div>`}
    ${isWaiting ? html`<section class="card"><${Waiting} step=${step} app=${app} /></section>`
    : html`<form class="card" onSubmit=${go} autocomplete="off">
      <div class="stack wide">
        <div>
          <label for="code">${t("join.code")}</label>
          <textarea id="code" ref=${field} rows="3" value=${code} aria-describedby="code-about"
            autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck=${false}
            onInput=${(e) => setCode(e.target.value)} onKeyDown=${onKey}></textarea>
          <p id="code-about" class="quiet">${t("join.code.about")}</p>
        </div>
        <div>
          <label for="computer">${t("join.computer")}</label>
          <input type="text" id="computer" value=${computer} aria-describedby="computer-about"
            autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck=${false}
            onInput=${(e) => setComputer(e.target.value)} />
          <p id="computer-about" class="quiet">${t("join.computer.about")}</p>
        </div>
        ${hasCredential ? html`<div>
          <label for="credential">${t("join.credential")}</label>
          <input type="password" id="credential" value=${credential} autocomplete="off"
            aria-describedby="credential-about"
            onInput=${(e) => setCredential(e.target.value)} />
          <p id="credential-about" class="quiet">${t("join.credential.about")}</p>
        </div>` : html`<button type="button" class="link" onClick=${() => setHasCredential(true)}>
          ${t("join.more")}</button>`}
      </div>
      <div class="row">
        <div class="grow">
          <label for="incoming">${t("network.incoming")}</label>
          <div class="quiet">${t(isOpen ? "join.incoming.on" : "join.incoming.off")}</div>
        </div>
        <${Switch} id="incoming" isOn=${isOpen} onChange=${setOpen} />
      </div>
      <div><button class="main" type="submit" disabled=${!code.trim() || app.isBusy}>
        ${t("join.go")}</button></div>
    </form>
    <p class="quiet">${t("join.none")}</p>
    <button class="link" onClick=${() => app.run("open_page", { page: "help" })}>
      ${t("join.help")}</button>`}`;
}

function Doctor({ onBack }) {
  const [found, setFound] = useState(null);
  const [error, setError] = useState(null);
  const [round, setRound] = useState(0);
  useEffect(() => {
    let isOver = false;
    setFound(null);
    setError(null);
    invoke("examine").then(
      (all) => isOver || setFound(all),
      (e) => isOver || setError(asMessage(e)),
    );
    return () => { isOver = true; };
  }, [round]);
  const help = (f) => (chosen.texts.texts[`help.${f.code}`] ?? f.help);
  const bad = found?.filter((f) => f.help) ?? [];
  const good = found?.filter((f) => !f.help) ?? [];
  const summary = bad.length ? t("doctor.bad", { count: bad.length }) : t("doctor.good");
  return html`<${Title} onBack=${onBack}>${t("doctor.title")}<//>
    ${error && html`<p class="warning" role="alert">${say(error)}</p>`}
    ${!found && !error && html`<div class="row"><span class="spinner"></span>
      <p role="status">${t("doctor.running")}</p></div>`}
    ${found && html`<p class=${bad.length ? "warning" : "note"} role="status">${summary}</p>
      ${bad.map((f) => html`<section class="card" key=${f.text}><div class="stack">
        <p class="text"><strong>${say(f)}${because(f.cause)}</strong></p>
        <p class="text">${help(f)}</p>
      </div></section>`)}
      <section class="card"><ul role="list" class="stack">
        ${good.map((f) => html`<li class="row" key=${f.text}>
          <span class="dot on" role="img" aria-label=${t("doctor.fine")}></span>
          <span class="grow text">${say(f)}</span></li>`)}
      </ul></section>`}
    ${(found || error) && html`<button onClick=${() => setRound(round + 1)}>
      ${t("doctor.again")}</button>`}`;
}

function Offers({ view, app }) {
  const networks = view.networks.filter((n) => !n.is_removed && !n.is_paused);
  const [subnet, setSubnet] = useState("");
  const [network, setNetwork] = useState("");
  if (!networks.length) return null;
  const id = networks.some((n) => n.id === network) ? network : networks[0].id;
  const own = networks.flatMap((n) => n.routes.filter((r) => r.is_own).map((r) => ({ n, r })));
  const add = async (e) => {
    e.preventDefault();
    const isDone = await app.run("offer_subnet", { network: id, subnet: subnet.trim(), stop: false });
    if (isDone) setSubnet("");
  };
  return html`<section class="card">
    <div><h2>${t("settings.offer")}</h2><p class="quiet">${t("settings.offer.about")}</p></div>
    ${own.length > 0 && html`<ul role="list" class="stack">
      ${own.map(({ n, r }) => html`<li class="row" key=${`${n.id} ${r.subnet}`}>
        <div class="grow">
          <div class="number text">${r.subnet}</div>
          <div class="quiet name">${n.name}, ${t(r.is_approved
            ? "settings.offer.approved" : "settings.offer.waiting")}</div>
        </div>
        <button disabled=${app.isBusy} aria-label=${t("settings.offer.stop.what", r)}
          onClick=${() => app.run("offer_subnet", { network: n.id, subnet: r.subnet, stop: true })}>
          ${t("settings.offer.stop")}</button>
      </li>`)}
    </ul>`}
    <form class="stack" onSubmit=${add}>
      ${networks.length > 1 && html`<select aria-label=${t("settings.offer.network")} value=${id}
        onChange=${(e) => setNetwork(e.target.value)}>
        ${networks.map((n) => html`<option key=${n.id} value=${n.id}>${n.name}</option>`)}
      </select>`}
      <div class="row">
        <input type="text" class="grow" value=${subnet} spellcheck=${false} autocomplete="off"
          aria-label=${t("settings.offer.subnet")} placeholder=${t("settings.offer.subnet")}
          onInput=${(e) => setSubnet(e.target.value)} />
        <button type="submit" disabled=${!subnet.trim() || app.isBusy}>
          ${t("settings.offer.add")}</button>
      </div>
    </form>
  </section>`;
}

function Settings({ view, app, onBack }) {
  const setLanguage = (e) => app.change("set_language", { language: e.target.value || null });
  return html`<${Title} onBack=${onBack}>${t("settings.title")}<//>
    <section class="card">
      <div class="row">
        <div class="grow">
          <label for="autostart">${t("settings.autostart")}</label>
          <div class="quiet">${t("settings.autostart.about")}</div>
        </div>
        <${Switch} id="autostart" isOn=${chosen.has_autostart} isBusy=${app.isBusy}
          onChange=${(on) => app.change("set_autostart", { isOn: on })} />
      </div>
      <div class="row">
        <label class="grow" for="language">${t("settings.language")}</label>
        <div><select id="language" value=${chosen.language ?? ""} onChange=${setLanguage}>
          <option value="">${t("settings.language.system")}</option>
          <option value="zh">中文</option>
          <option value="en">English</option>
        </select></div>
      </div>
    </section>
    <${Offers} view=${view} app=${app} />
    <section class="card">
      <div class="stack">
        <h2>${t("settings.about")}</h2>
        <p class="text">${t("settings.version", chosen)}</p>
        <p class="text quiet">${t("settings.log", { place: chosen.log })}</p>
        <button class="link" onClick=${() => app.run("open_page", { page: "help" })}>
          ${t("join.help")}</button>
      </div>
      <div class="row"><p class="grow quiet">${t("quit.why")}</p>
        <button onClick=${() => invoke("quit")}>${t("quit")}</button></div>
    </section>`;
}

function Home({ view, app, setPage }) {
  const { step, name } = view.joining;
  const isJoining = step === "asking" || step === "waiting";
  return html`<h1 class="head">Plymesh</h1>
    ${step === "done" && html`<div class="note row" role="status">
      <p class="grow">${t("join.done", { name })}</p>
      <button onClick=${app.cancelJoin}>${t("ok")}</button></div>`}
    ${(isJoining || step === "failed") && html`<div class="note row" role="status">
      <p class="grow">${t(isJoining ? "join.asking" : "join.failed")}</p>
      <button onClick=${() => setPage("join")}>${t("join.see")}</button></div>`}
    ${view.networks.map((n) => html`<${Network} key=${n.id} n=${n} app=${app} />`)}
    <nav class="foot">
      <button onClick=${() => setPage("join")}>${t("join.another")}</button>
      <button onClick=${() => setPage("doctor")}>${t("doctor.title")}</button>
      <button onClick=${() => setPage("settings")}>${t("settings.title")}</button>
    </nav>`;
}

function App() {
  const [view, setView] = useState(null);
  const [page, setPage] = useState("home");
  const [isBusy, setBusy] = useState(false);
  const [notes, setNotes] = useState([]);
  const [toast, setToast] = useState("");
  // The texts have changed.
  const [, setChanged] = useState(0);

  const look = async () => setView(await invoke("look"));
  useEffect(() => {
    let timer;
    const next = async () => {
      await look().catch((e) => setNotes([{ ...asMessage(e), isBad: true }]));
      timer = setTimeout(next, PAUSE);
    };
    next();
    return () => clearTimeout(timer);
  }, []);
  useEffect(() => {
    if (!toast) return undefined;
    const timer = setTimeout(() => setToast(""), 3000);
    return () => clearTimeout(timer);
  }, [toast]);
  // They were about the page before.
  useEffect(() => setNotes([]), [page]);
  // Whoever has just joined wants to see the network.
  const isDone = view?.joining.step === "done";
  useEffect(() => {
    if (isDone) setPage("home");
  }, [isDone]);
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === "Escape" && !e.isComposing) setPage("home");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  /** Whether it went well. */
  const run = async (name, args) => {
    setBusy(true);
    setNotes([]);
    try {
      const said = await invoke(name, args);
      if (Array.isArray(said)) setNotes(said);
      return true;
    } catch (e) {
      setNotes([{ ...asMessage(e), isBad: true }]);
      return false;
    } finally {
      await look().catch(() => {});
      setBusy(false);
    }
  };
  const app = {
    isBusy,
    run,
    cancelJoin: () => run("cancel_join"),
    copy: async (network, node) => {
      try {
        setToast(t("copied", { text: await invoke("copy", { network, node, what: "name" }) }));
      } catch (e) {
        setNotes([{ ...asMessage(e), isBad: true }]);
      }
    },
    change: async (name, args) => {
      await run(name, args);
      await choose();
      setChanged((n) => n + 1);
    },
  };

  if (!view) return html`<main><p class="quiet">${t("loading")}</p></main>`;
  const isNew = !view.networks.length;
  const home = () => setPage("home");
  const content = () => {
    if (page === "settings") return html`<${Settings} view=${view} app=${app} onBack=${home} />`;
    if (view.problem) return html`<${Service} view=${view} app=${app} />`;
    if (page === "doctor") return html`<${Doctor} onBack=${home} />`;
    if (isNew || page === "join") {
      return html`<${Join} view=${view} app=${app} onBack=${isNew ? null : home} />`;
    }
    return html`<${Home} view=${view} app=${app} setPage=${setPage} />`;
  };
  const hasFoot = page !== "settings" && (view.problem || (isNew && page !== "doctor"));
  const theirs = view.other_version;
  return html`<main>
    ${theirs !== null && html`<div class="warning row" role="alert">
      <p class="grow">${t("version.other",
        { theirs: theirs || t("version.unknown"), own: chosen.version })}</p>
      <button onClick=${() => invoke("restart")}>${t("version.restart")}</button></div>`}
    ${notes.map((note) => html`<div class=${`${note.isBad ? "warning" : "note"} row`}
      role="alert" key=${note.text}>
      <p class="grow others text">${say(note)}</p>
      <button onClick=${() => setNotes([])}>${t("close")}</button></div>`)}
    ${content()}
    ${hasFoot && html`<nav class="foot"><span></span>
      ${!view.problem && html`<button onClick=${() => setPage("doctor")}>${t("doctor.title")}</button>`}
      <button onClick=${() => setPage("settings")}>${t("settings.title")}</button></nav>`}
    <div class="toast" role="status">${toast}</div>
  </main>`;
}

const choose = async () => {
  chosen = await invoke("settings");
  document.documentElement.lang = isChinese() ? "zh-CN" : "en";
};

choose().then(
  () => render(html`<${App} />`, document.body),
  (e) => { document.body.textContent = asMessage(e).text; },
);
