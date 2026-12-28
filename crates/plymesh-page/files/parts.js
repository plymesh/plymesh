// What the window and the web page have in common. Everything from others only becomes text.
import { html, useEffect, useRef } from "./preact.js";

let language = "en";
let texts = {};

/** From now on, all texts are in this language. */
export const speak = (newLanguage, newTexts) => {
  [language, texts] = [newLanguage, newTexts];
  document.documentElement.lang = isChinese() ? "zh-CN" : "en";
};
export const isChinese = () => language === "zh";

/** Nothing if there is no such text. */
export const known = (key) => (Object.hasOwn(texts, key) ? texts[key] : undefined);
/** Values can contain brackets, too, so it only looks once. */
const fill = (text, args) => text.replace(/\{(\w+)\}/g, (_, name) => args?.[name] ?? "?");
export const t = (key, args) => fill(known(key) ?? key, args);
/** The text in English, if there is no other. */
export const say = ({ code, args, text }) => {
  const own = known(`message.${code}`);
  return own === undefined ? text : fill(own, args);
};

export function Title({ children, onBack, hasFocus = true }) {
  const title = useRef();
  // So that a screen reader tells where the user is now.
  useEffect(() => { if (hasFocus) title.current.focus(); }, []);
  return html`<div class="head">
    ${onBack && html`<button onClick=${onBack}>${t("back")}</button>`}
    <h1 ref=${title} tabindex="-1">${children}</h1>
  </div>`;
}

export function Switch({ id, label, isOn, isBusy, onChange }) {
  return html`<input type="checkbox" role="switch" id=${id} aria-label=${label} checked=${isOn}
    disabled=${isBusy} onChange=${(e) => {
      const wanted = e.target.checked;
      // It only changes when that has happened.
      e.target.checked = isOn;
      onChange(wanted);
    }} />`;
}
