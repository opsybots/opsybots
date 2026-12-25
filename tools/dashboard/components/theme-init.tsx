// SPDX-License-Identifier: Apache-2.0
// Runs before paint to apply persisted theme/mode — avoids a flash of wrong theme.
// Rendered as the first child of <body> in the root layout.
const script = `(function(){try{
var t=localStorage.getItem('opsybots-theme');
if(!t){t=window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';}
if(t==='dark'){document.documentElement.classList.add('dark');}
var m=localStorage.getItem('opsybots-mode')==='technical'?'technical':'executive';
document.documentElement.setAttribute('data-mode',m);
}catch(e){document.documentElement.setAttribute('data-mode','executive');}})();`;

export function ThemeInit() {
  return <script dangerouslySetInnerHTML={{ __html: script }} />;
}
