// Apply the browser's preference before the first paint, including the offline demo.
(() => {
  // Dark themes first, then light. The picker groups them the same way.
  const dark = {
    stratum: 'Stratum',
    havron: 'Havron',
    midnight: 'Midnight',
    violet: 'Amethyst',
    evergreen: 'Evergreen',
    slate: 'Slate',
    espresso: 'Espresso',
    graphite: 'Graphite',
    lagoon: 'Lagoon',
    rosewood: 'Rosewood',
    twilight: 'Twilight',
    contrast: 'High contrast'
  };
  const light = {
    daylight: 'Light',
    ember: 'Stratum light',
    paper: 'Paper',
    harbor: 'Navy & gold',
    sage: 'Sage',
    sand: 'Sandstone',
    lavender: 'Lavender',
    blush: 'Blush'
  };
  const themes = {...dark, ...light};
  const key = 'stratum.theme';
  const media = matchMedia('(prefers-color-scheme: dark)');
  const root = document.documentElement;
  // The new look took over the name "stratum", so whoever had the old default gets it too.
  // Every other saved theme stays. The old default is "havron".
  const standard = 'stratum';
  let choice = standard;
  // Havron keeps the former logo, also in the browser tab. In the page appearance.css swaps it.
  function badge() {
    const mark = document.querySelector('link[rel=icon][href*="stratum."]');
    if (!mark) return;
    const old = root.dataset.theme === 'havron';
    mark.type = old ? 'image/png' : 'image/svg+xml';
    mark.href = old ? './stratum.png' : './stratum.svg';
  }
  function apply(value) {
    choice = value === 'system' || Object.hasOwn(themes,value) ? value : standard;
    root.dataset.theme = choice === 'system' ? (media.matches ? standard : 'daylight') : choice;
    badge();
    document.querySelectorAll('[data-theme-choice]').forEach(button => {
      button.setAttribute('aria-pressed',String(button.dataset.themeChoice === choice));
    });
  }
  try { apply(localStorage.getItem(key)) } catch { apply(standard) }
  media.addEventListener('change', () => { if (choice === 'system') apply(choice) });
  window.addEventListener('storage', event => {
    if (event.key === key || event.key === null) apply(event.newValue);
  });

  document.addEventListener('DOMContentLoaded', () => {
    badge();
    const dialog = document.getElementById('appearance');
    if (!dialog) return; // The phone app has no picker of its own.
    const list = document.getElementById('theme-list');
    let trigger;
    const system = document.getElementById('theme-system');
    function preview(id) {
      return `<span class="theme-sample" data-theme="${id}" aria-hidden="true">
        <span class="sample-rail"><i></i><i></i><i></i></span>
        <span class="sample-main"><i></i><i></i><i></i></span>
      </span>`;
    }
    // The miniature previews inherit the same palette as the full console.
    function heading(text) {
      const label = document.createElement('h3');
      label.textContent = text;
      list.append(label);
    }
    for (const [title,group] of [['Dark',dark],['Light',light]]) {
      heading(title);
      for (const [id,name] of Object.entries(group)) {
        const option = document.createElement('button');
        option.type = 'button';
        option.dataset.themeChoice = id;
        option.innerHTML = `${preview(id)}<span>${name}</span>${icon('check')}`;
        list.append(option);
      }
    }
    heading('Automatic');
    system.innerHTML = `<span class="system-preview">${preview('daylight')}${preview(standard)}</span>
      <span>Match system</span>${icon('check')}`;
    list.append(system);
    apply(choice);
    function place(){
      if (!dialog.open) return;
      const box = trigger.getBoundingClientRect();
      dialog.style.left = Math.max(8,Math.min(box.right-dialog.offsetWidth,innerWidth-dialog.offsetWidth-8))+'px';
      dialog.style.top = Math.max(8,Math.min(box.bottom+10,innerHeight-dialog.offsetHeight-8))+'px';
    }
    document.querySelectorAll('.appearance-button').forEach(button => {
      button.setAttribute('aria-expanded','false');
      button.addEventListener('click', () => {
        trigger=button;
        button.setAttribute('aria-expanded','true');
        dialog.showModal();
        place();
        dialog.querySelector('[aria-pressed=true]').focus({preventScroll:true});
      });
    });
    window.addEventListener('resize',place);
    dialog.addEventListener('close', () => trigger?.setAttribute('aria-expanded','false'));
    dialog.addEventListener('click',event => {
      const option=event.target.closest('[data-theme-choice]');
      if (option) {
        apply(option.dataset.themeChoice);
        try { localStorage.setItem(key,choice) } catch { /* Private browsing. */ }
        return;
      }
      const box=dialog.getBoundingClientRect();
      if (event.target===dialog && (event.clientX<box.left || event.clientX>box.right ||
          event.clientY<box.top || event.clientY>box.bottom)) dialog.close();
    });
  });
})();
