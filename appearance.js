// Apply the browser's preference before the first paint, including the offline demo.
(() => {
  const themes = {
    stratum: 'Stratum dark',
    midnight: 'Midnight',
    violet: 'Amethyst',
    evergreen: 'Evergreen',
    slate: 'Slate',
    espresso: 'Espresso',
    contrast: 'High contrast',
    daylight: 'Light',
    harbor: 'Navy & gold',
    sage: 'Sage',
    sand: 'Sandstone',
    lavender: 'Lavender',
    blush: 'Blush'
  };
  const key = 'stratum.theme';
  const media = matchMedia('(prefers-color-scheme: dark)');
  const root = document.documentElement;
  let choice = 'stratum';
  function apply(value) {
    choice = value === 'system' || Object.hasOwn(themes,value) ? value : 'stratum';
    root.dataset.theme = choice === 'system' ? (media.matches ? 'stratum' : 'daylight') : choice;
    document.querySelectorAll('[data-theme-choice]').forEach(button => {
      button.setAttribute('aria-pressed',String(button.dataset.themeChoice === choice));
    });
  }
  try { apply(localStorage.getItem(key)) } catch { apply('stratum') }
  media.addEventListener('change', () => { if (choice === 'system') apply(choice) });
  window.addEventListener('storage', event => {
    if (event.key === key || event.key === null) apply(event.newValue);
  });

  document.addEventListener('DOMContentLoaded', () => {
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
    for (const [id,name] of Object.entries(themes)) {
      const option = document.createElement('button');
      option.type = 'button';
      option.dataset.themeChoice = id;
      option.innerHTML = `${preview(id)}<span>${name}</span>${icon('check')}`;
      list.append(option);
    }
    system.innerHTML = `<span class="system-preview">${preview('daylight')}${preview('stratum')}</span>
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
