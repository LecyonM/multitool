/* Petit menu déroulant accessible, commun au bouton « Exporter » des résultats et des outils en direct :
   ouverture au clic, flèches pour circuler, Échap ou clic à côté pour fermer. */
(() => {
  'use strict';

  function attach(toggle, menu) {
    const items = () => [...menu.querySelectorAll('button')].filter((b) => !b.hidden && !b.disabled);

    function setOpen(open, { focus = false } = {}) {
      menu.hidden = !open;
      toggle.setAttribute('aria-expanded', String(open));
      if (open) items()[0]?.focus();
      else if (focus) toggle.focus();
    }

    toggle.addEventListener('click', () => setOpen(menu.hidden, { focus: menu.hidden }));
    toggle.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' && menu.hidden) {
        event.preventDefault();
        setOpen(true);
      }
    });
    menu.addEventListener('click', (event) => {
      if (event.target.closest('button')) setOpen(false, { focus: true });
    });
    document.addEventListener('click', (event) => {
      if (!menu.hidden && !menu.contains(event.target) && !toggle.contains(event.target)) setOpen(false);
    });
    menu.addEventListener('focusout', (event) => {
      if (event.relatedTarget && !menu.contains(event.relatedTarget) && event.relatedTarget !== toggle) setOpen(false);
    });
    menu.addEventListener('keydown', (event) => {
      const list = items();
      const at = list.indexOf(document.activeElement);
      if (event.key === 'Escape') {
        event.stopPropagation();
        setOpen(false, { focus: true });
      } else if (event.key === 'ArrowDown') list[(at + 1) % list.length]?.focus();
      else if (event.key === 'ArrowUp') list[(at + list.length - 1) % list.length]?.focus();
      else if (event.key === 'Home') list[0]?.focus();
      else if (event.key === 'End') list[list.length - 1]?.focus();
      else return;
      event.preventDefault();
    });

    return { close: () => setOpen(false) };
  }

  window.MultitoolMenu = { attach };
})();
