// Theme selection, applied before the first paint.
//
// Loaded synchronously from <head>: an inline script would need a CSP
// exception, and applying the theme after the body renders flashes the wrong
// colour scheme. The choice is per browser (localStorage), not server state.
(function () {
  'use strict';

  var KEY = 'acme-webui-theme';
  var MODES = ['light', 'dark', 'auto'];
  var mode = 'auto';

  try {
    var saved = localStorage.getItem(KEY);
    if (MODES.indexOf(saved) !== -1) {
      mode = saved;
    }
  } catch (e) {
    // Storage can be unavailable (private mode, disabled cookies); fall back
    // to auto for this page load.
  }

  var media = window.matchMedia('(prefers-color-scheme: dark)');

  function resolved(m) {
    if (m === 'auto') {
      return media.matches ? 'dark' : 'light';
    }
    return m;
  }

  function apply() {
    document.documentElement.setAttribute('data-bs-theme', resolved(mode));
  }

  apply();

  // Follow the operating system while "auto" is selected.
  var onSystemChange = function () {
    if (mode === 'auto') {
      apply();
    }
  };
  if (typeof media.addEventListener === 'function') {
    media.addEventListener('change', onSystemChange);
  } else if (typeof media.addListener === 'function') {
    media.addListener(onSystemChange);
  }

  window.acmeTheme = {
    modes: MODES,
    mode: function () {
      return mode;
    },
    resolved: function () {
      return resolved(mode);
    },
    set: function (next) {
      if (MODES.indexOf(next) === -1) {
        return;
      }
      mode = next;
      try {
        localStorage.setItem(KEY, next);
      } catch (e) {
        // The theme still applies for this page load.
      }
      apply();
      document.dispatchEvent(new CustomEvent('acme-theme-change', { detail: { mode: mode } }));
    }
  };
})();
