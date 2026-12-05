// acme-webui client behaviour. Deliberately small: confirmation prompts,
// provider filtering and job polling. Everything else is server-rendered.

(function () {
  'use strict';

  // Color theme: the saved choice is applied by theme.js in <head>; here we
  // wire the menu, keep the button label in step and mark the active option.
  var theme = window.acmeTheme;
  if (theme) {
    var label = document.querySelector('[data-theme-label]');
    var choices = Array.prototype.slice.call(document.querySelectorAll('[data-theme-choice]'));
    var render = function () {
      var current = theme.mode();
      if (label) {
        label.textContent = current.charAt(0).toUpperCase() + current.slice(1);
      }
      choices.forEach(function (button) {
        var active = button.getAttribute('data-theme-choice') === current;
        button.classList.toggle('active', active);
        button.setAttribute('aria-checked', active ? 'true' : 'false');
      });
    };
    choices.forEach(function (button) {
      button.addEventListener('click', function () {
        theme.set(button.getAttribute('data-theme-choice'));
      });
    });
    document.addEventListener('acme-theme-change', render);
    render();
  }

  // Confirmation prompts for destructive forms.
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      var message = form.getAttribute('data-confirm');
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  // Filter the provider <select> from the adjacent search box. Options keep
  // their original label so a cleared filter restores the full list.
  document.querySelectorAll('input[id="hookFilter"]').forEach(function (input) {
    var select = document.getElementById(input.getAttribute('data-select') || 'dnsHook') ||
      document.getElementById('providerPick');
    if (!select) {
      return;
    }
    var options = Array.prototype.slice.call(select.options).map(function (option) {
      return { option: option, text: option.text.toLowerCase(), value: option.value };
    });
    input.addEventListener('input', function () {
      var needle = input.value.trim().toLowerCase();
      options.forEach(function (entry) {
        var match = needle === '' || entry.text.indexOf(needle) !== -1 || entry.value.indexOf(needle) !== -1;
        entry.option.hidden = !match;
        entry.option.disabled = !match;
      });
      if (needle !== '' && select.selectedIndex >= 0 && select.options[select.selectedIndex].disabled) {
        select.selectedIndex = 0;
      }
    });
  });

  // Poll a running job and reload when it reaches a terminal state.
  var poller = document.querySelector('[data-job-poll]');
  if (poller) {
    var url = poller.getAttribute('data-job-poll');
    var failures = 0;
    var tick = function () {
      fetch(url, { headers: { Accept: 'application/json' }, cache: 'no-store' })
        .then(function (response) {
          if (!response.ok) {
            throw new Error('status ' + response.status);
          }
          return response.json();
        })
        .then(function (body) {
          failures = 0;
          if (body.finished) {
            window.location.reload();
            return;
          }
          setTimeout(tick, 1500);
        })
        .catch(function () {
          failures += 1;
          setTimeout(tick, Math.min(15000, 1500 * failures));
        });
    };
    setTimeout(tick, 1000);
  }
})();
