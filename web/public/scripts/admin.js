(function () {
  'use strict';

  var filter = document.getElementById('filter');
  var tbody = document.getElementById('rows');
  var noMatches = document.getElementById('no-matches');
  if (filter && tbody) {
    filter.addEventListener('input', function () {
      var q = filter.value.trim().toLowerCase();
      var rows = tbody.querySelectorAll('tr');
      var visible = 0;
      for (var i = 0; i < rows.length; i++) {
        var hay = (rows[i].getAttribute('data-search') || '').toLowerCase();
        rows[i].hidden = q && hay.indexOf(q) === -1;
        if (!rows[i].hidden) visible++;
      }
      if (noMatches) noMatches.hidden = visible > 0;
    });
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest && e.target.closest('[data-show-more]');
    if (!btn) return;
    var expand = btn.getAttribute('aria-expanded') !== 'true';
    var rows = btn.closest('.table-card').querySelectorAll('.row-more');
    for (var i = 0; i < rows.length; i++) rows[i].hidden = !expand;
    btn.setAttribute('aria-expanded', String(expand));
    btn.textContent = expand ? btn.dataset.lessLabel : btn.dataset.moreLabel;
  });

  var openMenu = null;

  function placeMenu(menu, trigger) {
    var rect = trigger.getBoundingClientRect();
    var gap = 4;
    var left = Math.max(gap, rect.right - menu.offsetWidth);
    var top = rect.bottom + gap;
    if (top + menu.offsetHeight > window.innerHeight - gap) {
      top = Math.max(gap, rect.top - gap - menu.offsetHeight);
    }
    menu.style.left = left + 'px';
    menu.style.top = top + 'px';
  }

  function showMenu(trigger) {
    var menu = trigger.nextElementSibling;
    closeMenu(false);
    menu.hidden = false;
    placeMenu(menu, trigger);
    trigger.setAttribute('aria-expanded', 'true');
    openMenu = { menu: menu, trigger: trigger };
    menu.querySelector('[role="menuitem"]').focus();
  }

  function closeMenu(refocus) {
    if (!openMenu) return;
    openMenu.menu.hidden = true;
    openMenu.trigger.setAttribute('aria-expanded', 'false');
    if (refocus) openMenu.trigger.focus();
    openMenu = null;
  }

  document.addEventListener('click', function (e) {
    var trigger = e.target.closest && e.target.closest('.row-menu-btn');
    if (trigger) {
      if (openMenu && openMenu.trigger === trigger) closeMenu(false);
      else showMenu(trigger);
      return;
    }
    if (!openMenu) return;
    if (e.target.closest('.row-menu-item') || !openMenu.menu.contains(e.target)) closeMenu(false);
  });

  document.addEventListener('keydown', function (e) {
    var trigger = e.target.closest && e.target.closest('.row-menu-btn');
    if (trigger && !openMenu && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      e.preventDefault();
      showMenu(trigger);
      return;
    }
    if (!openMenu) return;
    var items = Array.prototype.slice.call(openMenu.menu.querySelectorAll('[role="menuitem"]'));
    var at = items.indexOf(document.activeElement);
    if (e.key === 'Escape') {
      e.preventDefault();
      closeMenu(true);
    } else if (e.key === 'Tab') {
      closeMenu(false);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      items[(at + 1) % items.length].focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      items[(at - 1 + items.length) % items.length].focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      items[0].focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      items[items.length - 1].focus();
    }
  });

  window.addEventListener('resize', function () { closeMenu(false); });
  window.addEventListener('scroll', function () { closeMenu(false); }, true);

  // ---- copy buttons ----
  document.addEventListener('click', function (e) {
    var btn = e.target.closest && e.target.closest('.copy-btn');
    if (!btn) return;
    var value = btn.getAttribute('data-copy') || '';
    if (!value) return;

    var done = function () {
      if (window.toast) window.toast.neutral('Link copied');
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(done, function () {
        fallbackCopy(value, done);
      });
    } else {
      fallbackCopy(value, done);
    }
  });

  function fallbackCopy(text, cb) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    cb();
  }

  // ---- delete buttons ----
  document.addEventListener('click', function (e) {
    var btn = e.target.closest && e.target.closest('.delete-btn');
    if (!btn) return;
    var url = btn.getAttribute('data-delete') || '';
    var name = btn.getAttribute('data-name') || 'this file';
    if (!url) return;

    window.dialog.confirm({
      title: 'Delete file',
      message: 'Delete "' + name + '"? This cannot be undone.',
      confirmLabel: 'Delete',
      danger: true,
    }).then(function (ok) {
      if (ok) deleteFile(btn, url, name);
    });
  });

  function deleteFile(btn, url, name) {
    var row = btn.closest('tr');
    btn.disabled = true;

    fetch(url, { method: 'DELETE', credentials: 'include' })
      .then(function (resp) {
        if (resp.ok) {
          if (row) {
            row.style.transition = 'opacity var(--duration-base) var(--easing-standard)';
            row.style.opacity = '0';
            setTimeout(function () { row && row.parentNode && row.parentNode.removeChild(row); }, 250);
          }
          updateCount(-1);
          if (window.toast) window.toast.success('Deleted ' + name);
        } else {
          btn.disabled = false;
          if (window.toast) window.toast.error(name + ' was not deleted (error ' + resp.status + '). Reload the page and try again');
        }
      })
      .catch(function () {
        btn.disabled = false;
        if (window.toast) window.toast.error(name + ' was not deleted. The server could not be reached, check your internet connection and try again');
      });
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest && e.target.closest('.options-btn');
    if (!btn) return;
    editOptions(btn);
  });

  function field(label, input, hint) {
    var wrap = document.createElement('div');
    wrap.className = 'field';
    var caption = document.createElement('label');
    caption.className = 'field-label';
    caption.htmlFor = input.id;
    caption.textContent = label;
    var note = document.createElement('p');
    note.className = 'field-hint';
    note.textContent = hint;
    wrap.appendChild(caption);
    wrap.appendChild(input);
    wrap.appendChild(note);
    return wrap;
  }

  function editOptions(btn) {
    var url = btn.getAttribute('data-options') || '';
    var max = parseInt(btn.getAttribute('data-max'), 10);
    var isProtected = btn.getAttribute('data-protected') === 'true';
    if (!url) return;

    var form = document.createElement('form');
    form.className = 'options-form';
    form.noValidate = true;

    var maxInput = document.createElement('input');
    maxInput.id = 'options-max';
    maxInput.className = 'field-input';
    maxInput.type = 'number';
    maxInput.min = '1';
    maxInput.step = '1';
    maxInput.placeholder = 'unlimited';
    maxInput.value = max > 0 ? String(max) : '';
    form.appendChild(field('Max downloads', maxInput, 'Counts all downloads, including past ones. Leave empty for unlimited.'));

    var pwInput = document.createElement('input');
    pwInput.id = 'options-password';
    pwInput.className = 'field-input';
    pwInput.type = 'text';
    pwInput.maxLength = 256;
    pwInput.autocomplete = 'off';
    pwInput.spellcheck = false;
    pwInput.placeholder = isProtected ? 'unchanged' : 'none';
    form.appendChild(field('Password', pwInput, isProtected
      ? 'Leave empty to keep the current password.'
      : 'Leave empty for no password.'));

    var remove = null;
    if (isProtected) {
      var check = document.createElement('label');
      check.className = 'field-check';
      remove = document.createElement('input');
      remove.type = 'checkbox';
      remove.addEventListener('change', function () {
        pwInput.disabled = remove.checked;
        if (remove.checked) pwInput.value = '';
      });
      check.appendChild(remove);
      check.appendChild(document.createTextNode('Remove password'));
      form.appendChild(check);
    }

    form.addEventListener('submit', function (e) { e.preventDefault(); });

    window.dialog.confirm({
      title: 'Options for ' + (btn.getAttribute('data-name') || 'file'),
      body: form,
      confirmLabel: 'Save',
    }).then(function (ok) {
      if (!ok) return;
      var next = parseInt(maxInput.value, 10);
      var body = { maxDownloads: next > 0 ? next : 0 };
      if (pwInput.value) body.password = pwInput.value;
      else if (remove && remove.checked) body.password = '';
      else if (!isProtected) body.password = '';
      saveOptions(url, body);
    });
  }

  function saveOptions(url, body) {
    fetch(url, {
      method: 'PATCH',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }).then(function (resp) {
      if (!resp.ok) throw new Error('error ' + resp.status);
      if (window.toast) window.toast.success('Options saved');
      setTimeout(function () { window.location.reload(); }, 600);
    }).catch(function (err) {
      if (window.toast) window.toast.error(err.message.indexOf('error ') === 0 ? 'Options not saved (' + err.message + '). Reload the page and try again' : 'Options not saved. The server could not be reached, check your internet connection and try again');
    });
  }

  function updateCount(delta) {
    var counter = document.querySelector('.page-count');
    if (!counter) return;
    var n = parseInt(counter.textContent, 10);
    if (isNaN(n)) return;
    n = Math.max(0, n + delta);
    if (n === 0) {
      setTimeout(function () { window.location.reload(); }, 600);
      return;
    }
    counter.textContent = n + ' file' + (n === 1 ? '' : 's');
  }
})();
