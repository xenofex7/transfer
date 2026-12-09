(function () {
  'use strict';

  document.querySelectorAll('[data-branding-reset]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var slot = btn.getAttribute('data-branding-reset');
      window.dialog.confirm({
        title: 'Reset ' + slot,
        message: 'Removes the uploaded ' + slot + '. All pages show the built-in ' + slot + ' again.',
        confirmLabel: 'Reset ' + slot,
        danger: true,
      }).then(function (ok) {
        if (!ok) return;
        fetch('/admin/branding/' + slot, { method: 'DELETE', credentials: 'same-origin' })
          .then(function (r) {
            if (r.ok) {
              window.toast.success(slot.charAt(0).toUpperCase() + slot.slice(1) + ' reset to default');
              setTimeout(function () { window.location.reload(); }, 600);
              return;
            }
            r.text().then(function (t) { window.toast.error('Reset failed: ' + t.trim() + '. Reload the page and try again'); });
          })
          .catch(function (e) { window.toast.error('Reset failed. The server could not be reached, check your internet connection and try again'); });
      });
    });
  });
})();
