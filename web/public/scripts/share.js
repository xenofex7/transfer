(function () {
  'use strict';

  function legacyCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'absolute';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta);
  }

  function markCopied(btn) {
    btn.classList.add('is-copied');
    btn.dataset.tooltip = 'Copied';
    setTimeout(function () {
      btn.classList.remove('is-copied');
      btn.dataset.tooltip = 'Copy link';
    }, 1500);
    if (window.toast) window.toast.neutral('Link copied');
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest('.share-copy');
    if (!btn) return;
    var text = btn.dataset.copy;
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { markCopied(btn); }, function () {
        legacyCopy(text);
        markCopied(btn);
      });
    } else {
      legacyCopy(text);
      markCopied(btn);
    }
  });
})();
