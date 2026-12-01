/* Dilarion Docs branding for the embedded document editor.
 * Loaded by branding.js with a cache-busting query, so edits here reach
 * browsers at once even though the editor caches its own files for months.
 * Sets the product name the editor shows in dialogs, hides the editor's own
 * logo and vendor Help tab, and keeps the first-run tour from opening with
 * someone else's name on it. */
(function () {
  function when(get, use, tries) {
    var found = null;
    try { found = get(); } catch (e) { found = null; }
    if (found) { use(found); return; }
    if ((tries || 0) < 240) setTimeout(function () { when(get, use, (tries || 0) + 1); }, 250);
  }

  // The Dilarion page header already carries the logo, and the Help tab only
  // links to the editor vendor (online help, issue tracker, updates, feedback, About).
  // The editor's Content-Security-Policy blocks <style> tags, so use a
  // constructed stylesheet, and fall back to inline styles on the elements.
  var css = '#document-header, #Help-tab-label, #menu-help { display: none !important; }';
  try {
    var sheet = new CSSStyleSheet();
    sheet.replaceSync(css);
    document.adoptedStyleSheets = document.adoptedStyleSheets.concat([sheet]);
  } catch (e) {
    ['document-header', 'Help-tab-label', 'menu-help'].forEach(function (id) {
      when(function () { return document.getElementById(id); }, function (el) {
        el.style.setProperty('display', 'none', 'important');
      });
    });
  }

  // Corner logo (if shown anywhere): no link out, Dilarion tooltip.
  when(function () { return document.querySelector('#document-header > a'); }, function (logo) {
    logo.removeAttribute('href');
    logo.setAttribute('data-cooltip', brandProductName);
    logo.setAttribute('aria-label', brandProductName);
    logo.addEventListener('click', function (e) { e.preventDefault(); e.stopImmediatePropagation(); }, true);
  });

  // First-run tour: switched off. Its only manual entry is the Help tab, which
  // is hidden above, and its steps describe the vendor's UI. Patch it the moment
  // the editor creates it, since it can queue its start before a timer fires.
  // (Its welcome step is renamed too, in case another entry point appears.)
  function patchTour(tour) {
    if (!tour || tour.__dilarion) return tour;
    tour.__dilarion = true;
    tour.maybeAutoStart = function () {};
    tour.startUnlessWelcomeIsOpen = function () {};
    tour.start = function () {};
    var collect = tour.collectSteps.bind(tour);
    tour.collectSteps = function () {
      return collect().map(function (step) {
        return step.id === 'intro' ? Object.assign({}, step, { title: 'Welcome to Dilarion Docs' }) : step;
      });
    };
    return tour;
  }
  function hookApp(app) {
    var current = patchTour(app.onboardingTour);
    try {
      Object.defineProperty(app, 'onboardingTour', {
        configurable: true,
        enumerable: true,
        get: function () { return current; },
        set: function (value) { current = patchTour(value); },
      });
    } catch (e) { /* fall back to the timer below */ }
  }
  if (window.app) hookApp(window.app);
  else when(function () { return window.app; }, hookApp);
  when(function () { return window.app && window.app.onboardingTour; }, function (tour) {
    patchTour(tour);
    if (tour.isRunning && tour.isRunning()) tour.end();
  });
})();
