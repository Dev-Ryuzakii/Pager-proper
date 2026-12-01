/* Dilarion Docs branding loader for the embedded document editor.
 * Mounted over the editor's own browser/dist/branding.js (see ../README.md).
 * The editor serves its files with a months-long cache, so keep this file
 * tiny and stable: it sets the product name and loads dilarion-branding.js
 * with a query that changes every minute, where the real work lives. */
var brandProductName = 'Dilarion Docs';
var brandProductURL = '';
var brandProductFAQURL = '';

(function () {
  var script = document.createElement('script');
  script.src = 'dilarion-branding.js?v=' + Math.floor(Date.now() / 60000);
  (document.head || document.documentElement).appendChild(script);
})();
