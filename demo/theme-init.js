// The theme bootstrap, as its own file so the strict CSP (script-src 'self') allows it; it used to
// be an inline <script> that every page load reported as a CSP violation, so the saved theme never applied before paint.
// Sets the theme on <html> before the bundle paints. New visitors begin in the dark assessment console; a saved explicit
// light preference still wins.
(function () {
  try {
    // Polish pass review: the choice has its own key (rr-theme keeps the light or dark in force, for earlier releases)
    var t = localStorage.getItem('rr-theme-choice') || localStorage.getItem('rr-theme');
    // Polish pass (20): 'system' follows the computer's light or dark setting; anything else unknown is the dark default
    if (t === 'system') t = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    if (t !== 'light' && t !== 'dark') t = 'dark';
    document.documentElement.setAttribute('data-theme', t);
  } catch (e) { document.documentElement.setAttribute('data-theme', 'dark'); }
})();
