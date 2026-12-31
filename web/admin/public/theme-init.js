(() => {
  try {
    const stored = localStorage.getItem('starlight-theme');
    const scheme = stored === 'light' || stored === 'dark' ? stored : 'light dark';
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute('content', scheme);

    if (localStorage.getItem('identra-admin-sidebar') === 'hidden') {
      document.documentElement.dataset.sidebar = 'hidden';
    }
  } catch {
    // Storage unavailable (private/restricted context): keep defaults.
  }
})();
