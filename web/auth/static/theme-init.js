(() => {
  try {
    const stored = localStorage.getItem('starlight-theme');
    const scheme = stored === 'light' || stored === 'dark' ? stored : 'light dark';
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute('content', scheme);
  } catch {
    // Storage unavailable (private/restricted context): follow OS preference.
  }
})();
