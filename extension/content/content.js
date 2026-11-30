// PhishGuard content script: reads links, forms and the page title,
// reports page signals to the service worker, and warns on risky links.
(() => {
  const BRANDS = ["paypal", "google", "microsoft", "outlook", "office365", "icloud", "amazon",
    "facebook", "instagram", "netflix", "linkedin", "dropbox", "docusign", "coinbase",
    "wellsfargo", "bankofamerica"];

  const baseDomain = (host) => {
    const p = host.toLowerCase().split(".");
    const two = p.slice(-2).join(".");
    return p.length > 2 && /^(co|com|org|net|ac|gov)\.[a-z]{2}$/.test(two) ? p.slice(-3).join(".") : two;
  };
  const here = baseDomain(location.hostname);

  function collectSignals() {
    const hasPassword = !!document.querySelector('input[type="password"]');
    let crossDomainForm = false, formTarget = null;
    for (const form of document.forms) {
      if (!form.querySelector('input[type="password"], input[type="email"], input[name*="user" i]')) continue;
      try {
        const action = new URL(form.getAttribute("action") || location.href, location.href);
        if (/^https?:$/.test(action.protocol) && baseDomain(action.hostname) !== here) {
          crossDomainForm = true; formTarget = action.hostname; break;
        }
      } catch { /* ignore malformed action */ }
    }
    const title = (document.title + " " + (document.querySelector('meta[property="og:site_name"]')?.content || ""))
      .toLowerCase().replace(/\s+/g, "");
    const titleBrand = BRANDS.find((b) => title.includes(b) && !here.startsWith(b + ".")) || null;
    return { hasPassword, crossDomainForm, formTarget, titleBrand };
  }

  let last = "";
  function report() {
    const signals = collectSignals();
    const key = JSON.stringify(signals);
    if (key === last) return;
    last = key;
    chrome.runtime.sendMessage({ type: "pageSignals", signals }).catch(() => {});
  }
  report();
  // Login forms are often injected after load.
  new MutationObserver(debounce(report, 800)).observe(document.documentElement, { childList: true, subtree: true });

  // ---------- Link hover warnings ----------
  const tip = document.createElement("div");
  tip.id = "phishguard-tip";
  tip.setAttribute("role", "tooltip");
  tip.hidden = true;
  document.documentElement.appendChild(tip);
  const cache = new Map();

  document.addEventListener("mouseover", async (e) => {
    const a = e.target.closest?.("a[href]");
    if (!a) return;
    let url;
    try { url = new URL(a.href); } catch { return; }
    if (!/^https?:$/.test(url.protocol)) return;

    // Redirect/tracking links (Google, Facebook, Outlook Safe Links…) point at a
    // middleman; judge the real destination instead, or skip the text check.
    const dest = unwrapRedirect(url);
    const linkDomain = dest ? baseDomain(dest.hostname) : null;
    const textDomain = claimedDomain(a);
    const mismatchText = !!(textDomain && linkDomain && baseDomain(textDomain) !== linkDomain);

    if (!cache.has(a.href)) {
      cache.set(a.href, await chrome.runtime.sendMessage({ type: "scoreLink", url: a.href }).catch(() => null));
    }
    const res = cache.get(a.href);
    const risky = mismatchText || (res && res.score >= 30);
    if (!risky) return;

    const expected = mismatchText ? baseDomain(textDomain)
      : res?.impersonation?.official || null;
    tip.innerHTML = "";
    const strong = document.createElement("strong");
    strong.textContent = expected ? `Caution: this link doesn't go to ${expected}.` : "Caution: this link looks suspicious.";
    const small = document.createElement("span");
    small.textContent = `It goes to ${(dest || url).hostname}`;
    tip.append(strong, small);
    const r = a.getBoundingClientRect();
    tip.style.left = `${Math.min(window.innerWidth - 300, r.right + 8)}px`;
    tip.style.top = `${Math.max(8, r.top - 4)}px`;
    tip.hidden = false;
    a.addEventListener("mouseleave", () => (tip.hidden = true), { once: true });
  });

  // The domain a link's visible text claims to go to, or null.
  // Uses innerText (keeps line breaks between elements, unlike textContent, which
  // glued "site.com" + "https://site.com › page" into "site.comhttps") and only
  // accepts a domain that ends at a real boundary.
  function claimedDomain(a) {
    const text = (a.innerText || a.textContent || "").toLowerCase();
    const re = /(?:^|[\s(\[<"'])(?:https?:\/\/)?(?:www\.)?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24})(?=$|[\s\/:?#)\]>"',›»|]|\.(?:\s|$))/g;
    let m, found = null;
    while ((m = re.exec(text))) {
      const d = m[1];
      if (/\.(png|jpe?g|gif|pdf|docx?|xlsx?|zip|exe|html?|php|js)$/.test(d)) continue; // file names, not sites
      if (found && baseDomain(found) !== baseDomain(d)) return null; // text names several sites: don't guess
      found = d;
    }
    return found;
  }

  const REDIRECTORS = [
    { host: /(^|\.)google\.[a-z.]+$/, path: /^\/url$/, param: ["q", "url"] },
    { host: /^l\.(facebook|instagram)\.com$/, param: ["u"] },
    { host: /safelinks\.protection\.outlook\.com$/, param: ["url"] },
    { host: /(^|\.)bing\.com$/, path: /^\/ck\//, param: null },
    { host: /^(t\.co|lnkd\.in|bit\.ly|tinyurl\.com|ow\.ly|buff\.ly)$/, param: null },
  ];
  // Real destination of a redirect link; null if it can't be known from the URL.
  function unwrapRedirect(u) {
    const r = REDIRECTORS.find((r) => r.host.test(u.hostname) && (!r.path || r.path.test(u.pathname)));
    if (!r) return u;
    if (!r.param) return null;
    for (const p of r.param) {
      const v = u.searchParams.get(p);
      if (v) { try { return new URL(v); } catch {} }
    }
    return null;
  }

  function debounce(fn, ms) {
    let t; return () => { clearTimeout(t); t = setTimeout(fn, ms); };
  }
})();