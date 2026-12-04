const F_KEY = "forang_token";
const MAXAGE = 7 * 24 * 3600;

/**
 * After a successful Kestrel login, create the matching Forang (C2) session
 * with the same password, so the user does not need a second login.
 * Kestrel and Forang are served from the same origin, so localStorage/cookies
 * written here are visible to /c2/.
 */
export async function syncForangSession(password: string): Promise<void> {
  try {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 6000);
    const doLogin = () =>
      fetch("/c2/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "FORANG", password }),
        signal: abort.signal,
      });

    let r = await doLogin();
    if (r.status === 403) {
      // First run: accept the C2 consent record once, then retry.
      try {
        const c = await fetch("/c2/api/auth/consent", { signal: abort.signal }).then((x) => x.json());
        if (!c?.accepted) {
          await fetch("/c2/api/auth/consent", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ acknowledged: true }),
            signal: abort.signal,
          });
        }
      } catch {
        /* ignore consent errors */
      }
      r = await doLogin();
    }
    if (r.ok) {
      const d = await r.json();
      if (d?.token) {
        localStorage.setItem(F_KEY, d.token);
        document.cookie = `${F_KEY}=${encodeURIComponent(d.token)}; path=/; max-age=${MAXAGE}; SameSite=Lax`;
      }
    }
    clearTimeout(timer);
  } catch {
    /* C2 offline or slow: never block the Kestrel login */
  }
}
