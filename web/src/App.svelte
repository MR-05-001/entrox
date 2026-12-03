<script lang="ts">
  import { onMount } from 'svelte';
  import Workbench from './Workbench.svelte';

  let csrf = $state<string | null>(null);
  let code = $state('');
  let message = $state('');
  let connecting = $state(true);
  let busy = $state(false);

  async function localRequest(path: string, options?: RequestInit): Promise<Response | null> {
    try {
      return await fetch(path, {
        ...options,
        cache: 'no-store',
        credentials: 'same-origin',
        mode: 'same-origin',
        redirect: 'error',
      });
    } catch {
      return null;
    }
  }

  async function readCsrf(response: Response | null): Promise<string | null> {
    if (!response?.ok) return null;
    try {
      const data: unknown = await response.json();
      if (typeof data === 'object' && data !== null && 'csrf' in data && typeof data.csrf === 'string') {
        return data.csrf;
      }
    } catch {
      return null;
    }
    return null;
  }

  function validCode(nonce: string): boolean {
    return /^[A-Za-z0-9_-]{43}$/.test(nonce);
  }

  async function exchange(nonce: string): Promise<boolean> {
    if (!validCode(nonce)) return false;
    csrf = await readCsrf(await localRequest('/api/auth/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ nonce }),
    }));
    return csrf !== null;
  }

  async function connect(nonce: string | null) {
    if (nonce === null || !(await exchange(nonce))) {
      csrf = await readCsrf(await localRequest('/api/session'));
      if (csrf === null && nonce !== null) message = 'This launch code is invalid or has expired.';
    }
    connecting = false;
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    const nonce = code.trim();
    code = '';
    message = '';
    busy = true;
    if (!(await exchange(nonce))) message = 'This launch code is invalid or has expired.';
    busy = false;
  }

  async function signOut() {
    if (!csrf || busy) return;
    busy = true;
    message = '';
    const response = await localRequest('/api/auth/logout', {
      method: 'POST',
      headers: { 'x-entrox-csrf': csrf },
    });
    if (response?.ok || response?.status === 401) {
      csrf = null;
      message = 'Signed out. Restart Entrox to open a new session.';
    } else {
      message = 'Could not sign out. Try again.';
    }
    busy = false;
  }

  function sessionExpired() {
    csrf = null;
    message = 'Local session expired. Restart Entrox for a new code.';
  }

  onMount(() => {
    const { hash, pathname, search } = window.location;
    if (hash) window.history.replaceState(window.history.state, '', pathname + search);
    const nonce = new URLSearchParams(hash.slice(1)).get('init');
    void connect(nonce);
  });
</script>

<div class="shell">
  <header>
    <span class="wordmark">Entrox</span>
    {#if csrf}
      <button class="secondary" type="button" onclick={signOut} disabled={busy}>Sign out</button>
    {/if}
  </header>

  <main>
    <section class="session" class:workbench={!!csrf} aria-labelledby="session-title">
      {#if connecting}
        <h1 id="session-title">Connecting to Entrox</h1>
      {:else if csrf}
        <h1 id="session-title">Connected to Entrox</h1>
        <Workbench {csrf} onSessionExpired={sessionExpired} />
      {:else}
        <h1 id="session-title">Connect to Entrox</h1>
        <p>Enter the one-time code shown in the terminal.</p>

        <form onsubmit={submit}>
          <label for="launch-code">One-time code</label>
          <input
            id="launch-code"
            type="password"
            bind:value={code}
            autocomplete="off"
            autocapitalize="none"
            spellcheck={false}
            required
            disabled={busy}
          />
          <button type="submit" disabled={busy}>Connect</button>
        </form>
      {/if}
      <div class="message" aria-live="polite">{message}</div>
    </section>
  </main>

  <footer><a href="/licenses.md">Third-party licenses</a></footer>
</div>
