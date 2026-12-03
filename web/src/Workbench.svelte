<script lang="ts">
  import { onMount } from 'svelte';
  import {
    bytesFromResult, describeBytes, frameRun, INPUT_LIMIT, prettyReport, visibleText,
    type Catalog, type Direction, type Mode, type RunOptions, type RunResult,
  } from './workbench';
  import CommandExport from './CommandExport.svelte';

  let { csrf, onSessionExpired }: { csrf: string; onSessionExpired: () => void } = $props();

  const modes: { value: Mode; label: string; action: string }[] = [
    { value: 'analyze', label: 'Analyze', action: 'Analyze input' },
    { value: 'inspect', label: 'Inspect', action: 'Inspect format' },
    { value: 'auto', label: 'Auto Decode', action: 'Find decoding chains' },
    { value: 'transform', label: 'Transform', action: 'Run transform' },
    { value: 'digest', label: 'Digest', action: 'Calculate digest' },
    { value: 'verify', label: 'Verify', action: 'Verify digest' },
    { value: 'pipe', label: 'Pipeline', action: 'Run pipeline' },
  ];
  const statusMessages: Record<string, string> = {
    ok: 'Complete',
    matched: 'Digest matches',
    solved: 'Decoding chain verified',
    scan_only: 'Scan complete',
    no_solution: 'No decoding chain found',
    ambiguous: 'Multiple plausible interpretations',
    unsupported: 'Recognized format has no automatic decoder',
    crypto_wall: 'Encrypted input needs credentials. Use the CLI to decrypt.',
    truncated_by_timeout: 'Time limit reached. Rankings are partial.',
    guardrail: 'Analysis limit reached',
    mismatch: 'Digest mismatch',
    invalid_data: 'Malformed or incomplete input',
    invalid_options: 'Check the operation settings',
    input_limit: 'Input exceeds 8 MiB',
    output_limit: 'Output or decompression exceeds the operation limit',
    busy: 'Another operation is still running',
  };

  let catalog = $state<Catalog>();
  let catalogLoading = $state(true);
  let catalogMessage = $state('');
  let mode = $state<Mode>('analyze');
  let direction = $state<Direction>('decode');
  let algorithm = $state('');
  let hash = $state('sha256');
  let expected = $state('');
  let outputHash = $state('sha256');
  let outputExpected = $state('');
  let parameter = $state('');
  let deep = $state(false);
  let scan = $state(false);
  let pipeline = $state<string[]>([]);
  let inputMode = $state<'text' | 'file'>('text');
  let inputText = $state('');
  let file = $state<File>();
  let worker = $state<AbortController>();
  let result = $state<RunResult>();
  let bytes = $state.raw<Uint8Array<ArrayBuffer>>();
  let preview = $state<{ preview: string; text?: string }>();
  let message = $state('');
  let actionStatus = $state('');
  let idleTimer: number;
  let downloadUrl: string | undefined;

  let algorithms = $derived(catalog?.operations.filter(op =>
    op.directions.some(item => item.name === direction)) ?? []);
  let hashAlgorithms = $derived(catalog?.operations.filter(op =>
    op.directions.some(item => item.name === 'hash')) ?? []);
  let chosen = $derived(algorithms.find(op => op.id === algorithm));
  let recipe = $derived(catalog ? [...pipeline, catalog.pipeline.final].join(' | ') : '');
  let action = $derived(modes.find(item => item.value === mode)?.action);
  let digest = $derived(reportDigest(result?.report));
  let rankings = $derived(reportRankings(result?.report));

  async function loadCatalog(signal: AbortSignal) {
    try {
      const response = await fetch('/api/catalog', { cache: 'no-store', mode: 'same-origin', signal });
      if (response.status === 401) {
        onSessionExpired();
      } else if (!response.ok) {
        catalogMessage = 'The operation catalog is unavailable.';
      } else {
        const data: Catalog = await response.json();
        catalog = data;
        algorithm = data.operations.find(op => op.id === 'base64')?.id ?? '';
      }
    } catch {
      if (!signal.aborted) catalogMessage = 'Could not connect to the local workbench.';
    } finally {
      catalogLoading = false;
    }
  }

  function refreshIdle() {
    window.clearTimeout(idleTimer);
    idleTimer = window.setTimeout(() => {
      parameter = '';
      if (!worker) onSessionExpired();
    }, 30 * 60 * 1000);
  }

  onMount(() => {
    const fetchCatalog = new AbortController();
    void loadCatalog(fetchCatalog.signal);
    refreshIdle();
    return () => {
      fetchCatalog.abort();
      worker?.abort();
      window.clearTimeout(idleTimer);
      if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    };
  });

  function resetResult() {
    result = undefined;
    bytes = undefined;
    preview = undefined;
    message = '';
    actionStatus = '';
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    downloadUrl = undefined;
  }

  function setMode(value: Mode) {
    mode = value;
    parameter = '';
    outputExpected = '';
    resetResult();
  }

  function changeDirection(next: Direction) {
    direction = next;
    const choices = catalog?.operations.filter(op => op.directions.some(item => item.name === next)) ?? [];
    if (!choices.some(op => op.id === algorithm)) algorithm = choices[0]?.id ?? '';
    parameter = '';
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (!catalog || worker) return;
    resetResult();
    refreshIdle();
    const secret = parameter;
    parameter = '';
    let options: RunOptions;
    switch (mode) {
      case 'transform': {
        if (!chosen) {
          message = 'Choose an algorithm.';
          return;
        }
        const field = chosen.parameter;
        options = { operation: mode, algorithm, direction };
        if (field) options.parameter = field.name + '=' + secret;
        break;
      }
      case 'auto': options = { operation: mode, deep, scan }; break;
      case 'digest': options = { operation: mode, algorithm: hash }; break;
      case 'verify': options = { operation: mode, algorithm: hash, expected: expected.trim() }; break;
      case 'pipe': options = { operation: mode, recipe }; break;
      default: options = { operation: mode };
    }
    if ((options.operation === 'auto' || options.operation === 'transform') && outputExpected.trim()) {
      options.output_digest = { algorithm: outputHash, expected: outputExpected.trim() };
    }
    const input = inputMode === 'file' ? file : new Blob([inputText]);
    if (!input) {
      message = 'Choose a file to process.';
      return;
    }
    const current = new AbortController();
    worker = current;
    try {
      const response = await fetch('/api/run', {
        method: 'POST', mode: 'same-origin', cache: 'no-store',
        headers: { 'x-entrox-csrf': csrf },
        body: frameRun(options, input), signal: current.signal,
      });
      if (response.status === 401) {
        onSessionExpired();
        return;
      }
      const data: RunResult = await response.json();
      bytes = bytesFromResult(data);
      preview = bytes ? describeBytes(bytes) : undefined;
      result = data;
    } catch (error) {
      message = current.signal.aborted ? 'Operation cancelled.' :
        error instanceof Error ? visibleText(error.message) : 'The operation failed.';
    } finally {
      worker = undefined;
      refreshIdle();
    }
  }

  function chooseFile(chosenFile: File | undefined) {
    file = chosenFile;
    inputMode = 'file';
    resetResult();
    if (file && file.size > INPUT_LIMIT) message = 'Input must be 8 MiB or smaller.';
  }

  function reportDigest(report: unknown) {
    return report && typeof report === 'object' && 'digest' in report && typeof report.digest === 'string'
      ? report.digest : undefined;
  }

  function reportRankings(report: unknown) {
    if (!report || typeof report !== 'object' || !('results' in report) || !Array.isArray(report.results)) return [];
    return report.results as { rank: number; confidence: number; chain: { op: string; direction: string }[] }[];
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      actionStatus = 'Copied.';
    } catch {
      actionStatus = 'Clipboard unavailable. Select the text to copy it.';
    }
  }

  function download() {
    if (!bytes) return;
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    downloadUrl = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const link = document.createElement('a');
    link.href = downloadUrl;
    link.download = 'entrox-output.bin';
    link.click();
  }
</script>

<svelte:window onkeydown={refreshIdle} onpointerdown={refreshIdle} />

{#if catalog}
  <nav class="operation-nav" aria-label="Operations">
    {#each modes as item (item.value)}
      <button type="button" class:current={mode === item.value} aria-pressed={mode === item.value}
        disabled={!!worker} onclick={() => setMode(item.value)}>{item.label}</button>
    {/each}
  </nav>
  <div class="workspace-grid">
    <section class="workspace-panel" aria-labelledby="input-title">
      <div class="panel-heading">
        <h2 id="input-title">Input</h2>
        <div class="segmented" aria-label="Input source">
          <button type="button" class:current={inputMode === 'text'} aria-pressed={inputMode === 'text'}
            disabled={!!worker} onclick={() => inputMode = 'text'}>Text</button>
          <button type="button" class:current={inputMode === 'file'} aria-pressed={inputMode === 'file'}
            disabled={!!worker} onclick={() => inputMode = 'file'}>File</button>
        </div>
      </div>
      <form onsubmit={submit}>
        <fieldset disabled={!!worker}>
          {#if inputMode === 'text'}
            <label for="input-text" class="sr-only">Input text</label>
            <textarea id="input-text" class="payload" bind:value={inputText} placeholder="Paste input here" spellcheck={false}></textarea>
          {:else}
            <div class="upload-zone">
              <label for="input-file">Upload a file</label>
              <input id="input-file" type="file" onchange={event => chooseFile(event.currentTarget.files?.[0])} />
              <p>{file ? visibleText(file.name) + ' · ' + file.size.toLocaleString() + ' bytes' : 'Up to 8 MiB'}</p>
            </div>
          {/if}

          {#if mode === 'auto'}
            <div class="operation-settings toggle-row">
              <label><input type="checkbox" bind:checked={deep} /> Deep search</label>
              <label><input type="checkbox" bind:checked={scan} /> Scan for embedded data</label>
            </div>
          {:else if mode === 'transform'}
            <div class="operation-settings">
              <div class="fields-row">
                <div>
                  <label for="direction">Direction</label>
                  <select id="direction" value={direction} onchange={event => changeDirection(event.currentTarget.value as Direction)}>
                    <option value="decode">Decode</option><option value="encode">Encode</option>
                    <option value="decompress">Decompress</option><option value="compress">Compress</option>
                  </select>
                </div>
                <div>
                  <label for="algorithm">Algorithm</label>
                  <select id="algorithm" bind:value={algorithm} onchange={() => parameter = ''}>
                    {#each algorithms as op (op.id)}<option value={op.id}>{op.id}</option>{/each}
                  </select>
                </div>
              </div>
              {#if chosen?.parameter}
                <label for="parameter">{chosen.parameter.name === 'key' ? 'Key' : chosen.parameter.name}</label>
                <input id="parameter" type={chosen.parameter.secret ? 'password' : 'text'}
                  bind:value={parameter} autocomplete="off" spellcheck={false} required aria-describedby="parameter-hint" />
                <small id="parameter-hint">{chosen.parameter.hint}</small>
              {/if}
              {#if chosen}<small>{chosen.summary}</small>{/if}
            </div>
          {:else if mode === 'digest' || mode === 'verify'}
            <div class="operation-settings">
              <label for="hash-algorithm">Digest algorithm</label>
              <select id="hash-algorithm" bind:value={hash}>
                {#each hashAlgorithms as op (op.id)}<option value={op.id}>{op.id}</option>{/each}
              </select>
              {#if mode === 'verify'}
                <label for="expected-digest">Expected digest</label>
                <input id="expected-digest" bind:value={expected} required autocomplete="off" spellcheck={false} />
              {/if}
              {#if hashAlgorithms.find(op => op.id === hash)?.directions.some(d => d.security === 'broken')}
                <small>This algorithm is for legacy compatibility.</small>
              {/if}
            </div>
          {:else if mode === 'pipe'}
            <div class="operation-settings">
              <ol class="steps">
                {#each pipeline as step, index (index)}
                  <li><code>{step}</code><button type="button" class="secondary"
                    aria-label={`Remove stage ${index + 1}`}
                    onclick={() => pipeline = pipeline.filter((_, at) => at !== index)}>Remove</button></li>
                {/each}
                <li><code>{catalog.pipeline.final}</code></li>
              </ol>
              <div class="actions">
                {#each catalog.pipeline.stages as stage (stage.token)}
                  <button type="button" class="secondary" disabled={pipeline.length >= catalog.pipeline.max_stages - 1}
                    onclick={() => pipeline = [...pipeline, stage.token]}>Add {stage.label}</button>
                {/each}
              </div>
            </div>
          {/if}
          {#if mode === 'auto' || mode === 'transform'}
            <details class="operation-settings">
              <summary>Check an expected output digest</summary>
              <label for="output-hash">Output digest algorithm</label>
              <select id="output-hash" bind:value={outputHash}>
                {#each hashAlgorithms as op (op.id)}<option value={op.id}>{op.id}</option>{/each}
              </select>
              <label for="output-expected">Expected output digest</label>
              <input id="output-expected" bind:value={outputExpected} autocomplete="off" spellcheck={false} />
            </details>
          {/if}
        </fieldset>
        <div class="actions"><button type="submit" disabled={!!worker}>{action}</button>
          {#if worker}<button class="secondary" type="button" onclick={() => worker?.abort()}>Cancel</button>{/if}
        </div>
      </form>
    </section>

    <section class="workspace-panel results" aria-labelledby="results-title" aria-busy={!!worker}>
      <div class="panel-heading"><h2 id="results-title">Result</h2></div>
      {#if worker}
        <p role="status">Processing input…</p>
      {:else if message}
        <p class="message" role="status">{message}</p>
      {:else if result}
        <p class="result-status" role="status">{statusMessages[result.status] ?? visibleText(result.status)}</p>
        {#if rankings.length}
          <ol class="ranking">
            {#each rankings as rank (rank.rank)}
              <li><span>{rank.chain.map(step => visibleText(step.op + ' ' + step.direction)).join(' → ') || 'Original input'}</span>
                <strong>{(rank.confidence * 100).toFixed(1)}% confidence</strong></li>
            {/each}
          </ol>
          <button class="secondary" type="button" onclick={() => copy(prettyReport(rankings))}>Copy ranked chains</button>
        {/if}
        {#if preview}
          <pre aria-label="Result preview">{preview.preview}</pre>
          <small>Verification checks full input consumption, trailing bytes and any supplied digest. Confidence describes the fit of a decoding chain.</small>
          <div class="actions">
            <button class="secondary" type="button" onclick={download}>Download result</button>
            {#if preview.text !== undefined}
              <button class="secondary" type="button" onclick={() => copy(preview?.text ?? '')}>Copy text</button>
            {/if}
          </div>
        {:else if digest}
          <pre aria-label="Digest">{visibleText(digest)}</pre>
          <button class="secondary" type="button" onclick={() => copy(digest ?? '')}>Copy digest</button>
        {/if}
        <span role="status">{actionStatus}</span>
        {#if result.report}
          <details open={!preview && !digest && !rankings.length}>
            <summary>Operation report</summary>
            <pre>{prettyReport(result.report)}</pre>
          </details>
        {/if}
      {:else}
        <p>Results appear here after you run an operation.</p>
      {/if}
    </section>
  </div>
{/if}
{#if catalogLoading}<p role="status">Loading operations…</p>{/if}
{#if catalogMessage}<p role="status">{catalogMessage}</p>{/if}
<details class="cli-panel" open={!catalog && !catalogLoading}>
  <summary>Encryption and key generation</summary>
  <CommandExport />
</details>
