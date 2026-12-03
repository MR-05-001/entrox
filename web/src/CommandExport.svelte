<script lang="ts">
  import { command, type Recipe, type Shell } from './commands';

  let recipe = $state<Recipe>('ageEncrypt');
  let shell = $state<Shell>('posix');
  let copied = $state('');
  let output: HTMLTextAreaElement;
  let text = $derived(command(recipe, shell));

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      copied = 'Command copied.';
    } catch {
      output.select();
      copied = 'Command selected. Use your keyboard to copy it.';
    }
  }
</script>

<section class="commands" aria-labelledby="commands-title">
  <h2 id="commands-title">CLI commands</h2>
  <p>Set the referenced environment variables in your shell. Enter passphrases at the CLI prompt.</p>
  <div class="choices">
    <div>
      <label for="command-operation">Operation</label>
      <select id="command-operation" bind:value={recipe} onchange={() => copied = ''}>
        <optgroup label="age">
          <option value="ageEncrypt">Encrypt with passphrase</option>
          <option value="ageDecrypt">Decrypt with passphrase</option>
          <option value="ageRecipient">Encrypt for a recipient</option>
          <option value="ageIdentity">Decrypt with identity file</option>
          <option value="ageKeygen">Generate age identity</option>
        </optgroup>
        <optgroup label="Fernet">
          <option value="fernetEncrypt">Encrypt with Fernet</option>
          <option value="fernetDecrypt">Decrypt with Fernet</option>
          <option value="fernetKeygen">Generate Fernet key</option>
        </optgroup>
        <optgroup label="ENTX (experimental)">
          <option value="entxEncrypt">Encrypt with ENTX (experimental)</option>
          <option value="entxDecrypt">Decrypt with ENTX (experimental)</option>
          <option value="entxKeygen">Generate raw ENTX key (experimental)</option>
        </optgroup>
      </select>
    </div>
    <div>
      <label for="command-shell">Shell</label>
      <select id="command-shell" bind:value={shell} onchange={() => copied = ''}>
        <option value="posix">POSIX shell</option>
        <option value="powershell">PowerShell</option>
      </select>
    </div>
  </div>
  <textarea bind:this={output} value={text} aria-label="CLI command" readonly rows="3"></textarea>
  <button type="button" onclick={copy}>Copy command</button>
  <span role="status">{copied}</span>
</section>
