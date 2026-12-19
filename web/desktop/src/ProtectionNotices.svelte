<script lang="ts">
  // The vault-protection warnings at the top of the vault list (ADR 0013 3e): the O9 "paused" and O8 "admin key"
  // banners, "Make a new Recovery Kit" and the other warnings, each with its one action. Settings shows every row.
  import Icon from "./Icon.svelte";
  import { ACTION_TEXT, protectionItems } from "./protection.ts";
  import { earlierDismissed, passwordChangeSuggested, performProtection, protection, removedDismissed } from "./protectionState.ts";

  const items = $derived(
    $protection
      ? protectionItems($protection.status, $protection.names, Date.now(), $removedDismissed, {
          earlierDismissed: $earlierDismissed, changeSuggested: $passwordChangeSuggested,
        }).filter((i) => i.warn)
      : [],
  );
</script>

{#if items.length}
  <div class="pq-notices" role="region" aria-label="Vault protection">
    {#each items as it (it.id)}
      <div class="pq-notice" data-id={it.id}>
        <span class="pq-ic" aria-hidden="true"><Icon name={it.icon} size={16} /></span>
        <div class="pq-text">
          <p class="pq-title">{it.title}</p>
          {#if it.detail}<p class="pq-detail">{it.detail}</p>{/if}
          {#if it.action || it.secondary}
            <div class="pq-actions">
              {#if it.action}
                <button type="button" class="secondary small" aria-label="{it.title}: {ACTION_TEXT[it.action]}" onclick={() => performProtection(it.action!)}>{ACTION_TEXT[it.action]}</button>
              {/if}
              {#if it.secondary}
                <button type="button" class="ghost small" aria-label="{it.title}: {ACTION_TEXT[it.secondary]}" onclick={() => performProtection(it.secondary!)}>{ACTION_TEXT[it.secondary]}</button>
              {/if}
            </div>
          {/if}
        </div>
      </div>
    {/each}
  </div>
{/if}

<style>
  .pq-notices { display: flex; flex-direction: column; gap: 6px; padding: 8px 10px 4px; }
  .pq-notice { display: flex; gap: 8px; align-items: flex-start; padding: 9px 10px; border-radius: var(--keylet-radius-chip); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); }
  .pq-ic { color: var(--keylet-warn); flex: none; padding-top: 1px; }
  .pq-text { display: flex; flex-direction: column; gap: 3px; min-width: 0; align-items: flex-start; }
  .pq-title { margin: 0; font-weight: 600; color: var(--keylet-ink); }
  .pq-detail { margin: 0; color: var(--keylet-ink-2); font-size: 12px; line-height: 1.35; }
  .pq-actions { display: flex; gap: 6px; margin-top: 3px; flex-wrap: wrap; }
</style>
