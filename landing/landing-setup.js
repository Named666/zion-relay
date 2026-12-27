import { computed, createResource, signal } from 'basedom';

export default function setup() {
  const [copied, setCopied] = signal('');

  const wsUrl = computed(() => {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    return proto + '/' + '/' + location.host + '/';
  });

  const nip11Curl = computed(() =>
    'curl -H "Accept: application/nostr+json" ' + location.origin + '/'
  );

  const info = createResource(async (_src, ctx) => {
    const res = await fetch('/', {
      headers: { Accept: 'application/nostr+json' },
      signal: ctx.signal
    });
    if (!res.ok) throw new Error('NIP-11 request failed (' + res.status + ')');
    return res.json();
  });

  const infoLoading = computed(() => info.loading());
  const infoFailed = computed(() => !!info.error());
  const infoReady = computed(() => !!info() && !info.loading());
  const infoError = computed(() => {
    const err = info.error();
    return err ? String(err.message || err) : '';
  });

  const infoName = computed(() => (info() && info().name) || 'Zion Relay');
  const infoDescription = computed(() => (info() && info().description) || '');
  const infoSoftware = computed(() => (info() && info().software) || '');
  const infoVersion = computed(() => (info() && info().version) || '');
  const infoSelf = computed(() => {
    const doc = info();
    if (!doc) return '—';
    return doc.self || doc.pubkey || 'not published';
  });
  const writesLabel = computed(() => {
    const doc = info();
    if (!doc || !doc.limitation) return '—';
    return doc.limitation.restricted_writes ? 'Restricted writes' : 'Open writes';
  });
  const infoNips = computed(() => {
    const doc = info();
    return doc && Array.isArray(doc.supported_nips) ? doc.supported_nips : [];
  });
  const limitRows = computed(() => {
    const doc = info();
    const lim = doc && doc.limitation ? doc.limitation : {};
    const keys = [
      'max_message_length',
      'max_subscriptions',
      'max_filters',
      'max_limit',
      'default_limit',
      'max_event_tags',
      'max_content_length',
      'max_subid_length',
      'min_pow_difficulty',
      'auth_required',
      'payment_required',
      'restricted_writes'
    ];
    return keys.filter((k) => lim[k] !== undefined).map((k) => ({ k, v: String(lim[k]) }));
  });

  const copyWsLabel = computed(() => copied() === 'ws' ? 'Copied' : 'Copy URL');
  const copyNipLabel = computed(() => copied() === 'nip11' ? 'Copied' : 'Copy command');

  async function copyText(text, which) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(which);
    } catch {
      setCopied('');
    }
  }
  function copyWs() { copyText(wsUrl(), 'ws'); }
  function copyNip11() { copyText(nip11Curl(), 'nip11'); }
  function reloadInfo() { info.refetch(); }

  return {
    wsUrl, nip11Curl, copyWs, copyNip11, copyWsLabel, copyNipLabel, reloadInfo,
    infoLoading, infoFailed, infoReady, infoError,
    infoName, infoDescription, infoSoftware, infoVersion, infoSelf, writesLabel,
    infoNips, limitRows
  };
}
