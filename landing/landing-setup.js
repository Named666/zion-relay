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

  const benchHighlights = [
    { k: 'Ingest events/s', zion: '23,154', strfry: '11,264', note: '2.06× standalone ingest' },
    { k: 'Live fan-out p99', zion: '5.7 ms', strfry: '182.6 ms', note: 'about 32× faster' },
    { k: 'Idle PSS', zion: '50.3 MiB', strfry: '75.5 MiB', note: 'about 33% lower idle memory' }
  ];

  const featureRows = [
    { k: 'Web of Trust', zion: 'Built-in, on by default', strfry: 'Not built in' },
    { k: 'NIP-50 search', zion: 'SQLite FTS5, on by default', strfry: 'Not supported' },
    { k: 'NIP-86 management', zion: 'Full HTTP JSON-RPC API', strfry: 'Not supported' },
    { k: 'Native TLS', zion: 'BearSSL TLS 1.2 on the relay port', strfry: 'Needs a reverse proxy' },
    { k: 'NIP-17 gift wraps', zion: 'Write-gated: AUTH + recipient follows sender', strfry: 'Accepts kind 1059 without a follow check' },
    { k: 'NIP-04 kind 4', zion: 'Off by default; AUTH and follow gate when enabled', strfry: 'Accepted as a normal event; reads restricted' },
    { k: 'Chord-DSHT sharding', zion: 'Built-in shard storage and routing', strfry: 'Single-node LMDB' },
    { k: 'NIP-05 verified users', zion: 'Opt-in write gate', strfry: 'Not built in' },
    { k: 'NIP-13 proof of work', zion: 'Built-in min_pow_difficulty', strfry: 'Not built in' },
    { k: 'NIP-29 relay groups', zion: 'Built-in', strfry: 'Not built in' },
    { k: 'NIP-43 access metadata', zion: 'Built-in join, leave, and membership', strfry: 'Not supported' },
    { k: 'NIP-62 request to vanish', zion: 'Built-in', strfry: 'Not supported' },
    { k: 'NIP-67 EOSE hint', zion: 'Advertised completeness hint', strfry: 'Not supported' },
    { k: 'NIP-91 AND tag filters', zion: 'Built-in, up to 32 values', strfry: 'Not supported' },
    { k: 'NIP-45 COUNT', zion: 'COUNT plus HyperLogLog', strfry: 'COUNT without HyperLogLog' },
    { k: 'NIP-65 relay lists', zion: 'Used for acquisition and DSHT routing', strfry: 'Stored only' },
    { k: 'NIP-77 Negentropy', zion: 'Built-in, off by default', strfry: 'Reference implementation, on by default' },
    { k: 'Sync and mirroring', zion: 'In-process acquire and mirroring', strfry: 'Separate sync, stream, and router tools' },
    { k: 'Zero-downtime restart', zion: 'SIGUSR2 with connection handoff', strfry: 'SIGUSR1 graceful shutdown, no fd handoff' },
    { k: 'Rate limits', zion: 'Built-in IP and pubkey rate limits', strfry: 'No built-in rate limiter' },
    { k: 'Storage', zion: 'Vendored SQLite WAL and FTS5', strfry: 'LMDB, FlatBuffers, and zstd' },
    { k: 'Build', zion: 'C99, vendored deps, libc / libm / libpthread', strfry: 'C++20 with system libraries' },
    { k: 'Write-policy plugin', zion: 'Compiled-in rules; external plugins deferred', strfry: 'External executable writePolicy plugin' },
    { k: 'WebSocket compression', zion: 'Uncompressed frames only', strfry: 'permessage-deflate' },
    { k: 'NodeInfo 2.1', zion: 'Not served', strfry: 'Served' },
    { k: 'Import / export', zion: '--export / --import JSONL, --backup, --check-db', strfry: 'export / import, plus compact, delete, scan, dict, info, monitor' }
  ];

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
    infoNips, limitRows, benchHighlights, featureRows
  };
}
