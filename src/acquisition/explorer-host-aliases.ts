export interface ExplorerOriginCandidate {
  pageOrigin: string;
  apiOrigin?: string;
}

const HOST_ALIASES: Record<string, ExplorerOriginCandidate[]> = {
  'hyperevmscan.io': [
    {
      pageOrigin: 'https://hyperevmscan.io',
      apiOrigin: 'https://api.hyperevmscan.io',
    },
  ],
  'purrsec.com': [
    {
      pageOrigin: 'https://hyperevmscan.io',
      apiOrigin: 'https://api.hyperevmscan.io',
    },
  ],
};

export function getExplorerOriginCandidates(origin: string): ExplorerOriginCandidate[] {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return [{ pageOrigin: origin, apiOrigin: origin }];
  }

  const hostname = parsed.hostname.toLowerCase();
  const aliases = HOST_ALIASES[hostname] ?? [];
  const defaults: ExplorerOriginCandidate[] = [{
    pageOrigin: parsed.origin,
    apiOrigin: parsed.origin,
  }];

  const seen = new Set<string>();
  const candidates: ExplorerOriginCandidate[] = [];

  for (const candidate of [...defaults, ...aliases]) {
    const key = `${candidate.pageOrigin}|${candidate.apiOrigin ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    candidates.push(candidate);
  }

  return candidates;
}
