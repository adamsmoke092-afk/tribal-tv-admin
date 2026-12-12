/**
 * Turning the upstream's resource list into PLAYABLE links.
 *
 * The upstream answers `/resource` with `data.list[]`, and each entry carries
 * a `resourceLink` -- sometimes a PLACEHOLDER (a deprecation hash, or
 * `macdn.aoneroom.com/other/`) rather than a playable URL. The reference
 * implementation resolves that, and so must we: the app needs a `direct[]` of
 * playable URLs and the User-Agent to fetch them with.
 *
 * THE RECOVERY IS A SECOND SIGNED CALL. Its query is signed PERCENT-DECODED,
 * so `failUrl` is encoded here and decoded by the signing side
 * (`sortedQueryString`). Signing the encoded form breaks it with a 403 that
 * looks exactly like a bad token.
 *
 * THE USER-AGENT IS THE SESSION'S OWN -- the same spoofed Android UA the
 * session authenticated with. The CDN wants a UA of that shape and NO
 * Referer: the DASH referer yields HTTP 429 on a direct MP4.
 *
 * THIS LIVES HERE, NOT IN `vod-proxy/index.ts`, because `index.ts` calls
 * `Deno.serve` at the top level: importing it from a test would start a
 * server. This module can be imported, and therefore tested.
 */

import type { DispatchResult } from "./upstream.ts";
import { isPlaceholderUrl, RESOURCE_POSITION_PATH } from "./moviebox.ts";

/** One playable stream, as the app receives it. */
export interface DirectResource {
  resourceId: string;
  /** "1080p", because the upstream sends a bare number and the app expects a label. */
  resolution: string;
  codec: string;
  sizeBytes: unknown;
  url: string;
  userAgent: string;
  /**
   * The season and episode THIS link belongs to; 0 and 0 for a film.
   *
   * The upstream's `/resource` IGNORES the `se` and `ep` query parameters
   * (measured 2026-12-11 from a phone, straight against the upstream: the same
   * 20 links came back for no episode, S1E1, S1E2 and S2E1). A series is
   * answered as ONE list, every episode mixed together, and the only thing
   * that says which episode a link is, is these two fields on each entry.
   * Before v14 they were dropped here, so the app could not tell episodes
   * apart and "best resolution" picked an arbitrary one.
   */
  season: number;
  episode: number;
}

/** What the caller wants out of the list. All optional; none means "everything". */
export interface ResourceFilter {
  /** Keep only links of this season (0 or absent: any). */
  season?: number;
  /** Keep only links of this episode (0 or absent: any). */
  episode?: number;
  /**
   * Do not hand out anything above this height (1080 means "up to 1080p").
   * When EVERY link of an episode is above the cap, the lowest one is kept:
   * a title that only exists in 4K must still play.
   */
  maxResolution?: number;
}

/** The upstream's pager, as read from the top level of an unwrapped page. */
export interface PageInfo {
  hasMore: boolean;
  nextPage: number | null;
  totalCount: number | null;
}

/**
 * How many upstream pages one request may read. The upstream pages 20 links at
 * a time and REFUSES a larger `perPage` (50 and 100 both fail), so a series of
 * N episodes costs ceil(N/20) sequential calls to reach the last one. 12 pages
 * is 240 links. Past that the answer is flagged `truncated`, never guessed.
 */
export const MAX_EPISODE_PAGES = 12;

function toInt(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : 0;
}

/** The upstream sends a bare number ("1080"); a missing one is treated as 1080, as before. */
function heightOf(obj: Record<string, unknown>): number {
  if (obj.resolution == null) return 1080;
  const n = Number(obj.resolution);
  return Number.isFinite(n) ? n : 1080;
}

/** `ep` is what the reference client reads; `episode` is the same value under another name. */
function seasonOf(obj: Record<string, unknown>): number {
  return toInt(obj.se);
}
function episodeOf(obj: Record<string, unknown>): number {
  return toInt(obj.ep ?? obj.episode);
}

/** Does this link belong to the requested season/episode? 0 means "don't care". */
export function matchesEpisode(
  obj: Record<string, unknown>,
  season: number,
  episode: number,
): boolean {
  if (season > 0 && seasonOf(obj) !== season) return false;
  if (episode > 0 && episodeOf(obj) !== episode) return false;
  return true;
}

/** Is this link AFTER the target in (season, episode) order? */
function isAfter(obj: Record<string, unknown>, season: number, episode: number): boolean {
  // "Any season" has no order to run past.
  if (season <= 0) return false;
  const s = seasonOf(obj);
  if (s !== season) return s > season;
  return episode > 0 && episodeOf(obj) > episode;
}

/** True when the page's links are in non-decreasing (season, episode) order. */
function isAscending(list: Record<string, unknown>[]): boolean {
  for (let i = 1; i < list.length; i++) {
    const a = list[i - 1], b = list[i];
    const sa = seasonOf(a), sb = seasonOf(b);
    if (sb < sa || (sb === sa && episodeOf(b) < episodeOf(a))) return false;
  }
  return true;
}

export function readPager(payload: unknown): PageInfo {
  const pager = ((payload as Record<string, unknown> | null)?.pager ?? {}) as Record<
    string,
    unknown
  >;
  const next = toInt(pager.nextPage);
  const total = toInt(pager.totalCount);
  return {
    hasMore: pager.hasMore === true,
    nextPage: next > 0 ? next : null,
    totalCount: total > 0 ? total : null,
  };
}

/**
 * Walk the upstream's pages until the requested episode has been read.
 *
 * `first` is page 1, already fetched. `fetchPage(n)` fetches page n.
 *
 * It stops, in this order, when:
 *  - the upstream says there is no further page;
 *  - the current page already runs PAST the target episode. The list has been
 *    observed in ascending (season, episode) order (Breaking Bad: S1E1 ...
 *    S5E16 over 4 pages), so nothing later can match. That is trusted only
 *    when THIS page is itself in ascending order; otherwise the scan goes on;
 *  - `maxPages` have been read (flagged `truncated`);
 *  - a page fails (flagged `truncated`; what was already found is kept).
 *
 * It returns an unwrapped-looking `{ list }` holding only the matching links.
 */
export async function collectEpisodeList(
  first: unknown,
  fetchPage: (page: number) => Promise<DispatchResult>,
  season: number,
  episode: number,
  maxPages: number = MAX_EPISODE_PAGES,
): Promise<{ payload: { list: unknown[] }; pagesRead: number; truncated: boolean }> {
  const matched: unknown[] = [];
  const seen = new Set<string>();
  let payload: unknown = first;
  let page = 1;
  let pagesRead = 1;
  let truncated = false;

  for (;;) {
    const list = (((payload ?? {}) as Record<string, unknown>).list ?? []) as Record<
      string,
      unknown
    >[];
    for (const item of list) {
      if (!matchesEpisode(item, season, episode)) continue;
      const id = String(item.resourceId ?? item.id ?? "");
      if (id && seen.has(id)) continue;
      if (id) seen.add(id);
      matched.push(item);
    }

    const pager = readPager(payload);
    if (!pager.hasMore) break;

    const last = list[list.length - 1];
    if (last && isAscending(list) && isAfter(last, season, episode)) break;

    if (pagesRead >= maxPages) {
      truncated = true;
      break;
    }

    const wanted = pager.nextPage ?? page + 1;
    // A pager that points backwards or sideways would loop; stop instead.
    if (wanted <= page) {
      truncated = true;
      break;
    }
    let answer: DispatchResult;
    try {
      answer = await fetchPage(wanted);
    } catch {
      truncated = true;
      break;
    }
    if (answer.status >= 400 || answer.json == null) {
      truncated = true;
      break;
    }
    payload = answer.json;
    page = wanted;
    pagesRead++;
  }

  return { payload: { list: matched }, pagesRead, truncated };
}

/**
 * Drop links above `cap`, per episode. An episode whose links are ALL above
 * the cap keeps its lowest one, so a 4K-only title is still playable.
 */
export function capResolution(
  list: Record<string, unknown>[],
  cap: number,
): Record<string, unknown>[] {
  const groups = new Map<string, Record<string, unknown>[]>();
  for (const it of list) {
    const key = `${seasonOf(it)}:${episodeOf(it)}`;
    const g = groups.get(key);
    if (g) g.push(it);
    else groups.set(key, [it]);
  }
  const keep = new Set<Record<string, unknown>>();
  for (const g of groups.values()) {
    const ok = g.filter((it) => heightOf(it) <= cap);
    if (ok.length > 0) ok.forEach((it) => keep.add(it));
    else keep.add(g.reduce((lo, it) => (heightOf(it) < heightOf(lo) ? it : lo)));
  }
  return list.filter((it) => keep.has(it));
}

/**
 * Resolve the upstream's resource list into playable links.
 *
 * THE PAYLOAD ARRIVES ALREADY UNWRAPPED. `dispatchSigned` returns
 * `unwrapEnvelope(JSON.parse(body))`, so the upstream's
 * `{ code, message, data: { list } }` reaches this function as `{ list }`.
 *
 * READING `payload.data.list` -- one level too deep -- finds nothing, returns
 * an EMPTY `direct[]`, and the app reports "no playable stream for this
 * title" while every layer beneath the resolver worked perfectly. That is
 * exactly what happened on 2026-11-27: the app, the proxy route, the session,
 * the entitlement and the placeholder recovery were all fine, and the only
 * broken thing was that this function looked in the wrong place. The same
 * mistake was made twice, here and on the recovery's answer.
 *
 * The lesson is not "remember the unwrap"; it is that a function which
 * silently returns `[]` for a shape it does not recognise will be believed.
 * `resources.test.ts` pins both levels so the trap cannot reopen.
 */
export async function resolveResources(
  payload: unknown,
  subjectId: string,
  userAgent: string,
  dispatch: (path: string) => Promise<DispatchResult>,
  filter: ResourceFilter = {},
): Promise<{ direct: DirectResource[] }> {
  const body = (payload ?? {}) as Record<string, unknown>;
  let list = (body.list ?? []) as unknown[];
  const direct: DirectResource[] = [];

  // THE FILTER RUNS BEFORE THE RECOVERY CALLS, so a link that is about to be
  // dropped never costs a second signed upstream call.
  const season = filter.season ?? 0;
  const episode = filter.episode ?? 0;
  if (season > 0 || episode > 0) {
    list = list.filter((it) => matchesEpisode(it as Record<string, unknown>, season, episode));
  }
  const cap = filter.maxResolution ?? 0;
  if (cap > 0) list = capResolution(list as Record<string, unknown>[], cap);

  for (const item of list) {
    const obj = item as Record<string, unknown>;
    const resourceId = String(obj.resourceId ?? obj.id ?? "");
    let link = String(obj.resourceLink ?? obj.url ?? "");

    if (isPlaceholderUrl(link) && resourceId) {
      try {
        const recovered = await dispatch(
          `${RESOURCE_POSITION_PATH}?subjectId=${subjectId}` +
            `&resourceId=${resourceId}` +
            `&failUrl=${encodeURIComponent(link)}&failCode=404&resourceNum=0&isVip=true`,
        );
        // The same rule as above: the recovery's answer is unwrapped too, so
        // its `list` is at the TOP level.
        if (recovered.status < 400) {
          const candidates =
            ((recovered.json as Record<string, unknown> | null)?.list ?? []) as unknown[];
          for (const candidate of candidates) {
            const cand = candidate as Record<string, unknown>;
            const candId = String(cand.resourceId ?? cand.id ?? "");
            const candLink = String(cand.resourceLink ?? cand.url ?? "");
            if (candId === resourceId && candLink && !isPlaceholderUrl(candLink)) {
              link = candLink;
              break;
            }
          }
        }
      } catch {
        // A failed recovery leaves the placeholder OUT of the list, which is
        // the correct outcome: the app must never be handed a link that
        // cannot play.
      }
    }

    if (link && !isPlaceholderUrl(link)) {
      // The upstream sends a bare resolution ("1080") and the reference turns
      // it into "1080p". An `unknown` is not allowed in a template literal, so
      // the number is taken explicitly.
      const resolution = heightOf(obj);
      const codec = obj.codecName ?? obj.codec;
      direct.push({
        resourceId,
        resolution: `${resolution}p`,
        codec: typeof codec === "string" ? codec : "h264",
        sizeBytes: obj.size,
        url: link,
        userAgent,
        season: seasonOf(obj),
        episode: episodeOf(obj),
      });
    }
  }

  return { direct };
}