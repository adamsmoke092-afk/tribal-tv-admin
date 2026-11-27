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
): Promise<{ direct: DirectResource[] }> {
  const body = (payload ?? {}) as Record<string, unknown>;
  const list = (body.list ?? []) as unknown[];
  const direct: DirectResource[] = [];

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
      const resolution = obj.resolution == null ? 1080 : Number(obj.resolution);
      const codec = obj.codecName ?? obj.codec;
      direct.push({
        resourceId,
        resolution: `${resolution}p`,
        codec: typeof codec === "string" ? codec : "h264",
        sizeBytes: obj.size,
        url: link,
        userAgent,
      });
    }
  }

  return { direct };
}