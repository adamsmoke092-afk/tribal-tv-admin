import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import type { DispatchResult } from "./upstream.ts";
import { resolveResources } from "./resources.ts";

/**
 * The resolver, pinned at the level where it actually broke.
 *
 * On 2026-11-27 the device reported "No playable stream for this title" for
 * every title. Everything underneath was fine: the proxy route, the session,
 * the entitlement, the app's parser. The resolver read `payload.data.list`
 * while `dispatchSigned` had ALREADY unwrapped the `{data: ...}` envelope, so
 * it found nothing and returned an empty `direct[]` -- which the app reported
 * faithfully and honestly.
 *
 * There was no test for this function, which is why it took two device rounds
 * and a manual pull of the deployed bundle to find. There is now.
 */

/** A DispatchResult with the fields a caller reads. */
function answered(json: unknown, status = 200): DispatchResult {
  return {
    status,
    body: "",
    json,
    host: "test.invalid",
    attempts: [],
    allRateLimited: false,
    exhausted: false,
  };
}

const neverCalled = async (path: string): Promise<DispatchResult> => {
  throw new Error(`unexpected dispatch: ${path}`);
};

Deno.test("the list is read from the TOP level, because the envelope is already unwrapped", async () => {
  // `dispatchSigned` returns `unwrapEnvelope(JSON.parse(body))`, so this is
  // what the proxy actually hands the resolver -- NOT `{data: {list}}`.
  const payload = {
    list: [
      { resourceId: "r1", resolution: 1080, codecName: "h264", size: 1234, resourceLink: "https://cdn.example/a.mp4" },
      { resourceId: "r2", resolution: 720, codecName: "h264", size: 99, resourceLink: "https://cdn.example/b.mp4" },
    ],
  };

  const result = await resolveResources(payload, "subject-1", "ua-1", neverCalled);

  assertEquals(result.direct.length, 2);
  assertEquals(result.direct[0], {
    resourceId: "r1",
    resolution: "1080p",
    codec: "h264",
    sizeBytes: 1234,
    url: "https://cdn.example/a.mp4",
    userAgent: "ua-1",
    season: 0,
    episode: 0,
  });
  assertEquals(result.direct[1].resolution, "720p");
});

Deno.test("a WRAPPED payload resolves to nothing, and that is the documented trap", async () => {
  // This asserts the OLD, broken shape explicitly. It is here so that the
  // difference is visible in a test rather than inferred from a device
  // screenshot: `{data: {list}}` is NOT what the resolver receives.
  const wrapped = { data: { list: [{ resourceId: "r1", resourceLink: "https://cdn.example/a.mp4" }] } };

  const result = await resolveResources(wrapped, "subject-1", "ua-1", neverCalled);

  assertEquals(result.direct, []);
});

Deno.test("a placeholder link is recovered by the second call", async () => {
  const payload = {
    list: [
      {
        resourceId: "r1",
        resolution: 1080,
        codecName: "h264",
        size: 1234,
        // A placeholder: macdn.aoneroom.com/other/ is one of the dead forms.
        resourceLink: "https://macdn.aoneroom.com/other/notice.mp4",
      },
    ],
  };

  const seen: string[] = [];
  const dispatch = async (path: string): Promise<DispatchResult> => {
    seen.push(path);
    // The recovery's answer is unwrapped as well, so its list is at the top.
    return answered({
      list: [
        // A different resource: must not be taken.
        { resourceId: "r9", resourceLink: "https://cdn.example/wrong.mp4" },
        // The matching one.
        { resourceId: "r1", resourceLink: "https://cdn.example/recovered.mp4" },
      ],
    });
  };

  const result = await resolveResources(payload, "subject-1", "ua-1", dispatch);

  assertEquals(seen.length, 1);
  // The query is signed percent-decoded by the signing side, so the failUrl
  // leaves here ENCODED. If this ever becomes the decoded form, the upstream
  // answers 403 and it reads like a bad token.
  assertEquals(
    seen[0].includes(`failUrl=${encodeURIComponent("https://macdn.aoneroom.com/other/notice.mp4")}`),
    true,
  );
  assertEquals(result.direct.length, 1);
  assertEquals(result.direct[0].url, "https://cdn.example/recovered.mp4");
});

Deno.test("a placeholder that cannot be recovered is LEFT OUT", async () => {
  // Handing the app a link that cannot play is worse than handing it nothing:
  // nothing is a message, a dead link is a player that fails for no stated
  // reason.
  const payload = {
    list: [
      {
        resourceId: "r1",
        resourceLink: "https://macdn.aoneroom.com/other/notice.mp4",
      },
    ],
  };

  // The recovery answers with a resource that is itself a placeholder.
  const dispatch = async (): Promise<DispatchResult> =>
    answered({ list: [{ resourceId: "r1", resourceLink: "https://macdn.aoneroom.com/other/again.mp4" }] });

  const result = await resolveResources(payload, "subject-1", "ua-1", dispatch);

  assertEquals(result.direct, []);
});

Deno.test("a failed recovery does not fail the whole list", async () => {
  const payload = {
    list: [
      { resourceId: "r1", resourceLink: "https://macdn.aoneroom.com/other/notice.mp4" },
      { resourceId: "r2", resourceLink: "https://cdn.example/good.mp4" },
    ],
  };

  const dispatch = async (): Promise<DispatchResult> => answered(null, 500);

  const result = await resolveResources(payload, "subject-1", "ua-1", dispatch);

  // The good one survives; the unrecoverable one is dropped.
  assertEquals(result.direct.length, 1);
  assertEquals(result.direct[0].url, "https://cdn.example/good.mp4");
});