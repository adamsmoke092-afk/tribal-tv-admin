/**
 * Episode selection and quality capping for `/resources`.
 *
 * WHY THIS FILE EXISTS. On 2026-12-11 the upstream was asked, directly from a
 * phone, for one series with no episode, with S1E1, with S1E2 and with S2E1.
 * It returned the SAME 20 links every time: it ignores `se` and `ep`. A series
 * comes back as one list (61 links, 4 pages of 20, `perPage` above 20 refused)
 * and the only thing that says which episode a link is, is the `se` / `ep`
 * pair on each entry. The proxy used to drop that pair.
 *
 * The fixture below has the SHAPE that was measured: the pager fields, the
 * per-link fields, and the page boundaries (page 1 ends at S3E1, page 2 starts
 * at S3E2, page 3 starts at S4E9, page 4 is the single link S5E16; S1E3 is
 * absent from the real list). The URLs and sizes are invented.
 *
 * Run: deno test --allow-env supabase/functions/_shared/resources.episodes.test.ts
 */

import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import type { DispatchResult } from "./upstream.ts";
import {
  capResolution,
  collectEpisodeList,
  matchesEpisode,
  readPager,
  resolveResources,
} from "./resources.ts";

type Item = Record<string, unknown>;

function link(se: number, ep: number, resolution = 1080, codec = "hevc"): Item {
  return {
    resourceId: `r-${se}-${ep}-${resolution}`,
    resourceLink: `https://cdn.example.com/${se}/${ep}/${resolution}.mp4`,
    resolution,
    codecName: codec,
    size: 500_000_000,
    se,
    ep,
    episode: ep,
    title: `S${se}E${ep}`,
  };
}

// Breaking Bad, as measured: S1 has no E3; 6 + 13 + 13 + 13 + 16 = 61.
function breakingBad(): Item[] {
  const all: Item[] = [];
  for (const ep of [1, 2, 4, 5, 6, 7]) all.push(link(1, ep));
  for (let ep = 1; ep <= 13; ep++) all.push(link(2, ep));
  for (let ep = 1; ep <= 13; ep++) all.push(link(3, ep));
  for (let ep = 1; ep <= 13; ep++) all.push(link(4, ep));
  for (let ep = 1; ep <= 16; ep++) all.push(link(5, ep));
  return all;
}

function pageOf(all: Item[], page: number, perPage = 20) {
  const start = (page - 1) * perPage;
  const list = all.slice(start, start + perPage);
  const more = start + perPage < all.length;
  return {
    list,
    pager: {
      hasMore: more,
      ...(more ? { nextPage: String(page + 1) } : {}),
      page: String(page),
      perPage,
      totalCount: all.length,
    },
    subjectId: "6207982430134357800",
    subjectType: 2,
  };
}

function answered(json: unknown, status = 200): DispatchResult {
  return {
    status,
    body: "",
    json,
    host: "example.test",
    attempts: [],
    allRateLimited: false,
  } as unknown as DispatchResult;
}

function server(all: Item[]) {
  const asked: number[] = [];
  return {
    asked,
    fetchPage: (n: number) => {
      asked.push(n);
      return Promise.resolve(answered(pageOf(all, n)));
    },
  };
}

const neverCalled = (): Promise<DispatchResult> => {
  throw new Error("the recovery call must not happen");
};

Deno.test("the fixture has the measured shape", () => {
  const all = breakingBad();
  assertEquals(all.length, 61);
  const p1 = pageOf(all, 1).list, p2 = pageOf(all, 2).list, p3 = pageOf(all, 3).list;
  assertEquals([p1[19].se, p1[19].ep], [3, 1]);
  assertEquals([p2[0].se, p2[0].ep], [3, 2]);
  assertEquals([p3[0].se, p3[0].ep], [4, 9]);
  assertEquals(pageOf(all, 4).list.length, 1);
  assertEquals(pageOf(all, 5).list.length, 0);
});

Deno.test("readPager reads the string nextPage and tolerates a missing pager", () => {
  assertEquals(readPager(pageOf(breakingBad(), 1)), {
    hasMore: true,
    nextPage: 2,
    totalCount: 61,
  });
  assertEquals(readPager({ list: [] }), { hasMore: false, nextPage: null, totalCount: null });
  assertEquals(readPager(null), { hasMore: false, nextPage: null, totalCount: null });
});

Deno.test("matchesEpisode: 0 means any, and ep falls back to episode", () => {
  assertEquals(matchesEpisode(link(2, 3), 2, 3), true);
  assertEquals(matchesEpisode(link(2, 3), 2, 4), false);
  assertEquals(matchesEpisode(link(2, 3), 1, 3), false);
  assertEquals(matchesEpisode(link(2, 3), 2, 0), true);
  assertEquals(matchesEpisode(link(2, 3), 0, 0), true);
  assertEquals(matchesEpisode({ se: 4, episode: 9 }, 4, 9), true);
});

Deno.test("an episode on page 1 is found with ONE page read", async () => {
  const all = breakingBad();
  const s = server(all);
  const out = await collectEpisodeList(pageOf(all, 1), s.fetchPage, 2, 3);
  assertEquals(out.payload.list.length, 1);
  assertEquals((out.payload.list[0] as Item).title, "S2E3");
  assertEquals(out.pagesRead, 1);
  assertEquals(out.truncated, false);
  assertEquals(s.asked, []);
});

Deno.test("the last episode is found by reading every page", async () => {
  const all = breakingBad();
  const s = server(all);
  const out = await collectEpisodeList(pageOf(all, 1), s.fetchPage, 5, 16);
  assertEquals(out.payload.list.length, 1);
  assertEquals((out.payload.list[0] as Item).title, "S5E16");
  assertEquals(out.pagesRead, 4);
  assertEquals(s.asked, [2, 3, 4]);
  assertEquals(out.truncated, false);
});

Deno.test("a mid-list episode stops as soon as a page runs past it", async () => {
  const all = breakingBad();
  const s = server(all);
  const out = await collectEpisodeList(pageOf(all, 1), s.fetchPage, 4, 9);
  assertEquals((out.payload.list[0] as Item).title, "S4E9");
  // Page 3 holds S4E9 and ends at S5E15, which is past it: page 4 is not read.
  assertEquals(out.pagesRead, 3);
  assertEquals(s.asked, [2, 3]);
});

Deno.test("an episode the upstream does not have returns nothing and does not scan on", async () => {
  const all = breakingBad();
  const s = server(all);
  // S1E3 is absent from the real list; page 1 already runs past it (ends S3E1).
  const out = await collectEpisodeList(pageOf(all, 1), s.fetchPage, 1, 3);
  assertEquals(out.payload.list, []);
  assertEquals(out.pagesRead, 1);
  assertEquals(out.truncated, false);
  assertEquals(s.asked, []);
});

Deno.test("a whole season: every episode of it, nothing else", async () => {
  const all = breakingBad();
  const s = server(all);
  const out = await collectEpisodeList(pageOf(all, 1), s.fetchPage, 3, 0);
  assertEquals(out.payload.list.length, 13);
  assertEquals(
    (out.payload.list as Item[]).every((i) => i.se === 3),
    true,
  );
  // S3 spans pages 1 and 2; page 2 ends at S4E8, past season 3.
  assertEquals(out.pagesRead, 2);
});

Deno.test("the page cap flags truncated instead of guessing", async () => {
  const all = breakingBad();
  const s = server(all);
  const out = await collectEpisodeList(pageOf(all, 1), s.fetchPage, 5, 16, 2);
  assertEquals(out.payload.list, []);
  assertEquals(out.pagesRead, 2);
  assertEquals(out.truncated, true);
});

Deno.test("a failing page keeps what was found and flags truncated", async () => {
  const all = breakingBad();
  // Season 5 episode 1 needs page 3; page 2 answers, page 3 fails.
  const fetchPage = (n: number) =>
    Promise.resolve(n === 2 ? answered(pageOf(all, 2)) : answered({ error: "x" }, 502));
  const out = await collectEpisodeList(pageOf(all, 1), fetchPage, 5, 1);
  assertEquals(out.payload.list, []);
  assertEquals(out.truncated, true);

  const thrower = () => Promise.reject(new Error("network"));
  const out2 = await collectEpisodeList(pageOf(all, 1), thrower, 5, 1);
  assertEquals(out2.truncated, true);
});

Deno.test("a page that is not in order is not trusted to stop the scan", async () => {
  // Page 1 is scrambled, so "the last link is past the target" proves nothing.
  const scrambled = [link(3, 1), link(1, 1), link(2, 5)];
  const page2 = [link(1, 2)];
  const pages = [
    { list: scrambled, pager: { hasMore: true, nextPage: "2", totalCount: 4 } },
    { list: page2, pager: { hasMore: false, totalCount: 4 } },
  ];
  const asked: number[] = [];
  const out = await collectEpisodeList(
    pages[0],
    (n) => {
      asked.push(n);
      return Promise.resolve(answered(pages[n - 1]));
    },
    1,
    2,
  );
  assertEquals((out.payload.list as Item[]).map((i) => i.title), ["S1E2"]);
  assertEquals(asked, [2]);
});

Deno.test("a pager that points backwards ends the scan instead of looping", async () => {
  const page = { list: [link(1, 1)], pager: { hasMore: true, nextPage: "1" } };
  const out = await collectEpisodeList(page, () => Promise.resolve(answered(page)), 9, 9);
  assertEquals(out.truncated, true);
  assertEquals(out.pagesRead, 1);
});

Deno.test("two links of the same episode (two qualities) are both kept, a repeat is not", async () => {
  const a = link(1, 1, 1080), b = link(1, 1, 480);
  const first = { list: [a, b], pager: { hasMore: true, nextPage: "2" } };
  const second = { list: [a], pager: { hasMore: false } };
  const out = await collectEpisodeList(first, () => Promise.resolve(answered(second)), 1, 1);
  assertEquals(out.payload.list.length, 2);
});

Deno.test("an upstream that DOES filter (no pager at all) still works", async () => {
  const filtered = { list: [link(2, 3)] };
  const out = await collectEpisodeList(filtered, neverCalled, 2, 3);
  assertEquals(out.payload.list.length, 1);
  assertEquals(out.pagesRead, 1);
});

Deno.test("resolveResources hands the app each link's season and episode", async () => {
  const out = await resolveResources(
    { list: [link(1, 1), link(1, 2)] },
    "s",
    "UA",
    neverCalled,
  );
  assertEquals(out.direct.map((d) => [d.season, d.episode]), [[1, 1], [1, 2]]);
});

Deno.test("a film's links are season 0 episode 0", async () => {
  const out = await resolveResources({ list: [link(0, 0, 360)] }, "f", "UA", neverCalled);
  assertEquals([out.direct[0].season, out.direct[0].episode], [0, 0]);
});

Deno.test("an episode filter drops other episodes BEFORE any recovery call", async () => {
  const placeholder: Item = {
    ...link(1, 2),
    resourceLink: "https://macdn.aoneroom.com/other/",
  };
  // The placeholder belongs to S1E2; the request is for S1E1. If the filter
  // ran after the recovery, `neverCalled` would throw and the link is lost.
  const out = await resolveResources(
    { list: [link(1, 1), placeholder] },
    "s",
    "UA",
    neverCalled,
    { season: 1, episode: 1 },
  );
  assertEquals(out.direct.length, 1);
  assertEquals(out.direct[0].episode, 1);
});

Deno.test("existing 4-argument callers are unaffected", async () => {
  const out = await resolveResources({ list: [link(0, 0, 720)] }, "f", "UA", neverCalled);
  assertEquals(out.direct.length, 1);
  assertEquals(out.direct[0].resolution, "720p");
});

// Inception, as measured: 360p, 480p, 1080p h264, 2160p hevc.
function inception(): Item[] {
  return [
    link(0, 0, 360, "hevc"),
    link(0, 0, 480, "hevc"),
    link(0, 0, 1080, "h264"),
    link(0, 0, 2160, "hevc"),
  ];
}

Deno.test("maxResolution 1080 keeps 360/480/1080 and drops the 4K file", () => {
  const out = capResolution(inception(), 1080);
  assertEquals(out.map((i) => i.resolution), [360, 480, 1080]);
});

Deno.test("maxResolution 720 keeps the two below it", () => {
  assertEquals(capResolution(inception(), 720).map((i) => i.resolution), [360, 480]);
});

Deno.test("a title that only exists above the cap still plays: the lowest is kept", () => {
  const onlyBig = [link(0, 0, 2160), link(0, 0, 1440)];
  assertEquals(capResolution(onlyBig, 1080).map((i) => i.resolution), [1440]);
});

Deno.test("the cap is applied per episode, not to the whole list", () => {
  const list = [link(1, 1, 2160), link(1, 2, 720), link(1, 2, 2160)];
  const out = capResolution(list, 1080);
  // E1 has only 4K: its lowest (4K) stays. E2 has 720p: its 4K is dropped.
  assertEquals(out.map((i) => [i.ep, i.resolution]), [[1, 2160], [2, 720]]);
});

Deno.test("resolveResources applies the cap, and no cap means everything", async () => {
  const capped = await resolveResources(
    { list: inception() },
    "f",
    "UA",
    neverCalled,
    { maxResolution: 1080 },
  );
  assertEquals(capped.direct.map((d) => d.resolution), ["360p", "480p", "1080p"]);
  const all = await resolveResources({ list: inception() }, "f", "UA", neverCalled, {});
  assertEquals(all.direct.length, 4);
});
