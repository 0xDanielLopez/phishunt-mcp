#!/usr/bin/env node
// phishunt-mcp integration tests.
// Usage: MCP_URL=https://mcp.phishunt.io node test/test.mjs
//        (or MCP_URL=http://localhost:8787 for local dev)
//        REQUIRE_PROBABILITY=1 (post-deploy run): the "field absent" skips for
//        `probability` and `history.apex_candidates_seen`, and a probability
//        block with status "unavailable", become failures instead of SKIPPED.

import { ACTIVE_COVERAGE, PASSIVE_COVERAGE, probabilityProblems } from "./probability-contract.mjs";

const URL_ENDPOINT = process.env.MCP_URL || "http://localhost:8787";

// Against prod (mcp.phishunt.io) the Cloudflare rate-limit rule (>5 req/10s,
// tightened 2026-07-04) would otherwise fail most of the suite with HTTP 429
// even on a perfectly healthy server. Self-throttle below the limit and back
// off on 429 so the prod run is a trustworthy post-deploy gate. Local runs
// (wrangler dev) also need pacing since 2026-07-05: the same CF rule now
// covers phishunt.io/api/*, which the API-backed tools fetch upstream from
// the laptop's IP. Override with THROTTLE_MS=0 for offline-only runs.
const IS_PROD = /mcp\.phishunt\.io/.test(URL_ENDPOINT);
const THROTTLE_MS = Number(process.env.THROTTLE_MS ?? (IS_PROD ? 2200 : 2100));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function doFetch(url, opts) {
	for (let attempt = 0; ; attempt++) {
		if (THROTTLE_MS) await sleep(THROTTLE_MS);
		const r = await fetch(url, opts);
		if (r.status === 429 && attempt < 3) {
			const ra = Number(r.headers.get("retry-after")) || 11;
			console.log(`    (CF 429 rate-limit; waiting ${ra}s then retrying)`);
			await sleep(ra * 1000);
			continue;
		}
		return r;
	}
}

let passed = 0;
let failed = 0;
let skipped = 0;
const failures = [];

async function rpc(method, params, id = 1) {
	const body = { jsonrpc: "2.0", method, params, id };
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(body),
	});
	return { status: r.status, body: await r.json(), headers: Object.fromEntries(r.headers) };
}

function assert(cond, msg) {
	if (!cond) throw new Error(msg);
}

// Registrar legal names legitimately contain "Group"/"LLC"/etc (e.g. "Global
// Domain Group LLC") - that's factual WHOIS metadata, not attribution
// language, so it must not trip the actor/group/operator ban below.
function stripRegistrarLines(text) {
	return text.replace(/^.*same_registrar:.*$/gm, "");
}

async function test(name, fn) {
	try {
		await fn();
		console.log(`  ✓ ${name}`);
		passed++;
	} catch (e) {
		console.log(`  ✗ ${name}\n      ${e.message}`);
		failed++;
		failures.push({ name, error: e.message });
	}
}

// A skipped test is neither a pass nor a failure: used for assertions that
// depend on a backend deploy that may not have landed yet (this suite hits prod).
function skip(name, reason) {
	console.log(`  - ${name}\n      SKIPPED: ${reason}`);
	skipped++;
}

// REQUIRE_PROBABILITY=1 is the post-deploy switch: once the backend release is
// live, a missing (or unavailable) probability / history field is a defect, not
// "not deployed yet". Without it the same condition is SKIPPED.
const REQUIRE_PROBABILITY = process.env.REQUIRE_PROBABILITY === "1";
async function skipUnlessRequired(name, reason) {
	if (REQUIRE_PROBABILITY) {
		await test(name, async () => {
			throw new Error(`${reason} (REQUIRE_PROBABILITY=1: expected the backend release to be live)`);
		});
	} else {
		skip(name, reason);
	}
}

// One analyze_url call shared by every test that needs a live sample, so the
// prod run pays for a single throttled request instead of one per assertion.
// The domain is a nonexistent one: analyze_url is passive and never contacts it.
let analyzeSamplePromise;
function getAnalyzeSample() {
	analyzeSamplePromise ??= (async () => {
		const r = await rpc("tools/call", {
			name: "analyze_url",
			arguments: { url: "https://example-test-domain-phishunt.com" },
		});
		assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
		return JSON.parse(r.body.result.content[0].text);
	})();
	return analyzeSamplePromise;
}

// ── Tests ───────────────────────────────────────────────────────────────────

console.log("## Schema (offline, source-level - no server needed)");

// Pure unit check on CAMPAIGN_OUTPUT_SCHEMA's source text: campaign size is
// becoming "number of distinct registrable domains" rather than "number of
// hostnames", with host_count/domains added as new OPTIONAL fields (the API
// may deploy this after the MCP server does). This runs without a worker -
// CAMPAIGN_OUTPUT_SCHEMA isn't exported, so pull its object literal straight
// out of src/index.ts and eval it, same as a JSON.parse of the schema.
await test("CAMPAIGN_OUTPUT_SCHEMA declares host_count/domains, required[] unchanged", async () => {
	const { readFileSync } = await import("node:fs");
	const { fileURLToPath } = await import("node:url");
	const srcPath = fileURLToPath(new URL("../src/index.ts", import.meta.url));
	const srcText = readFileSync(srcPath, "utf8");
	const m = srcText.match(/const CAMPAIGN_OUTPUT_SCHEMA = (\{[\s\S]*?\n\}) as const;/);
	assert(m, "could not locate CAMPAIGN_OUTPUT_SCHEMA in src/index.ts");
	const schema = new Function(`return (${m[1]});`)();

	const live = schema.oneOf.find((s) => s.title === "LiveCampaign");
	assert(live, "LiveCampaign not found in oneOf");
	assert(live.properties.host_count?.type === "integer", "LiveCampaign missing host_count: integer");
	assert(live.properties.domains?.type === "array", "LiveCampaign missing domains: array");
	assert(
		JSON.stringify(live.required) === JSON.stringify(["state", "key", "size", "members"]),
		`LiveCampaign.required changed: ${JSON.stringify(live.required)}`,
	);

	const archived = schema.oneOf.find((s) => s.title === "ArchivedCampaign");
	assert(archived, "ArchivedCampaign not found in oneOf");
	assert(
		JSON.stringify(archived.properties.host_count?.type) === JSON.stringify(["integer", "null"]),
		`ArchivedCampaign missing host_count: ["integer","null"]`,
	);
	assert(
		JSON.stringify(archived.required) === JSON.stringify(["state", "key", "members", "url"]),
		`ArchivedCampaign.required changed: ${JSON.stringify(archived.required)}`,
	);
});

// Source-level check of the two analyze tool descriptions and the deep timeout.
// Offline on purpose: descriptions live in src/index.ts, so this catches a
// regression before any deploy and needs neither the Worker nor the backend.
await test("analyze_url / analyze_url_deep descriptions document probability, render and the 80 s deep timeout", async () => {
	const { readFileSync } = await import("node:fs");
	const { fileURLToPath } = await import("node:url");
	const srcText = readFileSync(fileURLToPath(new URL("../src/index.ts", import.meta.url)), "utf8");
	const descOf = (tool) => {
		const m = srcText.match(new RegExp(`name: "${tool}",\\s*description:\\s*"((?:[^"\\\\]|\\\\.)*)"`));
		assert(m, `could not locate the ${tool} description in src/index.ts`);
		return JSON.parse(`"${m[1]}"`);
	};
	const passive = descOf("analyze_url");
	for (const needle of ["`verdict`", "`probability`", "relative_risk", "interval_80", "BY DESIGN", "NOT 'safe'", "analyze_url_deep", "Privacy:", "attacker-authored", "service_range"]) {
		assert(passive.includes(needle), `analyze_url description lost ${JSON.stringify(needle)}`);
	}
	const deep = descOf("analyze_url_deep");
	for (const needle of ["RENDERS", "active_rendered", "active_no_render", "render.status", "15-45 seconds", "~50 seconds", "50 analyses/day", "single-flight", "Privacy:", "attacker-authored", "'not fully evaluated'", "service_range"]) {
		assert(deep.includes(needle), `analyze_url_deep description lost ${JSON.stringify(needle)}`);
	}
	assert(!/never renders|always come back unevaluated/i.test(deep), "analyze_url_deep description still says it never renders");
	const t = srcText.match(/const DEEP_UPSTREAM_TIMEOUT_MS = ([\d_]+);/);
	assert(t, "could not locate DEEP_UPSTREAM_TIMEOUT_MS in src/index.ts");
	assert(Number(t[1].replaceAll("_", "")) === 80000, `DEEP_UPSTREAM_TIMEOUT_MS must be 80000 (backend 50 s, nginx 80 s, CF 100 s), got ${t[1]}`);
});

// Source-level check: the tools that pass api rows through must say that
// service_range is a network annotation and not a verdict. Offline, same
// pattern as the analyze description test above.
await test("row tools document service_range as a network annotation, not a verdict (offline)", async () => {
	const { readFileSync } = await import("node:fs");
	const { fileURLToPath } = await import("node:url");
	const srcText = readFileSync(fileURLToPath(new URL("../src/index.ts", import.meta.url)), "utf8");
	const descOf = (tool) => {
		const m = srcText.match(new RegExp(`name: "${tool}",\\s*description:\\s*"((?:[^"\\\\]|\\\\.)*)"`));
		assert(m, `could not locate the ${tool} description in src/index.ts`);
		return JSON.parse(`"${m[1]}"`);
	};
	for (const tool of ["list_brand_phishings", "get_recent_detections", "search_phishings", "get_related_infrastructure", "analyze_url", "analyze_url_deep"]) {
		const d = descOf(tool);
		for (const needle of ["service_range", "not a verdict", "provider IP range"]) {
			assert(d.includes(needle), `${tool} description lost ${JSON.stringify(needle)}`);
		}
	}
});

// Unit tests of the contract checker itself, so a bug in it cannot silently
// make the live probability assertions vacuous.
await test("probabilityProblems accepts a well-formed block and rejects broken ones (offline)", async () => {
	const good = {
		status: "ok",
		p_malicious: 0.004,
		percent: 0,
		interval_80: [0.001, 0.012],
		band: "very_unlikely",
		relative_risk: 0.31,
		coverage: "passive_url_only",
		prior: 0.013,
		evidence: [
			{ class: "url_shape", value: "minimal", llr: -0.8, direction: "toward_benign" },
			{ class: "gsb_flag", value: "0", llr: 0, direction: "neutral" },
		],
		not_evaluated: ["active_score", "active_score_rendered"],
		model_version: "2026-09-28.2",
		note: "URL-only estimate; the page was not fetched.",
	};
	const problems = probabilityProblems(good, { coverage: PASSIVE_COVERAGE });
	assert(problems.length === 0, `good block rejected: ${problems.join("; ")}`);
	assert(probabilityProblems({ status: "unavailable" }).length === 0, "status unavailable alone must be accepted");
	assert(probabilityProblems(good, { coverage: ACTIVE_COVERAGE }).length === 1, "passive coverage must be rejected on an active-only check");
	const broken = {
		"wrong band": { ...good, p_malicious: 0.4, percent: 40, band: "unlikely" },
		"percent mismatch": { ...good, percent: 33 },
		"4 decimals": { ...good, p_malicious: 0.0041 },
		"inverted interval": { ...good, interval_80: [0.5, 0.1] },
		"interval out of range": { ...good, interval_80: [0, 1.2] },
		"bad direction": { ...good, evidence: [{ class: "url_shape", value: "x", llr: 0, direction: "up" }] },
		"missing llr": { ...good, evidence: [{ class: "url_shape", value: "x", direction: "neutral" }] },
		"missing model_version": { ...good, model_version: "" },
		"bad status": { ...good, status: "maybe" },
		"not an object": null,
	};
	for (const [label, block] of Object.entries(broken)) {
		assert(probabilityProblems(block).length > 0, `broken block accepted: ${label}`);
	}
});

// check_domain archive states, exercised against the real worker code with a
// mocked upstream (no network, no server needed). The worker is bundled with
// esbuild (a wrangler dependency); without it the test is SKIPPED.
await (async () => {
	const name = "check_domain archive states: only medium+ is PREVIOUSLY DETECTED; low/noise, HTTP 400 and upstream errors are labelled apart (offline)";
	let worker;
	try {
		const { build } = await import("esbuild");
		const { fileURLToPath } = await import("node:url");
		const out = await build({
			entryPoints: [fileURLToPath(new URL("../src/index.ts", import.meta.url))],
			bundle: true,
			format: "esm",
			platform: "neutral",
			write: false,
			logLevel: "silent",
		});
		const code = out.outputFiles[0].text;
		worker = (await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"))).default;
	} catch (e) {
		skip(name, `could not bundle src/index.ts with esbuild: ${e.message}`);
		return;
	}
	await test(name, async () => {
		const realFetch = globalThis.fetch;
		const record = (verdict) => ({ company: "acme", first_seen: "2026-01-02", detail_url: "https://phishunt.io/suspicious/acme/u1/", verdict });
		const analyzeFor = {
			"high.example": { status: 200, body: { known: { previously_active: true, record: record("high") } } },
			"critical.example": { status: 200, body: { known: { previously_active: true, record: record("critical") } } },
			"medium.example": { status: 200, body: { known: { previously_active: true, record: record("medium") } } },
			"low.example": { status: 200, body: { known: { previously_active: true, record: record("low") }, action: { queued_for_analysis: true, reason: "brand match" } } },
			"noise.example": { status: 200, body: { known: { previously_active: true, record: record("noise") } } },
			"nover.example": { status: 200, body: { known: { previously_active: true, record: { ...record("x"), verdict: undefined } } } },
			"bad.example": { status: 400, body: { error: "invalid host" } },
			"down.example": { status: 500, body: { error: "boom" } },
		};
		globalThis.fetch = async (input) => {
			const u = String(input);
			if (u.endsWith("/feed.json")) return new Response("[]", { status: 200 });
			const host = new URL(new URL(u).searchParams.get("url")).hostname;
			const m = analyzeFor[host];
			if (!m) return new Response("{}", { status: 404 });
			return new Response(JSON.stringify(m.body), { status: m.status });
		};
		const check = async (host) => {
			const req = new Request("https://mcp.test/", {
				method: "POST",
				headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
				body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "check_domain", arguments: { domain: host } } }),
			});
			const res = await worker.fetch(req, {});
			const body = await res.json();
			assert(body.result, `no result for ${host}: ${JSON.stringify(body)}`);
			return body.result.content[0].text;
		};
		try {
			for (const h of ["high.example", "critical.example", "medium.example"]) {
				const t = await check(h);
				assert(t.includes("PREVIOUSLY DETECTED"), `${h}: expected PREVIOUSLY DETECTED: ${t}`);
				assert(t.includes("2026-01-02"), `${h}: first_seen missing: ${t}`);
			}
			for (const [h, v] of [["low.example", "low"], ["noise.example", "noise"], ["nover.example", "unknown"]]) {
				const t = await check(h);
				assert(!t.includes("PREVIOUSLY DETECTED"), `${h}: a ${v} row must not read as a detection: ${t}`);
				assert(t.includes(`previously seen as a low-signal candidate (verdict ${v}), not a confirmed detection`), `${h}: expected the low-signal line: ${t}`);
				assert(t.includes("first seen 2026-01-02"), `${h}: first_seen missing: ${t}`);
			}
			const low = await check("low.example");
			assert(low.includes("queued it for phishunt pipeline analysis"), `enqueue receipt lost on the low-signal path: ${low}`);
			const bad = await check("bad.example");
			assert(bad.includes("not a valid DNS host, archive not checked"), `HTTP 400 must map to the invalid-host line: ${bad}`);
			assert(!bad.includes("upstream error"), `HTTP 400 must not read as an upstream error: ${bad}`);
			const down = await check("down.example");
			assert(down.includes("archive not checked (upstream error)"), `HTTP 500 must still read as an upstream error: ${down}`);
		} finally {
			globalThis.fetch = realFetch;
		}
	});
})();

console.log(`\nTarget: ${URL_ENDPOINT}\n`);

console.log("## Protocol handshake");

await test("initialize returns server info + protocol version + tools capability", async () => {
	const r = await rpc("initialize", {
		protocolVersion: "2025-11-25",
		capabilities: {},
		clientInfo: { name: "phishunt-mcp-test", version: "1" },
	});
	assert(r.status === 200, `HTTP ${r.status}`);
	assert(r.body.jsonrpc === "2.0", "missing jsonrpc version");
	assert(r.body.id === 1, `wrong id: ${r.body.id}`);
	assert(r.body.result, `no result: ${JSON.stringify(r.body.error)}`);
	assert(r.body.result.serverInfo?.name === "phishunt-mcp", "wrong server name");
	assert(r.body.result.protocolVersion === "2025-11-25", "wrong protocol version");
	assert(r.body.result.capabilities?.tools !== undefined, "missing tools capability");
});

await test("ping returns empty result", async () => {
	const r = await rpc("ping", {});
	assert(r.body.result !== undefined, `ping failed: ${JSON.stringify(r.body)}`);
});

await test("GET returns human-readable service card", async () => {
	const r = await doFetch(URL_ENDPOINT, { method: "GET" });
	assert(r.status === 200, `GET status ${r.status}`);
	const j = await r.json();
	assert(j.service === "phishunt-mcp", "wrong service name");
	assert(Array.isArray(j.tools), "tools array missing");
	assert(j.tools.length === 11, `expected 11 tools, got ${j.tools.length}`);
});

console.log("\n## Tools listing");

await test("tools/list returns 11 tools with proper schemas", async () => {
	const r = await rpc("tools/list", {});
	assert(r.body.result?.tools, "no tools in result");
	const tools = r.body.result.tools;
	assert(tools.length === 11, `expected 11 tools, got ${tools.length}`);
	const names = tools.map((t) => t.name).sort();
	assert(
		JSON.stringify(names) === JSON.stringify([
			"analyze_url",
			"analyze_url_deep",
			"check_domain",
			"get_brand_metadata",
			"get_campaign",
			"get_campaigns",
			"get_cert_metadata",
			"get_recent_detections",
			"get_related_infrastructure",
			"list_brand_phishings",
			"search_phishings",
		]),
		`wrong tool names: ${names.join(", ")}`,
	);
	for (const t of tools) {
		assert(typeof t.description === "string" && t.description.length > 10, `${t.name}: weak description`);
		assert(t.inputSchema?.type === "object", `${t.name}: missing inputSchema.type`);
		assert(Array.isArray(t.inputSchema.required), `${t.name}: missing required[]`);
	}
});

// Without annotations a client must assume a tool is destructive and not
// read-only. Only the pure lookups may say readOnlyHint: check_domain and
// analyze_url can queue an unknown domain (the pipeline fetches it later) and
// analyze_url_deep fetches the target. If a tool gains or loses such a side
// effect, change its annotations AND this list in the same commit.
await test("tools/list: every tool has annotations and only the pure lookups are read-only", async () => {
	const r = await rpc("tools/list", {});
	const tools = r.body.result.tools;
	const notReadOnly = new Set(["check_domain", "analyze_url", "analyze_url_deep"]);
	for (const t of tools) {
		const a = t.annotations;
		assert(a && typeof a === "object", `${t.name}: missing annotations`);
		assert(typeof a.title === "string" && a.title.length > 3, `${t.name}: missing annotations.title`);
		assert(a.readOnlyHint === !notReadOnly.has(t.name), `${t.name}: wrong readOnlyHint (${a.readOnlyHint})`);
		assert(a.openWorldHint === true, `${t.name}: openWorldHint must be true`);
		if (notReadOnly.has(t.name)) assert(a.destructiveHint === false, `${t.name}: destructiveHint must be false`);
	}
});

await test("get_recent_detections 'limit' description advertises the lowered default", async () => {
	const r = await rpc("tools/list", {});
	const tool = r.body.result.tools.find((t) => t.name === "get_recent_detections");
	assert(tool, "get_recent_detections not found in tools/list");
	const desc = tool.inputSchema.properties.limit.description;
	assert(desc.includes("Default 20"), `expected 'Default 20' in limit description, got: "${desc}"`);
});

await test("get_campaign declares an outputSchema (structured content, batch 4)", async () => {
	const r = await rpc("tools/list", {});
	const tool = r.body.result.tools.find((t) => t.name === "get_campaign");
	assert(tool, "get_campaign not found in tools/list");
	assert(tool.outputSchema?.type === "object", "get_campaign missing outputSchema.type === 'object'");
	assert(Array.isArray(tool.outputSchema.oneOf) && tool.outputSchema.oneOf.length === 2, "expected a live/archived oneOf split");
	// Other tools deliberately have no outputSchema yet - only get_campaign
	// gained one in this batch.
	const others = r.body.result.tools.filter((t) => t.name !== "get_campaign");
	assert(others.every((t) => t.outputSchema === undefined), "unexpected outputSchema on a tool other than get_campaign");
});

console.log("\n## Tool: check_domain");

await test("check_domain on a definitely-not-flagged domain returns 'not found'", async () => {
	const r = await rpc("tools/call", {
		name: "check_domain",
		arguments: { domain: "definitely-not-a-phishing-example-zzzz.com" },
	});
	assert(r.body.result, `no result: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.toLowerCase().includes("not found"), `expected 'not found' language: ${text.slice(0, 200)}`);
});

await test("check_domain requires 'domain' param", async () => {
	const r = await rpc("tools/call", { name: "check_domain", arguments: {} });
	assert(r.body.error, "expected error for missing domain");
	assert(r.body.error.code === -32602, `expected INVALID_PARAMS, got ${r.body.error.code}`);
});

// feed.json is not rate-limited, so this plain fetch (outside doFetch's
// throttle/rpc machinery) is free to run once, up front, to source a real
// live domain and a real apex suffix for the host-exact-match tests below.
const liveFeedRows = await (await fetch("https://phishunt.io/feed.json")).json();
// Pick the first row with >= 3 labels whose parent is NOT itself listed: the
// apex-suffix test below asserts "not found" for the parent, and the feed does
// list a host and its apex side by side at times (4 such pairs on 2026-09-10),
// which made rows[0] a coin flip.
const listedDomains = new Set(liveFeedRows.map((row) => String(row.domain || "")));
const pick = liveFeedRows.find((row) => {
	const parts = String(row.domain || "").split(".");
	return parts.length >= 3 && !listedDomains.has(parts.slice(1).join("."));
});
assert(pick, "no feed row has a >= 3-label domain whose parent is not itself listed");
const live = pick.domain;
const suffix = live.split(".").slice(1).join(".");

await test("check_domain: a live feed domain returns LISTED (exact host match)", async () => {
	const r = await rpc("tools/call", { name: "check_domain", arguments: { domain: live } });
	assert(r.body.result, `no result: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.includes("LISTED"), `expected LISTED: ${text.slice(0, 300)}`);
});

await test("check_domain: apex suffix of a listed subdomain is not found, but lists hosts under it", async () => {
	const r = await rpc("tools/call", { name: "check_domain", arguments: { domain: suffix } });
	assert(r.body.result, `no result: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.includes("not found"), `expected 'not found': ${text.slice(0, 300)}`);
	assert(text.includes("host(s) under it"), `expected 'host(s) under it': ${text.slice(0, 300)}`);

	const rf = await rpc("tools/call", { name: "check_domain", arguments: { domain: suffix, fuzzy: true } });
	assert(rf.body.result, `no result: ${JSON.stringify(rf.body)}`);
	const textFuzzy = rf.body.result.content[0].text;
	assert(textFuzzy.includes("FUZZY"), `expected FUZZY: ${textFuzzy.slice(0, 300)}`);
});

await test("check_domain: array input returns one line per host, in order, and caps at 20", async () => {
	const r = await rpc("tools/call", {
		name: "check_domain",
		arguments: { domain: [live, "definitely-not-a-phishing-example-zzzz.com", "www." + live] },
	});
	assert(r.body.result, `no result: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	const hostLines = text.split("\n").filter((line) => line.startsWith('"'));
	assert(hostLines.length === 3, `expected 3 host lines, got ${hostLines.length}: ${text.slice(0, 500)}`);
	assert(hostLines[1].includes("not found"), `line 2 should be a miss: ${hostLines[1]}`);
	assert(hostLines[2].includes("LISTED"), `line 3 (www. variant) should be LISTED: ${hostLines[2]}`);

	const rBig = await rpc("tools/call", {
		name: "check_domain",
		arguments: { domain: Array.from({ length: 21 }, (_, i) => "h" + i + ".example") },
	});
	assert(rBig.body.error, "expected error for a 21-item array");
	assert(rBig.body.error.code === -32602, `expected INVALID_PARAMS, got ${rBig.body.error.code}`);
});

await test("check_domain: a never-flagged domain reports its archive-check outcome", async () => {
	const r = await rpc("tools/call", {
		name: "check_domain",
		arguments: { domain: "definitely-not-a-phishing-example-zzzz.com" },
	});
	assert(r.body.result, `no result: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.includes("not found"), `expected 'not found': ${text.slice(0, 300)}`);
	assert(
		/no record, active or archived|archive not checked/.test(text),
		`expected archive outcome language: ${text.slice(0, 300)}`,
	);
});

// The host is derived at run time from a brand's new-registration listing
// page (the `class="ioc"` cells), never hardcoded: rows age out of that feed.
// check_domain accepts a list and archive-checks up to 3 misses per call, so
// three candidates are sent at once and at least one is expected to be
// new-registration-only (a candidate that is ALSO in the active feed is a
// plain hit and carries no archive line). Nothing here visits the hosts.
await test("check_domain: a new-registration-only host reports the lookalike archive state, not a phishing verdict", async () => {
	let hosts = [];
	for (const brand of ["whatsapp", "microsoft", "paypal", "facebook"]) {
		const page = await doFetch(`https://phishunt.io/newregistration/${brand}/`, { headers: { "User-Agent": "phishunt-mcp-tests" } });
		if (page.status !== 200) continue;
		const html = await page.text();
		hosts = [...html.matchAll(/class="ioc">https?:\/\/([a-z0-9.-]+)/g)].map((m) => m[1]).slice(0, 3);
		if (hosts.length) break;
	}
	if (!hosts.length) {
		console.log("  (skipped: no new-registration rows found on the sampled brand pages)");
		return;
	}
	const r = await rpc("tools/call", {
		name: "check_domain",
		arguments: { domain: hosts },
	});
	assert(r.body.result, `no result: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	if (!text.includes("new-registration feed")) {
		console.log(`  (skipped: none of ${hosts.join(", ")} is new-registration-only right now)`);
		return;
	}
	assert(text.includes("phishunt.io/newregistration/"), `expected a newregistration detail_url: ${text.slice(0, 400)}`);
	assert(text.includes("not a confirmed detection"), `expected 'not a confirmed detection': ${text.slice(0, 400)}`);
});

console.log("\n## Tool: list_brand_phishings");

await test("list_brand_phishings for 'microsoft' returns content", async () => {
	const r = await rpc("tools/call", {
		name: "list_brand_phishings",
		arguments: { brand: "microsoft", limit: 5 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.length > 0, "empty text");
});

await test("list_brand_phishings for nonsense-brand returns 'no active' text (not an error)", async () => {
	const r = await rpc("tools/call", {
		name: "list_brand_phishings",
		arguments: { brand: "nonsense-brand-that-doesnt-exist-zzzz", limit: 5 },
	});
	assert(r.body.result, "expected result, not error");
	const text = r.body.result.content[0].text.toLowerCase();
	assert(text.includes("no active") || text.includes("no ") || text.includes("0 "),
		`expected no-match text, got: ${text.slice(0, 200)}`);
});

console.log("\n## Tool: get_recent_detections");

await test("get_recent_detections since yesterday returns content", async () => {
	const yesterday = new Date(Date.now() - 86400000).toISOString().slice(0, 10);
	const r = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: yesterday, limit: 10 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(/\d+ detection/.test(text), `expected '<N> detection(s)' format: ${text.slice(0, 200)}`);
});

await test("get_recent_detections with invalid date returns INVALID_PARAMS error", async () => {
	const r = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: "not-a-date" },
	});
	assert(r.body.error, `expected error, got result: ${JSON.stringify(r.body.result)}`);
	assert(r.body.error.code === -32602, `expected -32602, got ${r.body.error.code}`);
});

// The default limit was lowered from 100 to 20 (batch: list-tool defaults)
// after Claude Code silently truncated a 100-row / ~135 KB response at its
// 25k-token tool-result cap. Guard against that regressing.
await test("get_recent_detections with no limit (default) stays well under a client's 25k-token cap", async () => {
	const since7d = new Date(Date.now() - 7 * 86400000).toISOString().slice(0, 10);
	const r = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: since7d },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.length < 40000, `default-limit response too large: ${text.length} chars`);
});

console.log("\n## Tool: pivot filters (asn, org, registrar, cert, country, ip)");

function parseResultsArray(text) {
	const i = text.indexOf("[");
	if (i === -1) return null;
	return JSON.parse(text.slice(i));
}

await test("get_recent_detections with asn pivot narrows to matching rows", async () => {
	const since90 = new Date(Date.now() - 90 * 86400000).toISOString().slice(0, 10);
	const r0 = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: since90, limit: 5 },
	});
	assert(r0.body.result?.content, `no content: ${JSON.stringify(r0.body)}`);
	const data0 = parseResultsArray(r0.body.result.content[0].text);
	if (!data0 || data0.length === 0) {
		console.log("    (skip: unfiltered call returned 0 rows - live feed)");
		return;
	}
	const asn = data0[0].asn;
	if (!asn) {
		console.log("    (skip: first row has no asn field)");
		return;
	}
	const r1 = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: since90, limit: 5, asn },
	});
	assert(r1.body.result?.content, `no content: ${JSON.stringify(r1.body)}`);
	const text1 = r1.body.result.content[0].text;
	const countMatch = text1.match(/^(\d+) detection/);
	assert(countMatch, `expected '<N> detection(s)' prefix: ${text1.slice(0, 200)}`);
	assert(Number(countMatch[1]) >= 1, `expected count >= 1, got ${countMatch[1]}`);
	const data1 = parseResultsArray(text1) || [];
	for (const row of data1) assert(row.asn === asn, `row asn ${row.asn} != ${asn}`);
});

await test("get_recent_detections with country pivot narrows to matching rows", async () => {
	const since90 = new Date(Date.now() - 90 * 86400000).toISOString().slice(0, 10);
	const r0 = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: since90, limit: 5 },
	});
	assert(r0.body.result?.content, `no content: ${JSON.stringify(r0.body)}`);
	const data0 = parseResultsArray(r0.body.result.content[0].text);
	if (!data0 || data0.length === 0) {
		console.log("    (skip: unfiltered call returned 0 rows - live feed)");
		return;
	}
	const country = data0[0].country;
	if (!country) {
		console.log("    (skip: first row has no country field)");
		return;
	}
	const r1 = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: since90, limit: 5, country },
	});
	assert(r1.body.result?.content, `no content: ${JSON.stringify(r1.body)}`);
	const text1 = r1.body.result.content[0].text;
	const countMatch = text1.match(/^(\d+) detection/);
	assert(countMatch, `expected '<N> detection(s)' prefix: ${text1.slice(0, 200)}`);
	assert(Number(countMatch[1]) >= 1, `expected count >= 1, got ${countMatch[1]}`);
	const data1 = parseResultsArray(text1) || [];
	for (const row of data1) assert(row.country === country, `row country ${row.country} != ${country}`);
});

await test("list_brand_phishings with country pivot narrows to matching rows", async () => {
	const r0 = await rpc("tools/call", {
		name: "list_brand_phishings",
		arguments: { brand: "microsoft", limit: 5 },
	});
	assert(r0.body.result?.content, `no content: ${JSON.stringify(r0.body)}`);
	const data0 = parseResultsArray(r0.body.result.content[0].text);
	if (!data0 || data0.length === 0) {
		console.log("    (skip: unfiltered call returned 0 rows - live feed)");
		return;
	}
	const country = data0[0].country;
	if (!country) {
		console.log("    (skip: first row has no country field)");
		return;
	}
	const r1 = await rpc("tools/call", {
		name: "list_brand_phishings",
		arguments: { brand: "microsoft", limit: 5, country },
	});
	assert(r1.body.result?.content, `no content: ${JSON.stringify(r1.body)}`);
	const data1 = parseResultsArray(r1.body.result.content[0].text) || [];
	assert(data1.length >= 1, `expected >=1 row, got: ${r1.body.result.content[0].text.slice(0, 200)}`);
	for (const row of data1) assert(row.country === country, `row country ${row.country} != ${country}`);
});

await test("get_recent_detections with ip over 200 chars returns INVALID_PARAMS error", async () => {
	const r = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: "2026-01-01", ip: "x".repeat(201) },
	});
	assert(r.body.error, `expected error, got result: ${JSON.stringify(r.body.result)}`);
	assert(r.body.error.code === -32602, `expected -32602, got ${r.body.error.code}`);
});

await test("get_recent_detections with asn='AS0' returns 0 results, not an error", async () => {
	const r = await rpc("tools/call", {
		name: "get_recent_detections",
		arguments: { since: "2026-01-01", asn: "AS0" },
	});
	assert(r.body.result?.content, `expected result, got error: ${JSON.stringify(r.body.error)}`);
	const text = r.body.result.content[0].text;
	assert(text.startsWith("0 "), `expected zero-result text, got: ${text.slice(0, 100)}`);
});

console.log("\n## Tool: get_brand_metadata");

await test("get_brand_metadata for 'amazon' returns curated note + active count", async () => {
	const r = await rpc("tools/call", {
		name: "get_brand_metadata",
		arguments: { brand: "amazon" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	const data = JSON.parse(text);
	assert(data.slug === "amazon", `wrong slug: ${data.slug}`);
	assert(data.name === "Amazon", `wrong name: ${data.name}`);
	assert(typeof data.notes === "string" && data.notes.length > 20, "missing notes");
	assert(Number.isInteger(data.active_phishings), "active_phishings not int");
});

await test("get_brand_metadata for unknown brand returns INVALID_PARAMS", async () => {
	const r = await rpc("tools/call", {
		name: "get_brand_metadata",
		arguments: { brand: "this-is-not-a-real-brand-zzzz" },
	});
	assert(r.body.error, `expected error, got: ${JSON.stringify(r.body.result)}`);
	assert(r.body.error.code === -32602, `expected -32602, got ${r.body.error.code}`);
});

console.log("\n## Tool: get_cert_metadata");

await test("get_cert_metadata for 'WE1' returns operator + key_type", async () => {
	const r = await rpc("tools/call", {
		name: "get_cert_metadata",
		arguments: { cert: "WE1" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const data = JSON.parse(r.body.result.content[0].text);
	assert(data.cert === "WE1", `wrong cert: ${data.cert}`);
	assert(data.operator?.includes("Google"), `wrong operator: ${data.operator}`);
	assert(data.key_type === "ECDSA", `wrong key_type: ${data.key_type}`);
});

await test("get_cert_metadata for unknown intermediate returns INVALID_PARAMS", async () => {
	const r = await rpc("tools/call", {
		name: "get_cert_metadata",
		arguments: { cert: "NOT_A_REAL_INTERMEDIATE_ZZZZ" },
	});
	assert(r.body.error, `expected error, got: ${JSON.stringify(r.body.result)}`);
	assert(r.body.error.code === -32602, `expected -32602, got ${r.body.error.code}`);
});

console.log("\n## Tool: search_phishings");

await test("search_phishings with valid query returns formatted results", async () => {
	const r = await rpc("tools/call", {
		name: "search_phishings",
		arguments: { query: "instagram", limit: 3 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	// Either matched (N match(es) for ...) or empty (No active phishings ...)
	assert(/match\(es\) for|No active phishings/.test(text), `unexpected text: ${text.slice(0, 200)}`);
});

await test("search_phishings rejects queries shorter than 3 chars", async () => {
	const r = await rpc("tools/call", {
		name: "search_phishings",
		arguments: { query: "ab" },
	});
	assert(r.body.error, "expected error for short query");
	assert(r.body.error.code === -32602, `expected -32602, got ${r.body.error.code}`);
});

console.log("\n## Tool: analyze_url");

await test("analyze_url with a syntactically valid URL returns live_analysis JSON", async () => {
	const data = await getAnalyzeSample();
	assert(data && typeof data === "object" && "live_analysis" in data, `expected 'live_analysis' key: ${JSON.stringify(data).slice(0, 200)}`);
});

await test("analyze_url output includes verdict, verdict_confidence and verdict_basis", async () => {
	const data = await getAnalyzeSample();
	const VERDICTS = ["phishing", "likely_phishing", "suspicious", "no_evidence", "not_assessed"];
	assert(VERDICTS.includes(data.verdict), `verdict must be one of ${VERDICTS.join("|")}, got ${JSON.stringify(data.verdict)}`);
	assert(data.verdict_confidence !== undefined && data.verdict_confidence !== null, "verdict_confidence is missing");
	assert("verdict_basis" in data, "verdict_basis is missing");
});

// The probability block ships with the backend release that follows this MCP
// change. This suite hits prod, so until that deploy lands the assertion is
// skipped (loudly) rather than failed; after it, the block must match the
// documented contract in every field.
{
	const name = "analyze_url output includes a probability block matching the documented contract";
	const data = await getAnalyzeSample().catch(() => null);
	if (!data) {
		skip(name, "no analyze_url sample (the test above failed)");
	} else if (!("probability" in data)) {
		await skipUnlessRequired(name, "no `probability` field in the analyze_url response: backend not deployed yet (re-run after the phishunt-backend deploy)");
	} else if (data.probability?.status === "unavailable") {
		// A plain passive URL must get a real estimate once the model is live;
		// "unavailable" is only tolerated before that (and by the offline unit test).
		await skipUnlessRequired(name, "`probability.status` is \"unavailable\" for a plain passive URL: the backend is not serving the model yet, so the contract could not be checked");
	} else {
		await test(name, async () => {
			const problems = probabilityProblems(data.probability, { coverage: PASSIVE_COVERAGE });
			assert(problems.length === 0, problems.join("; "));
			// verdict and probability sit side by side: adding one must not drop the other.
			assert(typeof data.verdict === "string", "verdict must still be present beside probability");
		});
	}

	const hname = "analyze_url history separates apex_prior_detections (medium+) from apex_candidates_seen (all rows) and reports scope";
	if (!data) {
		skip(hname, "no analyze_url sample (the test above failed)");
	} else if (!data.history) {
		await skipUnlessRequired(hname, "no `history` object in the analyze_url response");
	} else if (!("apex_candidates_seen" in data.history)) {
		await skipUnlessRequired(hname, "no `history.apex_candidates_seen`: backend not deployed yet");
	} else {
		await test(hname, async () => {
			const h = data.history;
			assert(Number.isInteger(h.apex_candidates_seen) && h.apex_candidates_seen >= 0, `apex_candidates_seen must be an integer >= 0, got ${JSON.stringify(h.apex_candidates_seen)}`);
			assert(Number.isInteger(h.apex_prior_detections) && h.apex_prior_detections >= 0, `apex_prior_detections must be an integer >= 0, got ${JSON.stringify(h.apex_prior_detections)}`);
			assert(h.apex_prior_detections <= h.apex_candidates_seen, `medium+ detections (${h.apex_prior_detections}) cannot exceed all rows seen (${h.apex_candidates_seen})`);
			assert(h.scope === "apex" || h.scope === "host", `scope must be "apex" or "host", got ${JSON.stringify(h.scope)}`);
		});
	}
}

await test("analyze_url requires 'url' param", async () => {
	const r = await rpc("tools/call", { name: "analyze_url", arguments: {} });
	assert(r.body.error, "expected error for missing url");
	assert(r.body.error.code === -32602, `expected INVALID_PARAMS, got ${r.body.error.code}`);
});

await test("analyze_url with unsupported scheme returns INVALID_PARAMS", async () => {
	const r = await rpc("tools/call", {
		name: "analyze_url",
		arguments: { url: "ftp://x" },
	});
	assert(r.body.error, `expected error for unsupported scheme, got: ${JSON.stringify(r.body.result)}`);
	assert(r.body.error.code === -32602, `expected -32602, got ${r.body.error.code}`);
});

console.log("\n## Tool: analyze_url_deep");

// analyze_url_deep is the token-gated ACTIVE sibling of analyze_url. Its
// param validation runs before the DEEP_TOKEN check and before any network
// call, so this is safe to run in every environment.
await test("analyze_url_deep requires 'url' param (no network touched)", async () => {
	const r = await rpc("tools/call", { name: "analyze_url_deep", arguments: {} });
	assert(r.body.error, "expected error for missing url");
	assert(r.body.error.code === -32602, `expected INVALID_PARAMS, got ${r.body.error.code}`);
});

if (!IS_PROD) {
	// Local `wrangler dev` has no DEEP_TOKEN secret configured by default (no
	// .dev.vars checked into this repo), so this exercises the "fails clean
	// without ever calling the backend" path deterministically. Skipped
	// against prod: whether mcp.phishunt.io has DEEP_TOKEN configured is
	// unknown from here, and if it does, this call would trigger a REAL deep
	// analysis against the live backend (15-45s, consumes the shared
	// 50/day production budget) -- not something a test suite should risk.
	await test("analyze_url_deep fails clean when DEEP_TOKEN is unset (local dev)", async () => {
		const r = await rpc("tools/call", {
			name: "analyze_url_deep",
			arguments: { url: "https://example-test-domain-phishunt.com" },
		});
		assert(r.body.error, `expected error, got result: ${JSON.stringify(r.body.result)}`);
		assert(r.body.error.code === -32603, `expected INTERNAL, got ${r.body.error.code}`);
		assert(/DEEP_TOKEN/.test(r.body.error.message), `expected a DEEP_TOKEN mention: ${r.body.error.message}`);
	});
}

console.log("\n## Tool: get_related_infrastructure");

await test("get_related_infrastructure returns correlation text or 'not in feed' note", async () => {
	const r = await rpc("tools/call", {
		name: "get_related_infrastructure",
		arguments: { domain: "m4ntapaset" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text.toLowerCase();
	// This tool hits two live upstream endpoints in sequence (search + related),
	// so whether the sample domain is currently in the feed is not guaranteed -
	// accept either outcome, same tolerance pattern as list_brand_phishings.
	assert(
		text.includes("related infrastructure") || text.includes("not in the active phishunt feed"),
		`unexpected text: ${text.slice(0, 200)}`,
	);
});

await test("get_related_infrastructure requires 'domain' param", async () => {
	const r = await rpc("tools/call", { name: "get_related_infrastructure", arguments: {} });
	assert(r.body.error, "expected error for missing domain");
	assert(r.body.error.code === -32602, `expected INVALID_PARAMS, got ${r.body.error.code}`);
});

console.log("\n## Tool: get_campaigns");

await test("get_campaigns returns a list with disclaimer + algorithm/generated_at footer", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaigns",
		arguments: { limit: 3 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(
		/not an attribution claim/i.test(text) || /No possible campaigns/.test(text),
		`missing disclaimer or empty-result text: ${text.slice(0, 200)}`,
	);
	assert(!/\bactor\b|\bgroup\b|\boperator\b/i.test(stripRegistrarLines(text)), `should never use actor/group/operator language: ${text.slice(0, 300)}`);
});

await test("get_campaigns with brand + active_only filters returns content (possibly empty)", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaigns",
		arguments: { brand: "nonsense-brand-that-doesnt-exist-zzzz", active_only: true, limit: 2 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text.toLowerCase();
	assert(text.includes("no possible campaigns"), `expected empty-result text, got: ${text.slice(0, 200)}`);
});

await test("get_campaigns notes total vs shown when more campaigns exist than this call's limit", async () => {
	// `total` is a phishunt-web batch-4 field this tool now reads off the
	// upstream JSON - not yet live on phishunt.io at the time this MCP
	// change was written (verify directly against the raw API, bypassing
	// this tool's own formatting, so the test isn't circular). Skips
	// gracefully pre-deploy rather than asserting behavior the upstream API
	// cannot yet produce; meaningful once phishunt-web batch 4 ships.
	const rawProbe = await doFetch("https://phishunt.io/api/v1/campaigns?limit=1");
	const rawJson = await rawProbe.json().catch(() => ({}));
	if (typeof rawJson.total !== "number") {
		console.log("    (skipped: upstream /api/v1/campaigns has no 'total' yet - phishunt-web batch 4 not deployed)");
		return;
	}
	if (rawJson.total < 2) {
		console.log(`    (skipped: only ${rawJson.total} live campaign(s) right now, nothing to truncate)`);
		return;
	}
	const r = await rpc("tools/call", { name: "get_campaigns", arguments: { limit: 1 } });
	const text = r.body.result?.content?.[0]?.text ?? "";
	assert(
		/showing 1 of \d+ total matching/.test(text),
		`expected a total-vs-shown truncation note: ${text.slice(0, 300)}`,
	);
});

console.log("\n## Tool: get_campaign");

await test("get_campaign for a real key returns evidence + members + export links", async () => {
	const list = await rpc("tools/call", { name: "get_campaigns", arguments: { limit: 1 } });
	const listText = list.body.result?.content?.[0]?.text ?? "";
	// Campaigns are addressed by their STABLE KEY (hex), not by the numeric
	// cluster id, which the correlation builder reissues on every daily
	// rebuild - a numeric id scraped today stops resolving tomorrow.
	const m = listText.match(/#([a-f0-9]{6,40})\b/);
	assert(m, `get_campaigns returned no campaign key to test get_campaign against: ${listText.slice(0, 200)}`);
	const key = m[1];

	const r = await rpc("tools/call", { name: "get_campaign", arguments: { campaign_id: key } });
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.includes(`Campaign #${key}`), `missing campaign key header: ${text.slice(0, 200)}`);
	assert(text.includes(`/campaigns/${key}/export`), `export links should use the stable key: ${text.slice(0, 400)}`);
	assert(/ACTIVE|INACTIVE/.test(text), `missing ACTIVE/INACTIVE marker: ${text.slice(0, 200)}`);
	assert(/export\?format=json/.test(text), `missing export links: ${text.slice(0, 300)}`);
	assert(!/\bactor\b|\bgroup\b|\boperator\b/i.test(stripRegistrarLines(text)), `should never use actor/group/operator language: ${text.slice(0, 300)}`);
});

await test("get_campaign result carries structuredContent (batch 4) with no deprecated numeric id", async () => {
	const list = await rpc("tools/call", { name: "get_campaigns", arguments: { limit: 1 } });
	const listText = list.body.result?.content?.[0]?.text ?? "";
	const m = listText.match(/#([a-f0-9]{6,40})\b/);
	assert(m, `get_campaigns returned no campaign key to test get_campaign against: ${listText.slice(0, 200)}`);
	const key = m[1];

	const r = await rpc("tools/call", { name: "get_campaign", arguments: { campaign_id: key } });
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const sc = r.body.result.structuredContent;
	assert(sc && typeof sc === "object", `expected structuredContent object: ${JSON.stringify(r.body.result).slice(0, 300)}`);
	assert(sc.key === key, `structuredContent.key mismatch: expected ${key}, got ${sc.key}`);
	assert(Array.isArray(sc.members), "structuredContent missing members[]");
	// `state` is a phishunt-web batch-3 field this tool passes through
	// as-is - tolerate it being absent (pre-deploy prod shape) but never
	// anything other than one of the two documented values when present.
	assert(sc.state === undefined || sc.state === "live" || sc.state === "archived", `unexpected state: ${sc.state}`);
	// This IS fully testable pre-deploy: the underlying HTTP API has always
	// emitted a numeric `id` (long predating `key`), and this server strips
	// it before it ever reaches structuredContent (batch 4 identity policy)
	// - `key` is the only identity this server's output carries.
	assert(!("id" in sc), `structuredContent must not carry the deprecated numeric id: ${JSON.stringify(sc).slice(0, 200)}`);
});

await test("get_campaign for unknown id returns INVALID_PARAMS with a get_campaigns pointer", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaign",
		arguments: { campaign_id: 999999999 },
	});
	assert(r.body.error, `expected error, got: ${JSON.stringify(r.body.result)}`);
	assert(r.body.error.code === -32602, `expected -32602, got ${r.body.error.code}`);
	assert(/get_campaigns/.test(r.body.error.message), `expected pointer to get_campaigns: ${r.body.error.message}`);
});

await test("get_campaign requires 'campaign_id' param", async () => {
	const r = await rpc("tools/call", { name: "get_campaign", arguments: {} });
	assert(r.body.error, "expected error for missing campaign_id");
	assert(r.body.error.code === -32602, `expected INVALID_PARAMS, got ${r.body.error.code}`);
});

await test("get_campaign rejects a non-numeric campaign_id", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaign",
		arguments: { campaign_id: "not-a-number" },
	});
	assert(r.body.error, "expected error for non-numeric campaign_id");
	assert(r.body.error.code === -32602, `expected INVALID_PARAMS, got ${r.body.error.code}`);
});

console.log("\n## Error handling");

await test("unknown tool returns METHOD_NOT_FOUND (-32601)", async () => {
	const r = await rpc("tools/call", { name: "nonexistent_tool", arguments: {} });
	assert(r.body.error, "expected error");
	assert(r.body.error.code === -32601, `expected -32601, got ${r.body.error.code}`);
});

await test("unknown RPC method returns METHOD_NOT_FOUND", async () => {
	const r = await rpc("unknown/method", {});
	assert(r.body.error?.code === -32601, `expected -32601, got ${r.body.error?.code}`);
});

await test("missing method field returns INVALID_REQUEST (-32600)", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ jsonrpc: "2.0", id: 1, foo: "bar" }),
	});
	const j = await r.json();
	assert(j.error?.code === -32600, `expected -32600, got ${j.error?.code}`);
});

await test("malformed JSON in POST returns parse error HTTP 400", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: "{not valid json",
	});
	assert(r.status === 400, `expected 400, got ${r.status}`);
	const j = await r.json();
	assert(j.error?.code === -32700, `expected -32700, got ${j.error?.code}`);
});

console.log("\n## JSON-RPC 2.0 compliance");

await test("batch request returns array of responses", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify([
			{ jsonrpc: "2.0", method: "ping", id: 1 },
			{ jsonrpc: "2.0", method: "tools/list", id: 2 },
		]),
	});
	const arr = await r.json();
	assert(Array.isArray(arr), `expected array, got ${typeof arr}`);
	assert(arr.length === 2, `expected 2 responses, got ${arr.length}`);
	assert(arr[0].id === 1 && arr[1].id === 2, "ids not preserved");
});

await test("empty batch returns -32600 Invalid Request", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: "[]",
	});
	assert(r.status === 400, `expected 400, got ${r.status}`);
	const j = await r.json();
	assert(!Array.isArray(j), "expected single error object, got array");
	assert(j.error?.code === -32600, `expected -32600, got ${j.error?.code}`);
});

await test("mixed batch (requests + notifications) returns only request responses", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify([
			{ jsonrpc: "2.0", method: "ping", id: 1 },
			{ jsonrpc: "2.0", method: "notifications/initialized" }, // no id: notification
			{ jsonrpc: "2.0", method: "ping", id: 2 },
			{ jsonrpc: "2.0", method: "notifications/initialized", id: null }, // id:null: also a notification
		]),
	});
	assert(r.status === 200, `expected 200, got ${r.status}`);
	const arr = await r.json();
	assert(Array.isArray(arr), `expected array, got ${typeof arr}`);
	assert(arr.length === 2, `expected 2 responses (notifications dropped), got ${arr.length}: ${JSON.stringify(arr)}`);
	const ids = arr.map((x) => x.id).sort();
	assert(JSON.stringify(ids) === JSON.stringify([1, 2]), `expected ids [1,2], got ${JSON.stringify(ids)}`);
});

await test("all-notifications batch returns 202 with empty body", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify([
			{ jsonrpc: "2.0", method: "notifications/initialized" },
			{ jsonrpc: "2.0", method: "ping", id: null },
		]),
	});
	assert(r.status === 202, `expected 202, got ${r.status}`);
	const text = await r.text();
	assert(text === "", `expected empty body, got: ${text.slice(0, 200)}`);
});

await test("normal batch of requests (no notifications) is unaffected", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify([
			{ jsonrpc: "2.0", method: "ping", id: "a" },
			{ jsonrpc: "2.0", method: "tools/list", id: "b" },
			{ jsonrpc: "2.0", method: "unknown/method", id: "c" },
		]),
	});
	assert(r.status === 200, `expected 200, got ${r.status}`);
	const arr = await r.json();
	assert(Array.isArray(arr) && arr.length === 3, `expected 3 responses, got ${JSON.stringify(arr)}`);
	const ids = arr.map((x) => x.id).sort();
	assert(JSON.stringify(ids) === JSON.stringify(["a", "b", "c"]), `ids not preserved: ${JSON.stringify(ids)}`);
	assert(arr.find((x) => x.id === "c").error?.code === -32601, "unknown method should still error inside batch");
});

await test("notifications/initialized returns 202 with empty body", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
	});
	assert(r.status === 202, `expected 202, got ${r.status}`);
	const text = await r.text();
	assert(text === "", `expected empty body, got: ${text.slice(0, 200)}`);
});

await test("CORS preflight allows MCP-Protocol-Version header", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "OPTIONS",
		headers: {
			Origin: "https://example.com",
			"Access-Control-Request-Method": "POST",
			"Access-Control-Request-Headers": "content-type,mcp-protocol-version",
		},
	});
	assert(r.status === 204, `expected 204, got ${r.status}`);
	const allow = (r.headers.get("access-control-allow-headers") || "").toLowerCase();
	assert(allow.includes("mcp-protocol-version"), `Allow-Headers missing MCP-Protocol-Version: "${allow}"`);
	assert(r.headers.get("access-control-allow-origin") === "*", "missing ACAO on preflight");
});

await test("GET with Accept: text/event-stream returns 405 (Streamable HTTP conformance)", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "GET",
		headers: { Accept: "text/event-stream" },
	});
	assert(r.status === 405, `expected 405, got ${r.status}`);
	assert(r.headers.get("allow") === "GET, POST", `expected Allow: "GET, POST", got: "${r.headers.get("allow")}"`);
});

await test("GET with Accept: */* still returns the JSON discovery body, with Vary: Accept", async () => {
	const r = await doFetch(URL_ENDPOINT, {
		method: "GET",
		headers: { Accept: "*/*" },
	});
	assert(r.status === 200, `expected 200, got ${r.status}`);
	const ct = r.headers.get("content-type") || "";
	assert(ct.includes("application/json"), `expected application/json content-type, got: "${ct}"`);
	const vary = r.headers.get("vary") || "";
	assert(vary.includes("Accept"), `expected Vary to include Accept, got: "${vary}"`);
});

// ── MCP 2026-07-28 (per-request _meta, no handshake) ───────────────────────
console.log("\n## MCP 2026-07-28");

const MODERN = "2026-07-28";
const META = {
	"io.modelcontextprotocol/protocolVersion": MODERN,
	"io.modelcontextprotocol/clientInfo": { name: "phishunt-mcp-test", version: "1" },
	"io.modelcontextprotocol/clientCapabilities": {},
};
// Answers without calling phishunt.io.
const OFFLINE_CALL = { name: "check_domain", arguments: { domain: [] } };

async function post(body, headers = {}) {
	const r = await doFetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json", ...headers },
		body: JSON.stringify(body),
	});
	return { status: r.status, body: await r.json() };
}

// Sends a well-formed 2026-07-28 request. `headers` overrides or (with null)
// removes a header, `meta` replaces params._meta (null: none).
function modern(method, params = {}, { headers = {}, meta = META, id = 7 } = {}) {
	const h = {
		Accept: "application/json, text/event-stream",
		"MCP-Protocol-Version": MODERN,
		"Mcp-Method": method,
		...(params.name !== undefined && { "Mcp-Name": params.name }),
		...headers,
	};
	for (const k of Object.keys(h)) if (h[k] === null) delete h[k];
	return post({ jsonrpc: "2.0", id, method, params: { ...params, _meta: meta ?? undefined } }, h);
}
function assertError(r, status, code) {
	assert(r.status === status && r.body.error?.code === code, `expected HTTP ${status} / ${code}, got ${r.status}: ${JSON.stringify(r.body).slice(0, 200)}`);
	assert(r.body.id === 7, `error does not echo the id: ${r.body.id}`);
}

await test("server/discover advertises version, capabilities, identity and instructions", async () => {
	const r = await modern("server/discover");
	assert(r.status === 200 && r.body.id === 7, `HTTP ${r.status}`);
	const d = r.body.result;
	assert(JSON.stringify(d.supportedVersions) === JSON.stringify([MODERN]), `versions: ${d.supportedVersions}`);
	assert(d.resultType === "complete", `resultType: ${d.resultType}`);
	assert(JSON.stringify(d.capabilities) === JSON.stringify({ tools: {} }), `capabilities: ${JSON.stringify(d.capabilities)}`);
	assert(d._meta?.["io.modelcontextprotocol/serverInfo"]?.name === "phishunt-mcp", "missing serverInfo");
	assert(d.ttlMs > 0 && d.cacheScope === "public", "missing cache hints");
	const legacy = await rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "t", version: "1" } });
	assert(d.instructions === legacy.body.result.instructions, "instructions differ from initialize");
});

await test("tools/list carries resultType and cache hints, and the same tools as the handshake era", async () => {
	const { status, body } = await modern("tools/list");
	assert(status === 200 && body.result?.resultType === "complete", `HTTP ${status}`);
	assert(Number.isInteger(body.result.ttlMs) && body.result.cacheScope === "public", "no cache hints");
	const old = await rpc("tools/list", {});
	assert(JSON.stringify(body.result.tools) === JSON.stringify(old.body.result.tools), "tools differ");
	assert(!("resultType" in old.body.result) && !("ttlMs" in old.body.result), "2026-07-28 fields leaked into the old era");
});

await test("tools/call completes without cache hints", async () => {
	const { body } = await modern("tools/call", { name: "get_brand_metadata", arguments: { brand: "paypal" } });
	assert(body.result?.resultType === "complete" && body.result.content?.length > 0, JSON.stringify(body).slice(0, 200));
	assert(!("ttlMs" in body.result), "tools/call must not carry ttlMs");
});

await test("missing or contradicting headers -> 400 HeaderMismatch", async () => {
	for (const headers of [
		{ "MCP-Protocol-Version": null },
		{ "MCP-Protocol-Version": "2025-11-25" },
		{ "Mcp-Method": null },
		{ "Mcp-Method": "tools/list" },
		{ "Mcp-Name": null },
		{ "Mcp-Name": "search_phishings" },
		{ "Mcp-Name": "=?base64?%%%?=" },
	]) {
		assertError(await modern("tools/call", OFFLINE_CALL, { headers }), 400, -32020);
	}
});

await test("Mcp-Name in its Base64 form is decoded before comparing", async () => {
	const encoded = `=?base64?${Buffer.from(OFFLINE_CALL.name).toString("base64")}?=`;
	// 200 with the tool's own error: the header was accepted.
	assertError(await modern("tools/call", OFFLINE_CALL, { headers: { "Mcp-Name": encoded } }), 200, -32602);
});

await test("incomplete _meta -> 400 invalid params", async () => {
	const { "io.modelcontextprotocol/clientCapabilities": _, ...noCapabilities } = META;
	assertError(await modern("tools/list", {}, { meta: noCapabilities }), 400, -32602);
	assertError(await modern("tools/list", {}, { meta: null }), 400, -32602);
});

await test("unknown version -> 400 with the versions to retry", async () => {
	const meta = { ...META, "io.modelcontextprotocol/protocolVersion": "2099-01-01" };
	const r = await modern("tools/list", {}, { meta, headers: { "MCP-Protocol-Version": "2099-01-01" } });
	assertError(r, 400, -32022);
	assert(r.body.error.data?.requested === "2099-01-01" && r.body.error.data.supported?.[0] === MODERN, JSON.stringify(r.body.error.data));
});

await test("methods this revision does not have -> 404, unknown tool -> invalid params", async () => {
	for (const method of ["initialize", "ping", "resources/list", "constructor"]) assertError(await modern(method), 404, -32601);
	assertError(await modern("tools/call", { name: "no_such_tool", arguments: {} }), 200, -32602);
	assertError(await modern({ toString: 1 }, {}, { headers: { "Mcp-Method": "tools/list" } }), 400, -32600);
});

await test("a batch with a 2026-07-28 request -> 400", async () => {
	const r = await post([{ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: META } }]);
	assert(r.status === 400 && r.body.error?.code === -32600, `HTTP ${r.status}`);
});

await test("a handshake-era client is served as before, whatever its version header says", async () => {
	for (const version of ["2025-11-25", "2025-06-18", "draft"]) {
		const r = await post(
			{ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: { progressToken: 1 } } },
			{ "MCP-Protocol-Version": version, "Mcp-Method": "tools/list" },
		);
		assert(r.status === 200 && r.body.result?.tools?.length === 11 && !("resultType" in r.body.result), `${version}: HTTP ${r.status}`);
	}
	const params = { protocolVersion: MODERN, capabilities: {}, clientInfo: { name: "t", version: "1" } };
	const init = await rpc("initialize", params);
	assert(init.body.result?.protocolVersion === "2025-11-25", `initialize must not negotiate ${MODERN}: ${init.body.result?.protocolVersion}`);
	assertError(await post({ jsonrpc: "2.0", id: 7, method: "initialize", params }, { "MCP-Protocol-Version": MODERN }), 400, -32020);
});

await test("CORS preflight lets a browser send the MCP headers", async () => {
	const r = await doFetch(URL_ENDPOINT, { method: "OPTIONS" });
	const allowed = (r.headers.get("access-control-allow-headers") ?? "").toLowerCase();
	for (const h of ["content-type", "mcp-protocol-version", "mcp-method", "mcp-name"]) assert(allowed.includes(h), `${h} not in: ${allowed}`);
});

// ── Summary ─────────────────────────────────────────────────────────────────
console.log(`\n${passed} passed, ${failed} failed, ${skipped} skipped`);
if (failed > 0) {
	console.log("\nFailures:");
	for (const f of failures) console.log(`  - ${f.name}: ${f.error}`);
	process.exit(1);
}
process.exit(0);
