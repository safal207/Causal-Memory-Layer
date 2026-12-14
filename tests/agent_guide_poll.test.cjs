"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const script = fs.readFileSync(path.join(__dirname, "../docs/pages/agents/poll.js"), "utf8");
const endpoint = "https://api.github.com/repos/safal207/Causal-Memory-Layer/issues/352";

for (const mode of ["success", "missing", "negative", "unsafe", "http", "network", "invalid-json", "timeout"]) {
  for (let sample = 0; sample < 16; sample += 1) {
    test(mode + " / fixture " + sample, async () => {
      const expected = { "+1": sample, rocket: sample * 97 };
      const nodes = {
        "load-counts": { hidden: true, disabled: false, addEventListener(event, fn) {
          assert.equal(event, "click"); this.click = fn;
        }},
        "human-count": {},
        "agent-count": {},
        "count-status": {},
      };
      const button = nodes["load-counts"];
      const status = nodes["count-status"];
      let requests = 0, timeout, cleared = 0, signal, request;
      vm.runInNewContext(script, {
        document: { getElementById: id => nodes[id] },
        AbortController,
        setTimeout(fn, delay) {
          assert.equal(delay, 8000);
          timeout = fn;
          return 23;
        },
        clearTimeout(id) { assert.equal(id, 23); cleared += 1; },
        async fetch(url, opts) {
          requests += 1;
          request = { url, opts };
          signal = opts.signal;
          if (mode === "network") throw new Error("offline");
          if (mode === "timeout") await new Promise((resolve, reject) => {
            signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
          });
          return { ok: mode !== "http", async json() {
            if (mode === "invalid-json") throw new SyntaxError("bad JSON");
            if (mode === "missing") return sample % 2 ? {} : { reactions: { "+1": sample } };
            if (mode === "negative") return { reactions: { ...expected, rocket: -1 - sample } };
            if (mode === "unsafe") return { reactions: { ...expected, rocket: Number.MAX_SAFE_INTEGER + 2 + sample } };
            return { reactions: expected };
          }};
        },
      });

      assert.equal(requests, 0, "no tracking on load");
      assert.equal(button.hidden, false);
      const pending = button.click();
      assert.equal(button.disabled, true);
      assert.match(status.textContent, /Loading/);
      await button.click();
      assert.equal(requests, 1, "no duplicate request while loading");
      if (mode === "timeout") timeout();
      await pending;
      assert.equal(requests, 1, "no surprise retry");
      assert.equal(request.url, endpoint);
      assert.equal(request.opts.credentials, "omit");
      assert.equal(request.opts.referrerPolicy, "no-referrer");
      assert.equal(request.opts.headers.Accept, "application/vnd.github+json");
      assert.equal(request.opts.method ?? "GET", "GET");
      assert.equal(cleared, 1);
      assert.equal(button.disabled, false);
      if (mode === "success") {
        assert.equal(nodes["human-count"].textContent, String(expected["+1"]));
        assert.equal(nodes["agent-count"].textContent, String(expected.rocket));
        assert.match(status.textContent, new RegExp("Human-visit reactions: " + expected["+1"] + "\\."));
        assert.match(status.textContent, new RegExp("Agent-operator reactions: " + expected.rocket + "\\."));
        assert.match(status.textContent, /not visit counts or verified bots/);
      } else {
        assert.equal(nodes["human-count"].textContent, "Unavailable");
        assert.equal(nodes["agent-count"].textContent, "Unavailable");
        assert.match(status.textContent, /Could not load totals/);
      }
      assert.equal(signal.aborted, mode === "timeout");
    });
  }
}
