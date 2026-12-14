"use strict";
(() => {
  const button = document.getElementById("load-counts");
  const human = document.getElementById("human-count");
  const agent = document.getElementById("agent-count");
  const status = document.getElementById("count-status");
  if (!button || !human || !agent || !status) return;
  button.hidden = false;
  button.addEventListener("click", async () => {
    if (button.disabled) return;
    button.disabled = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    status.textContent = "Loading public reactions…";
    try {
      const response = await fetch("https://api.github.com/repos/safal207/Causal-Memory-Layer/issues/352", {
        headers: { Accept: "application/vnd.github+json" },
        credentials: "omit", referrerPolicy: "no-referrer", signal: controller.signal
      });
      if (!response.ok) throw new Error("Reaction request failed");
      const data = await response.json();
      const humans = data?.reactions?.["+1"];
      const agents = data?.reactions?.rocket;
      if (![humans, agents].every(n => Number.isSafeInteger(n) && n >= 0)) throw new Error("Invalid reaction response");
      human.textContent = String(humans);
      agent.textContent = String(agents);
      status.textContent = `Human-visit reactions: ${humans}. Agent-operator reactions: ${agents}. These are not visit counts or verified bots.`;
    } catch {
      human.textContent = "Unavailable";
      agent.textContent = "Unavailable";
      status.textContent = "Could not load totals. Try again or view reactions on the GitHub issue.";
    } finally {
      clearTimeout(timeout);
      button.disabled = false;
    }
  });
})();
