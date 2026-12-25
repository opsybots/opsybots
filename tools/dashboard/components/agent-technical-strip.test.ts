// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AgentTechnicalStrip } from "./agent-technical-strip";
import { buildAgentView } from "@/lib/pillars";
import type { AgentView } from "@/lib/pillars";
import type { LambdaState } from "@/lib/aws/lambda";

const LAMBDA: LambdaState = { exists: true, function_name: "acme-drift-watcher" };

function render(view: AgentView): string {
  return renderToStaticMarkup(createElement(AgentTechnicalStrip, { view }));
}

describe("AgentTechnicalStrip schedule row", () => {
  it("states a repeated schedule once, however many regions carry it", () => {
    const view = buildAgentView({
      agent_id: "drift-watcher",
      region_runs: [],
      lambda: LAMBDA,
      schedules: [
        { name: "us", schedule_expression: "cron(0 13 * * ? *)" },
        { name: "eu", schedule_expression: "cron(0 13 * * ? *)" },
        { name: "au", schedule_expression: "cron(0 13 * * ? *)" },
      ],
    });
    const html = render(view);
    const occurrences = html.split("Daily · 13:00 UTC").length - 1;
    expect(occurrences).toBe(1);
  });

  it("still shows genuinely different schedules", () => {
    const view = buildAgentView({
      agent_id: "drift-watcher",
      region_runs: [],
      lambda: LAMBDA,
      schedules: [
        { name: "us", schedule_expression: "cron(0 13 * * ? *)" },
        { name: "eu", schedule_expression: "cron(0 6 * * ? *)" },
      ],
    });
    const html = render(view);
    expect(html).toContain("Daily · 13:00 UTC");
    expect(html).toContain("Daily · 06:00 UTC");
  });
});
