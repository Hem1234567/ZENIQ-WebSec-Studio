import { describe, expect, it } from "vitest";
import { formatBytes, prettyJson, safePercent, severityTone, stateTone, statusTone, truncate } from "./format";

describe("format helpers", () => {
  it("formats byte sizes", () => {
    expect(formatBytes(null)).toBe("-");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.00 MB");
    expect(formatBytes(3 * 1024 * 1024 * 1024)).toBe("3.00 GB");
  });

  it("handles invalid numbers in formatBytes", () => {
    expect(formatBytes(Number.NaN)).toBe("-");
  });

  it("clamps progress percentages", () => {
    expect(safePercent(150)).toBe(100);
    expect(safePercent(-5)).toBe(0);
    expect(safePercent(null)).toBe(0);
    expect(safePercent(42)).toBe(42);
  });

  it("maps severities to tones", () => {
    expect(severityTone("Critical")).toBe("danger");
    expect(severityTone("High")).toBe("danger");
    expect(severityTone("Medium")).toBe("warn");
    expect(severityTone("Low")).toBe("info");
    expect(severityTone("Informational")).toBe("neutral");
    expect(severityTone("")).toBe("neutral");
  });

  it("maps validation states to tones", () => {
    expect(stateTone("Analyst Verified")).toBe("ok");
    expect(stateTone("Corroborated")).toBe("ok");
    expect(stateTone("Observed")).toBe("info");
    expect(stateTone("Rejected")).toBe("danger");
    expect(stateTone("Hypothesis")).toBe("warn");
    expect(stateTone("Imported/Unverified")).toBe("neutral");
  });

  it("maps job statuses to tones", () => {
    expect(statusTone("completed")).toBe("ok");
    expect(statusTone("running")).toBe("ok");
    expect(statusTone("failed")).toBe("danger");
    expect(statusTone("cancelled")).toBe("danger");
    expect(statusTone("queued")).toBe("warn");
    expect(statusTone("skipped")).toBe("neutral");
    expect(statusTone("unsupported")).toBe("info");
  });

  it("truncates long text and pretty-prints JSON safely", () => {
    expect(truncate("abcdefghij", 5)).toBe("abcd…");
    expect(truncate("abc", 5)).toBe("abc");
    expect(JSON.parse(prettyJson({ a: 1 }))).toEqual({ a: 1 });
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(prettyJson(cyclic)).toBe("[object Object]");
  });
});
