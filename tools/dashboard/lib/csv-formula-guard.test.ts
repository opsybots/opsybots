// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { guardFormula } from "./csv-formula-guard";

describe("guardFormula", () => {
  it("prefixes the characters a spreadsheet evaluates directly", () => {
    for (const lead of ["=", "+", "-", "@"]) {
      expect(guardFormula(`${lead}cmd`)).toBe(`'${lead}cmd`);
    }
  });

  // The #482 regression. activity-csv guarded only /^[=+\-@]/, so a tab-led payload escaped it,
  // and tab is not in the RFC 4180 quoting class either (/[",\r\n]/), so a value like "\t=1+1"
  // with no quotes or commas was written to the file completely unprotected. Excel strips the
  // leading control character before deciding the cell is a formula, so it evaluates.
  it("prefixes a leading control character, which Excel strips before evaluating", () => {
    for (const lead of ["\t", "\r", "\n"]) {
      expect(guardFormula(`${lead}=1+1`)).toBe(`'${lead}'=1+1`);
    }
  });

  // Where the list separator is a semicolon, a spreadsheet splits this comma file on semicolons, and
  // quotes in the middle of a cell do not stop it. So one inside a value can start a new cell.
  it("guards what a spreadsheet would read as the start of another cell", () => {
    expect(guardFormula("sg-1; =cmd()")).toBe("sg-1; '=cmd()");
    expect(guardFormula("a;@b;+c")).toBe("a;'@b;'+c");
    expect(guardFormula("a\t-1")).toBe("a\t'-1");
    expect(guardFormula("a\r\n=1+1")).toBe("a\r\n'=1+1");
    expect(guardFormula("sg-1; sg-2; a=b")).toBe("sg-1; sg-2; a=b");
  });

  it("guards one behind quotes or spaces, which are dropped before the cell is read", () => {
    expect(guardFormula('a;"=1+1;x')).toBe(`a;"'=1+1;x`);
    expect(guardFormula('a; ""@x')).toBe(`a; ""'@x`);
    expect(guardFormula("a;\u00a0\t=1")).toBe("a;\u00a0\t'=1");
  });

  // What the file becomes when it is split on semicolons, with a quote counting only at a cell's start.
  it("leaves no cell a semicolon spreadsheet would run", () => {
    for (const value of ['a;"=1+1;x', 'a; ""@x', "a;=1", 'a";"=1', "a\n=1", 'a;"";"+1"']) {
      const guarded = guardFormula(value);
      const written = /[",\r\n]/.test(guarded) ? `"${guarded.replace(/"/g, '""')}"` : guarded;
      for (const cell of `high,${written},x`.split(/[;\t\r\n]/)) expect(cell).not.toMatch(/^[\s"]*[=+\-@]/);
    }
  });

  it("takes no longer than the text is long", () => {
    const started = performance.now();
    guardFormula("\n".repeat(2_000_000));
    expect(performance.now() - started).toBeLessThan(2_000);
  });

  it("leaves ordinary text alone", () => {
    for (const value of ["prod-web", "a=b", "", "1", " =notleading"]) {
      expect(guardFormula(value)).toBe(value);
    }
  });
});
